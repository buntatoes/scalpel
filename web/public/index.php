<?php

declare(strict_types=1);

require_once dirname(__DIR__) . '/src/ReportModels.php';
require_once dirname(__DIR__) . '/src/HistoryStore.php';
require_once dirname(__DIR__) . '/src/ReportService.php';

use Scalpel\Web\Category;
use Scalpel\Web\HistoryStore;
use Scalpel\Web\ReportFilter;
use Scalpel\Web\ReportService;
use Scalpel\Web\Severity;

$projectRoot = dirname(__DIR__, 2);
$defaultTarget = $projectRoot . '/examples/sample-app';

$requestedTarget = isset($_GET['target']) && is_string($_GET['target']) && trim($_GET['target']) !== ''
    ? trim($_GET['target'])
    : $defaultTarget;

$resolvedRoot = realpath($projectRoot) ?: $projectRoot;
$candidatePath = str_starts_with($requestedTarget, '/')
    ? $requestedTarget
    : $projectRoot . '/' . $requestedTarget;
$resolvedTarget = realpath($candidatePath);

$errorMsg = null;
if ($resolvedTarget === false || !str_starts_with($resolvedTarget, $resolvedRoot)) {
    $errorMsg = 'Target path must reside inside the workspace directory.';
    $resolvedTarget = realpath($defaultTarget) ?: $defaultTarget;
}

$download = isset($_GET['download']) && is_string($_GET['download']) ? strtolower($_GET['download']) : '';
$severity = isset($_GET['severity']) && is_string($_GET['severity'])
    ? Severity::tryFrom($_GET['severity'])
    : null;
$category = isset($_GET['category']) && is_string($_GET['category'])
    ? Category::tryFrom($_GET['category'])
    : null;
$query = isset($_GET['q']) && is_string($_GET['q']) ? $_GET['q'] : '';
$dir = (isset($_GET['dir']) && $_GET['dir'] === 'asc')
    ? SortDirection::Ascending
    : SortDirection::Descending;

$service = new ReportService();
$filter = new ReportFilter(
    severity: $severity,
    category: $category,
    query: $query,
    direction: $dir,
    limit: 200,
);

try {
    if ($download === 'json' || $download === 'sarif') {
        $payload = $service->runAnalyzerRaw($resolvedTarget, $download);
        $ext = $download === 'sarif' ? 'sarif.json' : 'json';
        header('Content-Type: application/json; charset=utf-8');
        header('Content-Disposition: attachment; filename="scalpel-report.' . $ext . '"');
        echo $payload;
        exit;
    }

    $report = $service->runAnalyzer($resolvedTarget);
    $displayTarget = str_starts_with($resolvedTarget, $resolvedRoot . '/')
        ? substr($resolvedTarget, strlen($resolvedRoot) + 1)
        : $resolvedTarget;

    $historyStore = new HistoryStore($projectRoot . '/web/storage/history.sqlite');
    $historyStore->record($report, $displayTarget);
    $snapshots = $historyStore->recent($displayTarget, 20);

    if ($errorMsg !== null) {
        header('X-Scalpel-Warning: ' . $errorMsg);
    }
    echo $service->renderHtml($report, $filter, $displayTarget, $snapshots, $historyStore);
} catch (Throwable $e) {
    http_response_code(500);
    header('Content-Type: text/plain; charset=utf-8');
    echo "scalpel failed: " . $e->getMessage() . "\n";
}
