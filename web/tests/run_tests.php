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

function verify(bool $condition, string $message): void
{
    if (!$condition) {
        throw new AssertionError($message);
    }
}

$sampleJson = json_encode([
    'tool' => 'scalpel',
    'version' => '0.2.0',
    'target' => 'examples/sample-app',
    'summary' => [
        'filesAnalyzed' => 3,
        'durationMs' => 14,
        'healthScore' => 72,
        'strictTypesFiles' => 2,
        'typedSignatures' => 5,
        'totalSignatures' => 6,
        'typeCoveragePct' => 83.3,
        'maxComplexity' => 4,
        'suppressedCount' => 1,
        'cacheHits' => 2,
        'errors' => 2,
        'warnings' => 1,
        'infos' => 1,
        'totalFindings' => 4,
        'byCategory' => [
            'security' => 1,
            'architecture' => 1,
            'type-safety' => 1,
            'dead-code' => 1,
        ],
        'byRule' => [
            'SEC001' => 1,
            'ARCH001' => 1,
            'TYPE001' => 1,
            'DEAD003' => 1,
        ],
    ],
    'files' => [
        [
            'path' => 'Domain/Bad.php',
            'namespace' => 'App\\Domain',
            'hasStrictTypes' => true,
            'declarations' => 1,
            'methods' => 2,
            'typedSignatures' => 2,
            'totalSignatures' => 2,
            'maxComplexity' => 4,
            'findingCount' => 1,
        ],
    ],
    'edges' => [
        [
            'from' => 'App\\Domain',
            'to' => 'App\\Infrastructure',
            'file' => 'Domain/Bad.php',
            'line' => 5,
            'violation' => true,
        ],
    ],
    'findings' => [
        [
            'ruleId' => 'DEAD003',
            'severity' => 'info',
            'category' => 'dead-code',
            'file' => 'Domain/A.php',
            'line' => 10,
            'col' => 9,
            'message' => 'Unused local $x',
            'hint' => 'Remove it.',
            'snippet' => '$x = 1;',
            'context' => [
                ['line' => 9, 'text' => 'function f(): void {', 'highlight' => false],
                ['line' => 10, 'text' => '    $x = 1;', 'highlight' => true],
                ['line' => 11, 'text' => '}', 'highlight' => false],
            ],
        ],
        [
            'ruleId' => 'SEC001',
            'severity' => 'error',
            'category' => 'security',
            'file' => 'Infra/Repo.php',
            'line' => 12,
            'col' => 5,
            'message' => 'SQL injection',
            'hint' => 'Use prepare().',
            'snippet' => '$pdo->query($sql);',
            'context' => [],
        ],
        [
            'ruleId' => 'ARCH001',
            'severity' => 'error',
            'category' => 'architecture',
            'file' => 'Domain/Bad.php',
            'line' => 5,
            'col' => 1,
            'message' => 'Layer violation',
            'hint' => 'Invert dep.',
            'snippet' => 'use App\\Infrastructure\\Repo;',
            'context' => [],
        ],
    ],
], JSON_THROW_ON_ERROR);

$service = new ReportService();
$report = $service->fromJson($sampleJson);

verify($report->summary->healthScore === 72, 'Expected healthScore 72');
verify($report->summary->durationMillis() === 14, 'Expected duration 14 ms');
verify($report->summary->maxComplexity === 4, 'Expected maxComplexity 4');
verify($report->summary->suppressedCount === 1, 'Expected suppressedCount 1');
verify($report->summary->cacheHits === 2, 'Expected cacheHits 2');

$desc = $service->filterAndSort($report, new ReportFilter(direction: SortDirection::Descending));
verify(count($desc) === 3, 'Expected 3 findings descending');
verify($desc[0]->severity === Severity::Error, 'Expected Error first when descending');
verify($desc[2]->severity === Severity::Info, 'Expected Info last when descending');
verify(count($desc[2]->context) === 3, 'Expected 3 context lines');

$asc = $service->filterAndSort($report, new ReportFilter(direction: SortDirection::Ascending));
verify($asc[0]->severity === Severity::Info, 'Expected Info first when ascending');
verify($asc[2]->severity === Severity::Error, 'Expected Error last when ascending');

$secOnly = $service->filterAndSort($report, new ReportFilter(category: Category::Security, query: 'injection'));
verify(count($secOnly) === 1, 'Expected 1 filtered security finding');
verify($secOnly[0]->ruleId === 'SEC001', 'Expected SEC001');

$depSvg = $service->renderDependencySvg($report->edges);
verify(str_contains($depSvg, 'arrow-bad'), 'Expected violating arrow marker in SVG');

$tmpDb = sys_get_temp_dir() . '/scalpel-history-' . getmypid() . '.sqlite';
@unlink($tmpDb);
$store = new HistoryStore($tmpDb);
$store->record($report, 'examples/sample-app');
$store->record($report, 'examples/sample-app');
$snaps = $store->recent('examples/sample-app');
verify(count($snaps) === 2, 'Expected 2 SQLite snapshots');
$trendSvg = $store->renderSparklineSvg($snaps);
verify(str_contains($trendSvg, '<polyline'), 'Expected sparkline polyline SVG');
@unlink($tmpDb);

$html = $service->renderHtml($report, new ReportFilter(), 'examples/sample-app', $snaps, $store);
verify(str_contains($html, 'Health Score'), 'Expected Health Score in HTML');
verify(str_contains($html, 'SQL injection'), 'Expected finding message in HTML');
verify(str_contains($html, 'ctx-hit'), 'Expected highlighted context row in HTML');
verify(str_contains($html, 'Export SARIF'), 'Expected SARIF export link in HTML');
verify(str_contains($html, 'Namespace Dependency Diagram'), 'Expected SVG dependency diagram');
verify(str_contains($html, 'Health Score Trend'), 'Expected SQLite trend section');

verify($service->tryServerRequest('.', 'json', 'http://127.0.0.1:1') === null, 'Expected unreachable server fallback to return null');

$sampleApp = dirname(__DIR__, 2) . '/examples/sample-app';
$liveReport = $service->runAnalyzer($sampleApp, useCache: false);
verify($liveReport->summary->filesAnalyzed === 4, 'Expected 4 files in sample-app');
verify($liveReport->summary->errors >= 6, 'Expected >= 6 errors in sample-app including cross-file taint');

$liveSarif = $service->runAnalyzerRaw($sampleApp, 'sarif', useCache: false);
/** @var array<string, mixed> $sarifData */
$sarifData = json_decode($liveSarif, true, 512, JSON_THROW_ON_ERROR);
verify(($sarifData['version'] ?? '') === '2.1.0', 'Expected SARIF 2.1.0');

echo "PHP 8.6 companion tests: 22 passed, 0 failed.\n";
