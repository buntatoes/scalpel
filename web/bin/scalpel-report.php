#!/usr/bin/env php
<?php

declare(strict_types=1);

require_once dirname(__DIR__) . '/src/ReportModels.php';
require_once dirname(__DIR__) . '/src/HistoryStore.php';
require_once dirname(__DIR__) . '/src/ReportService.php';

use Scalpel\Web\Category;
use Scalpel\Web\ReportFilter;
use Scalpel\Web\ReportService;
use Scalpel\Web\Severity;

$args = array_slice($argv, 1);
$target = null;
$severity = null;
$category = null;
$query = '';
$direction = SortDirection::Descending;
$htmlOut = null;
$sarifOut = null;
$configPath = null;
$baselinePath = null;
$writeBaselinePath = null;
$useCache = true;
$applyFix = false;

for ($i = 0; $i < count($args); $i++) {
    $arg = $args[$i];
    if ($arg === '--help' || $arg === '-h') {
        echo "Usage: scalpel-report.php <path> [--severity error|warning|info] [--category security|architecture|type-safety|dead-code] [--dir asc|desc] [--query text] [--config file] [--baseline file] [--write-baseline file] [--fix] [--no-cache] [--html out.html] [--sarif out.sarif]\n";
        exit(0);
    } elseif ($arg === '--severity' && isset($args[$i + 1])) {
        $severity = Severity::tryFrom($args[++$i]);
    } elseif ($arg === '--category' && isset($args[$i + 1])) {
        $category = Category::tryFrom($args[++$i]);
    } elseif ($arg === '--query' && isset($args[$i + 1])) {
        $query = $args[++$i];
    } elseif ($arg === '--dir' && isset($args[$i + 1])) {
        $direction = $args[++$i] === 'asc' ? SortDirection::Ascending : SortDirection::Descending;
    } elseif ($arg === '--html' && isset($args[$i + 1])) {
        $htmlOut = $args[++$i];
    } elseif ($arg === '--sarif' && isset($args[$i + 1])) {
        $sarifOut = $args[++$i];
    } elseif ($arg === '--config' && isset($args[$i + 1])) {
        $configPath = $args[++$i];
    } elseif ($arg === '--baseline' && isset($args[$i + 1])) {
        $baselinePath = $args[++$i];
    } elseif ($arg === '--write-baseline' && isset($args[$i + 1])) {
        $writeBaselinePath = $args[++$i];
    } elseif ($arg === '--no-cache') {
        $useCache = false;
    } elseif ($arg === '--fix') {
        $applyFix = true;
    } elseif (!str_starts_with($arg, '-')) {
        $target = $arg;
    }
}

$targetPath = $target ?? dirname(__DIR__, 2) . '/examples/sample-app';
$service = new ReportService();
$report = $service->runAnalyzer($targetPath, $configPath, $baselinePath, $writeBaselinePath, $useCache, $applyFix);

$filter = new ReportFilter(
    severity: $severity,
    category: $category,
    query: $query,
    direction: $direction,
    limit: 200,
);
$findings = $service->filterAndSort($report, $filter);

$summary = $report->summary;
echo sprintf(
    "scalpel PHP 8.6 report (%s): score %d/100 | %d files in %d ms (cache hits: %d, suppressed: %d) | max complexity %d | %d error(s), %d warning(s), %d info(s)\n",
    $report->target,
    $summary->healthScore,
    $summary->filesAnalyzed,
    $summary->durationMillis(),
    $summary->cacheHits,
    $summary->suppressedCount,
    $summary->maxComplexity,
    $summary->errors,
    $summary->warnings,
    $summary->infos,
);

foreach ($findings as $f) {
    echo sprintf(
        "  [%-7s] %s (%s) %s:%d:%d — %s\n",
        strtoupper($f->severity->value),
        $f->ruleId,
        $f->category->value,
        $f->file,
        $f->line,
        $f->col,
        $f->message,
    );
}

if ($htmlOut !== null) {
    $html = $service->renderHtml($report, $filter, $report->target);
    file_put_contents($htmlOut, $html);
    echo "Wrote HTML report to {$htmlOut}\n";
}

if ($sarifOut !== null) {
    $sarif = $service->runAnalyzerRaw($targetPath, 'sarif', $configPath, $baselinePath, useCache: $useCache);
    file_put_contents($sarifOut, $sarif);
    echo "Wrote SARIF report to {$sarifOut}\n";
}

exit($summary->errors > 0 ? 1 : 0);
