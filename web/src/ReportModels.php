<?php

declare(strict_types=1);

namespace Scalpel\Web;

use SortDirection;
use Time\Duration;

enum Severity: string
{
    case Error = 'error';
    case Warning = 'warning';
    case Info = 'info';

    public function rank(): int
    {
        return match ($this) {
            self::Error => 3,
            self::Warning => 2,
            self::Info => 1,
        };
    }
}

enum Category: string
{
    case Security = 'security';
    case Architecture = 'architecture';
    case TypeSafety = 'type-safety';
    case DeadCode = 'dead-code';
}

final class AnalyzerDefaults
{
    public readonly int $defaultPort = 8088;
    public readonly int $maxResultsPerPage = 200;
}

final readonly class ReportFilter
{
    public function __construct(
        public ?Severity $severity = null,
        public ?Category $category = null,
        public string $query = '',
        public SortDirection $direction = SortDirection::Descending,
        public int $limit = 100,
    ) {}
}

final readonly class ContextLine
{
    public function __construct(
        public int $line,
        public string $text,
        public bool $highlight,
    ) {}
}

final readonly class FindingView
{
    /**
     * @param list<ContextLine> $context
     */
    public function __construct(
        public string $ruleId,
        public Severity $severity,
        public Category $category,
        public string $file,
        public int $line,
        public int $col,
        public string $message,
        public string $hint,
        public string $snippet,
        public array $context = [],
    ) {}
}

final readonly class EdgeView
{
    public function __construct(
        public string $fromNamespace,
        public string $toNamespace,
        public string $file,
        public int $line,
        public bool $violation,
    ) {}
}

final readonly class FileStatView
{
    public function __construct(
        public string $path,
        public ?string $namespace,
        public bool $hasStrictTypes,
        public int $declarations,
        public int $methods,
        public int $typedSignatures,
        public int $totalSignatures,
        public int $maxComplexity,
        public int $findingCount,
    ) {}
}

final readonly class HistorySnapshot
{
    public function __construct(
        public string $recordedAt,
        public string $target,
        public int $healthScore,
        public int $errors,
        public int $warnings,
        public int $infos,
        public float $typeCoveragePct,
        public int $maxComplexity,
        public int $durationMs,
    ) {}
}

final readonly class ReportSummary
{
    /**
     * @param array<string, int> $byCategory
     * @param array<string, int> $byRule
     */
    public function __construct(
        public int $filesAnalyzed,
        public Duration $duration,
        public int $healthScore,
        public int $strictTypesFiles,
        public int $typedSignatures,
        public int $totalSignatures,
        public float $typeCoveragePct,
        public int $maxComplexity,
        public int $errors,
        public int $warnings,
        public int $infos,
        public int $totalFindings,
        public array $byCategory,
        public array $byRule,
        public int $suppressedCount = 0,
        public int $cacheHits = 0,
        public string $backend = 'scalpel-cli',
    ) {}

    public function durationMillis(): int
    {
        return ($this->duration->seconds * 1000) + intdiv($this->duration->nanoseconds, 1_000_000);
    }
}

final readonly class AnalysisReport
{
    /**
     * @param list<FileStatView> $files
     * @param list<EdgeView>     $edges
     * @param list<FindingView>  $findings
     */
    public function __construct(
        public string $tool,
        public string $version,
        public string $target,
        public ReportSummary $summary,
        public array $files,
        public array $edges,
        public array $findings,
    ) {}
}
