<?php

declare(strict_types=1);

namespace Scalpel\Web;

use RuntimeException;
use SortDirection;
use Time\Duration;

final class ReportService
{
    private readonly AnalyzerDefaults $defaults;

    public function __construct(?AnalyzerDefaults $defaults = null)
    {
        $this->defaults = $defaults ?? new AnalyzerDefaults();
    }

    public function runAnalyzerRaw(
        string $targetPath,
        string $format = 'json',
        ?string $configPath = null,
        ?string $baselinePath = null,
        ?string $writeBaselinePath = null,
        bool $useCache = true,
        bool $applyFix = false,
    ): string {
        $canUseServer = !$applyFix
            && ($configPath === null || $configPath === '')
            && ($baselinePath === null || $baselinePath === '')
            && ($writeBaselinePath === null || $writeBaselinePath === '');

        if ($canUseServer) {
            $fromServer = $this->tryServerRequest($targetPath, $format);
            if ($fromServer !== null) {
                return $fromServer;
            }
        }

        return $this->runCliRaw($targetPath, $format, $configPath, $baselinePath, $writeBaselinePath, $useCache, $applyFix);
    }

    public function runAnalyzer(
        string $targetPath,
        ?string $configPath = null,
        ?string $baselinePath = null,
        ?string $writeBaselinePath = null,
        bool $useCache = true,
        bool $applyFix = false,
    ): AnalysisReport {
        $backend = 'scalpel-cli';
        $canUseServer = !$applyFix
            && ($configPath === null || $configPath === '')
            && ($baselinePath === null || $baselinePath === '')
            && ($writeBaselinePath === null || $writeBaselinePath === '');

        $stdout = null;
        if ($canUseServer) {
            $stdout = $this->tryServerRequest($targetPath, 'json');
            if ($stdout !== null) {
                $backend = 'scalpel serve';
            }
        }

        if ($stdout === null) {
            $stdout = $this->runCliRaw($targetPath, 'json', $configPath, $baselinePath, $writeBaselinePath, $useCache, $applyFix);
        }

        return $this->fromJson($stdout, $backend);
    }

    public function tryServerRequest(string $targetPath, string $format = 'json', ?string $serverUrl = null): ?string
    {
        $rawBase = $serverUrl ?? getenv('SCALPEL_SERVER_URL');
        $base = is_string($rawBase) && trim($rawBase) !== ''
            ? rtrim(trim($rawBase), '/')
            : 'http://127.0.0.1:' . $this->defaults->defaultPort;

        if (!str_starts_with($base, 'http://') && !str_starts_with($base, 'https://')) {
            return null;
        }
        if (!function_exists('curl_init')) {
            return null;
        }

        $endpoint = $format === 'sarif' ? '/api/sarif' : '/api/report';
        $url = $base . $endpoint . '?target=' . rawurlencode($targetPath);
        $ch = curl_init($url);
        if ($ch === false) {
            return null;
        }

        curl_setopt_array($ch, [
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_CONNECTTIMEOUT_MS => 150,
            CURLOPT_TIMEOUT_MS => 2500,
        ]);
        $body = curl_exec($ch);
        $code = curl_getinfo($ch, CURLINFO_HTTP_CODE);

        if (!is_string($body) || $code !== 200 || trim($body) === '') {
            return null;
        }
        return $body;
    }

    public function fromJson(string $json, string $backend = 'scalpel-cli'): AnalysisReport
    {
        /** @var array<string, mixed> $raw */
        $raw = json_decode($json, true, 512, JSON_THROW_ON_ERROR);

        return new AnalysisReport(
            tool: self::strVal($raw, 'tool', 'scalpel'),
            version: self::strVal($raw, 'version', '0.2.0'),
            target: self::strVal($raw, 'target', '.'),
            summary: $this->parseSummary(self::arrVal($raw, 'summary'), $backend),
            files: array_values(array_map($this->parseFileStat(...), self::arrVal($raw, 'files'))),
            edges: array_values(array_map($this->parseEdge(...), self::arrVal($raw, 'edges'))),
            findings: array_values(array_map($this->parseFinding(...), self::arrVal($raw, 'findings'))),
        );
    }

    /**
     * @return list<FindingView>
     */
    public function filterAndSort(AnalysisReport $report, ReportFilter $filter): array
    {
        $needle = $filter->query |> trim(...) |> strtolower(...);
        $limit = clamp($filter->limit, 1, $this->defaults->maxResultsPerPage);

        $matchesFilter = static function (FindingView $f) use ($filter, $needle): bool {
            if ($filter->severity !== null && $f->severity !== $filter->severity) {
                return false;
            }
            if ($filter->category !== null && $f->category !== $filter->category) {
                return false;
            }
            if ($needle === '') {
                return true;
            }
            $haystack = strtolower("{$f->ruleId} {$f->file} {$f->message} {$f->hint}");
            return str_contains($haystack, $needle);
        };

        $filtered = $report->findings
            |> array_filter(?, $matchesFilter)
            |> array_values(...);

        usort(
            $filtered,
            static function (FindingView $a, FindingView $b) use ($filter): int {
                $cmp = $a->severity->rank() <=> $b->severity->rank();
                if ($cmp === 0) {
                    return [$a->file, $a->line, $a->col] <=> [$b->file, $b->line, $b->col];
                }
                return $filter->direction === SortDirection::Descending ? -$cmp : $cmp;
            },
        );

        return array_slice($filtered, 0, $limit);
    }

    /**
     * @param list<EdgeView> $edges
     */
    public function renderDependencySvg(array $edges): string
    {
        if ($edges === []) {
            return '<div class="empty">No cross-namespace edges to graph.</div>';
        }

        $nodes = $this->collectUniqueNamespaces($edges);
        $count = count($nodes);
        $w = 640;
        $h = 240;
        $cx = $w / 2.0;
        $cy = $h / 2.0;
        $rx = 215.0;
        $ry = 82.0;

        $positions = [];
        foreach ($nodes as $idx => $ns) {
            $angle = (2.0 * M_PI * $idx / max(1, $count)) - (M_PI / 2.0);
            $positions[$ns] = [$cx + ($rx * cos($angle)), $cy + ($ry * sin($angle))];
        }

        $linesSvg = $this->renderSvgEdges($edges, $positions);
        $nodesSvg = $this->renderSvgNodes($nodes, $positions);

        return <<<SVG
        <svg viewBox="0 0 {$w} {$h}" width="100%" height="240" class="dep-svg">
          <defs>
            <marker id="arrow-ok" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
              <path d="M 0 1 L 10 5 L 0 9 z" fill="#4ade80"/>
            </marker>
            <marker id="arrow-bad" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse">
              <path d="M 0 1 L 10 5 L 0 9 z" fill="#f87171"/>
            </marker>
          </defs>
          {$linesSvg}
          {$nodesSvg}
        </svg>
        SVG;
    }

    /**
     * @param list<HistorySnapshot> $snapshots
     */
    public function renderHtml(
        AnalysisReport $report,
        ReportFilter $filter,
        string $targetDisplay,
        array $snapshots = [],
        ?HistoryStore $historyStore = null,
    ): string {
        $findings = $this->filterAndSort($report, $filter);
        $summary = $report->summary;
        $score = $summary->healthScore;
        $scoreColor = match (true) {
            $score >= 85 => '#22c55e',
            $score >= 60 => '#eab308',
            default => '#ef4444',
        };
        $dashOffset = 251.2 * (1.0 - ($score / 100.0));
        $sevHtml = $this->renderOptions(
            ['' => 'All severities', 'error' => 'Errors', 'warning' => 'Warnings', 'info' => 'Info'],
            $filter->severity?->value ?? '',
        );
        $catHtml = $this->renderOptions(
            [
                '' => 'All categories',
                'security' => 'Security',
                'architecture' => 'Architecture',
                'type-safety' => 'Type Safety',
                'dead-code' => 'Dead Code',
            ],
            $filter->category?->value ?? '',
        );
        $dirHtml = $this->renderOptions(
            ['desc' => 'Highest First', 'asc' => 'Lowest First'],
            $filter->direction === SortDirection::Ascending ? 'asc' : 'desc',
        );

        $rowsHtml = $this->renderFindingRows($findings);
        $edgesHtml = $this->renderEdgeRows($report->edges);
        $depSvgHtml = $this->renderDependencySvg($report->edges);
        $filesHtml = $this->renderFileRows($report->files);
        $trendHtml = $historyStore !== null
            ? $historyStore->renderSparklineSvg($snapshots)
            : '<div class="sub">History tracking disabled.</div>';

        $durationMs = $summary->durationMillis();
        $strictPct = $summary->filesAnalyzed > 0
            ? (int) round(($summary->strictTypesFiles / $summary->filesAnalyzed) * 100)
            : 100;
        $archCount = (string) ($summary->byCategory['architecture'] ?? 0);
        $shownCount = count($findings);
        $targetEsc = self::esc($targetDisplay);
        $queryEsc = self::esc($filter->query);
        $backendEsc = self::esc($summary->backend);
        $encodedTarget = urlencode($targetDisplay);

        return <<<HTML
        <!DOCTYPE html>
        <html lang="en">
        <head>
          <meta charset="utf-8">
          <meta name="viewport" content="width=device-width, initial-scale=1">
          <title>scalpel — Code Health Report</title>
          <style>
            :root {
              --bg: #0b1018;
              --panel: #131b27;
              --border: #243043;
              --text: #e2e8f0;
              --muted: #94a3b8;
              --accent: #38bdf8;
            }
            * { box-sizing: border-box; }
            body { margin: 0; font-family: system-ui, -apple-system, sans-serif; background: var(--bg); color: var(--text); line-height: 1.5; }
            .wrap { max-width: 1240px; margin: 0 auto; padding: 24px; }
            header { display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: 16px; margin-bottom: 24px; border-bottom: 1px solid var(--border); padding-bottom: 16px; }
            h1 { margin: 0; font-size: 1.5rem; letter-spacing: -0.02em; }
            .sub { color: var(--muted); font-size: 0.9rem; }
            .actions { display: flex; gap: 8px; flex-wrap: wrap; align-items: center; }
            .btn-link { color: var(--text); text-decoration: none; border: 1px solid var(--border); background: var(--panel); padding: 6px 10px; border-radius: 6px; font-size: 0.84rem; }
            .btn-link:hover { border-color: var(--accent); color: var(--accent); }
            .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(210px, 1fr)); gap: 16px; margin-bottom: 24px; }
            .two-col { display: grid; grid-template-columns: repeat(auto-fit, minmax(380px, 1fr)); gap: 16px; margin-bottom: 24px; }
            .card { background: var(--panel); border: 1px solid var(--border); border-radius: 10px; padding: 16px; }
            .card h2 { margin: 0 0 8px 0; font-size: 0.85rem; text-transform: uppercase; color: var(--muted); letter-spacing: 0.05em; }
            .metric { font-size: 1.8rem; font-weight: 700; }
            .score-box { display: flex; align-items: center; gap: 16px; }
            .filters { display: flex; flex-wrap: wrap; gap: 10px; margin-bottom: 16px; align-items: end; }
            .field { display: flex; flex-direction: column; gap: 4px; }
            .field label { font-size: 0.78rem; color: var(--muted); }
            input, select, button { background: #0f172a; color: var(--text); border: 1px solid var(--border); border-radius: 6px; padding: 8px 10px; font-size: 0.9rem; }
            button { background: #0284c7; border-color: #0284c7; cursor: pointer; font-weight: 600; }
            button:hover { background: #0369a1; }
            table { width: 100%; border-collapse: collapse; font-size: 0.88rem; }
            th, td { text-align: left; padding: 10px 12px; border-bottom: 1px solid var(--border); vertical-align: top; }
            th { color: var(--muted); font-weight: 600; font-size: 0.78rem; text-transform: uppercase; }
            .mono { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 0.83rem; }
            .badge { display: inline-block; padding: 2px 8px; border-radius: 999px; font-size: 0.74rem; font-weight: 600; text-transform: uppercase; }
            .badge-error { background: rgba(239, 68, 68, 0.2); color: #fca5a5; }
            .badge-warning { background: rgba(234, 179, 8, 0.2); color: #fde047; }
            .badge-info { background: rgba(56, 189, 248, 0.2); color: #7dd3fc; }
            .edge-ok { background: rgba(34, 197, 94, 0.16); color: #86efac; }
            .edge-bad { background: rgba(239, 68, 68, 0.18); color: #fca5a5; }
            .snippet { margin: 6px 0; padding: 6px 8px; background: #090d14; border: 1px solid var(--border); border-radius: 6px; overflow-x: auto; font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 0.8rem; }
            .ctx-line { display: flex; gap: 10px; white-space: pre; padding: 1px 4px; border-radius: 3px; }
            .ctx-hit { background: rgba(239, 68, 68, 0.16); color: #fecaca; }
            .ctx-no { color: var(--muted); user-select: none; }
            .hint { color: var(--muted); font-size: 0.82rem; margin-top: 4px; }
            .msg { font-weight: 600; }
            .empty { text-align: center; color: var(--muted); padding: 24px; }
            .dep-svg, .trend-svg { background: #090d14; border: 1px solid var(--border); border-radius: 8px; }
            section { margin-bottom: 24px; }
          </style>
        </head>
        <body>
          <div class="wrap">
            <header>
              <div>
                <h1>scalpel</h1>
                <div class="sub">Scala 3 PHP 8.6 Static Analyzer &amp; Architectural Linter • Target: <span class="mono">{$targetEsc}</span></div>
              </div>
              <div class="actions">
                <span class="badge badge-info">{$backendEsc}</span>
                <span class="sub">{$summary->filesAnalyzed} file(s) in {$durationMs} ms (cache hits: {$summary->cacheHits}, suppressed: {$summary->suppressedCount})</span>
                <a class="btn-link" href="?target={$encodedTarget}&amp;download=json">Export JSON</a>
                <a class="btn-link" href="?target={$encodedTarget}&amp;download=sarif">Export SARIF</a>
              </div>
            </header>

            <div class="grid">
              <div class="card score-box">
                <svg width="92" height="92" viewBox="0 0 100 100">
                  <circle cx="50" cy="50" r="40" fill="none" stroke="#1e293b" stroke-width="10"/>
                  <circle cx="50" cy="50" r="40" fill="none" stroke="{$scoreColor}" stroke-width="10"
                          stroke-dasharray="251.2" stroke-dashoffset="{$dashOffset}"
                          stroke-linecap="round" transform="rotate(-90 50 50)"/>
                  <text x="50" y="55" text-anchor="middle" fill="#f8fafc" font-size="22" font-weight="700">{$score}</text>
                </svg>
                <div>
                  <h2>Health Score</h2>
                  <div class="sub">{$summary->errors} errors • {$summary->warnings} warnings • {$summary->infos} info</div>
                </div>
              </div>
              <div class="card">
                <h2>Strict Types</h2>
                <div class="metric">{$strictPct}%</div>
                <div class="sub">{$summary->strictTypesFiles} of {$summary->filesAnalyzed} files declare strict_types=1</div>
              </div>
              <div class="card">
                <h2>Type Coverage</h2>
                <div class="metric">{$summary->typeCoveragePct}%</div>
                <div class="sub">{$summary->typedSignatures}/{$summary->totalSignatures} fully typed signatures</div>
              </div>
              <div class="card">
                <h2>Max Complexity</h2>
                <div class="metric">{$summary->maxComplexity}</div>
                <div class="sub">{$archCount} architecture finding(s)</div>
              </div>
            </div>

            <div class="two-col">
              <section class="card">
                <h2>Namespace Dependency Diagram</h2>
                {$depSvgHtml}
              </section>
              <section class="card">
                <h2>Health Score Trend (SQLite)</h2>
                {$trendHtml}
              </section>
            </div>

            <section class="card">
              <h2>Diagnostics ({$shownCount} shown of {$summary->totalFindings})</h2>
              <form method="get" class="filters">
                <div class="field">
                  <label for="target">Target Path</label>
                  <input id="target" name="target" type="text" value="{$targetEsc}" size="28">
                </div>
                <div class="field">
                  <label for="severity">Severity</label>
                  <select id="severity" name="severity">{$sevHtml}</select>
                </div>
                <div class="field">
                  <label for="category">Category</label>
                  <select id="category" name="category">{$catHtml}</select>
                </div>
                <div class="field">
                  <label for="dir">Sort Severity</label>
                  <select id="dir" name="dir">{$dirHtml}</select>
                </div>
                <div class="field">
                  <label for="q">Search</label>
                  <input id="q" name="q" type="text" value="{$queryEsc}" placeholder="Rule, file, message...">
                </div>
                <button type="submit">Analyze &amp; Filter</button>
              </form>
              <table>
                <thead>
                  <tr>
                    <th>Severity</th>
                    <th>Rule</th>
                    <th>Category</th>
                    <th>Location</th>
                    <th>Details</th>
                  </tr>
                </thead>
                <tbody>{$rowsHtml}</tbody>
              </table>
            </section>

            <section class="card">
              <h2>Namespace Dependency Table</h2>
              <table>
                <thead>
                  <tr><th>From Namespace</th><th>To Namespace</th><th>Reference At</th><th>Status</th></tr>
                </thead>
                <tbody>{$edgesHtml}</tbody>
              </table>
            </section>

            <section class="card">
              <h2>Files</h2>
              <table>
                <thead>
                  <tr><th>File</th><th>Namespace</th><th>Strict</th><th>Typed Signatures</th><th>Max Complexity</th><th>Findings</th></tr>
                </thead>
                <tbody>{$filesHtml}</tbody>
              </table>
            </section>
          </div>
        </body>
        </html>
        HTML;
    }

    private function runCliRaw(
        string $targetPath,
        string $format,
        ?string $configPath,
        ?string $baselinePath,
        ?string $writeBaselinePath,
        bool $useCache,
        bool $applyFix,
    ): string {
        $root = dirname(__DIR__, 2);
        $cmd = $this->buildCommand($root, $targetPath, $format, $configPath, $baselinePath, $writeBaselinePath, $useCache, $applyFix);
        $descriptors = [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']];

        $proc = proc_open($cmd, $descriptors, $pipes, $root);
        if (!is_resource($proc)) {
            throw new RuntimeException('Failed to start Scala analyzer process.');
        }

        fclose($pipes[0]);
        $stdout = stream_get_contents($pipes[1]);
        $stderr = stream_get_contents($pipes[2]);
        fclose($pipes[1]);
        fclose($pipes[2]);
        $exitCode = proc_close($proc);

        if ($exitCode !== 0 || !is_string($stdout) || trim($stdout) === '') {
            $errText = is_string($stderr) ? trim($stderr) : 'unknown error';
            throw new RuntimeException("Analyzer exited with code {$exitCode}: {$errText}");
        }

        return $stdout;
    }

    /**
     * @return list<string>
     */
    private function buildCommand(
        string $root,
        string $targetPath,
        string $format,
        ?string $configPath,
        ?string $baselinePath,
        ?string $writeBaselinePath,
        bool $useCache,
        bool $applyFix,
    ): array {
        $binPath = $root . '/bin/scalpel-cli';
        $cmd = (is_file($binPath) && is_executable($binPath))
            ? [$binPath, 'analyze', $targetPath, '--format', $format, '--fail-on', 'none']
            : ['scala-cli', 'run', '--server=false', $root . '/analyzer', '--', 'analyze', $targetPath, '--format', $format, '--fail-on', 'none'];

        if (!$useCache) {
            $cmd[] = '--no-cache';
        }
        if ($applyFix) {
            $cmd[] = '--fix';
        }

        $optional = [
            '--config' => $configPath,
            '--baseline' => $baselinePath,
            '--write-baseline' => $writeBaselinePath,
        ];
        foreach ($optional as $flag => $val) {
            if ($val !== null && $val !== '') {
                $cmd[] = $flag;
                $cmd[] = $val;
            }
        }
        return $cmd;
    }

    /**
     * @param list<EdgeView> $edges
     * @return list<string>
     */
    private function collectUniqueNamespaces(array $edges): array
    {
        $set = [];
        foreach ($edges as $e) {
            $set[$e->fromNamespace] = true;
            $set[$e->toNamespace] = true;
        }
        return array_keys($set);
    }

    /**
     * @param list<EdgeView> $edges
     * @param array<string, array{0: float, 1: float}> $positions
     */
    private function renderSvgEdges(array $edges, array $positions): string
    {
        $svg = '';
        foreach ($edges as $e) {
            [$x1, $y1] = $positions[$e->fromNamespace];
            [$x2, $y2] = $positions[$e->toNamespace];
            $dx = $x2 - $x1;
            $dy = $y2 - $y1;
            $len = max(1.0, hypot($dx, $dy));
            $sx = $x1 + ($dx / $len) * 28.0;
            $sy = $y1 + ($dy / $len) * 14.0;
            $ex = $x2 - ($dx / $len) * 32.0;
            $ey = $y2 - ($dy / $len) * 16.0;
            $stroke = $e->violation ? '#f87171' : '#4ade80';
            $marker = $e->violation ? 'url(#arrow-bad)' : 'url(#arrow-ok)';
            $dash = $e->violation ? ' stroke-dasharray="5 3"' : '';
            $svg .= sprintf(
                '<line x1="%.1f" y1="%.1f" x2="%.1f" y2="%.1f" stroke="%s" stroke-width="2" marker-end="%s"%s/>',
                $sx,
                $sy,
                $ex,
                $ey,
                $stroke,
                $marker,
                $dash,
            );
        }
        return $svg;
    }

    /**
     * @param list<string> $nodes
     * @param array<string, array{0: float, 1: float}> $positions
     */
    private function renderSvgNodes(array $nodes, array $positions): string
    {
        $svg = '';
        foreach ($nodes as $ns) {
            [$x, $y] = $positions[$ns];
            $parts = explode('\\', $ns);
            $short = count($parts) >= 2 ? $parts[count($parts) - 2] . '\\' . $parts[count($parts) - 1] : $ns;
            $label = self::esc($short);
            $svg .= sprintf(
                '<rect x="%.1f" y="%.1f" width="132" height="28" rx="6" fill="#1e293b" stroke="#38bdf8" stroke-width="1.2"/>'
                . '<text x="%.1f" y="%.1f" text-anchor="middle" fill="#f8fafc" font-size="11" font-family="ui-monospace, monospace">%s</text>',
                $x - 66.0,
                $y - 14.0,
                $x,
                $y + 4.0,
                $label,
            );
        }
        return $svg;
    }

    /**
     * @param array<string, mixed> $s
     */
    private function parseSummary(array $s, string $backend): ReportSummary
    {
        $durationMs = max(0, self::intVal($s, 'durationMs'));
        $score = clamp(self::intVal($s, 'healthScore'), 0, 100);
        return new ReportSummary(
            filesAnalyzed: self::intVal($s, 'filesAnalyzed'),
            duration: Duration::fromMilliseconds($durationMs),
            healthScore: $score,
            strictTypesFiles: self::intVal($s, 'strictTypesFiles'),
            typedSignatures: self::intVal($s, 'typedSignatures'),
            totalSignatures: self::intVal($s, 'totalSignatures'),
            typeCoveragePct: is_numeric($s['typeCoveragePct'] ?? null) ? (float) $s['typeCoveragePct'] : 100.0,
            maxComplexity: self::intVal($s, 'maxComplexity', 1),
            errors: self::intVal($s, 'errors'),
            warnings: self::intVal($s, 'warnings'),
            infos: self::intVal($s, 'infos'),
            totalFindings: self::intVal($s, 'totalFindings'),
            byCategory: self::arrVal($s, 'byCategory'),
            byRule: self::arrVal($s, 'byRule'),
            suppressedCount: self::intVal($s, 'suppressedCount'),
            cacheHits: self::intVal($s, 'cacheHits'),
            backend: $backend,
        );
    }

    /**
     * @param array<string, mixed> $f
     */
    private function parseFileStat(array $f): FileStatView
    {
        $ns = isset($f['namespace']) && is_string($f['namespace']) ? $f['namespace'] : null;
        return new FileStatView(
            path: self::strVal($f, 'path'),
            namespace: $ns,
            hasStrictTypes: (bool) ($f['hasStrictTypes'] ?? false),
            declarations: self::intVal($f, 'declarations'),
            methods: self::intVal($f, 'methods'),
            typedSignatures: self::intVal($f, 'typedSignatures'),
            totalSignatures: self::intVal($f, 'totalSignatures'),
            maxComplexity: self::intVal($f, 'maxComplexity', 1),
            findingCount: self::intVal($f, 'findingCount'),
        );
    }

    /**
     * @param array<string, mixed> $e
     */
    private function parseEdge(array $e): EdgeView
    {
        return new EdgeView(
            fromNamespace: self::strVal($e, 'from'),
            toNamespace: self::strVal($e, 'to'),
            file: self::strVal($e, 'file'),
            line: self::intVal($e, 'line'),
            violation: (bool) ($e['violation'] ?? false),
        );
    }

    /**
     * @param array<string, mixed> $item
     */
    private function parseFinding(array $item): FindingView
    {
        $context = array_values(array_map(
            static fn (array $c): ContextLine => new ContextLine(
                line: self::intVal($c, 'line'),
                text: self::strVal($c, 'text'),
                highlight: (bool) ($c['highlight'] ?? false),
            ),
            self::arrVal($item, 'context'),
        ));

        return new FindingView(
            ruleId: self::strVal($item, 'ruleId'),
            severity: Severity::tryFrom(self::strVal($item, 'severity', 'info')) ?? Severity::Info,
            category: Category::tryFrom(self::strVal($item, 'category', 'dead-code')) ?? Category::DeadCode,
            file: self::strVal($item, 'file'),
            line: self::intVal($item, 'line'),
            col: self::intVal($item, 'col'),
            message: self::strVal($item, 'message'),
            hint: self::strVal($item, 'hint'),
            snippet: self::strVal($item, 'snippet'),
            context: $context,
        );
    }

    /**
     * @param array<string, string> $options
     */
    private function renderOptions(array $options, string $selected): string
    {
        $html = '';
        foreach ($options as $val => $label) {
            $sel = $selected === $val ? ' selected' : '';
            $html .= '<option value="' . self::esc($val) . "\"{$sel}>" . self::esc($label) . '</option>';
        }
        return $html;
    }

    /**
     * @param list<FindingView> $findings
     */
    private function renderFindingRows(array $findings): string
    {
        if ($findings === []) {
            return '<tr><td colspan="5" class="empty">No findings match the current filter.</td></tr>';
        }
        $rows = '';
        foreach ($findings as $f) {
            $badgeCls = match ($f->severity) {
                Severity::Error => 'badge-error',
                Severity::Warning => 'badge-warning',
                Severity::Info => 'badge-info',
            };
            $snippetHtml = $this->renderFindingSnippet($f);
            $rows .= '<tr>'
                . '<td><span class="badge ' . $badgeCls . '">' . self::esc($f->severity->value) . '</span></td>'
                . '<td class="mono">' . self::esc($f->ruleId) . '</td>'
                . '<td>' . self::esc($f->category->value) . '</td>'
                . '<td class="mono">' . self::esc($f->file) . ":{$f->line}:{$f->col}</td>"
                . '<td><div class="msg">' . self::esc($f->message) . '</div>'
                . $snippetHtml
                . '<div class="hint">' . self::esc($f->hint) . '</div></td>'
                . '</tr>';
        }
        return $rows;
    }

    private function renderFindingSnippet(FindingView $f): string
    {
        if ($f->context !== []) {
            $lines = '';
            foreach ($f->context as $ctx) {
                $cls = $ctx->highlight ? 'ctx-line ctx-hit' : 'ctx-line';
                $marker = $ctx->highlight ? '>' : ' ';
                $lines .= sprintf('<div class="%s"><span class="ctx-no">%s %4d</span><span>%s</span></div>', $cls, $marker, $ctx->line, self::esc($ctx->text));
            }
            return '<div class="snippet">' . $lines . '</div>';
        }
        return $f->snippet !== '' ? '<pre class="snippet">' . self::esc($f->snippet) . '</pre>' : '';
    }

    /**
     * @param list<EdgeView> $edges
     */
    private function renderEdgeRows(array $edges): string
    {
        if ($edges === []) {
            return '<tr><td colspan="4" class="empty">No cross-namespace imports detected.</td></tr>';
        }
        $rows = '';
        foreach ($edges as $e) {
            $cls = $e->violation ? 'edge-bad' : 'edge-ok';
            $status = $e->violation ? 'VIOLATION' : 'OK';
            $rows .= '<tr class="' . $cls . '">'
                . '<td class="mono">' . self::esc($e->fromNamespace) . '</td>'
                . '<td class="mono">' . self::esc($e->toNamespace) . '</td>'
                . '<td class="mono">' . self::esc($e->file) . ":{$e->line}</td>"
                . '<td><span class="badge ' . $cls . '">' . $status . '</span></td>'
                . '</tr>';
        }
        return $rows;
    }

    /**
     * @param list<FileStatView> $files
     */
    private function renderFileRows(array $files): string
    {
        $rows = '';
        foreach ($files as $fileStat) {
            $strictBadge = $fileStat->hasStrictTypes
                ? '<span class="badge edge-ok">strict_types=1</span>'
                : '<span class="badge badge-warning">unstrict</span>';
            $ns = $fileStat->namespace ?? '(global)';
            $rows .= '<tr>'
                . '<td class="mono">' . self::esc($fileStat->path) . '</td>'
                . '<td class="mono">' . self::esc($ns) . '</td>'
                . '<td>' . $strictBadge . '</td>'
                . "<td>{$fileStat->typedSignatures}/{$fileStat->totalSignatures}</td>"
                . "<td>{$fileStat->maxComplexity}</td>"
                . "<td>{$fileStat->findingCount}</td>"
                . '</tr>';
        }
        return $rows;
    }

    private static function esc(string $s): string
    {
        return htmlspecialchars($s, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
    }

    /**
     * @param array<string, mixed> $src
     */
    private static function strVal(array $src, string $key, string $default = ''): string
    {
        return isset($src[$key]) && is_string($src[$key]) ? $src[$key] : $default;
    }

    /**
     * @param array<string, mixed> $src
     */
    private static function intVal(array $src, string $key, int $default = 0): int
    {
        return isset($src[$key]) && is_numeric($src[$key]) ? (int) $src[$key] : $default;
    }

    /**
     * @param array<string, mixed> $src
     * @return array<mixed>
     */
    private static function arrVal(array $src, string $key): array
    {
        return isset($src[$key]) && is_array($src[$key]) ? $src[$key] : [];
    }
}
