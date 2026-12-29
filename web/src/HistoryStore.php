<?php

declare(strict_types=1);

namespace Scalpel\Web;

use PDO;

final class HistoryStore
{
    private readonly PDO $pdo;

    public function __construct(string $dbPath)
    {
        $dir = dirname($dbPath);
        if (!is_dir($dir)) {
            mkdir($dir, 0775, true);
        }
        $this->pdo = new PDO('sqlite:' . $dbPath, null, null, [
            PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
            PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
        ]);
        $this->pdo->exec(
            'CREATE TABLE IF NOT EXISTS snapshots (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                recorded_at TEXT NOT NULL,
                target TEXT NOT NULL,
                health_score INTEGER NOT NULL,
                errors INTEGER NOT NULL,
                warnings INTEGER NOT NULL,
                infos INTEGER NOT NULL,
                type_coverage_pct REAL NOT NULL,
                max_complexity INTEGER NOT NULL,
                duration_ms INTEGER NOT NULL
            )'
        );
    }

    public function record(AnalysisReport $report, string $targetDisplay): void
    {
        $s = $report->summary;
        $stmt = $this->pdo->prepare(
            'INSERT INTO snapshots (recorded_at, target, health_score, errors, warnings, infos, type_coverage_pct, max_complexity, duration_ms)
             VALUES (:recorded_at, :target, :health_score, :errors, :warnings, :infos, :type_coverage_pct, :max_complexity, :duration_ms)'
        );
        $stmt->execute([
            ':recorded_at' => gmdate('Y-m-d\TH:i:s\Z'),
            ':target' => $targetDisplay,
            ':health_score' => $s->healthScore,
            ':errors' => $s->errors,
            ':warnings' => $s->warnings,
            ':infos' => $s->infos,
            ':type_coverage_pct' => $s->typeCoveragePct,
            ':max_complexity' => $s->maxComplexity,
            ':duration_ms' => $s->durationMillis(),
        ]);
    }

    /**
     * @return list<HistorySnapshot>
     */
    public function recent(string $targetDisplay, int $limit = 20): array
    {
        $bounded = clamp($limit, 1, 100);
        $stmt = $this->pdo->prepare(
            'SELECT recorded_at, target, health_score, errors, warnings, infos, type_coverage_pct, max_complexity, duration_ms
             FROM snapshots WHERE target = :target ORDER BY id DESC LIMIT :lim'
        );
        $stmt->bindValue(':target', $targetDisplay, PDO::PARAM_STR);
        $stmt->bindValue(':lim', $bounded, PDO::PARAM_INT);
        $stmt->execute();

        /** @var list<array<string, mixed>> $rows */
        $rows = $stmt->fetchAll();
        $ordered = array_reverse($rows);

        return array_values(array_map(
            static fn (array $r): HistorySnapshot => new HistorySnapshot(
                recordedAt: (string) ($r['recorded_at'] ?? ''),
                target: (string) ($r['target'] ?? ''),
                healthScore: (int) ($r['health_score'] ?? 0),
                errors: (int) ($r['errors'] ?? 0),
                warnings: (int) ($r['warnings'] ?? 0),
                infos: (int) ($r['infos'] ?? 0),
                typeCoveragePct: (float) ($r['type_coverage_pct'] ?? 100.0),
                maxComplexity: (int) ($r['max_complexity'] ?? 1),
                durationMs: (int) ($r['duration_ms'] ?? 0),
            ),
            $ordered,
        ));
    }

    /**
     * @param list<HistorySnapshot> $snapshots
     */
    public function renderSparklineSvg(array $snapshots): string
    {
        $count = count($snapshots);
        if ($count === 0) {
            return '<div class="empty">No historical snapshots recorded yet.</div>';
        }
        if ($count === 1) {
            $only = $snapshots[0];
            $escTime = htmlspecialchars($only->recordedAt, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
            return "<div class=\"sub\">1 snapshot recorded ({$escTime}): score {$only->healthScore}/100. Run again to plot trend.</div>";
        }

        $w = 560;
        $h = 110;
        $padX = 14;
        $padY = 14;
        $innerW = $w - (2 * $padX);
        $innerH = $h - (2 * $padY);

        $points = [];
        $dots = '';
        foreach ($snapshots as $idx => $snap) {
            $x = $padX + (($idx / ($count - 1)) * $innerW);
            $y = $padY + ((1.0 - (clamp($snap->healthScore, 0, 100) / 100.0)) * $innerH);
            $points[] = sprintf('%.1f,%.1f', $x, $y);
            $color = $snap->errors > 0 ? '#f87171' : '#34d399';
            $dots .= sprintf(
                '<circle cx="%.1f" cy="%.1f" r="3.5" fill="%s"><title>%s: %d/100 (%d errors)</title></circle>',
                $x,
                $y,
                $color,
                htmlspecialchars($snap->recordedAt, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8'),
                $snap->healthScore,
                $snap->errors,
            );
        }

        $poly = implode(' ', $points);
        return <<<SVG
        <svg viewBox="0 0 {$w} {$h}" width="100%" height="110" class="trend-svg">
          <line x1="{$padX}" y1="55" x2="546" y2="55" stroke="#1e293b" stroke-dasharray="4 4"/>
          <polyline fill="none" stroke="#38bdf8" stroke-width="2.5" points="{$poly}"/>
          {$dots}
        </svg>
        SVG;
    }
}
