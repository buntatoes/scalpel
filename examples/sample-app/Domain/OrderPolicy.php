<?php

declare(strict_types=1);

namespace SampleApp\Domain;

use SortDirection;

final class OrderPolicy
{
    public readonly int $maxItems = 50;

    public function normalizeQuantity(int $requested): int
    {
        return clamp($requested, 1, $this->maxItems);
    }

    /**
     * @param list<string> $labels
     * @return list<string>
     */
    public function normalizeLabels(array $labels, SortDirection $direction): array
    {
        $cleaned = $labels
            |> array_map(trim(...), ?)
            |> array_map(strtolower(...), ?)
            |> array_values(...);

        if ($direction === SortDirection::Descending) {
            rsort($cleaned);
        } else {
            sort($cleaned);
        }

        return $cleaned;
    }
}
