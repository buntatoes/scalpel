<?php

declare(strict_types=1);

namespace SampleApp\Http;

use SampleApp\Domain\OrderPolicy;

final class ReportController
{
    public function __construct(private readonly OrderPolicy $policy) {}

    public function preview(int $qty): int
    {
        return $this->policy->normalizeQuantity($qty);
    }

    public function exportArchive(string $rawPath): string
    {
        $userArg = $_POST['archive'] ?? $rawPath;
        return (string) ($userArg |> shell_exec(?));
    }
}
