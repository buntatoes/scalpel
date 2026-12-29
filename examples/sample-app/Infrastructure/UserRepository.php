<?php

declare(strict_types=1);

namespace SampleApp\Infrastructure;

use PDO;

final class UserRepository
{
    public function __construct(private readonly PDO $pdo) {}

    public function findUnsafe(string $id): array
    {
        $raw = $_GET['id'] ?? $id;
        $unusedDebugTag = 'users-v1';
        $stmt = $this->pdo->query("SELECT id, email FROM users WHERE id = $raw");
        return $stmt ? $stmt->fetchAll() : [];
        return [];
    }

    private function neverCalledHelper(): void {}
}
