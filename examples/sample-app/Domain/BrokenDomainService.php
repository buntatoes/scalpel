<?php

declare(strict_types=1);

namespace SampleApp\Domain;

use SampleApp\Infrastructure\UserRepository;

final class BrokenDomainService
{
    public function __construct(private readonly UserRepository $repo) {}

    public function loadCurrentUser(): array
    {
        $id = $_GET['user_id'];
        return $this->repo->findUnsafe((string) $id);
    }
}
