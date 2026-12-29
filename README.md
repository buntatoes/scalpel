# scalpel

[![License: GPL-3.0](https://img.shields.io/badge/License-GPL--3.0-red.svg)](LICENSE)

PHP 8.6 static analyzer and architectural linter written in Scala 3, paired with a PHP 8.6 CLI and web report dashboard.

## Layout

- `analyzer/` — Scala 3.10.1 lexer, parser, intra- and cross-file taint/architecture/type/dead-code engine, incremental SHA-256 cache, autofixer, SARIF/JSON/baseline exporter, and HTTP server.
- `bin/scalpel-cli` — Packaged standalone executable built from `analyzer/`.
- `web/` — PHP 8.6 report models, SQLite history store (`pdo_sqlite`), `scalpel serve` HTTP bridge, CLI (`web/bin/scalpel-report.php`), web dashboard (`web/public/index.php`), and tests (`web/tests/run_tests.php`).
- `examples/sample-app/` — Multi-layer PHP 8.6 sample codebase with `composer.json` PSR-4 mapping.
- `tests/scala/AnalyzerTests.scala` — Scala 3 unit and integration test suite.

## Building

Build the packaged `bin/scalpel-cli` launcher with `scala-cli`:

```bash
mkdir -p bin
scala-cli --power package analyzer -o bin/scalpel-cli --force
```

## Usage

Run the Scala analyzer directly:

```bash
./bin/scalpel-cli analyze examples/sample-app
./bin/scalpel-cli analyze examples/sample-app --format sarif
./bin/scalpel-cli analyze examples/sample-app --write-baseline scalpel-baseline.json
./bin/scalpel-cli analyze examples/sample-app --baseline scalpel-baseline.json
./bin/scalpel-cli analyze path/to/src --fix
./bin/scalpel-cli analyze . --git-diff main
./bin/scalpel-cli analyze examples/sample-app --config scalpel.json --fail-on error --no-cache
./bin/scalpel-cli analyze examples/sample-app --cache-file .scalpel-cache.json
./bin/scalpel-cli --version   # or --help
```

Run the persistent analyzer daemon and PHP 8.6 web dashboard:

```bash
./bin/scalpel-cli serve . --port 8088
frankenphp php-server --listen 127.0.0.1:8080 --root web/public
```

Run the PHP 8.6 companion CLI and test suites:

```bash
php web/tests/run_tests.php
php web/bin/scalpel-report.php examples/sample-app --html /tmp/scalpel-report.html --sarif /tmp/scalpel-report.sarif
scala-cli run --server=false tests/scala/AnalyzerTests.scala
```

Suppress a specific line with `// @scalpel-ignore RULE_ID` (inline or on the preceding line).

## Rules Implemented

- `SEC001`–`SEC005` — Sink-aware intra- and cross-file taint flows (SQL injection, command injection, path traversal, `eval`/`unserialize`, and unescaped XSS output).
- `SEC006` — Weak `md5`/`sha1` hashing on password or secret variables.
- `ARCH001` / `ARCH002` — Configurable namespace layer violations (`use` and inline FQCNs) and direct superglobal access in restricted layers.
- `ARCH003` — Cyclomatic complexity limit (`maxComplexity` in `scalpel.json`).
- `ARCH004` / `ARCH005` — Circular namespace cycle detection (Tarjan SCC) and `composer.json` PSR-4 namespace/filename alignment.
- `TYPE001`–`TYPE004` — Missing `declare(strict_types=1);`, missing parameter/return type hints, nullable dereferences without `?->`/guards, and PHPDoc `@param`/`@return` parity.
- `DEAD001`–`DEAD004` — Unreachable statements, unused `use` imports or `private` methods, unread local variables, and cross-file unreferenced declarations.
- `MOD001` / `MOD002` — PHP 8.6 deprecated identifiers (`let`/`is`/`_`) and nested calls convertible to `|>` pipe chains.

## License

Licensed under the **GNU General Public License v3.0 (GPL-3.0)** (`GPL-3.0-only`). Copyright (c) 2026 **buntatoes**. See [LICENSE](LICENSE).
