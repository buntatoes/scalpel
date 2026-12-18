# scalpel

PHP 8.6 static analyzer and architectural linter written in Scala 3, paired with a PHP 8.6 CLI and web report dashboard.

## Layout

- `analyzer/` — Scala 3.10.1 lexer, parser, sink-aware taint engine, architecture/complexity/type/dead-code rules, virtual-thread parallel scanner, SARIF/JSON/baseline support, and HTTP API.
- `bin/scalpel-cli` — Packaged standalone executable built from `analyzer/`.
- `web/` — PHP 8.6 report models, CLI (`web/bin/scalpel-report.php`), web dashboard (`web/public/index.php`), and tests (`web/tests/run_tests.php`).
- `examples/sample-app/` — Multi-layer PHP 8.6 sample codebase demonstrating clean code and flagged violations.
- `tests/scala/AnalyzerTests.scala` — Scala 3 unit and integration test suite.

## Usage

Run the Scala analyzer directly:

```bash
./bin/scalpel-cli analyze examples/sample-app
./bin/scalpel-cli analyze examples/sample-app --format json
./bin/scalpel-cli analyze examples/sample-app --format sarif
./bin/scalpel-cli analyze examples/sample-app --write-baseline scalpel-baseline.json
./bin/scalpel-cli analyze examples/sample-app --baseline scalpel-baseline.json
```

Run the PHP 8.6 companion CLI, tests, and web dashboard:

```bash
php web/tests/run_tests.php
php web/bin/scalpel-report.php examples/sample-app --html /tmp/scalpel-report.html --sarif /tmp/scalpel-report.sarif
frankenphp php-server --listen 127.0.0.1:8080 --root web/public
```

Run the Scala test suite:

```bash
scala-cli run --server=false tests/scala/AnalyzerTests.scala
```

## Rules Implemented

- `SEC001` — SQL injection taint flow (`$_GET`/`$_POST` through assignments, interpolations, and pipes into `query`/`exec`/`mysqli_query`).
- `SEC002` — Command injection taint flow (`exec`, `shell_exec`, `system`, `passthru`, `proc_open`, `popen`, backticks, and piped `|>` shell sinks).
- `SEC003` — Tainted dynamic `include`/`require` and `file_get_contents`/`unlink`/`fopen` paths.
- `SEC004` — `eval()` and unsafe `unserialize()` calls without `['allowed_classes' => false]`.
- `SEC005` — Potential XSS via tainted unescaped output in `echo` / `print` / `<?=`.
- `ARCH001` — Configurable namespace layer dependency violations (`use` imports and inline FQCNs via `scalpel.json`).
- `ARCH002` — Direct PHP superglobal access inside restricted layers.
- `ARCH003` — Cyclomatic complexity limit (`maxComplexity` in `scalpel.json`).
- `TYPE001` / `TYPE002` — Missing `declare(strict_types=1);` and missing parameter or return type declarations.
- `DEAD001` / `DEAD002` / `DEAD003` — Unreachable statements, unused `use` imports or `private` methods, and unread local variables.
