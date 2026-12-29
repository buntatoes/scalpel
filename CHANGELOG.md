# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

### Added

- Scala 3 PHP 8.6 static analysis engine (`analyzer/`) with a custom lexer, parser, configuration loader, JSON/SARIF report exporters, and standalone CLI (`bin/scalpel-cli`).
- Intra- and cross-file rule checks covering security taint flows and weak hashing (`SEC001`–`SEC006`), namespace layer boundaries, complexity limits, Tarjan SCC cycle detection, and `composer.json` PSR-4 alignment (`ARCH001`–`ARCH005`), strict types, null safety, and PHPDoc parity (`TYPE001`–`TYPE004`), dead code (`DEAD001`–`DEAD004`), and PHP 8.6 modernization (`MOD001`–`MOD002`), plus `// @scalpel-ignore` line suppressions.
- Incremental SHA-256 analysis cache, baseline generation and filtering (`--write-baseline` / `--baseline`), `--git-diff` scoping, automatic fixes (`--fix`), and persistent HTTP daemon mode (`scalpel-cli serve`).
- PHP 8.6 companion CLI (`web/bin/scalpel-report.php`), SQLite run-history store (`pdo_sqlite`), and web report dashboard (`web/public/index.php`) backed by the analyzer HTTP bridge.
- Multi-layer sample application (`examples/sample-app/`) and test suites in Scala 3 (`tests/scala/AnalyzerTests.scala`) and PHP (`web/tests/run_tests.php`).
- GNU General Public License v3.0 (GPL-3.0) (`GPL-3.0-only`; see `LICENSE`).
