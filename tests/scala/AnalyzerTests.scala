//> using scala 3.10.1
//> using option -deprecation
//> using option -feature
//> using option -Wunused:all
//> using file ../../analyzer/src/scalpel/Token.scala
//> using file ../../analyzer/src/scalpel/Lexer.scala
//> using file ../../analyzer/src/scalpel/Ast.scala
//> using file ../../analyzer/src/scalpel/Parser.scala
//> using file ../../analyzer/src/scalpel/Json.scala
//> using file ../../analyzer/src/scalpel/AnalysisModels.scala
//> using file ../../analyzer/src/scalpel/Config.scala
//> using file ../../analyzer/src/scalpel/Rules.scala
//> using file ../../analyzer/src/scalpel/ProjectRules.scala
//> using file ../../analyzer/src/scalpel/Fixer.scala
//> using file ../../analyzer/src/scalpel/Cache.scala
//> using file ../../analyzer/src/scalpel/Report.scala

package scalpel

import java.nio.charset.StandardCharsets
import java.nio.file.Files
import scala.util.control.NonFatal

object AnalyzerTests:

  private var passed = 0
  private var failed = 0

  private def check(name: String)(body: => Unit): Unit =
    try
      body
      passed += 1
      println(s"  [PASS] $name")
    catch
      case NonFatal(e) =>
        failed += 1
        println(s"  [FAIL] $name: ${e.getMessage}")

  private def assertTrue(cond: Boolean, msg: String): Unit =
    if !cond then throw AssertionError(msg)

  private def analyzeSnippet(code: String, path: String, config: AnalyzerConfig = AnalyzerConfig.default): FileAnalysis =
    val lines = code.split("\r?\n", -1).toVector
    val tokens = Lexer.tokenize(path, code)
    val ast = new Parser(path, tokens).parseFile()
    Rules.analyzeFile(ast, lines, config)

  def main(args: Array[String]): Unit =
    println("Running scalpel Scala 3 analyzer tests...")

    check("lexer supports PHP 8.5 pipe and PHP 8.6 partial application (? and ...)") {
      val code =
        """<?php
          |declare(strict_types=1);
          |$res = $input |> trim(...) |> str_replace(?, '-', ?);
          |$partial = substr(?, 0, ...);
          |""".stripMargin
      val toks = Lexer.tokenize("Pipe.php", code)
      assertTrue(toks.count(_.kind == TokenKind.PipeOp) == 2, "expected 2 pipe operators")
      assertTrue(toks.count(_.kind == TokenKind.Question) == 3, "expected 3 partial placeholders")
      val ast = new Parser("Pipe.php", toks).parseFile()
      assertTrue(ast.hasStrictTypes, "expected strict_types=1")
      assertTrue(ast.parseWarnings.isEmpty, s"unexpected warnings: ${ast.parseWarnings}")
    }

    check("parser supports PHP 8.6 readonly property defaults and Override attribute") {
      val code =
        """<?php
          |declare(strict_types=1);
          |namespace App\Domain;
          |use Override;
          |final class Config {
          |    #[Override]
          |    public const int MAX_ITEMS = 50;
          |    public readonly int $timeout = 30;
          |    public function getTimeout(): int {
          |        return $this->timeout;
          |    }
          |}
          |""".stripMargin
      val res = analyzeSnippet(code, "Config.php")
      assertTrue(res.findings.isEmpty, s"expected zero findings on clean PHP 8.6 code, got: ${res.findings}")
    }

    check("SEC001 detects SQL injection via interpolation and assignment taint propagation") {
      val code =
        """<?php
          |declare(strict_types=1);
          |function findUser(\PDO $pdo): void {
          |    $id = $_GET['id'];
          |    $sql = "SELECT * FROM users WHERE id = $id";
          |    $pdo->query($sql);
          |}
          |""".stripMargin
      val res = analyzeSnippet(code, "UserRepo.php")
      assertTrue(res.findings.exists(_.ruleId == "SEC001"), s"expected SEC001, got: ${res.findings}")
    }

    check("SEC001 does not flag integer-cast sanitized values") {
      val code =
        """<?php
          |declare(strict_types=1);
          |function findUserSafe(\PDO $pdo): void {
          |    $id = (int) $_GET['id'];
          |    $pdo->query("SELECT * FROM users WHERE id = $id");
          |}
          |""".stripMargin
      val res = analyzeSnippet(code, "SafeRepo.php")
      assertTrue(!res.findings.exists(_.ruleId == "SEC001"), s"unexpected SEC001: ${res.findings}")
    }

    check("SEC002 detects command injection across pipe operator and backticks") {
      val code =
        """<?php
          |declare(strict_types=1);
          |function runCmd(): void {
          |    $arg = $_POST['cmd'];
          |    $arg |> shell_exec(?);
          |    $out = `ls $arg`;
          |    echo $out;
          |}
          |""".stripMargin
      val res = analyzeSnippet(code, "Shell.php")
      val sec2 = res.findings.filter(_.ruleId == "SEC002")
      assertTrue(sec2.length == 2, s"expected 2 SEC002 findings, got ${sec2.length}: $sec2")
    }

    check("SEC003 and SEC004 detect dynamic include, eval, and unsafe unserialize") {
      val code =
        """<?php
          |declare(strict_types=1);
          |function badLoader(): void {
          |    $tpl = $_GET['page'];
          |    include $tpl;
          |    eval($_POST['code']);
          |    $a = unserialize($_COOKIE['prefs']);
          |    $b = unserialize($_COOKIE['safe'], ['allowed_classes' => false]);
          |    echo (string) $a . (string) $b;
          |}
          |""".stripMargin
      val res = analyzeSnippet(code, "Unsafe.php")
      assertTrue(res.findings.exists(_.ruleId == "SEC003"), "expected SEC003")
      val sec4 = res.findings.filter(_.ruleId == "SEC004")
      assertTrue(sec4.length == 2, s"expected 2 SEC004 findings (eval + unsafe unserialize), got: $sec4")
    }

    check("ARCH001 and ARCH002 enforce clean layer boundaries") {
      val code =
        """<?php
          |declare(strict_types=1);
          |namespace App\Domain\Order;
          |use App\Infrastructure\SqlOrderRepository;
          |final class OrderService {
          |    public function create(SqlOrderRepository $repo): void {
          |        $raw = $_POST['amount'];
          |        $repo->save((string) $raw);
          |    }
          |}
          |""".stripMargin
      val res = analyzeSnippet(code, "OrderService.php")
      assertTrue(res.findings.exists(_.ruleId == "ARCH001"), s"expected ARCH001, got: ${res.findings}")
      assertTrue(res.findings.exists(_.ruleId == "ARCH002"), s"expected ARCH002, got: ${res.findings}")
      assertTrue(res.edges.exists(e => e.fromNamespace == "App\\Domain\\Order" && e.violation), "expected violating edge")
    }

    check("TYPE001 and TYPE002 check strict_types and explicit parameter/return types") {
      val code =
        """<?php
          |function add($a, int $b) {
          |    return $a + $b;
          |}
          |""".stripMargin
      val res = analyzeSnippet(code, "Untyped.php")
      assertTrue(res.findings.exists(_.ruleId == "TYPE001"), "expected TYPE001")
      assertTrue(res.findings.count(_.ruleId == "TYPE002") == 2, s"expected 2 TYPE002 findings, got: ${res.findings}")
    }

    check("DEAD001, DEAD002, and DEAD003 detect unreachable code, unused imports/methods, and unused locals") {
      val code =
        """<?php
          |declare(strict_types=1);
          |namespace App\Http;
          |use App\Domain\UnusedThing;
          |final class Handler {
          |    public function handle(): int {
          |        $unused = 42;
          |        return 1;
          |        $after = 2;
          |    }
          |    private function deadHelper(): void {}
          |}
          |""".stripMargin
      val res = analyzeSnippet(code, "Handler.php")
      assertTrue(res.findings.exists(_.ruleId == "DEAD001"), "expected DEAD001")
      assertTrue(res.findings.count(_.ruleId == "DEAD002") == 2, s"expected 2 DEAD002 findings, got: ${res.findings}")
      assertTrue(res.findings.exists(f => f.ruleId == "DEAD003" && f.message.contains("$unused")), "expected DEAD003 for $unused")
    }

    check("parallel directory scan and JSON serialization round-trip") {
      val tmpDir = Files.createTempDirectory("scalpel-test")
      try
        val srcFile = tmpDir.resolve("Clean.php")
        Files.writeString(
          srcFile,
          """<?php
            |declare(strict_types=1);
            |namespace App\Domain;
            |enum SortMode: string {
            |    case Asc = 'asc';
            |    case Desc = 'desc';
            |}
            |""".stripMargin,
          StandardCharsets.UTF_8
        )
        val report = Report.analyzePath(tmpDir, AnalyzerConfig.default, AnalyzeOptions(useCache = false))
        assertTrue(report.filesAnalyzed == 1, s"expected 1 file, got ${report.filesAnalyzed}")
        assertTrue(report.healthScore == 100, s"expected 100 score, got ${report.healthScore}")
        val jsonStr = Report.toJson(report)
        val parsed = Json.parse(jsonStr)
        assertTrue(parsed.isRight, s"expected valid JSON: $parsed")
        val summary = parsed.toOption.get.asObj("summary").asObj
        assertTrue(summary("healthScore").asInt.contains(100), "expected JSON healthScore=100")
      finally
        Files.walk(tmpDir).sorted(java.util.Comparator.reverseOrder()).forEach(Files.deleteIfExists)
    }

    check("cross-file taint, ARCH004 cycles, ARCH005 PSR-4, and DEAD004 dead symbols") {
      val tmpDir = Files.createTempDirectory("scalpel-cross-test")
      try
        Files.writeString(
          tmpDir.resolve("composer.json"),
          """{"autoload":{"psr-4":{"App\\":"src/"}}}""",
          StandardCharsets.UTF_8
        )
        val srcDir = tmpDir.resolve("src")
        Files.createDirectories(srcDir.resolve("Domain"))
        Files.createDirectories(srcDir.resolve("Infra"))
        Files.createDirectories(srcDir.resolve("Http"))

        Files.writeString(
          srcDir.resolve("Infra/DbRepo.php"),
          """<?php
            |declare(strict_types=1);
            |namespace App\Infra;
            |use PDO;
            |use App\Domain\CycleA;
            |final class DbRepo {
            |    public function __construct(private readonly PDO $pdo) {}
            |    public function findRaw(string $rawId, CycleA $a): array {
            |        $stmt = $this->pdo->query("SELECT * FROM items WHERE id = $rawId");
            |        return $stmt ? $stmt->fetchAll() : [];
            |    }
            |}
            |""".stripMargin,
          StandardCharsets.UTF_8
        )
        Files.writeString(
          srcDir.resolve("Domain/CycleA.php"),
          """<?php
            |declare(strict_types=1);
            |namespace App\Domain;
            |use App\Infra\DbRepo;
            |final class CycleA {
            |    public function ping(DbRepo $r): void {}
            |}
            |""".stripMargin,
          StandardCharsets.UTF_8
        )
        Files.writeString(
          srcDir.resolve("Http/SearchController.php"),
          """<?php
            |declare(strict_types=1);
            |namespace App\WrongNamespace;
            |use App\Infra\DbRepo;
            |use App\Domain\CycleA;
            |final class SearchController {
            |    public function __construct(private readonly DbRepo $repo) {}
            |    public function search(CycleA $a): array {
            |        return $this->repo->findRaw((string) $_GET['q'], $a);
            |    }
            |}
            |""".stripMargin,
          StandardCharsets.UTF_8
        )
        Files.writeString(
          srcDir.resolve("Domain/OrphanHelper.php"),
          """<?php
            |declare(strict_types=1);
            |namespace App\Domain;
            |final class OrphanHelper {
            |    public function noop(): void {}
            |}
            |""".stripMargin,
          StandardCharsets.UTF_8
        )

        val report = Report.analyzePath(tmpDir, AnalyzerConfig.default, AnalyzeOptions(useCache = false))
        assertTrue(
          report.findings.exists(f => f.ruleId == "SEC001" && f.file.contains("SearchController.php") && f.message.contains("Cross-file")),
          s"expected cross-file SEC001 at SearchController, got: ${report.findings}"
        )
        assertTrue(
          report.findings.exists(_.ruleId == "ARCH004"),
          s"expected ARCH004 circular namespace cycle, got: ${report.findings}"
        )
        assertTrue(
          report.findings.exists(f => f.ruleId == "ARCH005" && f.file.contains("SearchController.php")),
          s"expected ARCH005 PSR-4 mismatch, got: ${report.findings}"
        )
        assertTrue(
          report.findings.exists(f => f.ruleId == "DEAD004" && f.message.contains("OrphanHelper")),
          s"expected DEAD004 for OrphanHelper, got: ${report.findings}"
        )
      finally
        Files.walk(tmpDir).sorted(java.util.Comparator.reverseOrder()).forEach(Files.deleteIfExists)
    }

    check("TYPE003 null safety, TYPE004 PHPDoc parity, SEC006 weak crypto, MOD001/MOD002, and inline ignore") {
      val code =
        """<?php
          |declare(strict_types=1);
          |final class User {}
          |/**
          | * @param int $name
          | * @return string
          | */
          |function inspect(?User $user, string $name, string $password): int {
          |    $weak = md5($password);
          |    $ignored = md5($password); // @scalpel-ignore SEC006, DEAD003
          |    $pipeCandidate = strtoupper(strtolower(trim($name)));
          |    if ($user !== null) {
          |        $user->ok();
          |    }
          |    $user->boom();
          |    echo htmlspecialchars($weak . $pipeCandidate, ENT_QUOTES, 'UTF-8');
          |    return 1;
          |}
          |function let(): void {}
          |""".stripMargin
      val res = analyzeSnippet(code, "Safety.php")
      assertTrue(res.findings.count(_.ruleId == "TYPE003") == 1, s"expected 1 TYPE003 on unguarded boom(), got: ${res.findings}")
      assertTrue(res.findings.count(_.ruleId == "TYPE004") == 2, s"expected 2 TYPE004 mismatches, got: ${res.findings}")
      assertTrue(res.findings.count(_.ruleId == "SEC006") == 1, s"expected 1 SEC006 (one ignored), got: ${res.findings}")
      assertTrue(res.findings.exists(_.ruleId == "MOD001"), s"expected MOD001 for let(), got: ${res.findings}")
      assertTrue(res.findings.exists(_.ruleId == "MOD002"), s"expected MOD002 for nested calls, got: ${res.findings}")
      assertTrue(res.suppressedCount >= 1, s"expected suppressedCount >= 1, got ${res.suppressedCount}")
    }

    check("autofix --fix and incremental cache work cleanly") {
      val tmpDir = Files.createTempDirectory("scalpel-fix-cache")
      try
        val target = tmpDir.resolve("Messy.php")
        Files.writeString(
          target,
          """<?php
            |use App\Domain\UnusedThing;
            |function greet(string $name): string {
            |    return $name;
            |}
            |""".stripMargin,
          StandardCharsets.UTF_8
        )
        val cacheFile = tmpDir.resolve(".scalpel-cache.json")
        val opts = AnalyzeOptions(useCache = true, cacheFile = Some(cacheFile))
        val first = Report.analyzePath(tmpDir, AnalyzerConfig.default, opts)
        assertTrue(first.cacheHits == 0, "expected 0 cache hits initially")
        assertTrue(first.findings.exists(_.ruleId == "TYPE001"), "expected TYPE001")
        assertTrue(first.findings.exists(_.ruleId == "DEAD002"), "expected DEAD002")

        val cachedRun = Report.analyzePath(tmpDir, AnalyzerConfig.default, opts)
        assertTrue(cachedRun.cacheHits == 1, s"expected 1 cache hit, got ${cachedRun.cacheHits}")

        val fixed = Fixer.applyFixes(tmpDir, cachedRun)
        assertTrue(fixed.filesModified == 1 && fixed.fixesApplied == 2, s"expected 2 fixes applied, got $fixed")
        val after = Report.analyzePath(tmpDir, AnalyzerConfig.default, opts)
        assertTrue(after.cacheHits == 0, "modified file should invalidate cache entry")
        assertTrue(after.findings.isEmpty, s"expected zero findings after autofix, got: ${after.findings}")
      finally
        Files.walk(tmpDir).sorted(java.util.Comparator.reverseOrder()).forEach(Files.deleteIfExists)
    }

    check("custom AnalyzerConfig disabledRules and layers are respected") {
      val cfg = AnalyzerConfig(
        excludeDirs = Set("vendor"),
        disabledRules = Set("TYPE001"),
        layers = List(LayerRule("Custom", List("Legacy"), allowSuperglobals = false))
      )
      val code =
        """<?php
          |namespace App\Custom;
          |use App\Legacy\OldHelper;
          |final class Service {
          |    public function run(OldHelper $h): void {
          |        $h->doIt();
          |    }
          |}
          |""".stripMargin
      val res = analyzeSnippet(code, "Custom.php", cfg)
      assertTrue(!res.findings.exists(_.ruleId == "TYPE001"), "TYPE001 should be disabled")
      assertTrue(res.findings.exists(_.ruleId == "ARCH001"), "ARCH001 should fire for Custom -> Legacy")
    }

    check("inline FQCN without use triggers ARCH001") {
      val code =
        """<?php
          |declare(strict_types=1);
          |namespace App\Domain;
          |final class DirectCaller {
          |    public function run(): void {
          |        $repo = new \App\Infrastructure\PgRepo();
          |        $repo->ping();
          |    }
          |}
          |""".stripMargin
      val res = analyzeSnippet(code, "DirectCaller.php")
      assertTrue(res.findings.exists(_.ruleId == "ARCH001"), s"expected ARCH001 for inline FQCN, got: ${res.findings}")
      assertTrue(res.edges.exists(e => e.toNamespace == "App\\Infrastructure" && e.violation), "expected violating edge")
    }

    check("SEC005 catches unescaped XSS while honoring sink-specific sanitizers") {
      val code =
        """<?php
          |declare(strict_types=1);
          |function render(\PDO $pdo): void {
          |    $raw = $_GET['name'];
          |    $escaped = htmlspecialchars($raw, ENT_QUOTES, 'UTF-8');
          |    echo $escaped;
          |    echo $raw;
          |    $pdo->query("SELECT * FROM users WHERE name = '$escaped'");
          |}
          |""".stripMargin
      val res = analyzeSnippet(code, "Render.php")
      val sec5 = res.findings.filter(_.ruleId == "SEC005")
      assertTrue(sec5.length == 1, s"expected exactly 1 SEC005 on unescaped echo, got: $sec5")
      assertTrue(res.findings.exists(_.ruleId == "SEC001"), "htmlspecialchars must not suppress SEC001 SQLi")
    }

    check("CLI argv taints shell sinks without false XSS findings on echo") {
      val code =
        """<?php
          |declare(strict_types=1);
          |$arg = $argv[1];
          |echo $arg;
          |shell_exec($arg);
          |""".stripMargin
      val res = analyzeSnippet(code, "Cli.php")
      assertTrue(!res.findings.exists(_.ruleId == "SEC005"), s"unexpected SEC005 for CLI argv: ${res.findings}")
      assertTrue(res.findings.exists(_.ruleId == "SEC002"), "expected SEC002 for tainted shell_exec($arg)")
    }

    check("ARCH003 detects functions exceeding cyclomatic complexity limit") {
      val cfg = AnalyzerConfig.default.copy(maxComplexity = 3)
      val code =
        """<?php
          |declare(strict_types=1);
          |function complex(int $a, int $b): int {
          |    if ($a > 0 && $b > 0) {
          |        if ($a > 10 || $b > 10) {
          |            return 1;
          |        }
          |    }
          |    return 0;
          |}
          |""".stripMargin
      val res = analyzeSnippet(code, "Complex.php", cfg)
      assertTrue(res.maxComplexity > 3, s"expected complexity > 3, got ${res.maxComplexity}")
      assertTrue(res.findings.exists(_.ruleId == "ARCH003"), s"expected ARCH003, got: ${res.findings}")
    }

    check("SARIF 2.1.0 export and baseline filtering work end to end") {
      val tmpDir = Files.createTempDirectory("scalpel-sarif-test")
      try
        val badFile = tmpDir.resolve("Bad.php")
        Files.writeString(
          badFile,
          """<?php
            |declare(strict_types=1);
            |echo $_GET['x'];
            |""".stripMargin,
          StandardCharsets.UTF_8
        )
        val report = Report.analyzePath(tmpDir, AnalyzerConfig.default, AnalyzeOptions(useCache = false))
        assertTrue(report.findings.exists(_.ruleId == "SEC005"), "expected SEC005")
        val sarifParsed = Json.parse(Report.toSarif(report))
        assertTrue(sarifParsed.isRight, s"expected valid SARIF JSON: $sarifParsed")
        val runs = sarifParsed.toOption.get.asObj("runs").asArr
        assertTrue(runs.length == 1 && runs.head.asObj("results").asArr.nonEmpty, "expected SARIF results")

        val baselinePath = tmpDir.resolve("baseline.json")
        val written = Report.writeBaseline(report, baselinePath)
        assertTrue(written >= 1, "expected written baseline entries")
        val after = Report.applyBaseline(report, baselinePath)
        assertTrue(after.isRight && after.toOption.get.findings.isEmpty, s"expected baseline to suppress existing findings: $after")
        assertTrue(after.toOption.get.healthScore == 100, "expected healthScore=100 after baseline")
      finally
        Files.walk(tmpDir).sorted(java.util.Comparator.reverseOrder()).forEach(Files.deleteIfExists)
    }

    println(s"Completed: $passed passed, $failed failed")
    if failed > 0 then sys.exit(1)
