package scalpel

import java.nio.charset.StandardCharsets
import java.nio.file.{Files, Path}
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.{Callable, ConcurrentHashMap, Executors}
import scala.jdk.CollectionConverters.*

final case class AnalyzeOptions(
    useCache: Boolean = true,
    cacheFile: Option[Path] = None,
    onlyFiles: Option[Set[String]] = None
)

final case class ProjectReport(
    target: String,
    filesAnalyzed: Int,
    durationMs: Long,
    healthScore: Int,
    strictTypesFiles: Int,
    typedSignatures: Int,
    totalSignatures: Int,
    maxComplexity: Int,
    suppressedCount: Int,
    cacheHits: Int,
    files: List[FileAnalysis],
    findings: List[Finding],
    edges: List[NamespaceEdge]
)

object Report:

  def fingerprint(f: Finding): String =
    s"${f.ruleId}|${f.file}|${f.snippet.trim}"

  def computeHealthScore(findings: List[Finding]): Int =
    val errors = findings.count(_.severity == Severity.Error)
    val warnings = findings.count(_.severity == Severity.Warning)
    val infos = findings.count(_.severity == Severity.Info)
    val penalty = errors * 10 + warnings * 3 + infos * 1
    math.max(0, math.min(100, 100 - penalty))

  def analyzePath(
      target: Path,
      config: AnalyzerConfig,
      options: AnalyzeOptions = AnalyzeOptions()
  ): ProjectReport =
    val startedNs = System.nanoTime()
    val normRoot = target.toAbsolutePath.normalize()

    val phpFiles: List[Path] =
      if Files.isRegularFile(normRoot) then List(normRoot)
      else if Files.isDirectory(normRoot) then
        val stream = Files.walk(normRoot)
        try
          stream
            .iterator()
            .asScala
            .filter { p =>
              Files.isRegularFile(p) &&
              p.getFileName.toString.endsWith(".php") &&
              !isExcluded(normRoot.relativize(p), config.excludeDirs)
            }
            .toList
            .sortBy(_.toString)
        finally stream.close()
      else Nil

    val cachePathOpt: Option[Path] =
      if !options.useCache then None
      else
        options.cacheFile.orElse {
          if Files.isDirectory(normRoot) then Some(normRoot.resolve(".scalpel-cache.json"))
          else None
        }

    val existingCache: Map[String, CachedFileEntry] =
      cachePathOpt.map(Cache.load).getOrElse(Map.empty)
    val updatedCache = new ConcurrentHashMap[String, CachedFileEntry]()
    val hitCounter = new AtomicInteger(0)
    val cfgHash = config.configHash

    val executor = Executors.newVirtualThreadPerTaskExecutor()
    val perFilePairs: List[(FileAnalysis, Map[Int, Set[String]])] =
      try
        val tasks = phpFiles.map { filePath =>
          new Callable[(FileAnalysis, Map[Int, Set[String]])]:
            override def call(): (FileAnalysis, Map[Int, Set[String]]) =
              val rel =
                if Files.isRegularFile(normRoot) then normRoot.getFileName.toString
                else normRoot.relativize(filePath).toString.replace('\\', '/')
              val content = Files.readString(filePath, StandardCharsets.UTF_8)
              val keyHash = Cache.sha256(cfgHash + "|" + content)
              existingCache.get(rel) match
                case Some(cached) if cached.contentHash == keyHash =>
                  hitCounter.incrementAndGet()
                  updatedCache.put(rel, cached)
                  (cached.analysis, cached.suppressions)
                case _ =>
                  val lines = content.split("\r?\n", -1).toVector
                  val tokens = Lexer.tokenize(rel, content)
                  val ast = new Parser(rel, tokens).parseFile()
                  val analysis = Rules.analyzeFile(ast, lines, config)
                  val sups = Rules.parseInlineSuppressions(lines)
                  updatedCache.put(rel, CachedFileEntry(keyHash, analysis, sups))
                  (analysis, sups)
        }
        executor.invokeAll(tasks.asJava).asScala.map(_.get()).toList
      finally executor.close()

    cachePathOpt.foreach { cp =>
      Cache.save(cp, updatedCache.asScala.toMap)
    }

    val analyses = perFilePairs.map(_._1)
    val suppressionsByFile = perFilePairs.map { case (a, sups) => a.path -> sups }.toMap
    val crossFindings = ProjectRules.analyzeProject(normRoot, analyses, suppressionsByFile, config)

    val crossByFile = crossFindings.groupBy(_.file)
    val mergedAnalyses = analyses.map { fa =>
      val extra = crossByFile.getOrElse(fa.path, Nil)
      if extra.isEmpty then fa
      else fa.copy(findings = (fa.findings ++ extra).sortBy(f => (f.line, f.col, f.ruleId)))
    }

    val (scopedAnalyses, scopedCrossFindings) = options.onlyFiles match
      case Some(allowed) =>
        val filteredFiles = mergedAnalyses.filter(f => allowed.contains(f.path))
        val filteredCross = crossFindings.filter(f => allowed.contains(f.file))
        (filteredFiles, filteredCross)
      case None =>
        (mergedAnalyses, crossFindings)

    val allFindings = (scopedAnalyses.flatMap(_.findings) ++
      scopedCrossFindings.filterNot(cf => scopedAnalyses.exists(_.path == cf.file)))
      .distinctBy(f => (f.ruleId, f.file, f.line, f.col, f.message))
      .sortBy(f => (-f.severity.rank, f.file, f.line, f.col, f.ruleId))

    val allEdges = scopedAnalyses
      .flatMap(_.edges)
      .distinctBy(e => (e.fromNamespace, e.toNamespace, e.violation))
      .sortBy(e => (e.fromNamespace, e.toNamespace))

    val score = computeHealthScore(allFindings)
    val strictCount = scopedAnalyses.count(_.hasStrictTypes)
    val typedSigs = scopedAnalyses.map(_.typedSignatures).sum
    val totalSigs = scopedAnalyses.map(_.totalSignatures).sum
    val maxCx = if scopedAnalyses.isEmpty then 1 else scopedAnalyses.map(_.maxComplexity).max
    val suppressedTotal = scopedAnalyses.map(_.suppressedCount).sum
    val elapsedMs = (System.nanoTime() - startedNs) / 1_000_000L

    ProjectReport(
      target = target.toString,
      filesAnalyzed = scopedAnalyses.length,
      durationMs = elapsedMs,
      healthScore = score,
      strictTypesFiles = strictCount,
      typedSignatures = typedSigs,
      totalSignatures = totalSigs,
      maxComplexity = maxCx,
      suppressedCount = suppressedTotal,
      cacheHits = hitCounter.get(),
      files = scopedAnalyses,
      findings = allFindings,
      edges = allEdges
    )

  def applyBaseline(report: ProjectReport, baselinePath: Path): Either[String, ProjectReport] =
    if !Files.exists(baselinePath) then Left(s"Baseline file does not exist: $baselinePath")
    else
      val text = Files.readString(baselinePath, StandardCharsets.UTF_8)
      Json.parse(text).map { root =>
        val fps = root.asObj
          .get("fingerprints")
          .map(_.asArr.flatMap(_.asStr).toSet)
          .getOrElse(Set.empty)
        val remaining = report.findings.filterNot(f => fps.contains(fingerprint(f)))
        val remainingArchKeys = remaining
          .filter(_.ruleId == "ARCH001")
          .map(f => (f.file, f.line))
          .toSet
        val updatedEdges = report.edges.map { e =>
          if e.violation && !remainingArchKeys.contains((e.file, e.line)) then e.copy(violation = false)
          else e
        }
        val updatedFiles = report.files.map { fa =>
          val rem = fa.findings.filterNot(f => fps.contains(fingerprint(f)))
          fa.copy(findings = rem)
        }
        report.copy(
          healthScore = computeHealthScore(remaining),
          files = updatedFiles,
          findings = remaining,
          edges = updatedEdges
        )
      }

  def writeBaseline(report: ProjectReport, outPath: Path): Int =
    val fps = report.findings.map(fingerprint).distinct.sorted
    val obj = JsonVal.JObj(
      List(
        "tool"         -> JsonVal.JStr("scalpel"),
        "version"      -> JsonVal.JStr("0.2.0"),
        "fingerprints" -> JsonVal.JArr(fps.map(JsonVal.JStr.apply))
      )
    )
    Option(outPath.toAbsolutePath.getParent).foreach(p => Files.createDirectories(p))
    Files.writeString(outPath, Json.stringify(obj) + "\n", StandardCharsets.UTF_8)
    fps.length

  private def isExcluded(relPath: Path, excludeDirs: Set[String]): Boolean =
    (0 until relPath.getNameCount - 1).exists { i =>
      excludeDirs.contains(relPath.getName(i).toString)
    }

  def toJson(report: ProjectReport): String =
    val errors = report.findings.count(_.severity == Severity.Error)
    val warnings = report.findings.count(_.severity == Severity.Warning)
    val infos = report.findings.count(_.severity == Severity.Info)

    val byCategory = Category.values.toList.map { c =>
      c.label -> JsonVal.JNum(report.findings.count(_.category == c))
    }

    val byRule = report.findings
      .groupBy(_.ruleId)
      .toList
      .sortBy(_._1)
      .map { case (rule, list) => rule -> JsonVal.JNum(list.length) }

    val typeCovPct =
      if report.totalSignatures == 0 then 100.0
      else Math.round((report.typedSignatures.toDouble / report.totalSignatures) * 1000.0) / 10.0

    val root = JsonVal.JObj(
      List(
        "tool"    -> JsonVal.JStr("scalpel"),
        "version" -> JsonVal.JStr("0.2.0"),
        "target"  -> JsonVal.JStr(report.target),
        "summary" -> JsonVal.JObj(
          List(
            "filesAnalyzed"    -> JsonVal.JNum(report.filesAnalyzed),
            "durationMs"       -> JsonVal.JNum(report.durationMs.toDouble),
            "healthScore"      -> JsonVal.JNum(report.healthScore),
            "strictTypesFiles" -> JsonVal.JNum(report.strictTypesFiles),
            "typedSignatures"  -> JsonVal.JNum(report.typedSignatures),
            "totalSignatures"  -> JsonVal.JNum(report.totalSignatures),
            "typeCoveragePct"  -> JsonVal.JNum(typeCovPct),
            "maxComplexity"    -> JsonVal.JNum(report.maxComplexity),
            "suppressedCount"  -> JsonVal.JNum(report.suppressedCount),
            "cacheHits"        -> JsonVal.JNum(report.cacheHits),
            "errors"           -> JsonVal.JNum(errors),
            "warnings"         -> JsonVal.JNum(warnings),
            "infos"            -> JsonVal.JNum(infos),
            "totalFindings"    -> JsonVal.JNum(report.findings.length),
            "byCategory"       -> JsonVal.JObj(byCategory),
            "byRule"           -> JsonVal.JObj(byRule)
          )
        ),
        "files" -> JsonVal.JArr(report.files.map { f =>
          JsonVal.JObj(
            List(
              "path"            -> JsonVal.JStr(f.path),
              "namespace"       -> f.namespace.map(JsonVal.JStr.apply).getOrElse(JsonVal.JNull),
              "hasStrictTypes"  -> JsonVal.JBool(f.hasStrictTypes),
              "declarations"    -> JsonVal.JNum(f.declarations),
              "methods"         -> JsonVal.JNum(f.methods),
              "typedSignatures" -> JsonVal.JNum(f.typedSignatures),
              "totalSignatures" -> JsonVal.JNum(f.totalSignatures),
              "maxComplexity"   -> JsonVal.JNum(f.maxComplexity),
              "findingCount"    -> JsonVal.JNum(f.findings.length)
            )
          )
        }),
        "edges" -> JsonVal.JArr(report.edges.map { e =>
          JsonVal.JObj(
            List(
              "from"      -> JsonVal.JStr(e.fromNamespace),
              "to"        -> JsonVal.JStr(e.toNamespace),
              "file"      -> JsonVal.JStr(e.file),
              "line"      -> JsonVal.JNum(e.line),
              "violation" -> JsonVal.JBool(e.violation)
            )
          )
        }),
        "findings" -> JsonVal.JArr(report.findings.map { f =>
          JsonVal.JObj(
            List(
              "ruleId"   -> JsonVal.JStr(f.ruleId),
              "severity" -> JsonVal.JStr(f.severity.label),
              "category" -> JsonVal.JStr(f.category.label),
              "file"     -> JsonVal.JStr(f.file),
              "line"     -> JsonVal.JNum(f.line),
              "col"      -> JsonVal.JNum(f.col),
              "message"  -> JsonVal.JStr(f.message),
              "hint"     -> JsonVal.JStr(f.hint),
              "snippet"  -> JsonVal.JStr(f.snippet),
              "context"  -> JsonVal.JArr(f.context.map { c =>
                JsonVal.JObj(
                  List(
                    "line"      -> JsonVal.JNum(c.line),
                    "text"      -> JsonVal.JStr(c.text),
                    "highlight" -> JsonVal.JBool(c.highlight)
                  )
                )
              })
            )
          )
        })
      )
    )
    Json.stringify(root)

  def toSarif(report: ProjectReport): String =
    val rulesMeta = List(
      "SEC001"  -> "Potential SQL injection via tainted input",
      "SEC002"  -> "Potential command injection via tainted input",
      "SEC003"  -> "Dynamic file inclusion or path traversal",
      "SEC004"  -> "Unsafe eval() or unserialize() usage",
      "SEC005"  -> "Potential XSS via unescaped tainted output",
      "SEC006"  -> "Weak cryptographic hash on password or secret material",
      "ARCH001" -> "Namespace architectural layer dependency violation",
      "ARCH002" -> "Direct PHP superglobal access in restricted layer",
      "ARCH003" -> "Function or method exceeds cyclomatic complexity threshold",
      "ARCH004" -> "Circular namespace dependency detected",
      "ARCH005" -> "PSR-4 autoload namespace or filename mismatch",
      "TYPE001" -> "Missing declare(strict_types=1)",
      "TYPE002" -> "Missing parameter or return type declaration",
      "TYPE003" -> "Potential null dereference on nullable variable",
      "TYPE004" -> "PHPDoc annotation disagrees with native PHP type",
      "DEAD001" -> "Unreachable statement after terminal instruction",
      "DEAD002" -> "Unused import or private method",
      "DEAD003" -> "Unused local variable",
      "DEAD004" -> "Unreferenced declaration across project",
      "MOD001"  -> "PHP 8.6 deprecated identifier name",
      "MOD002"  -> "Deeply nested calls eligible for PHP 8.5/8.6 pipe chains"
    ).map { case (id, desc) =>
      JsonVal.JObj(
        List(
          "id"               -> JsonVal.JStr(id),
          "shortDescription" -> JsonVal.JObj(List("text" -> JsonVal.JStr(desc)))
        )
      )
    }

    val results = report.findings.map { f =>
      val level = f.severity match
        case Severity.Error   => "error"
        case Severity.Warning => "warning"
        case Severity.Info    => "note"
      JsonVal.JObj(
        List(
          "ruleId"  -> JsonVal.JStr(f.ruleId),
          "level"   -> JsonVal.JStr(level),
          "message" -> JsonVal.JObj(List("text" -> JsonVal.JStr(s"${f.message} — ${f.hint}"))),
          "locations" -> JsonVal.JArr(
            List(
              JsonVal.JObj(
                List(
                  "physicalLocation" -> JsonVal.JObj(
                    List(
                      "artifactLocation" -> JsonVal.JObj(List("uri" -> JsonVal.JStr(f.file))),
                      "region" -> JsonVal.JObj(
                        List(
                          "startLine"   -> JsonVal.JNum(f.line),
                          "startColumn" -> JsonVal.JNum(f.col)
                        )
                      )
                    )
                  )
                )
              )
            )
          )
        )
      )
    }

    val sarif = JsonVal.JObj(
      List(
        "$schema" -> JsonVal.JStr("https://json.schemastore.org/sarif-2.1.0.json"),
        "version" -> JsonVal.JStr("2.1.0"),
        "runs" -> JsonVal.JArr(
          List(
            JsonVal.JObj(
              List(
                "tool" -> JsonVal.JObj(
                  List(
                    "driver" -> JsonVal.JObj(
                      List(
                        "name"    -> JsonVal.JStr("scalpel"),
                        "version" -> JsonVal.JStr("0.2.0"),
                        "rules"   -> JsonVal.JArr(rulesMeta)
                      )
                    )
                  )
                ),
                "results" -> JsonVal.JArr(results)
              )
            )
          )
        )
      )
    )
    Json.stringify(sarif)

  def toText(report: ProjectReport): String =
    val sb = new StringBuilder
    val errors = report.findings.count(_.severity == Severity.Error)
    val warnings = report.findings.count(_.severity == Severity.Warning)
    val infos = report.findings.count(_.severity == Severity.Info)

    sb.append(s"scalpel 0.2.0 — analyzed ${report.filesAnalyzed} PHP file(s) in ${report.durationMs} ms (cache hits: ${report.cacheHits})\n")
    sb.append(s"Health score: ${report.healthScore}/100 | strict_types: ${report.strictTypesFiles}/${report.filesAnalyzed} | typed signatures: ${report.typedSignatures}/${report.totalSignatures} | max complexity: ${report.maxComplexity}\n")
    sb.append(s"Findings: $errors error(s), $warnings warning(s), $infos info(s)")
    if report.suppressedCount > 0 then sb.append(s" (${report.suppressedCount} suppressed inline)")
    sb.append("\n")

    if report.edges.exists(_.violation) then
      sb.append("\nArchitecture violations:\n")
      report.edges.filter(_.violation).foreach { e =>
        sb.append(s"  [X] ${e.fromNamespace} -> ${e.toNamespace} (${e.file}:${e.line})\n")
      }

    if report.findings.nonEmpty then
      sb.append("\nDiagnostics:\n")
      report.findings.foreach { f =>
        val sevTag = f.severity.label.toUpperCase.padTo(7, ' ')
        sb.append(s"  [$sevTag] ${f.ruleId} ${f.file}:${f.line}:${f.col} — ${f.message}\n")
        if f.snippet.nonEmpty then sb.append(s"            | ${f.snippet}\n")
        sb.append(s"            hint: ${f.hint}\n")
      }
    else
      sb.append("\nNo issues detected.\n")
    sb.toString
