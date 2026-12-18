package scalpel

import com.sun.net.httpserver.{HttpExchange, HttpServer}
import java.net.{InetSocketAddress, URLDecoder}
import java.nio.charset.StandardCharsets
import java.nio.file.{Files, Path, Paths}
import java.util.concurrent.Executors

object Main:

  val Version = "0.2.0"

  def main(args: Array[String]): Unit =
    args.toList match
      case Nil | List("--help") | List("-h") | List("help") =>
        printUsage()
      case List("version") | List("--version") =>
        println(s"scalpel $Version (Scala 3)")
      case "analyze" :: rest =>
        runAnalyze(rest)
      case "serve" :: rest =>
        runServe(rest)
      case other :: _ if !other.startsWith("-") =>
        runAnalyze(args.toList)
      case _ =>
        System.err.println(s"Unknown arguments: ${args.mkString(" ")}")
        printUsage()
        sys.exit(2)

  private def printUsage(): Unit =
    println(
      """scalpel — PHP 8.6 Static Analyzer & Architectural Linter (Scala 3)
        |
        |Usage:
        |  scalpel analyze <path> [--format text|json|sarif] [--config <scalpel.json>] [--baseline <file>] [--write-baseline <file>] [--fix] [--git-diff <ref>] [--no-cache] [--cache-file <file>] [--fail-on error|warning|none]
        |  scalpel serve <path> [--port 8088] [--config <scalpel.json>] [--no-cache]
        |  scalpel version
        |""".stripMargin
    )

  private def runAnalyze(args: List[String]): Unit =
    var targetOpt: Option[String] = None
    var format = "text"
    var configOpt: Option[String] = None
    var baselineOpt: Option[String] = None
    var writeBaselineOpt: Option[String] = None
    var applyFix = false
    var gitDiffRef: Option[String] = None
    var useCache = true
    var cacheFileOpt: Option[String] = None
    var failOn = "error"

    var i = 0
    val arr = args.toArray
    while i < arr.length do
      arr(i) match
        case "--format" if i + 1 < arr.length =>
          format = arr(i + 1).toLowerCase
          i += 2
        case "--config" if i + 1 < arr.length =>
          configOpt = Some(arr(i + 1))
          i += 2
        case "--baseline" if i + 1 < arr.length =>
          baselineOpt = Some(arr(i + 1))
          i += 2
        case "--write-baseline" if i + 1 < arr.length =>
          writeBaselineOpt = Some(arr(i + 1))
          i += 2
        case "--fix" =>
          applyFix = true
          i += 1
        case "--git-diff" =>
          if i + 1 < arr.length && !arr(i + 1).startsWith("-") then
            gitDiffRef = Some(arr(i + 1))
            i += 2
          else
            gitDiffRef = Some("HEAD")
            i += 1
        case "--no-cache" =>
          useCache = false
          i += 1
        case "--cache-file" if i + 1 < arr.length =>
          cacheFileOpt = Some(arr(i + 1))
          i += 2
        case "--fail-on" if i + 1 < arr.length =>
          failOn = arr(i + 1).toLowerCase
          i += 2
        case flag if flag.startsWith("-") =>
          System.err.println(s"Unknown flag: $flag")
          sys.exit(2)
        case pathArg =>
          targetOpt = Some(pathArg)
          i += 1

    val targetPath = Paths.get(targetOpt.getOrElse("."))
    if !Files.exists(targetPath) then
      System.err.println(s"Target path does not exist: $targetPath")
      sys.exit(2)

    val configPath = configOpt
      .map(Paths.get(_))
      .getOrElse {
        val base = if Files.isDirectory(targetPath) then targetPath else targetPath.getParent
        Option(base).getOrElse(Paths.get(".")).resolve("scalpel.json")
      }

    val config = AnalyzerConfig.load(configPath) match
      case Right(c) => c
      case Left(err) =>
        System.err.println(s"Failed to parse config $configPath: $err")
        sys.exit(2)

    val onlyFilesOpt = gitDiffRef.map(ref => resolveGitChangedPhpFiles(targetPath, ref))
    val analyzeOpts = AnalyzeOptions(
      useCache = useCache,
      cacheFile = cacheFileOpt.map(Paths.get(_)),
      onlyFiles = onlyFilesOpt
    )

    var rawReport = Report.analyzePath(targetPath, config, analyzeOpts)

    if applyFix then
      val fixRes = Fixer.applyFixes(targetPath, rawReport)
      if fixRes.fixesApplied > 0 then
        System.err.println(s"Applied ${fixRes.fixesApplied} autofix(es) across ${fixRes.filesModified} file(s)")
        rawReport = Report.analyzePath(targetPath, config, analyzeOpts)

    writeBaselineOpt.foreach { outStr =>
      val outPath = Paths.get(outStr)
      val count = Report.writeBaseline(rawReport, outPath)
      System.err.println(s"Wrote $count baseline fingerprint(s) to $outPath")
    }

    val report = baselineOpt match
      case Some(bStr) =>
        Report.applyBaseline(rawReport, Paths.get(bStr)) match
          case Right(filtered) => filtered
          case Left(err) =>
            System.err.println(err)
            sys.exit(2)
      case None => rawReport

    format match
      case "json"  => println(Report.toJson(report))
      case "sarif" => println(Report.toSarif(report))
      case "text"  => print(Report.toText(report))
      case other =>
        System.err.println(s"Unsupported format '$other' (expected text, json, or sarif)")
        sys.exit(2)

    val errors = report.findings.count(_.severity == Severity.Error)
    val warnings = report.findings.count(_.severity == Severity.Warning)
    failOn match
      case "error" if errors > 0              => sys.exit(1)
      case "warning" if errors + warnings > 0 => sys.exit(1)
      case _                                  => ()

  private def resolveGitChangedPhpFiles(targetRoot: Path, ref: String): Set[String] =
    val normRoot = targetRoot.toAbsolutePath.normalize()
    val workDir = if Files.isDirectory(normRoot) then normRoot.toFile else normRoot.getParent.toFile

    def runGit(gitArgs: String*): List[String] =
      val pb = new ProcessBuilder(("git" +: gitArgs)*)
      pb.directory(workDir)
      pb.redirectErrorStream(true)
      val p = pb.start()
      val out = new String(p.getInputStream.readAllBytes(), StandardCharsets.UTF_8)
      val code = p.waitFor()
      if code == 0 then out.split("\r?\n").map(_.trim).filter(_.nonEmpty).toList
      else Nil

    val repoTop = runGit("rev-parse", "--show-toplevel").headOption.map(Paths.get(_)).getOrElse(normRoot)
    val changed = runGit("diff", "--name-only", ref) ++ runGit("ls-files", "--others", "--exclude-standard")
    changed
      .filter(_.endsWith(".php"))
      .flatMap { gitRel =>
        val abs = repoTop.resolve(gitRel).normalize()
        if abs.startsWith(normRoot) then Some(normRoot.relativize(abs).toString.replace('\\', '/'))
        else None
      }
      .toSet

  private def runServe(args: List[String]): Unit =
    var targetOpt: Option[String] = None
    var port = 8088
    var configOpt: Option[String] = None
    var useCache = true

    var i = 0
    val arr = args.toArray
    while i < arr.length do
      arr(i) match
        case "--port" if i + 1 < arr.length =>
          port = arr(i + 1).toIntOption.getOrElse(8088)
          i += 2
        case "--config" if i + 1 < arr.length =>
          configOpt = Some(arr(i + 1))
          i += 2
        case "--no-cache" =>
          useCache = false
          i += 1
        case pathArg if !pathArg.startsWith("-") =>
          targetOpt = Some(pathArg)
          i += 1
        case flag =>
          System.err.println(s"Unknown flag: $flag")
          sys.exit(2)

    val baseRoot = Paths.get(targetOpt.getOrElse(".")).toAbsolutePath.normalize()
    val defaultConfigPath = configOpt
      .map(Paths.get(_))
      .getOrElse(baseRoot.resolve("scalpel.json"))

    def resolveRequestedTarget(ex: HttpExchange): Path =
      val query = Option(ex.getRequestURI.getRawQuery).getOrElse("")
      val params = query
        .split("&")
        .filter(_.contains("="))
        .map { kv =>
          val idx = kv.indexOf('=')
          val k = URLDecoder.decode(kv.substring(0, idx), StandardCharsets.UTF_8)
          val v = URLDecoder.decode(kv.substring(idx + 1), StandardCharsets.UTF_8)
          k -> v
        }
        .toMap
      params.get("target").filter(_.trim.nonEmpty) match
        case Some(req) =>
          val p = Paths.get(req.trim)
          val candidate = (if p.isAbsolute then p else baseRoot.resolve(p)).toAbsolutePath.normalize()
          if candidate.startsWith(baseRoot) && Files.exists(candidate) then candidate else baseRoot
        case None => baseRoot

    val server = HttpServer.create(new InetSocketAddress("127.0.0.1", port), 0)
    server.setExecutor(Executors.newVirtualThreadPerTaskExecutor())

    server.createContext("/api/report", (ex: HttpExchange) => {
      val target = resolveRequestedTarget(ex)
      val cfg = AnalyzerConfig.load(defaultConfigPath).getOrElse(AnalyzerConfig.default)
      val report = Report.analyzePath(target, cfg, AnalyzeOptions(useCache = useCache))
      val body = Report.toJson(report).getBytes(StandardCharsets.UTF_8)
      ex.getResponseHeaders.add("Content-Type", "application/json; charset=utf-8")
      ex.sendResponseHeaders(200, body.length)
      val os = ex.getResponseBody
      try os.write(body) finally os.close()
    })

    server.createContext("/api/sarif", (ex: HttpExchange) => {
      val target = resolveRequestedTarget(ex)
      val cfg = AnalyzerConfig.load(defaultConfigPath).getOrElse(AnalyzerConfig.default)
      val report = Report.analyzePath(target, cfg, AnalyzeOptions(useCache = useCache))
      val body = Report.toSarif(report).getBytes(StandardCharsets.UTF_8)
      ex.getResponseHeaders.add("Content-Type", "application/sarif+json; charset=utf-8")
      ex.sendResponseHeaders(200, body.length)
      val os = ex.getResponseBody
      try os.write(body) finally os.close()
    })

    server.createContext("/health", (ex: HttpExchange) => {
      val body = """{"status":"ok","tool":"scalpel"}""".getBytes(StandardCharsets.UTF_8)
      ex.getResponseHeaders.add("Content-Type", "application/json; charset=utf-8")
      ex.sendResponseHeaders(200, body.length)
      val os = ex.getResponseBody
      try os.write(body) finally os.close()
    })

    server.start()
    println(s"scalpel JSON API listening on http://127.0.0.1:$port/api/report (root: $baseRoot)")
    Thread.currentThread().join()
