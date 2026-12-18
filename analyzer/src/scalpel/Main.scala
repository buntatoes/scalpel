package scalpel

import com.sun.net.httpserver.{HttpExchange, HttpServer}
import java.net.InetSocketAddress
import java.nio.charset.StandardCharsets
import java.nio.file.{Files, Paths}
import java.util.concurrent.Executors

object Main:

  val Version = "0.1.0"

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
        |  scalpel analyze <path> [--format text|json|sarif] [--config <scalpel.json>] [--baseline <file>] [--write-baseline <file>] [--fail-on error|warning|none]
        |  scalpel serve <path> [--port 8088] [--config <scalpel.json>]
        |  scalpel version
        |""".stripMargin
    )

  private def runAnalyze(args: List[String]): Unit =
    var targetOpt: Option[String] = None
    var format = "text"
    var configOpt: Option[String] = None
    var baselineOpt: Option[String] = None
    var writeBaselineOpt: Option[String] = None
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

    val rawReport = Report.analyzePath(targetPath, config)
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

  private def runServe(args: List[String]): Unit =
    var targetOpt: Option[String] = None
    var port = 8088
    var configOpt: Option[String] = None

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
        case pathArg if !pathArg.startsWith("-") =>
          targetOpt = Some(pathArg)
          i += 1
        case flag =>
          System.err.println(s"Unknown flag: $flag")
          sys.exit(2)

    val targetPath = Paths.get(targetOpt.getOrElse("."))
    val configPath = configOpt
      .map(Paths.get(_))
      .getOrElse(targetPath.resolve("scalpel.json"))

    val server = HttpServer.create(new InetSocketAddress("127.0.0.1", port), 0)
    server.setExecutor(Executors.newVirtualThreadPerTaskExecutor())

    server.createContext("/api/report", (ex: HttpExchange) => {
      val cfg = AnalyzerConfig.load(configPath).getOrElse(AnalyzerConfig.default)
      val report = Report.analyzePath(targetPath, cfg)
      val body = Report.toJson(report).getBytes(StandardCharsets.UTF_8)
      ex.getResponseHeaders.add("Content-Type", "application/json; charset=utf-8")
      ex.sendResponseHeaders(200, body.length)
      val os = ex.getResponseBody
      try os.write(body) finally os.close()
    })

    server.createContext("/api/sarif", (ex: HttpExchange) => {
      val cfg = AnalyzerConfig.load(configPath).getOrElse(AnalyzerConfig.default)
      val report = Report.analyzePath(targetPath, cfg)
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
    println(s"scalpel JSON API listening on http://127.0.0.1:$port/api/report (target: $targetPath)")
    Thread.currentThread().join()
