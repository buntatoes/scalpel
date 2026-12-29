package scalpel

import java.nio.charset.StandardCharsets
import java.nio.file.{Files, Path}
import java.security.MessageDigest

final case class CachedFileEntry(
    contentHash: String,
    analysis: FileAnalysis,
    suppressions: Map[Int, Set[String]]
)

object Cache:

  def sha256(text: String): String =
    val bytes = MessageDigest.getInstance("SHA-256").digest(text.getBytes(StandardCharsets.UTF_8))
    bytes.map(b => f"${b & 0xff}%02x").mkString

  def load(cachePath: Path): Map[String, CachedFileEntry] =
    if !Files.isRegularFile(cachePath) then Map.empty
    else
      val text = Files.readString(cachePath, StandardCharsets.UTF_8)
      Json.parse(text).toOption.map { root =>
        root.asObj.get("entries").map(_.asObj).getOrElse(Map.empty).flatMap { case (relPath, v) =>
          decodeEntry(v).map(relPath -> _)
        }
      }.getOrElse(Map.empty)

  def save(cachePath: Path, entries: Map[String, CachedFileEntry]): Unit =
    val obj = JsonVal.JObj(
      List(
        "tool"    -> JsonVal.JStr("scalpel-cache"),
        "version" -> JsonVal.JStr("1"),
        "entries" -> JsonVal.JObj(
          entries.toList.sortBy(_._1).map { case (k, e) => k -> encodeEntry(e) }
        )
      )
    )
    Option(cachePath.toAbsolutePath.getParent).foreach(p => Files.createDirectories(p))
    Files.writeString(cachePath, Json.stringify(obj, indent = 0), StandardCharsets.UTF_8)

  private def encodeEntry(e: CachedFileEntry): JsonVal =
    val f = e.analysis
    JsonVal.JObj(
      List(
        "hash" -> JsonVal.JStr(e.contentHash),
        "suppressions" -> JsonVal.JObj(
          e.suppressions.toList.sortBy(_._1).map { case (line, rules) =>
            line.toString -> JsonVal.JArr(rules.toList.sorted.map(JsonVal.JStr.apply))
          }
        ),
        "analysis" -> JsonVal.JObj(
          List(
            "path"            -> JsonVal.JStr(f.path),
            "namespace"       -> f.namespace.map(JsonVal.JStr.apply).getOrElse(JsonVal.JNull),
            "hasStrictTypes"  -> JsonVal.JBool(f.hasStrictTypes),
            "declarations"    -> JsonVal.JNum(f.declarations),
            "methods"         -> JsonVal.JNum(f.methods),
            "typedSignatures" -> JsonVal.JNum(f.typedSignatures),
            "totalSignatures" -> JsonVal.JNum(f.totalSignatures),
            "maxComplexity"   -> JsonVal.JNum(f.maxComplexity),
            "suppressedCount" -> JsonVal.JNum(f.suppressedCount),
            "referencedSymbols" -> JsonVal.JArr(f.referencedSymbols.toList.sorted.map(JsonVal.JStr.apply)),
            "findings"        -> JsonVal.JArr(f.findings.map(encodeFinding)),
            "edges"           -> JsonVal.JArr(f.edges.map(encodeEdge)),
            "declaredSymbols" -> JsonVal.JArr(f.declaredSymbols.map { s =>
              JsonVal.JObj(
                List(
                  "fqn"          -> JsonVal.JStr(s.fqn),
                  "shortName"    -> JsonVal.JStr(s.shortName),
                  "kind"         -> JsonVal.JStr(s.kind),
                  "file"         -> JsonVal.JStr(s.file),
                  "line"         -> JsonVal.JNum(s.line),
                  "isEntrypoint" -> JsonVal.JBool(s.isEntrypoint)
                )
              )
            }),
            "callableSummaries" -> JsonVal.JArr(f.callableSummaries.map { cs =>
              JsonVal.JObj(
                List(
                  "ownerFqcn" -> cs.ownerFqcn.map(JsonVal.JStr.apply).getOrElse(JsonVal.JNull),
                  "name"      -> JsonVal.JStr(cs.name),
                  "file"      -> JsonVal.JStr(cs.file),
                  "line"      -> JsonVal.JNum(cs.line),
                  "paramUnsafeSinks" -> JsonVal.JObj(
                    cs.paramUnsafeSinks.toList.sortBy(_._1).map { case (idx, sinks) =>
                      idx.toString -> JsonVal.JArr(sinks.toList.map(sk => JsonVal.JStr(sk.toString)))
                    }
                  ),
                  "returnFromParams" -> JsonVal.JArr(cs.returnFromParams.toList.sorted.map(i => JsonVal.JNum(i))),
                  "returnsRawTaint"  -> JsonVal.JBool(cs.returnsRawTaint)
                )
              )
            }),
            "callSites" -> JsonVal.JArr(f.callSites.map { site =>
              JsonVal.JObj(
                List(
                  "callerName"     -> JsonVal.JStr(site.callerName),
                  "targetClassOpt" -> site.targetClassOpt.map(JsonVal.JStr.apply).getOrElse(JsonVal.JNull),
                  "targetMethod"   -> JsonVal.JStr(site.targetMethod),
                  "isStaticOrFunc" -> JsonVal.JBool(site.isStaticOrFunc),
                  "argUnsafeSinks" -> JsonVal.JArr(
                    site.argUnsafeSinks.map(sinks => JsonVal.JArr(sinks.toList.map(sk => JsonVal.JStr(sk.toString))))
                  ),
                  "file"    -> JsonVal.JStr(site.file),
                  "line"    -> JsonVal.JNum(site.line),
                  "col"     -> JsonVal.JNum(site.col),
                  "snippet" -> JsonVal.JStr(site.snippet),
                  "context" -> JsonVal.JArr(site.context.map(encodeContext))
                )
              )
            })
          )
        )
      )
    )

  private def encodeContext(c: ContextLine): JsonVal =
    JsonVal.JObj(List("line" -> JsonVal.JNum(c.line), "text" -> JsonVal.JStr(c.text), "highlight" -> JsonVal.JBool(c.highlight)))

  private def encodeFinding(f: Finding): JsonVal =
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
        "context"  -> JsonVal.JArr(f.context.map(encodeContext))
      )
    )

  private def encodeEdge(e: NamespaceEdge): JsonVal =
    JsonVal.JObj(
      List(
        "from"      -> JsonVal.JStr(e.fromNamespace),
        "to"        -> JsonVal.JStr(e.toNamespace),
        "file"      -> JsonVal.JStr(e.file),
        "line"      -> JsonVal.JNum(e.line),
        "violation" -> JsonVal.JBool(e.violation)
      )
    )

  private def decodeEntry(v: JsonVal): Option[CachedFileEntry] =
    val obj = v.asObj
    for
      hash <- obj.get("hash").flatMap(_.asStr)
      aObj <- obj.get("analysis").map(_.asObj)
      path <- aObj.get("path").flatMap(_.asStr)
    yield
      val sups = obj.get("suppressions").map(_.asObj).getOrElse(Map.empty).flatMap { case (k, rv) =>
        k.toIntOption.map(line => line -> rv.asArr.flatMap(_.asStr).toSet)
      }
      val ns = aObj.get("namespace").flatMap(_.asStr)
      val strict = aObj.get("hasStrictTypes").flatMap(_.asBool).getOrElse(false)
      val decls = aObj.get("declarations").flatMap(_.asInt).getOrElse(0)
      val methods = aObj.get("methods").flatMap(_.asInt).getOrElse(0)
      val typedSigs = aObj.get("typedSignatures").flatMap(_.asInt).getOrElse(0)
      val totalSigs = aObj.get("totalSignatures").flatMap(_.asInt).getOrElse(0)
      val maxCx = aObj.get("maxComplexity").flatMap(_.asInt).getOrElse(1)
      val supCount = aObj.get("suppressedCount").flatMap(_.asInt).getOrElse(0)
      val refs = aObj.get("referencedSymbols").map(_.asArr.flatMap(_.asStr).toSet).getOrElse(Set.empty)
      val findings = aObj.get("findings").map(_.asArr.flatMap(decodeFinding)).getOrElse(Nil)
      val edges = aObj.get("edges").map(_.asArr.flatMap(decodeEdge)).getOrElse(Nil)
      val declared = aObj.get("declaredSymbols").map(_.asArr.flatMap(decodeDeclared)).getOrElse(Nil)
      val callables = aObj.get("callableSummaries").map(_.asArr.flatMap(decodeCallable)).getOrElse(Nil)
      val sites = aObj.get("callSites").map(_.asArr.flatMap(decodeCallSite)).getOrElse(Nil)
      CachedFileEntry(
        hash,
        FileAnalysis(
          path, ns, strict, decls, methods, typedSigs, totalSigs, maxCx,
          findings, edges, declared, callables, sites, refs, supCount
        ),
        sups
      )

  private def parseSink(s: String): Option[SinkKind] =
    SinkKind.values.find(_.toString == s)

  private def decodeContext(v: JsonVal): Option[ContextLine] =
    val m = v.asObj
    for
      line <- m.get("line").flatMap(_.asInt)
      text <- m.get("text").flatMap(_.asStr)
    yield ContextLine(line, text, m.get("highlight").flatMap(_.asBool).getOrElse(false))

  private def decodeFinding(v: JsonVal): Option[Finding] =
    val m = v.asObj
    for
      ruleId <- m.get("ruleId").flatMap(_.asStr)
      sevStr <- m.get("severity").flatMap(_.asStr)
      catStr <- m.get("category").flatMap(_.asStr)
      file   <- m.get("file").flatMap(_.asStr)
      line   <- m.get("line").flatMap(_.asInt)
    yield
      val sev = Severity.values.find(_.label == sevStr).getOrElse(Severity.Info)
      val cat = Category.values.find(_.label == catStr).getOrElse(Category.DeadCode)
      Finding(
        ruleId,
        sev,
        cat,
        file,
        line,
        m.get("col").flatMap(_.asInt).getOrElse(1),
        m.get("message").flatMap(_.asStr).getOrElse(""),
        m.get("hint").flatMap(_.asStr).getOrElse(""),
        m.get("snippet").flatMap(_.asStr).getOrElse(""),
        m.get("context").map(_.asArr.flatMap(decodeContext)).getOrElse(Nil)
      )

  private def decodeEdge(v: JsonVal): Option[NamespaceEdge] =
    val m = v.asObj
    for
      from <- m.get("from").flatMap(_.asStr)
      to   <- m.get("to").flatMap(_.asStr)
      file <- m.get("file").flatMap(_.asStr)
      line <- m.get("line").flatMap(_.asInt)
    yield NamespaceEdge(from, to, file, line, m.get("violation").flatMap(_.asBool).getOrElse(false))

  private def decodeDeclared(v: JsonVal): Option[DeclaredSymbol] =
    val m = v.asObj
    for
      fqn   <- m.get("fqn").flatMap(_.asStr)
      short <- m.get("shortName").flatMap(_.asStr)
      kind  <- m.get("kind").flatMap(_.asStr)
      file  <- m.get("file").flatMap(_.asStr)
      line  <- m.get("line").flatMap(_.asInt)
    yield DeclaredSymbol(fqn, short, kind, file, line, m.get("isEntrypoint").flatMap(_.asBool).getOrElse(false))

  private def decodeCallable(v: JsonVal): Option[CallableSummary] =
    val m = v.asObj
    for
      name <- m.get("name").flatMap(_.asStr)
      file <- m.get("file").flatMap(_.asStr)
      line <- m.get("line").flatMap(_.asInt)
    yield
      val pMap = m.get("paramUnsafeSinks").map(_.asObj).getOrElse(Map.empty).flatMap { case (k, rv) =>
        k.toIntOption.map(i => i -> rv.asArr.flatMap(_.asStr).flatMap(parseSink).toSet)
      }
      val retParams = m.get("returnFromParams").map(_.asArr.flatMap(_.asInt).toSet).getOrElse(Set.empty)
      val raw = m.get("returnsRawTaint").flatMap(_.asBool).getOrElse(false)
      CallableSummary(m.get("ownerFqcn").flatMap(_.asStr), name, file, line, pMap, retParams, raw)

  private def decodeCallSite(v: JsonVal): Option[CrossCallSite] =
    val m = v.asObj
    for
      caller <- m.get("callerName").flatMap(_.asStr)
      method <- m.get("targetMethod").flatMap(_.asStr)
      file   <- m.get("file").flatMap(_.asStr)
      line   <- m.get("line").flatMap(_.asInt)
    yield
      val argSinks = m.get("argUnsafeSinks").map(_.asArr.map(_.asArr.flatMap(_.asStr).flatMap(parseSink).toSet)).getOrElse(Nil)
      CrossCallSite(
        caller,
        m.get("targetClassOpt").flatMap(_.asStr),
        method,
        m.get("isStaticOrFunc").flatMap(_.asBool).getOrElse(false),
        argSinks,
        file,
        line,
        m.get("col").flatMap(_.asInt).getOrElse(1),
        m.get("snippet").flatMap(_.asStr).getOrElse(""),
        m.get("context").map(_.asArr.flatMap(decodeContext)).getOrElse(Nil)
      )
