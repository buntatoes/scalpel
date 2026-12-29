package scalpel

import java.nio.charset.StandardCharsets
import java.nio.file.{Files, Path}
import scala.collection.mutable
import scala.collection.mutable.ListBuffer

object ProjectRules:

  def analyzeProject(
      targetRoot: Path,
      analyses: List[FileAnalysis],
      suppressionsByFile: Map[String, Map[Int, Set[String]]],
      config: AnalyzerConfig
  ): List[Finding] =
    val out = ListBuffer.empty[Finding]

    def emitIfAllowed(f: Finding): Unit =
      if !config.disabledRules.contains(f.ruleId) then
        val sup = suppressionsByFile.getOrElse(f.file, Map.empty)
        if !Rules.isSuppressed(f, sup) then out += f

    // 1. Cross-file inter-procedural taint tracking
    val byOwnerAndMethod = mutable.Map.empty[(Option[String], String), CallableSummary]
    val byMethodOnly = mutable.Map.empty[String, List[CallableSummary]]
    analyses.flatMap(_.callableSummaries).foreach { cs =>
      byOwnerAndMethod((cs.ownerFqcn, cs.name)) = cs
      byMethodOnly(cs.name) = cs :: byMethodOnly.getOrElse(cs.name, Nil)
    }

    val seenCross = mutable.Set.empty[(String, Int, String, String)]
    analyses.flatMap(_.callSites).foreach { site =>
      val calleeOpt: Option[CallableSummary] =
        site.targetClassOpt match
          case Some(cls) =>
            byOwnerAndMethod.get((Some(cls), site.targetMethod))
          case None if site.isStaticOrFunc =>
            byOwnerAndMethod.get((None, site.targetMethod))
          case None =>
            byMethodOnly.get(site.targetMethod) match
              case Some(List(single)) => Some(single)
              case _                  => None

      calleeOpt.foreach { callee =>
        site.argUnsafeSinks.zipWithIndex.foreach { case (argSinks, idx) =>
          val calleeSinks = callee.paramUnsafeSinks.getOrElse(idx, Set.empty)
          argSinks.intersect(calleeSinks).foreach { sink =>
            val targetLabel = callee.ownerFqcn.map(c => s"$c::${callee.name}").getOrElse(callee.name)
            if seenCross.add((site.file, site.line, sink.ruleId, targetLabel)) then
              emitIfAllowed(
                Finding(
                  ruleId = sink.ruleId,
                  severity = Severity.Error,
                  category = Category.Security,
                  file = site.file,
                  line = site.line,
                  col = site.col,
                  message =
                    s"Cross-file taint flow: ${site.callerName} passes tainted argument #${idx + 1} into $targetLabel() (${callee.file}:${callee.line})",
                  hint = s"Validate or sanitize input before calling $targetLabel() or parameterize the ${sink.label} inside ${callee.file}.",
                  snippet = site.snippet,
                  context = site.context
                )
              )
          }
        }
      }
    }

    // 2. ARCH004: Circular namespace dependencies (Tarjan SCC)
    val allEdges = analyses.flatMap(_.edges).distinctBy(e => (e.fromNamespace, e.toNamespace))
    detectNamespaceCycles(allEdges).foreach { case (cycleNodes, firstEdge) =>
      val cyclePath = (cycleNodes :+ cycleNodes.head).mkString(" -> ")
      emitIfAllowed(
        Finding(
          ruleId = "ARCH004",
          severity = Severity.Error,
          category = Category.Architecture,
          file = firstEdge.file,
          line = firstEdge.line,
          col = 1,
          message = s"Circular namespace dependency detected: $cyclePath",
          hint = "Extract shared contracts into an inner interface/DTO namespace to break the cycle."
        )
      )
    }

    // 3. ARCH005: PSR-4 / composer.json alignment
    checkPsr4Alignment(targetRoot, analyses, emitIfAllowed)

    // 4. DEAD004: Cross-file unused classes and functions
    if analyses.length >= 2 then
      val globalRefs = analyses.flatMap(_.referencedSymbols).toSet
      analyses.flatMap(_.declaredSymbols).foreach { sym =>
        if !sym.isEntrypoint && sym.kind != "interface" && sym.kind != "trait" then
          val isUsed = globalRefs.contains(sym.shortName) || globalRefs.contains(sym.fqn)
          if !isUsed then
            emitIfAllowed(
              Finding(
                ruleId = "DEAD004",
                severity = Severity.Info,
                category = Category.DeadCode,
                file = sym.file,
                line = sym.line,
                col = 1,
                message = s"Unreferenced ${sym.kind} '${sym.fqn}' across analyzed files",
                hint = s"Remove unused ${sym.kind} or add its name/path pattern to 'entrypoints' in scalpel.json."
              )
            )
      }

    out.toList

  private def detectNamespaceCycles(edges: List[NamespaceEdge]): List[(List[String], NamespaceEdge)] =
    val adj = mutable.Map.empty[String, ListBuffer[NamespaceEdge]]
    val nodes = mutable.LinkedHashSet.empty[String]
    edges.foreach { e =>
      nodes += e.fromNamespace
      nodes += e.toNamespace
      adj.getOrElseUpdate(e.fromNamespace, ListBuffer.empty) += e
    }

    var index = 0
    val indices = mutable.Map.empty[String, Int]
    val lowlink = mutable.Map.empty[String, Int]
    val stack = mutable.Stack.empty[String]
    val onStack = mutable.Set.empty[String]
    val sccs = ListBuffer.empty[List[String]]

    def strongConnect(v: String): Unit =
      indices(v) = index
      lowlink(v) = index
      index += 1
      stack.push(v)
      onStack += v

      adj.getOrElse(v, Nil).foreach { edge =>
        val w = edge.toNamespace
        if !indices.contains(w) then
          strongConnect(w)
          lowlink(v) = math.min(lowlink(v), lowlink(w))
        else if onStack.contains(w) then
          lowlink(v) = math.min(lowlink(v), indices(w))
      }

      if lowlink(v) == indices(v) then
        val comp = ListBuffer.empty[String]
        var w = ""
        while w != v do
          w = stack.pop()
          onStack -= w
          comp += w
        if comp.length >= 2 then sccs += comp.reverse.toList

    nodes.foreach { n =>
      if !indices.contains(n) then strongConnect(n)
    }

    sccs.flatMap { comp =>
      val compSet = comp.toSet
      edges
        .find(e => compSet.contains(e.fromNamespace) && compSet.contains(e.toNamespace))
        .map(firstEdge => (comp, firstEdge))
    }.toList

  private def checkPsr4Alignment(
      targetRoot: Path,
      analyses: List[FileAnalysis],
      emit: Finding => Unit
  ): Unit =
    val normRoot = targetRoot.toAbsolutePath.normalize()
    val composerOpt = List(normRoot, Option(normRoot.getParent).getOrElse(normRoot))
      .map(_.resolve("composer.json"))
      .find(Files.isRegularFile(_))

    composerOpt.foreach { composerPath =>
      val composerDir = composerPath.getParent
      val raw = Files.readString(composerPath, StandardCharsets.UTF_8)
      Json.parse(raw).foreach { json =>
        val rootObj = json.asObj
        val mappings = List("autoload", "autoload-dev").flatMap { section =>
          rootObj
            .get(section)
            .map(_.asObj)
            .flatMap(_.get("psr-4"))
            .map(_.asObj.toList.flatMap { case (nsPrefix, dirVal) =>
              dirVal.asStr.map(dir => (nsPrefix.stripSuffix("\\"), dir.stripPrefix("./").stripSuffix("/")))
            })
            .getOrElse(Nil)
        }

        if mappings.nonEmpty then
          analyses.foreach { fa =>
            val absFile = normRoot.resolve(fa.path).normalize()
            val relFromComposer =
              if absFile.startsWith(composerDir) then composerDir.relativize(absFile).toString.replace('\\', '/')
              else fa.path
            mappings.find { case (_, dir) =>
              dir.isEmpty || relFromComposer == dir || relFromComposer.startsWith(dir + "/")
            }.foreach { case (nsPrefix, dir) =>
              val subPath = if dir.isEmpty then relFromComposer else relFromComposer.stripPrefix(dir + "/")
              val slashIdx = subPath.lastIndexOf('/')
              val subDir = if slashIdx > 0 then subPath.substring(0, slashIdx) else ""
              val fileBase = (if slashIdx >= 0 then subPath.substring(slashIdx + 1) else subPath).stripSuffix(".php")
              val expectedNs =
                val dirNs = if subDir.isEmpty then "" else subDir.replace('/', '\\')
                List(nsPrefix, dirNs).filter(_.nonEmpty).mkString("\\")

              val primaryTypeSymbols = fa.declaredSymbols.filter(s => s.kind != "function")
              if expectedNs.nonEmpty && primaryTypeSymbols.nonEmpty then
                fa.namespace match
                  case Some(actualNs) if actualNs != expectedNs =>
                    emit(
                      Finding(
                        ruleId = "ARCH005",
                        severity = Severity.Warning,
                        category = Category.Architecture,
                        file = fa.path,
                        line = 1,
                        col = 1,
                        message = s"PSR-4 namespace mismatch: expected '$expectedNs' for path '${fa.path}', found '$actualNs'",
                        hint = s"Update the namespace declaration to '$expectedNs' or move the file under the matching composer.json autoload directory."
                      )
                    )
                  case None =>
                    emit(
                      Finding(
                        ruleId = "ARCH005",
                        severity = Severity.Warning,
                        category = Category.Architecture,
                        file = fa.path,
                        line = 1,
                        col = 1,
                        message = s"PSR-4 namespace missing: expected '$expectedNs' for path '${fa.path}'",
                        hint = s"Add 'namespace $expectedNs;' to match composer.json PSR-4 autoloading."
                      )
                    )
                  case _ => ()

                if primaryTypeSymbols.length == 1 && primaryTypeSymbols.head.shortName != fileBase then
                  val sym = primaryTypeSymbols.head
                  emit(
                    Finding(
                      ruleId = "ARCH005",
                      severity = Severity.Warning,
                      category = Category.Architecture,
                      file = fa.path,
                      line = sym.line,
                      col = 1,
                      message = s"PSR-4 filename mismatch: '${sym.shortName}' should be defined in '${sym.shortName}.php'",
                      hint = s"Rename the file to '${sym.shortName}.php' or rename the ${sym.kind} to '$fileBase'."
                    )
                  )
            }
          }
      }
    }
