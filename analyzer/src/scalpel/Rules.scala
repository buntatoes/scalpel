package scalpel

import scala.collection.mutable
import scala.collection.mutable.ListBuffer

object Rules:

  val allUnsafeSinks: Set[SinkKind] =
    Set(SinkKind.Sql, SinkKind.Shell, SinkKind.Path, SinkKind.Xss)

  private val superglobals: Set[String] = Set(
    "$_GET", "$_POST", "$_REQUEST", "$_COOKIE", "$_SESSION", "$_FILES", "$_SERVER", "$_ENV", "$GLOBALS"
  )

  private val taintSourceSinks: Map[String, Set[SinkKind]] = Map(
    "$_GET"     -> allUnsafeSinks,
    "$_POST"    -> allUnsafeSinks,
    "$_REQUEST" -> allUnsafeSinks,
    "$_COOKIE"  -> allUnsafeSinks,
    "$_FILES"   -> allUnsafeSinks,
    "$_SERVER"  -> allUnsafeSinks,
    "$argv"     -> Set(SinkKind.Sql, SinkKind.Shell, SinkKind.Path)
  )

  private val sqlFuncSinks: Set[String] = Set(
    "mysqli_query", "mysqli_multi_query", "mysqli_real_query", "pg_query", "sqlite_query"
  )

  private val sqlMethodSinks: Set[String] = Set(
    "query", "exec", "raw", "unprepared", "selectraw", "whereraw"
  )

  private val shellSinks: Set[String] = Set(
    "exec", "shell_exec", "system", "passthru", "proc_open", "popen"
  )

  private val alwaysSafeSanitizers: Set[String] = Set(
    "intval", "floatval", "boolval", "count", "strlen"
  )

  private val sanitizedSinksByFn: Map[String, Set[SinkKind]] = Map(
    "escapeshellarg"   -> Set(SinkKind.Shell),
    "escapeshellcmd"   -> Set(SinkKind.Shell),
    "basename"         -> Set(SinkKind.Path),
    "urlencode"        -> Set(SinkKind.Path, SinkKind.Xss),
    "rawurlencode"     -> Set(SinkKind.Path, SinkKind.Xss),
    "htmlspecialchars" -> Set(SinkKind.Xss),
    "htmlentities"     -> Set(SinkKind.Xss),
    "strip_tags"       -> Set(SinkKind.Xss),
    "json_encode"      -> Set(SinkKind.Xss)
  )

  private val weakHashFns: Set[String] = Set("md5", "sha1")
  private val secretVarHints: List[String] = List("pass", "pwd", "secret", "token", "auth")
  private val deprecatedNames86: Set[String] = Set("let", "is")

  def clearedSinksForFn(rawFn: String): Set[SinkKind] =
    val fn = rawFn.stripPrefix("\\").toLowerCase
    if alwaysSafeSanitizers.contains(fn) then allUnsafeSinks
    else sanitizedSinksByFn.getOrElse(fn, Set.empty)

  def parseInlineSuppressions(lines: Vector[String]): Map[Int, Set[String]] =
    val marker = "@scalpel-ignore"
    val out = mutable.Map.empty[Int, Set[String]]
    lines.zipWithIndex.foreach { case (line, idx0) =>
      val lineNo = idx0 + 1
      val pos = line.indexOf(marker)
      if pos >= 0 then
        val rest = line.substring(pos + marker.length).trim
        val rules = rest
          .split("[,\\s]+")
          .map(_.trim.toUpperCase)
          .filter(s => s.nonEmpty && (s == "*" || s.matches("[A-Z]+[0-9]+")))
          .toSet
        val targetSet = if rules.isEmpty then Set("*") else rules
        val prefix = line.substring(0, pos).trim
        val targetLine = if prefix.startsWith("//") || prefix.startsWith("#") || prefix.isEmpty then lineNo + 1 else lineNo
        out(targetLine) = out.getOrElse(targetLine, Set.empty) ++ targetSet
    }
    out.toMap

  def isSuppressed(f: Finding, suppressions: Map[Int, Set[String]]): Boolean =
    suppressions.get(f.line).exists(rs => rs.contains("*") || rs.contains(f.ruleId.toUpperCase))

  def analyzeFile(php: PhpFile, lines: Vector[String], config: AnalyzerConfig): FileAnalysis =
    val findings = ListBuffer.empty[Finding]
    val edges = ListBuffer.empty[NamespaceEdge]
    val declaredSymbols = ListBuffer.empty[DeclaredSymbol]
    val callableSummaries = ListBuffer.empty[CallableSummary]
    val callSites = ListBuffer.empty[CrossCallSite]
    val suppressions = parseInlineSuppressions(lines)

    val useMap: Map[String, String] = php.uses.map { imp =>
      val cleanFqn = imp.fqn.stripPrefix("\\")
      val shortName = imp.alias.getOrElse {
        val idx = cleanFqn.lastIndexOf('\\')
        if idx >= 0 then cleanFqn.substring(idx + 1) else cleanFqn
      }
      shortName -> cleanFqn
    }.toMap

    def resolveTypeFqn(raw: String): String =
      val stripped = raw.stripPrefix("\\")
      if raw.startsWith("\\") then stripped
      else
        val firstSeg = stripped.split("\\\\").headOption.getOrElse("")
        useMap.get(firstSeg) match
          case Some(mapped) =>
            val rest = stripped.stripPrefix(firstSeg)
            mapped + rest
          case None =>
            if stripped.contains("\\") then stripped
            else php.namespace.map(ns => s"$ns\\$stripped").getOrElse(stripped)

    def snippetAt(line: Int): String =
      if line >= 1 && line <= lines.length then lines(line - 1).trim
      else ""

    def contextAround(line: Int): List[ContextLine] =
      if lines.isEmpty || line < 1 || line > lines.length then Nil
      else
        val lo = math.max(1, line - 1)
        val hi = math.min(lines.length, line + 1)
        (lo to hi).map(l => ContextLine(l, lines(l - 1), l == line)).toList

    def emit(
        ruleId: String,
        sev: Severity,
        cat: Category,
        span: Span,
        msg: String,
        hint: String
    ): Unit =
      if !config.disabledRules.contains(ruleId) then
        findings += Finding(
          ruleId,
          sev,
          cat,
          span.file,
          span.startLine,
          span.startCol,
          msg,
          hint,
          snippetAt(span.startLine),
          contextAround(span.startLine)
        )

    val hasExecutableOrDecls = php.decls.nonEmpty || php.topLevel.exists {
      case Stmt.Block(Nil, _)     => false
      case Stmt.DeclareStmt(_, _) => false
      case _                      => true
    }

    // TYPE001: Missing declare(strict_types=1)
    if hasExecutableOrDecls && !php.hasStrictTypes then
      emit(
        "TYPE001",
        Severity.Warning,
        Category.TypeSafety,
        Span(php.path, 1, 1, 1, 1),
        "Missing declare(strict_types=1); at file top",
        "Add declare(strict_types=1); immediately after <?php to enforce strict parameter and return types."
      )

    // ARCH001: Namespace layer boundary checks (`use` imports + inline FQCN references)
    val fileLayer = php.namespace.flatMap(ns => findMatchingLayer(ns, config.layers))
    php.namespace.foreach { fromNs =>
      val seenArchViolations = mutable.Set.empty[(Int, String)]

      def recordDependency(rawFqn: String, span: Span): Unit =
        val targetFqn = rawFqn.stripPrefix("\\")
        val targetNsOpt =
          val lastSlash = targetFqn.lastIndexOf('\\')
          if lastSlash > 0 then Some(targetFqn.substring(0, lastSlash)) else None
        val isViolation = fileLayer.exists { lr =>
          lr.forbiddenTargets.exists(forb => containsSegment(targetFqn, forb))
        }
        targetNsOpt.foreach { targetNs =>
          if targetNs != fromNs then
            edges += NamespaceEdge(fromNs, targetNs, php.path, span.startLine, isViolation)
        }
        if isViolation && seenArchViolations.add((span.startLine, targetFqn)) then
          emit(
            "ARCH001",
            Severity.Error,
            Category.Architecture,
            span,
            s"Layer '${fileLayer.get.sourceLayer}' ($fromNs) must not depend on '$targetFqn'",
            "Invert the dependency using an interface in the inner layer and inject the implementation from outside."
          )

      php.uses.foreach(imp => recordDependency(imp.fqn, imp.span))
      collectInlineQualifiedRefs(php).foreach { case (rawRef, sp) =>
        val firstSeg = rawRef.stripPrefix("\\").split("\\\\").headOption.getOrElse("")
        if rawRef.startsWith("\\") || !useMap.contains(firstSeg) then
          recordDependency(rawRef, sp)
      }
    }

    // ARCH002: Superglobal access in restricted layers
    val disallowSuperglobals = fileLayer.exists(!_.allowSuperglobals)
    if disallowSuperglobals then
      collectSuperglobals(php).foreach { case (name, span) =>
        emit(
          "ARCH002",
          Severity.Error,
          Category.Architecture,
          span,
          s"Direct superglobal access '$name' inside '${fileLayer.get.sourceLayer}' layer",
          "Pass validated request DTOs or typed value objects into this layer instead of reading PHP superglobals."
        )
      }

    var methodCount = 0
    var typedSigs = 0
    var totalSigs = 0
    var maxFileComplexity = 1

    def checkSignature(
        name: String,
        params: List[Param],
        ret: Option[String],
        span: Span,
        isConstructorLike: Boolean
    ): Unit =
      totalSigs += 1
      val untypedParams = params.filter(_.typeHint.isEmpty)
      val missingReturn = !isConstructorLike && ret.isEmpty
      if untypedParams.isEmpty && !missingReturn then typedSigs += 1
      untypedParams.foreach { p =>
        emit(
          "TYPE002",
          Severity.Warning,
          Category.TypeSafety,
          p.span,
          s"Parameter '${p.name}' in '$name' is missing a type declaration",
          "Add an explicit PHP 8 type hint (e.g. string, int, readonly DTO, or union type)."
        )
      }
      if missingReturn then
        emit(
          "TYPE002",
          Severity.Warning,
          Category.TypeSafety,
          span,
          s"Function or method '$name' is missing a return type declaration",
          "Specify a return type (including : void or : never where appropriate)."
        )
      checkDocblockParity(name, params, ret, span, lines, emit)

    def analyzeBody(
        ownerFqcn: Option[String],
        callableName: String,
        shortCallableName: String,
        callableSpan: Span,
        body: List[Stmt],
        params: List[Param],
        propTypes: Map[String, String]
    ): Unit =
      val cx = computeComplexity(body)
      if cx > maxFileComplexity then maxFileComplexity = cx
      if cx > config.maxComplexity then
        emit(
          "ARCH003",
          Severity.Warning,
          Category.Architecture,
          callableSpan,
          s"Cyclomatic complexity of '$callableName' is $cx (limit ${config.maxComplexity})",
          "Split branching logic into smaller focused methods or match expressions."
        )

      checkUnreachable(body, emit)
      val secSummary = checkSecurityInStmts(
        stmts = body,
        params = params,
        callerName = callableName,
        propTypes = propTypes,
        resolveTypeFqn = resolveTypeFqn,
        emit = emit
      )
      callableSummaries += CallableSummary(
        ownerFqcn = ownerFqcn,
        name = shortCallableName,
        file = php.path,
        line = callableSpan.startLine,
        paramUnsafeSinks = secSummary.paramUnsafeSinks,
        returnFromParams = secSummary.returnFromParams,
        returnsRawTaint = secSummary.returnsRawTaint
      )
      callSites ++= secSummary.callSites.map(cs => cs.copy(snippet = snippetAt(cs.line), context = contextAround(cs.line)))
      checkNullSafety(body, params, emit)
      checkModernization(body, emit)
      checkUnusedLocals(body, params.map(_.name).toSet, emit)

    // Top-level statements
    if php.topLevel.nonEmpty then
      val topCx = computeComplexity(php.topLevel)
      if topCx > maxFileComplexity then maxFileComplexity = topCx
      checkUnreachable(php.topLevel, emit)
      val topSec = checkSecurityInStmts(php.topLevel, Nil, "<top-level>", Map.empty, resolveTypeFqn, emit)
      callSites ++= topSec.callSites.map(cs => cs.copy(snippet = snippetAt(cs.line), context = contextAround(cs.line)))
      checkNullSafety(php.topLevel, Nil, emit)
      checkModernization(php.topLevel, emit)

    val isEntryFile = isEntrypointName(php.path, config.entrypoints)

    def checkDeprecatedDeclName(name: String, span: Span, isConst: Boolean = false): Unit =
      val low = name.toLowerCase
      if deprecatedNames86.contains(low) || (isConst && name == "_") then
        emit(
          "MOD001",
          Severity.Warning,
          Category.TypeSafety,
          span,
          s"Identifier '$name' is deprecated in PHP 8.6",
          "Rename identifiers away from 'let', 'is', or '_' for PHP 8.6+ compatibility."
        )

    def extractClassPropTypes(members: List[Member]): Map[String, String] =
      val m = mutable.Map.empty[String, String]
      members.foreach {
        case Member.PropertyDecl(pname, _, _, _, Some(ty), _, _) =>
          m(pname.stripPrefix("$")) = resolveTypeFqn(cleanSingleType(ty))
        case Member.MethodDecl("__construct", _, _, _, _, ps, _, _, _) =>
          ps.foreach { p =>
            if p.isPromoted then
              p.typeHint.foreach { ty =>
                m(p.name.stripPrefix("$")) = resolveTypeFqn(cleanSingleType(ty))
              }
          }
        case _ => ()
      }
      m.toMap

    php.decls.foreach {
      case Decl.FunctionDecl(name, params, ret, body, span) =>
        checkDeprecatedDeclName(name, span)
        val fqn = php.namespace.map(ns => s"$ns\\$name").getOrElse(name)
        declaredSymbols += DeclaredSymbol(fqn, name, "function", php.path, span.startLine, isEntryFile || isEntrypointName(name, config.entrypoints))
        methodCount += 1
        checkSignature(name, params, ret, span, isConstructorLike = false)
        analyzeBody(None, name, name, span, body, params, Map.empty)

      case Decl.ClassDecl(cname, _, _, _, members, cspan) =>
        checkDeprecatedDeclName(cname, cspan)
        val classFqn = php.namespace.map(ns => s"$ns\\$cname").getOrElse(cname)
        if cname != "<anonymous>" then
          declaredSymbols += DeclaredSymbol(classFqn, cname, "class", php.path, cspan.startLine, isEntryFile || isEntrypointName(cname, config.entrypoints))
        val propTypes = extractClassPropTypes(members)
        val privateMethods = members.collect {
          case m @ Member.MethodDecl(mname, "private", _, _, _, _, _, _, _) => mname -> m
        }
        val calledMethods = collectInternalMethodCalls(members)
        privateMethods.foreach { case (mname, m) =>
          if !calledMethods.contains(mname) && !mname.startsWith("__") then
            emit(
              "DEAD002",
              Severity.Warning,
              Category.DeadCode,
              m.span,
              s"Private method '$cname::$mname' is never called inside '$cname'",
              "Remove unused private methods or invoke them where needed."
            )
        }
        members.foreach {
          case Member.MethodDecl(mname, _, _, _, _, params, ret, bodyOpt, mspan) =>
            checkDeprecatedDeclName(mname, mspan)
            methodCount += 1
            val ctorLike = mname == "__construct" || mname == "__destruct" || mname == "__clone"
            checkSignature(s"$cname::$mname", params, ret, mspan, ctorLike)
            bodyOpt.foreach(b => analyzeBody(Some(classFqn), s"$cname::$mname", mname, mspan, b, params, propTypes))
          case Member.ClassConstDecl(constName, _, _, constSpan) =>
            checkDeprecatedDeclName(constName, constSpan, isConst = true)
          case _ => ()
        }

      case Decl.InterfaceDecl(iname, _, members, ispan) =>
        checkDeprecatedDeclName(iname, ispan)
        val fqn = php.namespace.map(ns => s"$ns\\$iname").getOrElse(iname)
        declaredSymbols += DeclaredSymbol(fqn, iname, "interface", php.path, ispan.startLine, isEntryFile || isEntrypointName(iname, config.entrypoints))
        members.foreach {
          case Member.MethodDecl(mname, _, _, _, _, params, ret, _, mspan) =>
            methodCount += 1
            checkSignature(s"$iname::$mname", params, ret, mspan, mname == "__construct")
          case _ => ()
        }

      case Decl.TraitDecl(tname, members, tspan) =>
        checkDeprecatedDeclName(tname, tspan)
        val fqn = php.namespace.map(ns => s"$ns\\$tname").getOrElse(tname)
        declaredSymbols += DeclaredSymbol(fqn, tname, "trait", php.path, tspan.startLine, isEntryFile || isEntrypointName(tname, config.entrypoints))
        val propTypes = extractClassPropTypes(members)
        members.foreach {
          case Member.MethodDecl(mname, _, _, _, _, params, ret, bodyOpt, mspan) =>
            methodCount += 1
            val ctorLike = mname == "__construct" || mname == "__destruct"
            checkSignature(s"$tname::$mname", params, ret, mspan, ctorLike)
            bodyOpt.foreach(b => analyzeBody(Some(fqn), s"$tname::$mname", mname, mspan, b, params, propTypes))
          case _ => ()
        }

      case Decl.EnumDecl(ename, _, _, members, espan) =>
        checkDeprecatedDeclName(ename, espan)
        val fqn = php.namespace.map(ns => s"$ns\\$ename").getOrElse(ename)
        declaredSymbols += DeclaredSymbol(fqn, ename, "enum", php.path, espan.startLine, isEntryFile || isEntrypointName(ename, config.entrypoints))
        members.foreach {
          case Member.MethodDecl(mname, _, _, _, _, params, ret, bodyOpt, mspan) =>
            methodCount += 1
            checkSignature(s"$ename::$mname", params, ret, mspan, isConstructorLike = false)
            bodyOpt.foreach(b => analyzeBody(Some(fqn), s"$ename::$mname", mname, mspan, b, params, Map.empty))
          case _ => ()
        }

      case Decl.ConstDecl(constName, _, cspan) =>
        checkDeprecatedDeclName(constName, cspan, isConst = true)
    }

    // DEAD002: Unused `use` imports
    val referencedNames = collectReferencedTypeAndSymbolNames(php)
    php.uses.foreach { imp =>
      val shortName = imp.alias.getOrElse {
        val clean = imp.fqn.stripPrefix("\\")
        val idx = clean.lastIndexOf('\\')
        if idx >= 0 then clean.substring(idx + 1) else clean
      }
      if shortName.nonEmpty && !referencedNames.contains(shortName) then
        emit(
          "DEAD002",
          Severity.Warning,
          Category.DeadCode,
          imp.span,
          s"Unused import '${imp.fqn.stripPrefix("\\")}'",
          "Remove unused use statements to keep dependencies explicit."
        )
    }

    val allBeforeIgnore = findings.toList
    val kept = allBeforeIgnore.filterNot(f => isSuppressed(f, suppressions))
    val suppressedCount = allBeforeIgnore.length - kept.length

    FileAnalysis(
      path = php.path,
      namespace = php.namespace,
      hasStrictTypes = php.hasStrictTypes,
      declarations = php.decls.length,
      methods = methodCount,
      typedSignatures = typedSigs,
      totalSignatures = totalSigs,
      maxComplexity = maxFileComplexity,
      findings = kept.sortBy(f => (f.line, f.col, f.ruleId)),
      edges = edges.toList,
      declaredSymbols = declaredSymbols.toList,
      callableSummaries = callableSummaries.toList,
      callSites = callSites.toList,
      referencedSymbols = referencedNames,
      suppressedCount = suppressedCount
    )

  private def isEntrypointName(name: String, entrypoints: List[String]): Boolean =
    val low = name.toLowerCase
    low.startsWith("public/") || low.startsWith("bin/") || low.contains("/tests/") ||
      entrypoints.exists(pat => low.contains(pat.toLowerCase))

  private def cleanSingleType(raw: String): String =
    raw.split("[|&]+").map(_.trim.stripPrefix("?")).find(p => p.nonEmpty && p != "null").getOrElse(raw)

  private def findMatchingLayer(ns: String, layers: List[LayerRule]): Option[LayerRule] =
    layers.find(lr => containsSegment(ns, lr.sourceLayer))

  private def containsSegment(fqn: String, segment: String): Boolean =
    val parts = fqn.split("\\\\").filter(_.nonEmpty)
    parts.exists(_.equalsIgnoreCase(segment))

  private def checkDocblockParity(
      callableName: String,
      params: List[Param],
      ret: Option[String],
      span: Span,
      lines: Vector[String],
      emit: (String, Severity, Category, Span, String, String) => Unit
  ): Unit =
    if span.startLine <= 1 || lines.isEmpty then return
    var idx = span.startLine - 2
    while idx >= 0 && (lines(idx).trim.isEmpty || lines(idx).trim.startsWith("#[")) do idx -= 1
    if idx < 0 || !lines(idx).trim.endsWith("*/") then return

    val docLines = ListBuffer.empty[String]
    var foundStart = false
    while idx >= 0 && !foundStart do
      val raw = lines(idx).trim
      docLines.prepend(raw)
      if raw.startsWith("/**") then foundStart = true
      else if raw.startsWith("/*") then return
      idx -= 1
    if !foundStart then return

    val paramMap = params.map(p => p.name -> p).toMap
    val paramRegex = """@param\s+([^\s]+)\s+(\$[A-Za-z_][A-Za-z0-9_]*)""".r
    val returnRegex = """@return\s+([^\s]+)""".r

    docLines.foreach { line =>
      paramRegex.findFirstMatchIn(line).foreach { m =>
        val docTy = m.group(1)
        val pName = m.group(2)
        paramMap.get(pName).foreach { p =>
          p.typeHint.foreach { nativeTy =>
            if !typesCompatible(docTy, nativeTy) then
              emit(
                "TYPE004",
                Severity.Warning,
                Category.TypeSafety,
                p.span,
                s"PHPDoc @param $docTy $pName disagrees with native type '$nativeTy' in '$callableName'",
                "Align the PHPDoc annotation with the native PHP parameter type declaration."
              )
          }
        }
      }
      returnRegex.findFirstMatchIn(line).foreach { m =>
        val docRet = m.group(1)
        ret.foreach { nativeRet =>
          if !typesCompatible(docRet, nativeRet) then
            emit(
              "TYPE004",
              Severity.Warning,
              Category.TypeSafety,
              span,
              s"PHPDoc @return $docRet disagrees with native return type '$nativeRet' in '$callableName'",
              "Align the PHPDoc @return tag with the native PHP return type."
            )
        }
      }
    }

  private def typesCompatible(docRaw: String, nativeRaw: String): Boolean =
    val docNorm = normalizeDocTypeTokens(docRaw)
    val natNorm = normalizeDocTypeTokens(nativeRaw)
    if docNorm.isEmpty || natNorm.isEmpty then true
    else if docNorm.contains("mixed") || natNorm.contains("mixed") then true
    else docNorm.intersect(natNorm).nonEmpty

  private def normalizeDocTypeTokens(raw: String): Set[String] =
    val cleaned = raw
      .replaceAll("<[^>]*>", "")
      .replaceAll("\\{[^}]*\\}", "")
      .replace("[]", "|array")
    cleaned
      .split("[|&()?]+")
      .map(_.trim.toLowerCase.stripPrefix("\\"))
      .filter(_.nonEmpty)
      .flatMap {
        case "list" | "non-empty-list" | "non-empty-array" | "associative-array" | "callable-array" => Some("array")
        case "non-empty-string" | "lowercase-string" | "numeric-string" | "class-string" | "literal-string" => Some("string")
        case "positive-int" | "negative-int" | "non-negative-int" | "non-positive-int" | "int-mask" => Some("int")
        case "integer" => Some("int")
        case "boolean" | "true" | "false" => Some("bool")
        case "double" => Some("float")
        case "self" | "static" | "$this" => None
        case other =>
          val short = other.split("\\\\").lastOption.getOrElse(other)
          Some(short)
      }
      .toSet

  private def checkNullSafety(
      stmts: List[Stmt],
      params: List[Param],
      emit: (String, Severity, Category, Span, String, String) => Unit
  ): Unit =
    def isTypeNullable(ty: String): Boolean =
      ty.startsWith("?") || ty.split("[|&]+").exists(_.trim.equalsIgnoreCase("null"))

    val initNullable = mutable.Set.empty[String]
    params.foreach { p =>
      val nullableHint = p.typeHint.exists(isTypeNullable)
      val nullableDef = p.defaultExpr.exists {
        case Expr.LiteralExpr("null", _, _) => true
        case _                              => false
      }
      if nullableHint || nullableDef then initNullable += p.name
    }

    def isNullGuard(e: Expr): Set[String] = e match
      case Expr.BinaryExpr(op, Expr.VarExpr(v, _), Expr.LiteralExpr("null", _, _), _)
          if op == "!==" || op == "!=" =>
        Set(v)
      case Expr.BinaryExpr(op, Expr.LiteralExpr("null", _, _), Expr.VarExpr(v, _), _)
          if op == "!==" || op == "!=" =>
        Set(v)
      case Expr.BinaryExpr("&&", l, r, _) =>
        isNullGuard(l) ++ isNullGuard(r)
      case Expr.UnaryExpr("!", Expr.CallExpr(Expr.NameExpr(fn, _), List(Arg(_, Expr.VarExpr(v, _), _, _)), _), _)
          if fn.equalsIgnoreCase("is_null") =>
        Set(v)
      case Expr.CallExpr(Expr.NameExpr(fn, _), args, _) if fn.equalsIgnoreCase("isset") =>
        args.collect { case Arg(_, Expr.VarExpr(v, _), _, _) => v }.toSet
      case Expr.VarExpr(v, _) =>
        Set(v)
      case _ => Set.empty

    def isNullExitCheck(e: Expr): Set[String] = e match
      case Expr.BinaryExpr(op, Expr.VarExpr(v, _), Expr.LiteralExpr("null", _, _), _)
          if op == "===" || op == "==" =>
        Set(v)
      case Expr.BinaryExpr(op, Expr.LiteralExpr("null", _, _), Expr.VarExpr(v, _), _)
          if op == "===" || op == "==" =>
        Set(v)
      case Expr.CallExpr(Expr.NameExpr(fn, _), List(Arg(_, Expr.VarExpr(v, _), _, _)), _)
          if fn.equalsIgnoreCase("is_null") =>
        Set(v)
      case Expr.UnaryExpr("!", Expr.VarExpr(v, _), _) =>
        Set(v)
      case _ => Set.empty

    def isDefinitelyTerminal(body: List[Stmt]): Boolean =
      body.lastOption.exists {
        case Stmt.ReturnStmt(_, _) | Stmt.ThrowStmt(_, _) => true
        case Stmt.ExprStmt(Expr.ExitExpr(_, _) | Expr.ThrowExpr(_, _), _) => true
        case _ => false
      }

    def isNullableExpr(e: Expr): Boolean = e match
      case Expr.LiteralExpr("null", _, _) => true
      case Expr.StaticCallExpr(_, m, _, true, _) if m == "tryFrom" => true
      case _ => false

    def narrowedWithout(s: mutable.Set[String], drop: Set[String]): mutable.Set[String] =
      mutable.Set.from(s.toSet -- drop)

    def scanExpr(e: Expr, nullableVars: mutable.Set[String]): Unit = e match
      case Expr.MethodCallExpr(Expr.VarExpr(v, _), m, args, false, sp) if nullableVars.contains(v) =>
        emit(
          "TYPE003",
          Severity.Warning,
          Category.TypeSafety,
          sp,
          s"Potential null dereference on nullable variable '$v' calling ->$m()",
          s"Check '$v !== null' before calling ->$m() or use the null-safe '$v?->$m()' operator."
        )
        args.foreach(a => scanExpr(a.value, nullableVars))
      case Expr.PropertyAccessExpr(Expr.VarExpr(v, _), prop, false, sp) if nullableVars.contains(v) =>
        emit(
          "TYPE003",
          Severity.Warning,
          Category.TypeSafety,
          sp,
          s"Potential null dereference on nullable variable '$v' accessing ->$prop",
          s"Check '$v !== null' before accessing ->$prop or use the null-safe '$v?->$prop' operator."
        )
      case Expr.AssignExpr(Expr.VarExpr(lhs, _), "=", rhs, _) =>
        scanExpr(rhs, nullableVars)
        if isNullableExpr(rhs) then nullableVars += lhs
        else nullableVars -= lhs
      case Expr.AssignExpr(Expr.VarExpr(lhs, _), "??=", rhs, _) =>
        scanExpr(rhs, nullableVars)
        if !isNullableExpr(rhs) then nullableVars -= lhs
      case Expr.BinaryExpr("&&", l, r, _) =>
        scanExpr(l, nullableVars)
        scanExpr(r, narrowedWithout(nullableVars, isNullGuard(l)))
      case Expr.TernaryExpr(c, tOpt, el, _) =>
        scanExpr(c, nullableVars)
        tOpt.foreach(scanExpr(_, narrowedWithout(nullableVars, isNullGuard(c))))
        scanExpr(el, narrowedWithout(nullableVars, isNullExitCheck(c)))
      case Expr.MethodCallExpr(r, _, args, _, _) =>
        scanExpr(r, nullableVars); args.foreach(a => scanExpr(a.value, nullableVars))
      case Expr.PropertyAccessExpr(r, _, _, _) => scanExpr(r, nullableVars)
      case Expr.CallExpr(c, args, _) => scanExpr(c, nullableVars); args.foreach(a => scanExpr(a.value, nullableVars))
      case Expr.StaticCallExpr(_, _, args, _, _) => args.foreach(a => scanExpr(a.value, nullableVars))
      case Expr.PipeExpr(l, r, _) => scanExpr(l, nullableVars); scanExpr(r, nullableVars)
      case Expr.BinaryExpr(_, l, r, _) => scanExpr(l, nullableVars); scanExpr(r, nullableVars)
      case Expr.UnaryExpr(_, x, _) => scanExpr(x, nullableVars)
      case Expr.CastExpr(_, x, _) => scanExpr(x, nullableVars)
      case Expr.ArrayAccessExpr(a, i, _) => scanExpr(a, nullableVars); i.foreach(scanExpr(_, nullableVars))
      case Expr.ArrayLitExpr(es, _) => es.foreach { case (k, v) => k.foreach(scanExpr(_, nullableVars)); scanExpr(v, nullableVars) }
      case Expr.NewExpr(_, args, _) => args.foreach(a => scanExpr(a.value, nullableVars))
      case Expr.MatchExpr(sc, arms, d, _) =>
        scanExpr(sc, nullableVars)
        arms.foreach { case (cs, res) => cs.foreach(scanExpr(_, nullableVars)); scanExpr(res, nullableVars) }
        d.foreach(scanExpr(_, nullableVars))
      case _ => ()

    def scanStmts(xs: List[Stmt], nullableVars: mutable.Set[String]): Unit =
      xs.foreach {
        case Stmt.Block(inner, _) => scanStmts(inner, nullableVars)
        case Stmt.IfStmt(cond, thenB, elseIfs, elseB, _) =>
          scanExpr(cond, nullableVars)
          val guarded = isNullGuard(cond)
          scanStmts(thenB, narrowedWithout(nullableVars, guarded))
          elseIfs.foreach { case (ec, eb) =>
            scanExpr(ec, nullableVars)
            scanStmts(eb, narrowedWithout(nullableVars, isNullGuard(ec)))
          }
          elseB.foreach(eb => scanStmts(eb, narrowedWithout(nullableVars, isNullExitCheck(cond))))
          if isDefinitelyTerminal(thenB) then
            nullableVars --= isNullExitCheck(cond)
        case Stmt.WhileStmt(c, b, _) =>
          scanExpr(c, nullableVars)
          scanStmts(b, narrowedWithout(nullableVars, isNullGuard(c)))
        case Stmt.DoWhileStmt(b, c, _) =>
          scanStmts(b, nullableVars)
          scanExpr(c, nullableVars)
        case Stmt.ForStmt(i, c, st, b, _) =>
          i.foreach(scanExpr(_, nullableVars)); c.foreach(scanExpr(_, nullableVars))
          st.foreach(scanExpr(_, nullableVars)); scanStmts(b, nullableVars)
        case Stmt.ForeachStmt(it, _, _, b, _) =>
          scanExpr(it, nullableVars); scanStmts(b, nullableVars)
        case Stmt.TryStmt(b, cs, fin, _) =>
          scanStmts(b, mutable.Set.from(nullableVars))
          cs.foreach(c => scanStmts(c._3, mutable.Set.from(nullableVars)))
          fin.foreach(f => scanStmts(f, mutable.Set.from(nullableVars)))
        case Stmt.ReturnStmt(v, _) => v.foreach(scanExpr(_, nullableVars))
        case Stmt.ThrowStmt(v, _)  => scanExpr(v, nullableVars)
        case Stmt.EchoStmt(es, _)  => es.foreach(scanExpr(_, nullableVars))
        case Stmt.ExprStmt(e, _)   => scanExpr(e, nullableVars)
        case _                     => ()
      }

    scanStmts(stmts, initNullable)

  private def checkModernization(
      stmts: List[Stmt],
      emit: (String, Severity, Category, Span, String, String) => Unit
  ): Unit =
    def singleArgCallDepth(e: Expr): Int = e match
      case Expr.CallExpr(Expr.NameExpr(_, _), List(Arg(None, inner, false, _)), _) =>
        1 + singleArgCallDepth(inner)
      case _ => 0

    def walkExpr(e: Expr): Unit = e match
      case Expr.CallExpr(Expr.NameExpr(_, _), List(Arg(None, inner, false, _)), sp) =>
        if singleArgCallDepth(e) >= 3 then
          emit(
            "MOD002",
            Severity.Info,
            Category.TypeSafety,
            sp,
            "Deeply nested single-argument call chain can be flattened with PHP 8.5/8.6 '|>' pipes",
            "Refactor nested calls like f(g(h($x))) into $x |> h(...) |> g(...) |> f(...)."
          )
        else walkExpr(inner)
      case Expr.PipeExpr(l, r, _)         => walkExpr(l); walkExpr(r)
      case Expr.AssignExpr(t, _, v, _)    => walkExpr(t); walkExpr(v)
      case Expr.BinaryExpr(_, l, r, _)    => walkExpr(l); walkExpr(r)
      case Expr.UnaryExpr(_, x, _)        => walkExpr(x)
      case Expr.CastExpr(_, x, _)         => walkExpr(x)
      case Expr.CallExpr(c, args, _)      => walkExpr(c); args.foreach(a => walkExpr(a.value))
      case Expr.MethodCallExpr(r, _, args, _, _) => walkExpr(r); args.foreach(a => walkExpr(a.value))
      case Expr.StaticCallExpr(_, _, args, _, _) => args.foreach(a => walkExpr(a.value))
      case Expr.ArrayAccessExpr(a, i, _)  => walkExpr(a); i.foreach(walkExpr)
      case Expr.ArrayLitExpr(es, _)       => es.foreach { case (k, v) => k.foreach(walkExpr); walkExpr(v) }
      case Expr.TernaryExpr(c, t, el, _)  => walkExpr(c); t.foreach(walkExpr); walkExpr(el)
      case Expr.MatchExpr(sc, arms, d, _) =>
        walkExpr(sc); arms.foreach { case (cs, res) => cs.foreach(walkExpr); walkExpr(res) }; d.foreach(walkExpr)
      case Expr.ClosureExpr(_, _, _, b, _, _) => b.foreach(walkStmt)
      case _ => ()

    def walkStmt(s: Stmt): Unit = s match
      case Stmt.Block(xs, _)             => xs.foreach(walkStmt)
      case Stmt.IfStmt(c, t, eis, el, _) => walkExpr(c); t.foreach(walkStmt); eis.foreach { case (ec, eb) => walkExpr(ec); eb.foreach(walkStmt) }; el.foreach(_.foreach(walkStmt))
      case Stmt.WhileStmt(c, b, _)       => walkExpr(c); b.foreach(walkStmt)
      case Stmt.DoWhileStmt(b, c, _)     => b.foreach(walkStmt); walkExpr(c)
      case Stmt.ForStmt(i, c, st, b, _)  => i.foreach(walkExpr); c.foreach(walkExpr); st.foreach(walkExpr); b.foreach(walkStmt)
      case Stmt.ForeachStmt(it, _, _, b, _) => walkExpr(it); b.foreach(walkStmt)
      case Stmt.SwitchStmt(e, cs, _)     => walkExpr(e); cs.foreach { case (ce, sb) => ce.foreach(walkExpr); sb.foreach(walkStmt) }
      case Stmt.TryStmt(b, cs, fin, _)   => b.foreach(walkStmt); cs.foreach(_._3.foreach(walkStmt)); fin.foreach(_.foreach(walkStmt))
      case Stmt.ReturnStmt(v, _)         => v.foreach(walkExpr)
      case Stmt.ThrowStmt(v, _)          => walkExpr(v)
      case Stmt.EchoStmt(es, _)          => es.foreach(walkExpr)
      case Stmt.ExprStmt(e, _)           => walkExpr(e)
      case _                             => ()

    stmts.foreach(walkStmt)

  private def collectSuperglobals(php: PhpFile): List[(String, Span)] =
    val acc = ListBuffer.empty[(String, Span)]
    def walkExpr(e: Expr): Unit = e match
      case Expr.VarExpr(n, s) if superglobals.contains(n) => acc += ((n, s))
      case Expr.InterpolatedExpr(_, vars, _, s) =>
        vars.filter(superglobals.contains).foreach(v => acc += ((v, s)))
      case Expr.PipeExpr(l, r, _)         => walkExpr(l); walkExpr(r)
      case Expr.AssignExpr(t, _, v, _)    => walkExpr(t); walkExpr(v)
      case Expr.BinaryExpr(_, l, r, _)    => walkExpr(l); walkExpr(r)
      case Expr.UnaryExpr(_, x, _)        => walkExpr(x)
      case Expr.CastExpr(_, x, _)         => walkExpr(x)
      case Expr.CallExpr(c, args, _)      => walkExpr(c); args.foreach(a => walkExpr(a.value))
      case Expr.MethodCallExpr(r, _, args, _, _) => walkExpr(r); args.foreach(a => walkExpr(a.value))
      case Expr.StaticCallExpr(_, _, args, _, _) => args.foreach(a => walkExpr(a.value))
      case Expr.PropertyAccessExpr(r, _, _, _) => walkExpr(r)
      case Expr.ArrayAccessExpr(a, idx, _) => walkExpr(a); idx.foreach(walkExpr)
      case Expr.ArrayLitExpr(es, _)       => es.foreach { case (k, v) => k.foreach(walkExpr); walkExpr(v) }
      case Expr.NewExpr(_, args, _)       => args.foreach(a => walkExpr(a.value))
      case Expr.IncludeExpr(_, t, _)      => walkExpr(t)
      case Expr.EvalExpr(c, _)            => walkExpr(c)
      case Expr.ExitExpr(a, _)            => a.foreach(walkExpr)
      case Expr.MatchExpr(sc, arms, d, _) =>
        walkExpr(sc); arms.foreach { case (cs, res) => cs.foreach(walkExpr); walkExpr(res) }; d.foreach(walkExpr)
      case Expr.ClosureExpr(_, _, _, b, _, _) => b.foreach(walkStmt)
      case Expr.TernaryExpr(c, t, e, _)   => walkExpr(c); t.foreach(walkExpr); walkExpr(e)
      case Expr.ThrowExpr(x, _)           => walkExpr(x)
      case _                              => ()

    def walkStmt(s: Stmt): Unit = s match
      case Stmt.Block(xs, _)             => xs.foreach(walkStmt)
      case Stmt.IfStmt(c, t, eis, el, _) => walkExpr(c); t.foreach(walkStmt); eis.foreach { case (ec, eb) => walkExpr(ec); eb.foreach(walkStmt) }; el.foreach(_.foreach(walkStmt))
      case Stmt.WhileStmt(c, b, _)       => walkExpr(c); b.foreach(walkStmt)
      case Stmt.DoWhileStmt(b, c, _)     => b.foreach(walkStmt); walkExpr(c)
      case Stmt.ForStmt(i, c, st, b, _)  => i.foreach(walkExpr); c.foreach(walkExpr); st.foreach(walkExpr); b.foreach(walkStmt)
      case Stmt.ForeachStmt(it, _, _, b, _) => walkExpr(it); b.foreach(walkStmt)
      case Stmt.SwitchStmt(e, cs, _)     => walkExpr(e); cs.foreach { case (ce, sb) => ce.foreach(walkExpr); sb.foreach(walkStmt) }
      case Stmt.TryStmt(b, cs, fin, _)   => b.foreach(walkStmt); cs.foreach(_._3.foreach(walkStmt)); fin.foreach(_.foreach(walkStmt))
      case Stmt.ReturnStmt(v, _)         => v.foreach(walkExpr)
      case Stmt.ThrowStmt(v, _)          => walkExpr(v)
      case Stmt.EchoStmt(es, _)          => es.foreach(walkExpr)
      case Stmt.ExprStmt(e, _)           => walkExpr(e)
      case Stmt.NestedDeclStmt(d, _)     => walkDecl(d)
      case _                             => ()

    def walkDecl(d: Decl): Unit = d match
      case Decl.FunctionDecl(_, _, _, b, _) => b.foreach(walkStmt)
      case Decl.ClassDecl(_, _, _, _, ms, _) => walkMembers(ms)
      case Decl.TraitDecl(_, ms, _)          => walkMembers(ms)
      case Decl.EnumDecl(_, _, _, ms, _)     => walkMembers(ms)
      case _                                 => ()

    def walkMembers(ms: List[Member]): Unit = ms.foreach {
      case Member.MethodDecl(_, _, _, _, _, _, _, b, _) => b.foreach(_.foreach(walkStmt))
      case Member.PropertyDecl(_, _, _, _, _, d, _)     => d.foreach(walkExpr)
      case _                                            => ()
    }

    php.topLevel.foreach(walkStmt)
    php.decls.foreach(walkDecl)
    acc.toList

  private def checkUnreachable(
      stmts: List[Stmt],
      emit: (String, Severity, Category, Span, String, String) => Unit
  ): Unit =
    def isTerminal(s: Stmt): Boolean = s match
      case Stmt.ReturnStmt(_, _) | Stmt.ThrowStmt(_, _) | Stmt.BreakStmt(_) | Stmt.ContinueStmt(_) => true
      case Stmt.ExprStmt(Expr.ExitExpr(_, _), _)                                                  => true
      case Stmt.ExprStmt(Expr.ThrowExpr(_, _), _)                                                 => true
      case _                                                                                      => false

    def scanBlock(xs: List[Stmt]): Unit =
      var terminated = false
      xs.foreach { st =>
        val isEmptyBlock = st match
          case Stmt.Block(Nil, _) => true
          case _                  => false
        if terminated && !isEmptyBlock then
          emit(
            "DEAD001",
            Severity.Warning,
            Category.DeadCode,
            stmtSpan(st),
            "Unreachable statement after return, throw, break, continue, or exit",
            "Remove unreachable code or restructure the preceding control flow."
          )
          terminated = false
        else if isTerminal(st) then terminated = true

        st match
          case Stmt.Block(inner, _)             => scanBlock(inner)
          case Stmt.IfStmt(_, t, eis, el, _)    => scanBlock(t); eis.foreach(ei => scanBlock(ei._2)); el.foreach(scanBlock)
          case Stmt.WhileStmt(_, b, _)          => scanBlock(b)
          case Stmt.DoWhileStmt(b, _, _)        => scanBlock(b)
          case Stmt.ForStmt(_, _, _, b, _)      => scanBlock(b)
          case Stmt.ForeachStmt(_, _, _, b, _)  => scanBlock(b)
          case Stmt.SwitchStmt(_, cs, _)        => cs.foreach(c => scanBlock(c._2))
          case Stmt.TryStmt(b, cs, fin, _)      => scanBlock(b); cs.foreach(c => scanBlock(c._3)); fin.foreach(scanBlock)
          case _ => ()
      }

    scanBlock(stmts)

  private def stmtSpan(s: Stmt): Span = s match
    case Stmt.Block(_, sp)              => sp
    case Stmt.IfStmt(_, _, _, _, sp)    => sp
    case Stmt.WhileStmt(_, _, sp)       => sp
    case Stmt.DoWhileStmt(_, _, sp)     => sp
    case Stmt.ForStmt(_, _, _, _, sp)   => sp
    case Stmt.ForeachStmt(_, _, _, _, sp) => sp
    case Stmt.SwitchStmt(_, _, sp)      => sp
    case Stmt.TryStmt(_, _, _, sp)      => sp
    case Stmt.ReturnStmt(_, sp)         => sp
    case Stmt.ThrowStmt(_, sp)          => sp
    case Stmt.BreakStmt(sp)             => sp
    case Stmt.ContinueStmt(sp)          => sp
    case Stmt.EchoStmt(_, sp)           => sp
    case Stmt.ExprStmt(_, sp)           => sp
    case Stmt.DeclareStmt(_, sp)        => sp
    case Stmt.GlobalStmt(_, sp)         => sp
    case Stmt.NestedDeclStmt(_, sp)     => sp

  private final case class SecurityBodyResult(
      paramUnsafeSinks: Map[Int, Set[SinkKind]],
      returnFromParams: Set[Int],
      returnsRawTaint: Boolean,
      callSites: List[CrossCallSite]
  )

  private def checkSecurityInStmts(
      stmts: List[Stmt],
      params: List[Param],
      callerName: String,
      propTypes: Map[String, String],
      resolveTypeFqn: String => String,
      emit: (String, Severity, Category, Span, String, String) => Unit,
      initialTainted: Map[String, Set[SinkKind]] = Map.empty
  ): SecurityBodyResult =
    val tainted = mutable.Map.from(initialTainted)
    val paramIndexMap = params.zipWithIndex.map { case (p, i) => p.name -> i }.toMap
    val paramFlow = mutable.Map.from(params.indices.map(i => i -> Set(i)))
    val paramSinkAcc = mutable.Map.empty[Int, Set[SinkKind]]
    val returnParamAcc = mutable.Set.empty[Int]
    var returnsRaw = false
    val recordedCalls = ListBuffer.empty[CrossCallSite]
    val localVarParamFlows = mutable.Map.empty[String, Set[Int]]

    val localVarTypes = mutable.Map.empty[String, String]
    val seenWeakHash = mutable.Set.empty[(Int, Int)]
    params.foreach { p =>
      p.typeHint.foreach(ty => localVarTypes(p.name) = resolveTypeFqn(cleanSingleType(ty)))
    }

    def varUnsafeSinks(name: String): Set[SinkKind] =
      taintSourceSinks.getOrElse(name, tainted.getOrElse(name, Set.empty))

    def exprParamDeps(e: Expr): Set[Int] = e match
      case Expr.VarExpr(n, _) =>
        paramIndexMap.get(n).toSet ++ paramFlow.getOrElse(paramIndexMap.getOrElse(n, -1), Set.empty) ++
          localVarParamFlows.getOrElse(n, Set.empty)
      case Expr.InterpolatedExpr(_, vars, _, _) =>
        vars.flatMap(v => paramIndexMap.get(v).toSet ++ localVarParamFlows.getOrElse(v, Set.empty)).toSet
      case Expr.BinaryExpr(_, l, r, _) => exprParamDeps(l) ++ exprParamDeps(r)
      case Expr.TernaryExpr(c, t, el, _) => t.map(exprParamDeps).getOrElse(exprParamDeps(c)) ++ exprParamDeps(el)
      case Expr.CastExpr(_, x, _) => exprParamDeps(x)
      case Expr.PipeExpr(l, r, _) =>
        r match
          case Expr.CallExpr(Expr.NameExpr(fn, _), _, _) if alwaysSafeSanitizers.contains(fn.stripPrefix("\\").toLowerCase) =>
            Set.empty
          case _ => exprParamDeps(l)
      case Expr.CallExpr(Expr.NameExpr(fn, _), args, _) =>
        if alwaysSafeSanitizers.contains(fn.stripPrefix("\\").toLowerCase) then Set.empty
        else args.flatMap(a => exprParamDeps(a.value)).toSet
      case _ => Set.empty

    def recordParamSink(e: Expr, sink: SinkKind): Unit =
      exprParamDeps(e).foreach { pIdx =>
        paramSinkAcc(pIdx) = paramSinkAcc.getOrElse(pIdx, Set.empty) + sink
      }

    def isSecretVarName(name: String): Boolean =
      val low = name.toLowerCase
      secretVarHints.exists(low.contains)

    def exprUnsafeSinks(e: Expr): Set[SinkKind] = e match
      case Expr.VarExpr(n, _) =>
        varUnsafeSinks(n)
      case Expr.InterpolatedExpr(_, vars, _, _) =>
        vars.foldLeft(Set.empty[SinkKind])((acc, v) => acc ++ varUnsafeSinks(v))
      case Expr.ArrayAccessExpr(arr, idx, _) =>
        exprUnsafeSinks(arr) ++ idx.map(exprUnsafeSinks).getOrElse(Set.empty)
      case Expr.PropertyAccessExpr(r, _, _, _) =>
        exprUnsafeSinks(r)
      case Expr.BinaryExpr(_, l, r, _) =>
        exprUnsafeSinks(l) ++ exprUnsafeSinks(r)
      case Expr.TernaryExpr(c, t, el, _) =>
        t.map(exprUnsafeSinks).getOrElse(exprUnsafeSinks(c)) ++ exprUnsafeSinks(el)
      case Expr.PipeExpr(lhs, rhs, _) =>
        val cleared = rhs match
          case Expr.CallExpr(Expr.NameExpr(fn, _), _, _) => clearedSinksForFn(fn)
          case _                                         => Set.empty[SinkKind]
        exprUnsafeSinks(lhs) -- cleared
      case Expr.CastExpr(ty, _, _) if Set("int", "integer", "float", "double", "bool", "boolean").contains(ty) =>
        Set.empty
      case Expr.CastExpr(_, x, _) =>
        exprUnsafeSinks(x)
      case Expr.CallExpr(Expr.NameExpr(fn, _), args, _) =>
        val combined = args.foldLeft(Set.empty[SinkKind])((acc, a) => acc ++ exprUnsafeSinks(a.value))
        combined -- clearedSinksForFn(fn)
      case Expr.AssignExpr(_, _, v, _) =>
        exprUnsafeSinks(v)
      case _ => Set.empty

    def isExprTainted(e: Expr, sink: SinkKind): Boolean =
      exprUnsafeSinks(e).contains(sink)

    def resolveReceiverType(recv: Expr): Option[String] = recv match
      case Expr.VarExpr(v, _) => localVarTypes.get(v)
      case Expr.PropertyAccessExpr(Expr.VarExpr("$this", _), prop, _, _) => propTypes.get(prop)
      case _ => None

    def recordCallSite(
        targetClassOpt: Option[String],
        method: String,
        isStaticOrFunc: Boolean,
        args: List[Arg],
        sp: Span
    ): Unit =
      val argSinks = args.map(a => exprUnsafeSinks(a.value))
      if argSinks.exists(_.nonEmpty) then
        recordedCalls += CrossCallSite(
          callerName = callerName,
          targetClassOpt = targetClassOpt,
          targetMethod = method,
          isStaticOrFunc = isStaticOrFunc,
          argUnsafeSinks = argSinks,
          file = sp.file,
          line = sp.startLine,
          col = sp.startCol,
          snippet = "",
          context = Nil
        )

    def checkWeakHash(lhsOpt: Option[String], rhs: Expr): Unit = rhs match
      case Expr.CallExpr(Expr.NameExpr(rawFn, _), args, sp)
          if weakHashFns.contains(rawFn.stripPrefix("\\").toLowerCase) =>
        val hasSecretArg = args.exists { a =>
          a.value match
            case Expr.VarExpr(v, _) => isSecretVarName(v)
            case _                  => false
        }
        val assignedSecret = lhsOpt.exists(isSecretVarName)
        if (hasSecretArg || assignedSecret) && seenWeakHash.add((sp.startLine, sp.startCol)) then
          emit(
            "SEC006",
            Severity.Error,
            Category.Security,
            sp,
            s"Weak hash function ${rawFn}() used on password or secret material",
            "Use password_hash(..., PASSWORD_DEFAULT) for passwords or hash_hmac('sha256', ...) for tokens."
          )
      case _ => ()

    def checkExpr(e: Expr): Unit = e match
      case Expr.AssignExpr(Expr.VarExpr(lhs, _), _, rhs, _) =>
        checkExpr(rhs)
        checkWeakHash(Some(lhs), rhs)
        rhs match
          case Expr.NewExpr(cls, _, _) if cls != "<anonymous>" && !cls.startsWith("$") =>
            localVarTypes(lhs) = resolveTypeFqn(cls)
          case _ => ()
        val unsafe = exprUnsafeSinks(rhs)
        if unsafe.nonEmpty then tainted(lhs) = unsafe else tainted.remove(lhs)
        val pDeps = exprParamDeps(rhs)
        if pDeps.nonEmpty then localVarParamFlows(lhs) = pDeps else localVarParamFlows.remove(lhs)
      case Expr.AssignExpr(Expr.ArrayAccessExpr(Expr.VarExpr(lhs, _), _, _), _, rhs, _) =>
        checkExpr(rhs)
        val unsafe = exprUnsafeSinks(rhs)
        if unsafe.nonEmpty then tainted(lhs) = tainted.getOrElse(lhs, Set.empty) ++ unsafe
      case Expr.AssignExpr(t, _, rhs, _) =>
        checkExpr(t)
        checkExpr(rhs)
      case Expr.InterpolatedExpr(_, vars, isBacktick, sp) if isBacktick =>
        if vars.exists(v => varUnsafeSinks(v).contains(SinkKind.Shell)) then
          emit(
            "SEC002",
            Severity.Error,
            Category.Security,
            sp,
            "Tainted input interpolated into backtick shell execution",
            "Replace backticks with proc_open() argument arrays or sanitize arguments with escapeshellarg()."
          )
        vars.flatMap(v => paramIndexMap.get(v)).foreach { pIdx =>
          paramSinkAcc(pIdx) = paramSinkAcc.getOrElse(pIdx, Set.empty) + SinkKind.Shell
        }
      case Expr.IncludeExpr(kind, target, sp) =>
        checkExpr(target)
        recordParamSink(target, SinkKind.Path)
        if isExprTainted(target, SinkKind.Path) then
          emit(
            "SEC003",
            Severity.Error,
            Category.Security,
            sp,
            s"Tainted path passed to $kind",
            "Resolve paths against an explicit allowlist of known template or module files."
          )
      case Expr.EvalExpr(code, sp) =>
        checkExpr(code)
        emit(
          "SEC004",
          Severity.Error,
          Category.Security,
          sp,
          "Use of eval() executes arbitrary PHP code at runtime",
          "Replace eval() with explicit closures, match expressions, or structured configuration."
        )
      case Expr.CallExpr(Expr.NameExpr(rawName, _), args, sp) =>
        args.foreach(a => checkExpr(a.value))
        checkWeakHash(None, e)
        val fn = rawName.stripPrefix("\\").toLowerCase
        if sqlFuncSinks.contains(fn) then
          args.foreach(a => recordParamSink(a.value, SinkKind.Sql))
          if args.exists(a => isExprTainted(a.value, SinkKind.Sql)) then
            emit(
              "SEC001",
              Severity.Error,
              Category.Security,
              sp,
              s"Potential SQL injection in $rawName(): tainted input flows into query string",
              "Use prepared statements with bound parameters instead of interpolating input into SQL."
            )
        else if shellSinks.contains(fn) then
          args.headOption.foreach(a => recordParamSink(a.value, SinkKind.Shell))
          if args.headOption.exists(a => isExprTainted(a.value, SinkKind.Shell)) then
            emit(
              "SEC002",
              Severity.Error,
              Category.Security,
              sp,
              s"Potential command injection in $rawName(): tainted input flows into shell command",
              "Pass an argument array to proc_open() or escape every user argument with escapeshellarg()."
            )
        else if fn == "print" then
          args.headOption.foreach(a => recordParamSink(a.value, SinkKind.Xss))
          if args.headOption.exists(a => isExprTainted(a.value, SinkKind.Xss)) then
            emit(
              "SEC005",
              Severity.Error,
              Category.Security,
              sp,
              "Potential XSS in print: unescaped tainted input written to output",
              "Escape output with htmlspecialchars($value, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8')."
            )
        else if fn == "unserialize" then
          val safeOpts = args.lift(1).exists { a =>
            a.value match
              case Expr.ArrayLitExpr(entries, _) =>
                entries.exists {
                  case (Some(Expr.LiteralExpr("string", k, _)), Expr.LiteralExpr("bool", "false", _))
                      if k.stripPrefix("'").stripSuffix("'").stripPrefix("\"").stripSuffix("\"") == "allowed_classes" =>
                    true
                  case _ => false
                }
              case _ => false
          }
          if !safeOpts then
            emit(
              "SEC004",
              Severity.Error,
              Category.Security,
              sp,
              "Unsafe unserialize() call without ['allowed_classes' => false]",
              "Prefer json_decode() for external data, or pass ['allowed_classes' => false] to unserialize()."
            )
        else if fn == "file_get_contents" || fn == "unlink" || fn == "fopen" then
          args.headOption.foreach(a => recordParamSink(a.value, SinkKind.Path))
          if args.headOption.exists(a => isExprTainted(a.value, SinkKind.Path)) then
            emit(
              "SEC003",
              Severity.Error,
              Category.Security,
              sp,
              s"Potential path traversal in $rawName(): tainted path argument",
              "Validate filenames with basename(), realpath(), and a strict base-directory prefix check."
            )
        else
          recordCallSite(None, rawName.stripPrefix("\\"), isStaticOrFunc = true, args, sp)

      case Expr.MethodCallExpr(recv, method, args, _, sp) =>
        checkExpr(recv)
        args.foreach(a => checkExpr(a.value))
        if sqlMethodSinks.contains(method.toLowerCase) then
          args.headOption.foreach(a => recordParamSink(a.value, SinkKind.Sql))
          if args.headOption.exists(a => isExprTainted(a.value, SinkKind.Sql)) then
            emit(
              "SEC001",
              Severity.Error,
              Category.Security,
              sp,
              s"Potential SQL injection in ->$method(): tainted input flows into SQL query",
              "Switch to ->prepare(...) followed by ->execute([...]) with bound placeholders."
            )
        recordCallSite(resolveReceiverType(recv), method, isStaticOrFunc = false, args, sp)

      case Expr.StaticCallExpr(cls, method, args, true, sp) =>
        args.foreach(a => checkExpr(a.value))
        recordCallSite(Some(resolveTypeFqn(cls)), method, isStaticOrFunc = true, args, sp)

      case Expr.PipeExpr(l, r, _) =>
        checkExpr(l)
        checkExpr(r)
        r match
          case Expr.CallExpr(Expr.NameExpr(rawName, _), args, sp)
              if args.exists(_.value.isInstanceOf[Expr.PartialPlaceholder]) =>
            val fn = rawName.stripPrefix("\\").toLowerCase
            if shellSinks.contains(fn) then
              recordParamSink(l, SinkKind.Shell)
              if isExprTainted(l, SinkKind.Shell) then
                emit(
                  "SEC002",
                  Severity.Error,
                  Category.Security,
                  sp,
                  s"Potential command injection via pipe operator into $rawName(?)",
                  "Insert escapeshellarg(?) before the shell sink or avoid shell execution."
                )
            else if sqlFuncSinks.contains(fn) then
              recordParamSink(l, SinkKind.Sql)
              if isExprTainted(l, SinkKind.Sql) then
                emit(
                  "SEC001",
                  Severity.Error,
                  Category.Security,
                  sp,
                  s"Potential SQL injection via pipe operator into $rawName(?)",
                  "Use prepared statements instead of piping tainted strings into a raw SQL sink."
                )
          case _ => ()

      case Expr.CallExpr(c, args, _)          => checkExpr(c); args.foreach(a => checkExpr(a.value))
      case Expr.StaticCallExpr(_, _, args, _, _) => args.foreach(a => checkExpr(a.value))
      case Expr.NewExpr(_, args, _)           => args.foreach(a => checkExpr(a.value))
      case Expr.BinaryExpr(_, l, r, _)        => checkExpr(l); checkExpr(r)
      case Expr.UnaryExpr(_, x, _)            => checkExpr(x)
      case Expr.CastExpr(_, x, _)             => checkExpr(x)
      case Expr.PropertyAccessExpr(r, _, _, _) => checkExpr(r)
      case Expr.ArrayAccessExpr(a, idx, _)    => checkExpr(a); idx.foreach(checkExpr)
      case Expr.ArrayLitExpr(es, _)           => es.foreach { case (k, v) => k.foreach(checkExpr); checkExpr(v) }
      case Expr.MatchExpr(sc, arms, d, _)     =>
        checkExpr(sc); arms.foreach { case (cs, res) => cs.foreach(checkExpr); checkExpr(res) }; d.foreach(checkExpr)
      case Expr.ClosureExpr(_, uses, _, b, _, _) =>
        val capturedTaint = uses.flatMap(u => tainted.get(u).map(u -> _)).toMap
        val sub = checkSecurityInStmts(b, Nil, callerName, propTypes, resolveTypeFqn, emit, capturedTaint)
        recordedCalls ++= sub.callSites
      case Expr.TernaryExpr(c, t, el, _)      => checkExpr(c); t.foreach(checkExpr); checkExpr(el)
      case Expr.ThrowExpr(x, _)               => checkExpr(x)
      case Expr.ExitExpr(a, _)                => a.foreach(checkExpr)
      case _                                  => ()

    def walkStmt(s: Stmt): Unit = s match
      case Stmt.Block(xs, _)             => xs.foreach(walkStmt)
      case Stmt.IfStmt(c, t, eis, el, _) =>
        checkExpr(c); t.foreach(walkStmt); eis.foreach { case (ec, eb) => checkExpr(ec); eb.foreach(walkStmt) }; el.foreach(_.foreach(walkStmt))
      case Stmt.WhileStmt(c, b, _)       => checkExpr(c); b.foreach(walkStmt)
      case Stmt.DoWhileStmt(b, c, _)     => b.foreach(walkStmt); checkExpr(c)
      case Stmt.ForStmt(i, c, st, b, _)  => i.foreach(checkExpr); c.foreach(checkExpr); st.foreach(checkExpr); b.foreach(walkStmt)
      case Stmt.ForeachStmt(it, _, v, b, _) =>
        checkExpr(it)
        val unsafe = exprUnsafeSinks(it)
        if unsafe.nonEmpty then tainted(v) = unsafe
        b.foreach(walkStmt)
      case Stmt.SwitchStmt(e, cs, _)     => checkExpr(e); cs.foreach { case (ce, sb) => ce.foreach(checkExpr); sb.foreach(walkStmt) }
      case Stmt.TryStmt(b, cs, fin, _)   => b.foreach(walkStmt); cs.foreach(_._3.foreach(walkStmt)); fin.foreach(_.foreach(walkStmt))
      case Stmt.ReturnStmt(vOpt, _)      =>
        vOpt.foreach { v =>
          checkExpr(v)
          returnParamAcc ++= exprParamDeps(v)
          if exprUnsafeSinks(v).nonEmpty then returnsRaw = true
        }
      case Stmt.ThrowStmt(v, _)          => checkExpr(v)
      case Stmt.EchoStmt(es, sp)         =>
        es.foreach { e =>
          checkExpr(e)
          recordParamSink(e, SinkKind.Xss)
          if isExprTainted(e, SinkKind.Xss) then
            emit(
              "SEC005",
              Severity.Error,
              Category.Security,
              sp,
              "Potential XSS in echo: unescaped tainted input written to output",
              "Escape output with htmlspecialchars($value, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8')."
            )
        }
      case Stmt.ExprStmt(e, _)           => checkExpr(e)
      case _                             => ()

    stmts.foreach(walkStmt)
    SecurityBodyResult(paramSinkAcc.toMap, returnParamAcc.toSet, returnsRaw, recordedCalls.toList)

  private def checkUnusedLocals(
      stmts: List[Stmt],
      params: Set[String],
      emit: (String, Severity, Category, Span, String, String) => Unit
  ): Unit =
    val writes = mutable.Map.empty[String, Span]
    val reads = mutable.Set.empty[String]
    val globalized = mutable.Set.empty[String]

    def recordReads(e: Expr): Unit = e match
      case Expr.VarExpr(n, _) => reads += n
      case Expr.InterpolatedExpr(_, vars, _, _) => reads ++= vars
      case Expr.AssignExpr(Expr.VarExpr(_, _), "=", rhs, _) => recordReads(rhs)
      case Expr.AssignExpr(Expr.VarExpr(lhs, _), _, rhs, _) => reads += lhs; recordReads(rhs)
      case Expr.AssignExpr(t, _, rhs, _) => recordReads(t); recordReads(rhs)
      case Expr.PipeExpr(l, r, _)         => recordReads(l); recordReads(r)
      case Expr.BinaryExpr(_, l, r, _)    => recordReads(l); recordReads(r)
      case Expr.UnaryExpr(_, x, _)        => recordReads(x)
      case Expr.CastExpr(_, x, _)         => recordReads(x)
      case Expr.CallExpr(c, args, _)      => recordReads(c); args.foreach(a => recordReads(a.value))
      case Expr.MethodCallExpr(r, _, args, _, _) => recordReads(r); args.foreach(a => recordReads(a.value))
      case Expr.StaticCallExpr(_, _, args, _, _) => args.foreach(a => recordReads(a.value))
      case Expr.PropertyAccessExpr(r, _, _, _) => recordReads(r)
      case Expr.ArrayAccessExpr(a, idx, _) => recordReads(a); idx.foreach(recordReads)
      case Expr.ArrayLitExpr(es, _)       => es.foreach { case (k, v) => k.foreach(recordReads); recordReads(v) }
      case Expr.NewExpr(_, args, _)       => args.foreach(a => recordReads(a.value))
      case Expr.IncludeExpr(_, t, _)      => recordReads(t)
      case Expr.EvalExpr(c, _)            => recordReads(c)
      case Expr.ExitExpr(a, _)            => a.foreach(recordReads)
      case Expr.MatchExpr(sc, arms, d, _) =>
        recordReads(sc); arms.foreach { case (cs, res) => cs.foreach(recordReads); recordReads(res) }; d.foreach(recordReads)
      case Expr.ClosureExpr(ps, uses, _, b, _, _) =>
        reads ++= uses
        checkUnusedLocals(b, ps.map(_.name).toSet ++ uses, emit)
      case Expr.TernaryExpr(c, t, el, _)  => recordReads(c); t.foreach(recordReads); recordReads(el)
      case Expr.ThrowExpr(x, _)           => recordReads(x)
      case _                              => ()

    def checkAssignWrite(e: Expr): Unit = e match
      case Expr.AssignExpr(Expr.VarExpr(n, sp), "=", rhs, _) =>
        writes.getOrElseUpdate(n, sp)
        recordReads(rhs)
        checkAssignWrite(rhs)
      case _ => recordReads(e)

    def walk(s: Stmt): Unit = s match
      case Stmt.Block(xs, _)             => xs.foreach(walk)
      case Stmt.IfStmt(c, t, eis, el, _) => recordReads(c); t.foreach(walk); eis.foreach { case (ec, eb) => recordReads(ec); eb.foreach(walk) }; el.foreach(_.foreach(walk))
      case Stmt.WhileStmt(c, b, _)       => recordReads(c); b.foreach(walk)
      case Stmt.DoWhileStmt(b, c, _)     => b.foreach(walk); recordReads(c)
      case Stmt.ForStmt(i, c, st, b, _)  => i.foreach(checkAssignWrite); c.foreach(recordReads); st.foreach(recordReads); b.foreach(walk)
      case Stmt.ForeachStmt(it, _, _, b, _) => recordReads(it); b.foreach(walk)
      case Stmt.SwitchStmt(e, cs, _)     => recordReads(e); cs.foreach { case (ce, sb) => ce.foreach(recordReads); sb.foreach(walk) }
      case Stmt.TryStmt(b, cs, fin, _)   => b.foreach(walk); cs.foreach(_._3.foreach(walk)); fin.foreach(_.foreach(walk))
      case Stmt.ReturnStmt(v, _)         => v.foreach(recordReads)
      case Stmt.ThrowStmt(v, _)          => recordReads(v)
      case Stmt.EchoStmt(es, _)          => es.foreach(recordReads)
      case Stmt.GlobalStmt(vs, _)        => globalized ++= vs
      case Stmt.ExprStmt(e, _)           => checkAssignWrite(e)
      case _                             => ()

    stmts.foreach(walk)
    writes.foreach { case (name, sp) =>
      if name != "$this" && !name.startsWith("$_") && !params.contains(name) &&
        !superglobals.contains(name) && !globalized.contains(name) && !reads.contains(name)
      then
        emit(
          "DEAD003",
          Severity.Info,
          Category.DeadCode,
          sp,
          s"Local variable '$name' is assigned but never read",
          "Remove unused local variables or prefix intentionally discarded values with '$_'."
        )
    }

  private def collectInternalMethodCalls(members: List[Member]): Set[String] =
    val acc = mutable.Set.empty[String]
    def walkExpr(e: Expr): Unit = e match
      case Expr.MethodCallExpr(Expr.VarExpr("$this", _), m, args, _, _) =>
        acc += m; args.foreach(a => walkExpr(a.value))
      case Expr.MethodCallExpr(r, _, args, _, _) => walkExpr(r); args.foreach(a => walkExpr(a.value))
      case Expr.StaticCallExpr(cls, m, args, true, _) if cls == "self" || cls == "static" =>
        acc += m; args.foreach(a => walkExpr(a.value))
      case Expr.StaticCallExpr(_, _, args, _, _) => args.foreach(a => walkExpr(a.value))
      case Expr.CallExpr(c, args, _)          => walkExpr(c); args.foreach(a => walkExpr(a.value))
      case Expr.PipeExpr(l, r, _)             => walkExpr(l); walkExpr(r)
      case Expr.AssignExpr(t, _, v, _)        => walkExpr(t); walkExpr(v)
      case Expr.BinaryExpr(_, l, r, _)        => walkExpr(l); walkExpr(r)
      case Expr.UnaryExpr(_, x, _)            => walkExpr(x)
      case Expr.CastExpr(_, x, _)             => walkExpr(x)
      case Expr.ArrayAccessExpr(a, i, _)      => walkExpr(a); i.foreach(walkExpr)
      case Expr.ArrayLitExpr(es, _)           => es.foreach { case (k, v) => k.foreach(walkExpr); walkExpr(v) }
      case Expr.NewExpr(_, args, _)           => args.foreach(a => walkExpr(a.value))
      case Expr.MatchExpr(sc, arms, d, _)     => walkExpr(sc); arms.foreach { case (cs, res) => cs.foreach(walkExpr); walkExpr(res) }; d.foreach(walkExpr)
      case Expr.ClosureExpr(_, _, _, b, _, _) => b.foreach(walkStmt)
      case Expr.TernaryExpr(c, t, el, _)      => walkExpr(c); t.foreach(walkExpr); walkExpr(el)
      case _                                  => ()

    def walkStmt(s: Stmt): Unit = s match
      case Stmt.Block(xs, _)             => xs.foreach(walkStmt)
      case Stmt.IfStmt(c, t, eis, el, _) => walkExpr(c); t.foreach(walkStmt); eis.foreach { case (ec, eb) => walkExpr(ec); eb.foreach(walkStmt) }; el.foreach(_.foreach(walkStmt))
      case Stmt.WhileStmt(c, b, _)       => walkExpr(c); b.foreach(walkStmt)
      case Stmt.DoWhileStmt(b, c, _)     => b.foreach(walkStmt); walkExpr(c)
      case Stmt.ForStmt(i, c, st, b, _)  => i.foreach(walkExpr); c.foreach(walkExpr); st.foreach(walkExpr); b.foreach(walkStmt)
      case Stmt.ForeachStmt(it, _, _, b, _) => walkExpr(it); b.foreach(walkStmt)
      case Stmt.SwitchStmt(e, cs, _)     => walkExpr(e); cs.foreach { case (ce, sb) => ce.foreach(walkExpr); sb.foreach(walkStmt) }
      case Stmt.TryStmt(b, cs, fin, _)   => b.foreach(walkStmt); cs.foreach(_._3.foreach(walkStmt)); fin.foreach(_.foreach(walkStmt))
      case Stmt.ReturnStmt(v, _)         => v.foreach(walkExpr)
      case Stmt.ThrowStmt(v, _)          => walkExpr(v)
      case Stmt.EchoStmt(es, _)          => es.foreach(walkExpr)
      case Stmt.ExprStmt(e, _)           => walkExpr(e)
      case _                             => ()

    members.foreach {
      case Member.MethodDecl(_, _, _, _, _, _, _, b, _) => b.foreach(_.foreach(walkStmt))
      case _                                            => ()
    }
    acc.toSet

  private def collectReferencedTypeAndSymbolNames(php: PhpFile): Set[String] =
    val refs = mutable.Set.empty[String]

    def addTypeTokens(ty: String): Unit =
      ty.split("[^A-Za-z0-9_\\\\]+").filter(_.nonEmpty).foreach { part =>
        val clean = part.stripPrefix("\\")
        if clean.nonEmpty then refs += clean
        val first = clean.split("\\\\").headOption.getOrElse(clean)
        if first.nonEmpty then refs += first
        val last = clean.split("\\\\").lastOption.getOrElse(clean)
        if last.nonEmpty then refs += last
      }

    def addParamList(ps: List[Param]): Unit =
      ps.foreach { p =>
        p.typeHint.foreach(addTypeTokens)
        p.defaultExpr.foreach(walkExpr)
      }

    def walkExpr(e: Expr): Unit = e match
      case Expr.NameExpr(n, _)           => addTypeTokens(n)
      case Expr.NewExpr(n, args, _)      => addTypeTokens(n); args.foreach(a => walkExpr(a.value))
      case Expr.StaticCallExpr(c, m, args, _, _) => addTypeTokens(c); refs += m; args.foreach(a => walkExpr(a.value))
      case Expr.CallExpr(c, args, _)     => walkExpr(c); args.foreach(a => walkExpr(a.value))
      case Expr.MethodCallExpr(r, m, args, _, _) => walkExpr(r); refs += m; args.foreach(a => walkExpr(a.value))
      case Expr.PipeExpr(l, r, _)        => walkExpr(l); walkExpr(r)
      case Expr.AssignExpr(t, _, v, _)   => walkExpr(t); walkExpr(v)
      case Expr.BinaryExpr(_, l, r, _)   => walkExpr(l); walkExpr(r)
      case Expr.UnaryExpr(_, x, _)       => walkExpr(x)
      case Expr.CastExpr(_, x, _)        => walkExpr(x)
      case Expr.PropertyAccessExpr(r, _, _, _) => walkExpr(r)
      case Expr.ArrayAccessExpr(a, i, _) => walkExpr(a); i.foreach(walkExpr)
      case Expr.ArrayLitExpr(es, _)      => es.foreach { case (k, v) => k.foreach(walkExpr); walkExpr(v) }
      case Expr.IncludeExpr(_, t, _)     => walkExpr(t)
      case Expr.EvalExpr(c, _)           => walkExpr(c)
      case Expr.ExitExpr(a, _)           => a.foreach(walkExpr)
      case Expr.MatchExpr(sc, arms, d, _) =>
        walkExpr(sc); arms.foreach { case (cs, res) => cs.foreach(walkExpr); walkExpr(res) }; d.foreach(walkExpr)
      case Expr.ClosureExpr(ps, _, ret, b, _, _) =>
        addParamList(ps); ret.foreach(addTypeTokens); b.foreach(walkStmt)
      case Expr.TernaryExpr(c, t, el, _) => walkExpr(c); t.foreach(walkExpr); walkExpr(el)
      case Expr.ThrowExpr(x, _)          => walkExpr(x)
      case _                             => ()

    def walkStmt(s: Stmt): Unit = s match
      case Stmt.Block(xs, _)             => xs.foreach(walkStmt)
      case Stmt.IfStmt(c, t, eis, el, _) => walkExpr(c); t.foreach(walkStmt); eis.foreach { case (ec, eb) => walkExpr(ec); eb.foreach(walkStmt) }; el.foreach(_.foreach(walkStmt))
      case Stmt.WhileStmt(c, b, _)       => walkExpr(c); b.foreach(walkStmt)
      case Stmt.DoWhileStmt(b, c, _)     => b.foreach(walkStmt); walkExpr(c)
      case Stmt.ForStmt(i, c, st, b, _)  => i.foreach(walkExpr); c.foreach(walkExpr); st.foreach(walkExpr); b.foreach(walkStmt)
      case Stmt.ForeachStmt(it, _, _, b, _) => walkExpr(it); b.foreach(walkStmt)
      case Stmt.SwitchStmt(e, cs, _)     => walkExpr(e); cs.foreach { case (ce, sb) => ce.foreach(walkExpr); sb.foreach(walkStmt) }
      case Stmt.TryStmt(b, cs, fin, _)   => b.foreach(walkStmt); cs.foreach { case (tys, _, cb) => tys.foreach(addTypeTokens); cb.foreach(walkStmt) }; fin.foreach(_.foreach(walkStmt))
      case Stmt.ReturnStmt(v, _)         => v.foreach(walkExpr)
      case Stmt.ThrowStmt(v, _)          => walkExpr(v)
      case Stmt.EchoStmt(es, _)          => es.foreach(walkExpr)
      case Stmt.ExprStmt(e, _)           => walkExpr(e)
      case Stmt.NestedDeclStmt(d, _)     => walkDecl(d)
      case _                             => ()

    def walkMembers(ms: List[Member]): Unit = ms.foreach {
      case Member.PropertyDecl(_, _, _, _, ty, defE, _) => ty.foreach(addTypeTokens); defE.foreach(walkExpr)
      case Member.MethodDecl(_, _, _, _, _, ps, ret, b, _) => addParamList(ps); ret.foreach(addTypeTokens); b.foreach(_.foreach(walkStmt))
      case Member.TraitUseDecl(ns, _) => ns.foreach(addTypeTokens)
      case Member.ClassConstDecl(_, _, v, _) => walkExpr(v)
      case Member.EnumCaseDecl(_, v, _)      => v.foreach(walkExpr)
    }

    def walkDecl(d: Decl): Unit = d match
      case Decl.ClassDecl(_, _, ext, impls, ms, _) => ext.foreach(addTypeTokens); impls.foreach(addTypeTokens); walkMembers(ms)
      case Decl.InterfaceDecl(_, exts, ms, _)      => exts.foreach(addTypeTokens); walkMembers(ms)
      case Decl.TraitDecl(_, ms, _)                => walkMembers(ms)
      case Decl.EnumDecl(_, _, impls, ms, _)       => impls.foreach(addTypeTokens); walkMembers(ms)
      case Decl.FunctionDecl(_, ps, ret, b, _)     => addParamList(ps); ret.foreach(addTypeTokens); b.foreach(walkStmt)
      case Decl.ConstDecl(_, v, _)                 => walkExpr(v)

    php.decls.foreach(walkDecl)
    php.topLevel.foreach(walkStmt)
    php.attributesUsed.foreach(addTypeTokens)
    refs.toSet

  private def computeComplexity(stmts: List[Stmt]): Int =
    var complexity = 1

    def countExpr(e: Expr): Unit = e match
      case Expr.BinaryExpr(op, l, r, _) =>
        if op == "&&" || op == "||" || op == "??" then complexity += 1
        countExpr(l); countExpr(r)
      case Expr.TernaryExpr(c, t, el, _) =>
        complexity += 1; countExpr(c); t.foreach(countExpr); countExpr(el)
      case Expr.MatchExpr(sc, arms, d, _) =>
        complexity += arms.length; countExpr(sc); arms.foreach { case (cs, res) => cs.foreach(countExpr); countExpr(res) }; d.foreach(countExpr)
      case Expr.PipeExpr(l, r, _)          => countExpr(l); countExpr(r)
      case Expr.AssignExpr(t, _, v, _)     => countExpr(t); countExpr(v)
      case Expr.UnaryExpr(_, x, _)         => countExpr(x)
      case Expr.CastExpr(_, x, _)          => countExpr(x)
      case Expr.CallExpr(c, args, _)       => countExpr(c); args.foreach(a => countExpr(a.value))
      case Expr.MethodCallExpr(r, _, args, _, _) => countExpr(r); args.foreach(a => countExpr(a.value))
      case Expr.StaticCallExpr(_, _, args, _, _) => args.foreach(a => countExpr(a.value))
      case Expr.PropertyAccessExpr(r, _, _, _) => countExpr(r)
      case Expr.ArrayAccessExpr(a, i, _)   => countExpr(a); i.foreach(countExpr)
      case Expr.ArrayLitExpr(es, _)        => es.foreach { case (k, v) => k.foreach(countExpr); countExpr(v) }
      case Expr.NewExpr(_, args, _)        => args.foreach(a => countExpr(a.value))
      case Expr.ClosureExpr(_, _, _, b, _, _) => complexity += (computeComplexity(b) - 1)
      case _                               => ()

    def countStmt(s: Stmt): Unit = s match
      case Stmt.Block(xs, _)             => xs.foreach(countStmt)
      case Stmt.IfStmt(c, t, eis, el, _) => complexity += 1 + eis.length; countExpr(c); t.foreach(countStmt); eis.foreach { case (ec, eb) => countExpr(ec); eb.foreach(countStmt) }; el.foreach(_.foreach(countStmt))
      case Stmt.WhileStmt(c, b, _)       => complexity += 1; countExpr(c); b.foreach(countStmt)
      case Stmt.DoWhileStmt(b, c, _)     => complexity += 1; b.foreach(countStmt); countExpr(c)
      case Stmt.ForStmt(i, c, st, b, _)  => complexity += 1; i.foreach(countExpr); c.foreach(countExpr); st.foreach(countExpr); b.foreach(countStmt)
      case Stmt.ForeachStmt(it, _, _, b, _) => complexity += 1; countExpr(it); b.foreach(countStmt)
      case Stmt.SwitchStmt(e, cs, _)     => complexity += cs.count(_._1.isDefined); countExpr(e); cs.foreach { case (ce, sb) => ce.foreach(countExpr); sb.foreach(countStmt) }
      case Stmt.TryStmt(b, cs, fin, _)   => complexity += cs.length; b.foreach(countStmt); cs.foreach(_._3.foreach(countStmt)); fin.foreach(_.foreach(countStmt))
      case Stmt.ReturnStmt(v, _)         => v.foreach(countExpr)
      case Stmt.ThrowStmt(v, _)          => countExpr(v)
      case Stmt.EchoStmt(es, _)          => es.foreach(countExpr)
      case Stmt.ExprStmt(e, _)           => countExpr(e)
      case _                             => ()

    stmts.foreach(countStmt)
    complexity

  private def collectInlineQualifiedRefs(php: PhpFile): List[(String, Span)] =
    val acc = ListBuffer.empty[(String, Span)]

    def record(raw: String, sp: Span): Unit =
      if raw.contains("\\") then acc += ((raw, sp))

    def recordType(ty: String, sp: Span): Unit =
      ty.split("[^A-Za-z0-9_\\\\]+").filter(_.contains("\\")).foreach(p => acc += ((p, sp)))

    def walkExpr(e: Expr): Unit = e match
      case Expr.NameExpr(n, sp)           => record(n, sp)
      case Expr.NewExpr(n, args, sp)      => record(n, sp); args.foreach(a => walkExpr(a.value))
      case Expr.StaticCallExpr(c, _, args, _, sp) => record(c, sp); args.foreach(a => walkExpr(a.value))
      case Expr.CallExpr(c, args, _)      => walkExpr(c); args.foreach(a => walkExpr(a.value))
      case Expr.MethodCallExpr(r, _, args, _, _) => walkExpr(r); args.foreach(a => walkExpr(a.value))
      case Expr.PipeExpr(l, r, _)         => walkExpr(l); walkExpr(r)
      case Expr.AssignExpr(t, _, v, _)    => walkExpr(t); walkExpr(v)
      case Expr.BinaryExpr(_, l, r, _)    => walkExpr(l); walkExpr(r)
      case Expr.UnaryExpr(_, x, _)        => walkExpr(x)
      case Expr.CastExpr(_, x, _)         => walkExpr(x)
      case Expr.PropertyAccessExpr(r, _, _, _) => walkExpr(r)
      case Expr.ArrayAccessExpr(a, i, _)  => walkExpr(a); i.foreach(walkExpr)
      case Expr.ArrayLitExpr(es, _)       => es.foreach { case (k, v) => k.foreach(walkExpr); walkExpr(v) }
      case Expr.IncludeExpr(_, t, _)      => walkExpr(t)
      case Expr.EvalExpr(c, _)            => walkExpr(c)
      case Expr.ExitExpr(a, _)            => a.foreach(walkExpr)
      case Expr.MatchExpr(sc, arms, d, _) => walkExpr(sc); arms.foreach { case (cs, res) => cs.foreach(walkExpr); walkExpr(res) }; d.foreach(walkExpr)
      case Expr.ClosureExpr(ps, _, ret, b, _, sp) =>
        ps.foreach { p => p.typeHint.foreach(recordType(_, p.span)); p.defaultExpr.foreach(walkExpr) }
        ret.foreach(recordType(_, sp)); b.foreach(walkStmt)
      case Expr.TernaryExpr(c, t, el, _)  => walkExpr(c); t.foreach(walkExpr); walkExpr(el)
      case Expr.ThrowExpr(x, _)           => walkExpr(x)
      case _                              => ()

    def walkStmt(s: Stmt): Unit = s match
      case Stmt.Block(xs, _)             => xs.foreach(walkStmt)
      case Stmt.IfStmt(c, t, eis, el, _) => walkExpr(c); t.foreach(walkStmt); eis.foreach { case (ec, eb) => walkExpr(ec); eb.foreach(walkStmt) }; el.foreach(_.foreach(walkStmt))
      case Stmt.WhileStmt(c, b, _)       => walkExpr(c); b.foreach(walkStmt)
      case Stmt.DoWhileStmt(b, c, _)     => b.foreach(walkStmt); walkExpr(c)
      case Stmt.ForStmt(i, c, st, b, _)  => i.foreach(walkExpr); c.foreach(walkExpr); st.foreach(walkExpr); b.foreach(walkStmt)
      case Stmt.ForeachStmt(it, _, _, b, _) => walkExpr(it); b.foreach(walkStmt)
      case Stmt.SwitchStmt(e, cs, _)     => walkExpr(e); cs.foreach { case (ce, sb) => ce.foreach(walkExpr); sb.foreach(walkStmt) }
      case Stmt.TryStmt(b, cs, fin, sp)  => b.foreach(walkStmt); cs.foreach { case (tys, _, cb) => tys.foreach(record(_, sp)); cb.foreach(walkStmt) }; fin.foreach(_.foreach(walkStmt))
      case Stmt.ReturnStmt(v, _)         => v.foreach(walkExpr)
      case Stmt.ThrowStmt(v, _)          => walkExpr(v)
      case Stmt.EchoStmt(es, _)          => es.foreach(walkExpr)
      case Stmt.ExprStmt(e, _)           => walkExpr(e)
      case Stmt.NestedDeclStmt(d, _)     => walkDecl(d)
      case _                             => ()

    def walkMembers(ms: List[Member]): Unit = ms.foreach {
      case Member.PropertyDecl(_, _, _, _, ty, defE, sp) => ty.foreach(recordType(_, sp)); defE.foreach(walkExpr)
      case Member.MethodDecl(_, _, _, _, _, ps, ret, b, sp) =>
        ps.foreach { p => p.typeHint.foreach(recordType(_, p.span)); p.defaultExpr.foreach(walkExpr) }
        ret.foreach(recordType(_, sp)); b.foreach(_.foreach(walkStmt))
      case Member.TraitUseDecl(ns, sp)       => ns.foreach(record(_, sp))
      case Member.ClassConstDecl(_, _, v, _) => walkExpr(v)
      case Member.EnumCaseDecl(_, v, _)      => v.foreach(walkExpr)
    }

    def walkDecl(d: Decl): Unit = d match
      case Decl.ClassDecl(_, _, ext, impls, ms, sp) => ext.foreach(record(_, sp)); impls.foreach(record(_, sp)); walkMembers(ms)
      case Decl.InterfaceDecl(_, exts, ms, sp)      => exts.foreach(record(_, sp)); walkMembers(ms)
      case Decl.TraitDecl(_, ms, _)                => walkMembers(ms)
      case Decl.EnumDecl(_, _, impls, ms, sp)       => impls.foreach(record(_, sp)); walkMembers(ms)
      case Decl.FunctionDecl(_, ps, ret, b, sp) =>
        ps.foreach { p => p.typeHint.foreach(recordType(_, p.span)); p.defaultExpr.foreach(walkExpr) }
        ret.foreach(recordType(_, sp)); b.foreach(walkStmt)
      case Decl.ConstDecl(_, v, _) => walkExpr(v)

    php.decls.foreach(walkDecl)
    php.topLevel.foreach(walkStmt)
    acc.toList
