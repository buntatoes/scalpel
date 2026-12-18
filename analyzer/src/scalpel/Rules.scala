package scalpel

import scala.collection.mutable
import scala.collection.mutable.ListBuffer

enum Severity(val label: String, val rank: Int):
  case Error extends Severity("error", 3)
  case Warning extends Severity("warning", 2)
  case Info extends Severity("info", 1)

enum Category(val label: String):
  case Security extends Category("security")
  case Architecture extends Category("architecture")
  case TypeSafety extends Category("type-safety")
  case DeadCode extends Category("dead-code")

final case class ContextLine(
    line: Int,
    text: String,
    highlight: Boolean
)

final case class Finding(
    ruleId: String,
    severity: Severity,
    category: Category,
    file: String,
    line: Int,
    col: Int,
    message: String,
    hint: String,
    snippet: String = "",
    context: List[ContextLine] = Nil
)

final case class NamespaceEdge(
    fromNamespace: String,
    toNamespace: String,
    file: String,
    line: Int,
    violation: Boolean
)

final case class FileAnalysis(
    path: String,
    namespace: Option[String],
    hasStrictTypes: Boolean,
    declarations: Int,
    methods: Int,
    typedSignatures: Int,
    totalSignatures: Int,
    maxComplexity: Int,
    findings: List[Finding],
    edges: List[NamespaceEdge]
)

object Rules:

  private enum SinkKind:
    case Sql, Shell, Path, Xss

  private val allUnsafeSinks: Set[SinkKind] =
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

  private def clearedSinksForFn(rawFn: String): Set[SinkKind] =
    val fn = rawFn.stripPrefix("\\").toLowerCase
    if alwaysSafeSanitizers.contains(fn) then allUnsafeSinks
    else sanitizedSinksByFn.getOrElse(fn, Set.empty)

  def analyzeFile(php: PhpFile, lines: Vector[String], config: AnalyzerConfig): FileAnalysis =
    val findings = ListBuffer.empty[Finding]
    val edges = ListBuffer.empty[NamespaceEdge]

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

    // ARCH001: Namespace layer boundary checks (both `use` imports and inline FQCN references)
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
      val importAliases = php.uses.map { imp =>
        imp.alias.getOrElse {
          val clean = imp.fqn.stripPrefix("\\")
          val idx = clean.lastIndexOf('\\')
          if idx >= 0 then clean.substring(idx + 1) else clean
        }
      }.toSet
      collectInlineQualifiedRefs(php).foreach { case (rawRef, sp) =>
        val firstSeg = rawRef.stripPrefix("\\").split("\\\\").headOption.getOrElse("")
        if rawRef.startsWith("\\") || !importAliases.contains(firstSeg) then
          recordDependency(rawRef, sp)
      }
    }

    // Check ARCH002: superglobal usage in restricted layers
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

    // Signature typing & DEAD002 / SEC / DEAD001 / DEAD003 / ARCH003 checks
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

    def analyzeBody(
        callableName: String,
        callableSpan: Span,
        body: List[Stmt],
        paramNames: Set[String],
        initialTainted: Map[String, Set[SinkKind]] = Map.empty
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
      checkSecurityInStmts(body, initialTainted, emit)
      checkUnusedLocals(body, paramNames, emit)

    // Top-level statements
    if php.topLevel.nonEmpty then
      val topCx = computeComplexity(php.topLevel)
      if topCx > maxFileComplexity then maxFileComplexity = topCx
      checkUnreachable(php.topLevel, emit)
      checkSecurityInStmts(php.topLevel, Map.empty, emit)

    php.decls.foreach {
      case Decl.FunctionDecl(name, params, ret, body, span) =>
        methodCount += 1
        checkSignature(name, params, ret, span, isConstructorLike = false)
        analyzeBody(name, span, body, params.map(_.name).toSet)

      case Decl.ClassDecl(cname, _, _, _, members, _) =>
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
            methodCount += 1
            val ctorLike = mname == "__construct" || mname == "__destruct" || mname == "__clone"
            checkSignature(s"$cname::$mname", params, ret, mspan, ctorLike)
            bodyOpt.foreach(b => analyzeBody(s"$cname::$mname", mspan, b, params.map(_.name).toSet))
          case _ => ()
        }

      case Decl.InterfaceDecl(iname, _, members, _) =>
        members.foreach {
          case Member.MethodDecl(mname, _, _, _, _, params, ret, _, mspan) =>
            methodCount += 1
            val ctorLike = mname == "__construct"
            checkSignature(s"$iname::$mname", params, ret, mspan, ctorLike)
          case _ => ()
        }

      case Decl.TraitDecl(tname, members, _) =>
        members.foreach {
          case Member.MethodDecl(mname, _, _, _, _, params, ret, bodyOpt, mspan) =>
            methodCount += 1
            val ctorLike = mname == "__construct" || mname == "__destruct"
            checkSignature(s"$tname::$mname", params, ret, mspan, ctorLike)
            bodyOpt.foreach(b => analyzeBody(s"$tname::$mname", mspan, b, params.map(_.name).toSet))
          case _ => ()
        }

      case Decl.EnumDecl(ename, _, _, members, _) =>
        members.foreach {
          case Member.MethodDecl(mname, _, _, _, _, params, ret, bodyOpt, mspan) =>
            methodCount += 1
            checkSignature(s"$ename::$mname", params, ret, mspan, isConstructorLike = false)
            bodyOpt.foreach(b => analyzeBody(s"$ename::$mname", mspan, b, params.map(_.name).toSet))
          case _ => ()
        }

      case Decl.ConstDecl(_, _, _) => ()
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

    FileAnalysis(
      path = php.path,
      namespace = php.namespace,
      hasStrictTypes = php.hasStrictTypes,
      declarations = php.decls.length,
      methods = methodCount,
      typedSignatures = typedSigs,
      totalSignatures = totalSigs,
      maxComplexity = maxFileComplexity,
      findings = findings.toList.sortBy(f => (f.line, f.col, f.ruleId)),
      edges = edges.toList
    )

  private def findMatchingLayer(ns: String, layers: List[LayerRule]): Option[LayerRule] =
    layers.find(lr => containsSegment(ns, lr.sourceLayer))

  private def containsSegment(fqn: String, segment: String): Boolean =
    val parts = fqn.split("\\\\").filter(_.nonEmpty)
    parts.exists(_.equalsIgnoreCase(segment))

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
        walkExpr(sc)
        arms.foreach { case (cs, res) => cs.foreach(walkExpr); walkExpr(res) }
        d.foreach(walkExpr)
      case Expr.ClosureExpr(_, _, _, b, _, _) => b.foreach(walkStmt)
      case Expr.TernaryExpr(c, t, e, _)   => walkExpr(c); t.foreach(walkExpr); walkExpr(e)
      case Expr.ThrowExpr(x, _)           => walkExpr(x)
      case _                              => ()

    def walkStmt(s: Stmt): Unit = s match
      case Stmt.Block(xs, _)             => xs.foreach(walkStmt)
      case Stmt.IfStmt(c, t, eis, el, _) =>
        walkExpr(c); t.foreach(walkStmt)
        eis.foreach { case (ec, eb) => walkExpr(ec); eb.foreach(walkStmt) }
        el.foreach(_.foreach(walkStmt))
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
          terminated = false // Avoid spamming every subsequent line in the same block
        else if isTerminal(st) then terminated = true

        st match
          case Stmt.Block(inner, _)             => scanBlock(inner)
          case Stmt.IfStmt(_, t, eis, el, _)    =>
            scanBlock(t)
            eis.foreach(ei => scanBlock(ei._2))
            el.foreach(scanBlock)
          case Stmt.WhileStmt(_, b, _)          => scanBlock(b)
          case Stmt.DoWhileStmt(b, _, _)        => scanBlock(b)
          case Stmt.ForStmt(_, _, _, b, _)      => scanBlock(b)
          case Stmt.ForeachStmt(_, _, _, b, _)  => scanBlock(b)
          case Stmt.SwitchStmt(_, cs, _)        => cs.foreach(c => scanBlock(c._2))
          case Stmt.TryStmt(b, cs, fin, _)      =>
            scanBlock(b)
            cs.foreach(c => scanBlock(c._3))
            fin.foreach(scanBlock)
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

  private def checkSecurityInStmts(
      stmts: List[Stmt],
      initialTainted: Map[String, Set[SinkKind]],
      emit: (String, Severity, Category, Span, String, String) => Unit
  ): Unit =
    val tainted = mutable.Map.from(initialTainted)

    def varUnsafeSinks(name: String): Set[SinkKind] =
      taintSourceSinks.getOrElse(name, tainted.getOrElse(name, Set.empty))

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

    def checkExpr(e: Expr): Unit = e match
      case Expr.AssignExpr(Expr.VarExpr(lhs, _), _, rhs, _) =>
        checkExpr(rhs)
        val unsafe = exprUnsafeSinks(rhs)
        if unsafe.nonEmpty then tainted(lhs) = unsafe else tainted.remove(lhs)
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
      case Expr.IncludeExpr(kind, target, sp) =>
        checkExpr(target)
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
        val fn = rawName.stripPrefix("\\").toLowerCase
        if sqlFuncSinks.contains(fn) && args.exists(a => isExprTainted(a.value, SinkKind.Sql)) then
          emit(
            "SEC001",
            Severity.Error,
            Category.Security,
            sp,
            s"Potential SQL injection in $rawName(): tainted input flows into query string",
            "Use prepared statements with bound parameters instead of interpolating input into SQL."
          )
        else if shellSinks.contains(fn) && args.headOption.exists(a => isExprTainted(a.value, SinkKind.Shell)) then
          emit(
            "SEC002",
            Severity.Error,
            Category.Security,
            sp,
            s"Potential command injection in $rawName(): tainted input flows into shell command",
            "Pass an argument array to proc_open() or escape every user argument with escapeshellarg()."
          )
        else if fn == "print" && args.headOption.exists(a => isExprTainted(a.value, SinkKind.Xss)) then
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
        else if (fn == "file_get_contents" || fn == "unlink" || fn == "fopen") &&
          args.headOption.exists(a => isExprTainted(a.value, SinkKind.Path))
        then
          emit(
            "SEC003",
            Severity.Error,
            Category.Security,
            sp,
            s"Potential path traversal in $rawName(): tainted path argument",
            "Validate filenames with basename(), realpath(), and a strict base-directory prefix check."
          )

      case Expr.MethodCallExpr(recv, method, args, _, sp) =>
        checkExpr(recv)
        args.foreach(a => checkExpr(a.value))
        if sqlMethodSinks.contains(method.toLowerCase) && args.headOption.exists(a => isExprTainted(a.value, SinkKind.Sql)) then
          emit(
            "SEC001",
            Severity.Error,
            Category.Security,
            sp,
            s"Potential SQL injection in ->$method(): tainted input flows into SQL query",
            "Switch to ->prepare(...) followed by ->execute([...]) with bound placeholders."
          )

      case Expr.PipeExpr(l, r, _) =>
        checkExpr(l)
        checkExpr(r)
        // Also catch `$tainted |> shell_exec(?)` or `$tainted |> mysqli_query(?)`
        r match
          case Expr.CallExpr(Expr.NameExpr(rawName, _), args, sp)
              if args.exists(_.value.isInstanceOf[Expr.PartialPlaceholder]) =>
            val fn = rawName.stripPrefix("\\").toLowerCase
            if shellSinks.contains(fn) && isExprTainted(l, SinkKind.Shell) then
              emit(
                "SEC002",
                Severity.Error,
                Category.Security,
                sp,
                s"Potential command injection via pipe operator into $rawName(?)",
                "Insert escapeshellarg(?) before the shell sink or avoid shell execution."
              )
            else if sqlFuncSinks.contains(fn) && isExprTainted(l, SinkKind.Sql) then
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
        checkExpr(sc)
        arms.foreach { case (cs, res) => cs.foreach(checkExpr); checkExpr(res) }
        d.foreach(checkExpr)
      case Expr.ClosureExpr(_, uses, _, b, _, _) =>
        val capturedTaint = uses.flatMap(u => tainted.get(u).map(u -> _)).toMap
        checkSecurityInStmts(b, capturedTaint, emit)
      case Expr.TernaryExpr(c, t, el, _)      => checkExpr(c); t.foreach(checkExpr); checkExpr(el)
      case Expr.ThrowExpr(x, _)               => checkExpr(x)
      case Expr.ExitExpr(a, _)                => a.foreach(checkExpr)
      case _                                  => ()

    def walkStmt(s: Stmt): Unit = s match
      case Stmt.Block(xs, _)             => xs.foreach(walkStmt)
      case Stmt.IfStmt(c, t, eis, el, _) =>
        checkExpr(c)
        t.foreach(walkStmt)
        eis.foreach { case (ec, eb) => checkExpr(ec); eb.foreach(walkStmt) }
        el.foreach(_.foreach(walkStmt))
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
      case Stmt.ReturnStmt(v, _)         => v.foreach(checkExpr)
      case Stmt.ThrowStmt(v, _)          => checkExpr(v)
      case Stmt.EchoStmt(es, sp)         =>
        es.foreach { e =>
          checkExpr(e)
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
      case Expr.AssignExpr(Expr.VarExpr(lhs, _), _, rhs, _) =>
        reads += lhs
        recordReads(rhs)
      case Expr.AssignExpr(t, _, rhs, _) =>
        recordReads(t)
        recordReads(rhs)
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
        recordReads(sc)
        arms.foreach { case (cs, res) => cs.foreach(recordReads); recordReads(res) }
        d.foreach(recordReads)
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
      case Stmt.IfStmt(c, t, eis, el, _) =>
        recordReads(c)
        t.foreach(walk)
        eis.foreach { case (ec, eb) => recordReads(ec); eb.foreach(walk) }
        el.foreach(_.foreach(walk))
      case Stmt.WhileStmt(c, b, _)       => recordReads(c); b.foreach(walk)
      case Stmt.DoWhileStmt(b, c, _)     => b.foreach(walk); recordReads(c)
      case Stmt.ForStmt(i, c, st, b, _)  =>
        i.foreach(checkAssignWrite); c.foreach(recordReads); st.foreach(recordReads); b.foreach(walk)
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
        acc += m
        args.foreach(a => walkExpr(a.value))
      case Expr.MethodCallExpr(r, _, args, _, _) =>
        walkExpr(r); args.foreach(a => walkExpr(a.value))
      case Expr.StaticCallExpr(cls, m, args, true, _)
          if cls == "self" || cls == "static" =>
        acc += m
        args.foreach(a => walkExpr(a.value))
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
      case Expr.MatchExpr(sc, arms, d, _)     =>
        walkExpr(sc)
        arms.foreach { case (cs, res) => cs.foreach(walkExpr); walkExpr(res) }
        d.foreach(walkExpr)
      case Expr.ClosureExpr(_, _, _, b, _, _) => b.foreach(walkStmt)
      case Expr.TernaryExpr(c, t, el, _)      => walkExpr(c); t.foreach(walkExpr); walkExpr(el)
      case _                                  => ()

    def walkStmt(s: Stmt): Unit = s match
      case Stmt.Block(xs, _)             => xs.foreach(walkStmt)
      case Stmt.IfStmt(c, t, eis, el, _) =>
        walkExpr(c); t.foreach(walkStmt)
        eis.foreach { case (ec, eb) => walkExpr(ec); eb.foreach(walkStmt) }
        el.foreach(_.foreach(walkStmt))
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
      case Expr.StaticCallExpr(c, _, args, _, _) => addTypeTokens(c); args.foreach(a => walkExpr(a.value))
      case Expr.CallExpr(c, args, _)     => walkExpr(c); args.foreach(a => walkExpr(a.value))
      case Expr.MethodCallExpr(r, _, args, _, _) => walkExpr(r); args.foreach(a => walkExpr(a.value))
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
        walkExpr(sc)
        arms.foreach { case (cs, res) => cs.foreach(walkExpr); walkExpr(res) }
        d.foreach(walkExpr)
      case Expr.ClosureExpr(ps, _, ret, b, _, _) =>
        addParamList(ps)
        ret.foreach(addTypeTokens)
        b.foreach(walkStmt)
      case Expr.TernaryExpr(c, t, el, _) => walkExpr(c); t.foreach(walkExpr); walkExpr(el)
      case Expr.ThrowExpr(x, _)          => walkExpr(x)
      case _                             => ()

    def walkStmt(s: Stmt): Unit = s match
      case Stmt.Block(xs, _)             => xs.foreach(walkStmt)
      case Stmt.IfStmt(c, t, eis, el, _) =>
        walkExpr(c); t.foreach(walkStmt)
        eis.foreach { case (ec, eb) => walkExpr(ec); eb.foreach(walkStmt) }
        el.foreach(_.foreach(walkStmt))
      case Stmt.WhileStmt(c, b, _)       => walkExpr(c); b.foreach(walkStmt)
      case Stmt.DoWhileStmt(b, c, _)     => b.foreach(walkStmt); walkExpr(c)
      case Stmt.ForStmt(i, c, st, b, _)  => i.foreach(walkExpr); c.foreach(walkExpr); st.foreach(walkExpr); b.foreach(walkStmt)
      case Stmt.ForeachStmt(it, _, _, b, _) => walkExpr(it); b.foreach(walkStmt)
      case Stmt.SwitchStmt(e, cs, _)     => walkExpr(e); cs.foreach { case (ce, sb) => ce.foreach(walkExpr); sb.foreach(walkStmt) }
      case Stmt.TryStmt(b, cs, fin, _)   =>
        b.foreach(walkStmt)
        cs.foreach { case (tys, _, cb) => tys.foreach(addTypeTokens); cb.foreach(walkStmt) }
        fin.foreach(_.foreach(walkStmt))
      case Stmt.ReturnStmt(v, _)         => v.foreach(walkExpr)
      case Stmt.ThrowStmt(v, _)          => walkExpr(v)
      case Stmt.EchoStmt(es, _)          => es.foreach(walkExpr)
      case Stmt.ExprStmt(e, _)           => walkExpr(e)
      case Stmt.NestedDeclStmt(d, _)     => walkDecl(d)
      case _                             => ()

    def walkMembers(ms: List[Member]): Unit = ms.foreach {
      case Member.PropertyDecl(_, _, _, _, ty, defE, _) =>
        ty.foreach(addTypeTokens)
        defE.foreach(walkExpr)
      case Member.MethodDecl(_, _, _, _, _, ps, ret, b, _) =>
        addParamList(ps)
        ret.foreach(addTypeTokens)
        b.foreach(_.foreach(walkStmt))
      case Member.TraitUseDecl(ns, _) => ns.foreach(addTypeTokens)
      case Member.ClassConstDecl(_, _, v, _) => walkExpr(v)
      case Member.EnumCaseDecl(_, v, _)      => v.foreach(walkExpr)
    }

    def walkDecl(d: Decl): Unit = d match
      case Decl.ClassDecl(_, _, ext, impls, ms, _) =>
        ext.foreach(addTypeTokens)
        impls.foreach(addTypeTokens)
        walkMembers(ms)
      case Decl.InterfaceDecl(_, exts, ms, _) =>
        exts.foreach(addTypeTokens)
        walkMembers(ms)
      case Decl.TraitDecl(_, ms, _) =>
        walkMembers(ms)
      case Decl.EnumDecl(_, _, impls, ms, _) =>
        impls.foreach(addTypeTokens)
        walkMembers(ms)
      case Decl.FunctionDecl(_, ps, ret, b, _) =>
        addParamList(ps)
        ret.foreach(addTypeTokens)
        b.foreach(walkStmt)
      case Decl.ConstDecl(_, v, _) => walkExpr(v)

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
        complexity += 1
        countExpr(c); t.foreach(countExpr); countExpr(el)
      case Expr.MatchExpr(sc, arms, d, _) =>
        complexity += arms.length
        countExpr(sc)
        arms.foreach { case (cs, res) => cs.foreach(countExpr); countExpr(res) }
        d.foreach(countExpr)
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
      case Stmt.IfStmt(c, t, eis, el, _) =>
        complexity += 1 + eis.length
        countExpr(c); t.foreach(countStmt)
        eis.foreach { case (ec, eb) => countExpr(ec); eb.foreach(countStmt) }
        el.foreach(_.foreach(countStmt))
      case Stmt.WhileStmt(c, b, _)       => complexity += 1; countExpr(c); b.foreach(countStmt)
      case Stmt.DoWhileStmt(b, c, _)     => complexity += 1; b.foreach(countStmt); countExpr(c)
      case Stmt.ForStmt(i, c, st, b, _)  => complexity += 1; i.foreach(countExpr); c.foreach(countExpr); st.foreach(countExpr); b.foreach(countStmt)
      case Stmt.ForeachStmt(it, _, _, b, _) => complexity += 1; countExpr(it); b.foreach(countStmt)
      case Stmt.SwitchStmt(e, cs, _)     =>
        complexity += cs.count(_._1.isDefined)
        countExpr(e); cs.foreach { case (ce, sb) => ce.foreach(countExpr); sb.foreach(countStmt) }
      case Stmt.TryStmt(b, cs, fin, _)   =>
        complexity += cs.length
        b.foreach(countStmt); cs.foreach(_._3.foreach(countStmt)); fin.foreach(_.foreach(countStmt))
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
      case Expr.MatchExpr(sc, arms, d, _) =>
        walkExpr(sc)
        arms.foreach { case (cs, res) => cs.foreach(walkExpr); walkExpr(res) }
        d.foreach(walkExpr)
      case Expr.ClosureExpr(ps, _, ret, b, _, sp) =>
        ps.foreach { p => p.typeHint.foreach(recordType(_, p.span)); p.defaultExpr.foreach(walkExpr) }
        ret.foreach(recordType(_, sp))
        b.foreach(walkStmt)
      case Expr.TernaryExpr(c, t, el, _)  => walkExpr(c); t.foreach(walkExpr); walkExpr(el)
      case Expr.ThrowExpr(x, _)           => walkExpr(x)
      case _                              => ()

    def walkStmt(s: Stmt): Unit = s match
      case Stmt.Block(xs, _)             => xs.foreach(walkStmt)
      case Stmt.IfStmt(c, t, eis, el, _) =>
        walkExpr(c); t.foreach(walkStmt)
        eis.foreach { case (ec, eb) => walkExpr(ec); eb.foreach(walkStmt) }
        el.foreach(_.foreach(walkStmt))
      case Stmt.WhileStmt(c, b, _)       => walkExpr(c); b.foreach(walkStmt)
      case Stmt.DoWhileStmt(b, c, _)     => b.foreach(walkStmt); walkExpr(c)
      case Stmt.ForStmt(i, c, st, b, _)  => i.foreach(walkExpr); c.foreach(walkExpr); st.foreach(walkExpr); b.foreach(walkStmt)
      case Stmt.ForeachStmt(it, _, _, b, _) => walkExpr(it); b.foreach(walkStmt)
      case Stmt.SwitchStmt(e, cs, _)     => walkExpr(e); cs.foreach { case (ce, sb) => ce.foreach(walkExpr); sb.foreach(walkStmt) }
      case Stmt.TryStmt(b, cs, fin, sp)  =>
        b.foreach(walkStmt)
        cs.foreach { case (tys, _, cb) => tys.foreach(record(_, sp)); cb.foreach(walkStmt) }
        fin.foreach(_.foreach(walkStmt))
      case Stmt.ReturnStmt(v, _)         => v.foreach(walkExpr)
      case Stmt.ThrowStmt(v, _)          => walkExpr(v)
      case Stmt.EchoStmt(es, _)          => es.foreach(walkExpr)
      case Stmt.ExprStmt(e, _)           => walkExpr(e)
      case Stmt.NestedDeclStmt(d, _)     => walkDecl(d)
      case _                             => ()

    def walkMembers(ms: List[Member]): Unit = ms.foreach {
      case Member.PropertyDecl(_, _, _, _, ty, defE, sp) =>
        ty.foreach(recordType(_, sp))
        defE.foreach(walkExpr)
      case Member.MethodDecl(_, _, _, _, _, ps, ret, b, sp) =>
        ps.foreach { p => p.typeHint.foreach(recordType(_, p.span)); p.defaultExpr.foreach(walkExpr) }
        ret.foreach(recordType(_, sp))
        b.foreach(_.foreach(walkStmt))
      case Member.TraitUseDecl(ns, sp)    => ns.foreach(record(_, sp))
      case Member.ClassConstDecl(_, _, v, _) => walkExpr(v)
      case Member.EnumCaseDecl(_, v, _)      => v.foreach(walkExpr)
    }

    def walkDecl(d: Decl): Unit = d match
      case Decl.ClassDecl(_, _, ext, impls, ms, sp) =>
        ext.foreach(record(_, sp)); impls.foreach(record(_, sp)); walkMembers(ms)
      case Decl.InterfaceDecl(_, exts, ms, sp) =>
        exts.foreach(record(_, sp)); walkMembers(ms)
      case Decl.TraitDecl(_, ms, _) =>
        walkMembers(ms)
      case Decl.EnumDecl(_, _, impls, ms, sp) =>
        impls.foreach(record(_, sp)); walkMembers(ms)
      case Decl.FunctionDecl(_, ps, ret, b, sp) =>
        ps.foreach { p => p.typeHint.foreach(recordType(_, p.span)); p.defaultExpr.foreach(walkExpr) }
        ret.foreach(recordType(_, sp)); b.foreach(walkStmt)
      case Decl.ConstDecl(_, v, _) => walkExpr(v)

    php.decls.foreach(walkDecl)
    php.topLevel.foreach(walkStmt)
    acc.toList
