package scalpel

import scala.collection.mutable.ListBuffer

final class Parser(file: String, tokens: Vector[Token]):
  private var pos = 0
  private val warnings = ListBuffer.empty[String]
  private var strictTypes = false
  private var fileNamespace: Option[String] = None
  private val fileUses = ListBuffer.empty[UseImport]
  private val fileAttrs = ListBuffer.empty[String]

  private def peek(offset: Int = 0): Token =
    val p = pos + offset
    if p >= 0 && p < tokens.length then tokens(p) else tokens.last

  private def atEnd: Boolean = peek().kind == TokenKind.Eof

  private def advance(): Token =
    val t = peek()
    if !atEnd then pos += 1
    t

  private def check(kind: TokenKind): Boolean = peek().kind == kind

  private def consumeIf(kind: TokenKind): Boolean =
    if check(kind) then
      advance()
      true
    else false

  private def skipHtmlAndTags(): Unit =
    while check(TokenKind.HtmlChunk) || check(TokenKind.PhpOpen) || check(TokenKind.PhpClose) do
      advance()

  private def skipAttributes(): Unit =
    while check(TokenKind.AttrOpen) do
      advance()
      var depth = 1
      var atAttrStart = true
      while !atEnd && depth > 0 do
        peek().kind match
          case TokenKind.LBracket =>
            depth += 1
            atAttrStart = false
          case TokenKind.RBracket =>
            depth -= 1
          case TokenKind.Comma if depth == 1 =>
            atAttrStart = true
          case TokenKind.Ident | TokenKind.Backslash if atAttrStart && depth == 1 =>
            val qn = parseQualifiedName()
            if qn.nonEmpty then fileAttrs += qn
            atAttrStart = false
          case _ =>
            if depth == 1 then atAttrStart = false
        if !atEnd && (peek().kind != TokenKind.Ident || !atAttrStart) then
          if peek().kind == TokenKind.RBracket && depth == 0 then advance()
          else if !(peek().kind == TokenKind.Ident && atAttrStart) then advance()

  private def synchronizeStmt(): Unit =
    var advanced = false
    while !atEnd && !check(TokenKind.Semi) && !check(TokenKind.RBrace) && !check(TokenKind.PhpClose) do
      advance()
      advanced = true
    if check(TokenKind.Semi) then advance()
    else if !advanced && !atEnd then advance()

  private def parseQualifiedName(): String =
    val sb = new StringBuilder
    if consumeIf(TokenKind.Backslash) then sb.append('\\')
    var expectingIdent = true
    var keepGoing = true
    while keepGoing && !atEnd do
      if expectingIdent && isNameLike(peek().kind) then
        sb.append(advance().lexeme)
        expectingIdent = false
      else if !expectingIdent && check(TokenKind.Backslash) then
        advance()
        sb.append('\\')
        expectingIdent = true
      else keepGoing = false
    sb.toString

  private def isNameLike(k: TokenKind): Boolean =
    k match
      case TokenKind.Ident | TokenKind.KwArray | TokenKind.KwList | TokenKind.KwDefault |
          TokenKind.KwMatch | TokenKind.KwReadonly | TokenKind.KwEnum | TokenKind.KwStatic |
          TokenKind.KwClass | TokenKind.KwNamespace =>
        true
      case _ => false

  private def parseTypeHint(): Option[String] =
    val sb = new StringBuilder
    var depth = 0
    var valid = false
    var keepGoing = true
    while keepGoing && !atEnd do
      peek().kind match
        case TokenKind.Question =>
          sb.append(advance().lexeme)
          valid = true
        case TokenKind.LParen =>
          depth += 1
          sb.append(advance().lexeme)
        case TokenKind.RParen if depth > 0 =>
          depth -= 1
          sb.append(advance().lexeme)
        case TokenKind.Backslash | TokenKind.BitOp | TokenKind.Ampersand =>
          if peek().lexeme == "|" || peek().lexeme == "&" || peek().kind == TokenKind.Backslash then
            sb.append(advance().lexeme)
          else keepGoing = false
        case TokenKind.Ident | TokenKind.KwArray | TokenKind.KwStatic | TokenKind.KwNull |
            TokenKind.KwFalse | TokenKind.KwTrue =>
          sb.append(advance().lexeme)
          valid = true
        case _ =>
          keepGoing = false
    if valid then Some(sb.toString) else None

  def parseFile(): PhpFile =
    val decls = ListBuffer.empty[Decl]
    val top = ListBuffer.empty[Stmt]
    while !atEnd do
      val before = pos
      skipHtmlAndTags()
      if !atEnd then
        if check(TokenKind.PhpEchoOpen) then
          val startTok = advance()
          val expr = parseExpr()
          consumeIf(TokenKind.Semi)
          top += Stmt.EchoStmt(List(expr), startTok.span)
        else
          parseTopOrStmt() match
            case Stmt.NestedDeclStmt(d, _) => decls += d
            case s                         => top += s
      if pos == before && !atEnd then
        warnings += s"Skipped unexpected token '${peek().lexeme}' at ${peek().span.format}"
        advance()

    PhpFile(
      path = file,
      hasStrictTypes = strictTypes,
      namespace = fileNamespace,
      uses = fileUses.toList,
      decls = decls.toList,
      topLevel = top.toList,
      attributesUsed = fileAttrs.distinct.toList,
      parseWarnings = warnings.toList
    )

  private def parseTopOrStmt(): Stmt =
    skipAttributes()
    val tok = peek()
    tok.kind match
      case TokenKind.KwNamespace =>
        parseNamespace()
      case TokenKind.KwUse =>
        parseUseImports()
        Stmt.Block(Nil, tok.span)
      case TokenKind.KwDeclare =>
        parseDeclare()
      case TokenKind.KwClass | TokenKind.KwAbstract | TokenKind.KwFinal | TokenKind.KwReadonly =>
        if isClassStartAhead() then
          val d = parseClassDecl()
          Stmt.NestedDeclStmt(d, dSpan(d))
        else parseStmt()
      case TokenKind.KwInterface =>
        val d = parseInterfaceDecl()
        Stmt.NestedDeclStmt(d, dSpan(d))
      case TokenKind.KwTrait =>
        val d = parseTraitDecl()
        Stmt.NestedDeclStmt(d, dSpan(d))
      case TokenKind.KwEnum =>
        val d = parseEnumDecl()
        Stmt.NestedDeclStmt(d, dSpan(d))
      case TokenKind.KwFunction if peek(1).kind == TokenKind.Ident || peek(1).kind == TokenKind.Ampersand =>
        val d = parseFunctionDecl()
        Stmt.NestedDeclStmt(d, dSpan(d))
      case TokenKind.KwConst =>
        val d = parseTopConstDecl()
        Stmt.NestedDeclStmt(d, dSpan(d))
      case _ =>
        parseStmt()

  private def dSpan(d: Decl): Span = d match
    case Decl.ClassDecl(_, _, _, _, _, s)     => s
    case Decl.InterfaceDecl(_, _, _, s)       => s
    case Decl.TraitDecl(_, _, s)              => s
    case Decl.EnumDecl(_, _, _, _, s)         => s
    case Decl.FunctionDecl(_, _, _, _, s)     => s
    case Decl.ConstDecl(_, _, s)              => s

  private def isClassStartAhead(): Boolean =
    var i = 0
    while i < 5 do
      peek(i).kind match
        case TokenKind.KwAbstract | TokenKind.KwFinal | TokenKind.KwReadonly => i += 1
        case TokenKind.KwClass                                               => return true
        case _                                                               => return false
    false

  private def parseNamespace(): Stmt =
    val start = advance()
    val name =
      if check(TokenKind.LBrace) || check(TokenKind.Semi) then ""
      else parseQualifiedName()
    if name.nonEmpty && fileNamespace.isEmpty then fileNamespace = Some(name)
    if check(TokenKind.LBrace) then
      val body = parseBlockStmts()
      Stmt.Block(body, start.span)
    else
      consumeIf(TokenKind.Semi)
      Stmt.Block(Nil, start.span)

  private def parseUseImports(): Unit =
    val start = advance()
    val kind =
      if consumeIf(TokenKind.KwFunction) then UseKind.FunctionUse
      else if consumeIf(TokenKind.KwConst) then UseKind.ConstUse
      else UseKind.ClassUse

    var done = false
    while !done && !atEnd do
      val prefix = parseQualifiedName()
      if check(TokenKind.LBrace) then
        advance()
        while !atEnd && !check(TokenKind.RBrace) do
          val subKind =
            if consumeIf(TokenKind.KwFunction) then UseKind.FunctionUse
            else if consumeIf(TokenKind.KwConst) then UseKind.ConstUse
            else kind
          val item = parseQualifiedName()
          val alias = if consumeIf(TokenKind.KwAs) then Some(advance().lexeme) else None
          if item.nonEmpty then fileUses += UseImport(prefix + item, alias, subKind, start.span)
          if !consumeIf(TokenKind.Comma) && !check(TokenKind.RBrace) then advance()
        consumeIf(TokenKind.RBrace)
      else
        val alias = if consumeIf(TokenKind.KwAs) then Some(advance().lexeme) else None
        if prefix.nonEmpty then fileUses += UseImport(prefix, alias, kind, start.span)
      if !consumeIf(TokenKind.Comma) then done = true
    consumeIf(TokenKind.Semi)

  private def parseDeclare(): Stmt =
    val start = advance()
    val directives = scala.collection.mutable.Map.empty[String, String]
    if consumeIf(TokenKind.LParen) then
      while !atEnd && !check(TokenKind.RParen) do
        val k = advance().lexeme
        if consumeIf(TokenKind.Assign) then
          val v = advance().lexeme
          directives(k) = v
          if k.equalsIgnoreCase("strict_types") && v == "1" then strictTypes = true
        if !consumeIf(TokenKind.Comma) && !check(TokenKind.RParen) then advance()
      consumeIf(TokenKind.RParen)
    if check(TokenKind.LBrace) then
      val body = parseBlockStmts()
      Stmt.Block(Stmt.DeclareStmt(directives.toMap, start.span) :: body, start.span)
    else
      consumeIf(TokenKind.Semi)
      Stmt.DeclareStmt(directives.toMap, start.span)

  private def parseClassDecl(): Decl.ClassDecl =
    val start = peek()
    val mods = scala.collection.mutable.Set.empty[String]
    while check(TokenKind.KwAbstract) || check(TokenKind.KwFinal) || check(TokenKind.KwReadonly) do
      mods += advance().lexeme.toLowerCase
    consumeIf(TokenKind.KwClass)
    val name = if !check(TokenKind.LBrace) then advance().lexeme else "<anonymous>"
    val ext = if consumeIf(TokenKind.KwExtends) then Some(parseQualifiedName()) else None
    val impls = ListBuffer.empty[String]
    if consumeIf(TokenKind.KwImplements) then
      var more = true
      while more && !atEnd do
        impls += parseQualifiedName()
        more = consumeIf(TokenKind.Comma)
    val members = parseMemberList()
    Decl.ClassDecl(name, mods.toSet, ext, impls.toList, members, start.span)

  private def parseInterfaceDecl(): Decl.InterfaceDecl =
    val start = advance()
    val name = advance().lexeme
    val exts = ListBuffer.empty[String]
    if consumeIf(TokenKind.KwExtends) then
      var more = true
      while more && !atEnd do
        exts += parseQualifiedName()
        more = consumeIf(TokenKind.Comma)
    val members = parseMemberList()
    Decl.InterfaceDecl(name, exts.toList, members, start.span)

  private def parseTraitDecl(): Decl.TraitDecl =
    val start = advance()
    val name = advance().lexeme
    val members = parseMemberList()
    Decl.TraitDecl(name, members, start.span)

  private def parseEnumDecl(): Decl.EnumDecl =
    val start = advance()
    val name = advance().lexeme
    val backing =
      if consumeIf(TokenKind.Colon) then parseTypeHint()
      else None
    val impls = ListBuffer.empty[String]
    if consumeIf(TokenKind.KwImplements) then
      var more = true
      while more && !atEnd do
        impls += parseQualifiedName()
        more = consumeIf(TokenKind.Comma)
    val members = parseMemberList()
    Decl.EnumDecl(name, backing, impls.toList, members, start.span)

  private def parseMemberList(): List[Member] =
    val out = ListBuffer.empty[Member]
    if !consumeIf(TokenKind.LBrace) then return Nil
    while !atEnd && !check(TokenKind.RBrace) do
      val before = pos
      skipAttributes()
      if !check(TokenKind.RBrace) then
        out ++= parseMember()
      if pos == before && !atEnd then advance()
    consumeIf(TokenKind.RBrace)
    out.toList

  private def parseMember(): Option[Member] =
    val start = peek()
    if consumeIf(TokenKind.KwUse) then
      val names = ListBuffer.empty[String]
      var more = true
      while more && !atEnd do
        names += parseQualifiedName()
        more = consumeIf(TokenKind.Comma)
      if check(TokenKind.LBrace) then skipBalancedBraces()
      else consumeIf(TokenKind.Semi)
      return Some(Member.TraitUseDecl(names.toList, start.span))

    if consumeIf(TokenKind.KwCase) then
      val caseName = advance().lexeme
      val value = if consumeIf(TokenKind.Assign) then Some(parseExpr()) else None
      consumeIf(TokenKind.Semi)
      return Some(Member.EnumCaseDecl(caseName, value, start.span))

    var vis = "public"
    var isStatic = false
    var isAbstract = false
    var isFinal = false
    var isReadonly = false

    var readingMods = true
    while readingMods && !atEnd do
      peek().kind match
        case TokenKind.KwPublic    => vis = "public"; advance()
        case TokenKind.KwProtected => vis = "protected"; advance()
        case TokenKind.KwPrivate   => vis = "private"; advance()
        case TokenKind.KwStatic    => isStatic = true; advance()
        case TokenKind.KwAbstract  => isAbstract = true; advance()
        case TokenKind.KwFinal     => isFinal = true; advance()
        case TokenKind.KwReadonly  => isReadonly = true; advance()
        case _                     => readingMods = false

    if consumeIf(TokenKind.KwConst) then
      // Optional PHP 8.3+ typed class constant before constant name
      if peek(1).kind == TokenKind.Ident || peek(1).kind == TokenKind.Assign then
        if peek(1).kind != TokenKind.Assign then parseTypeHint()
      val cname = advance().lexeme
      val expr =
        if consumeIf(TokenKind.Assign) then parseExpr()
        else Expr.LiteralExpr("null", "null", start.span)
      consumeIf(TokenKind.Semi)
      return Some(Member.ClassConstDecl(cname, vis, expr, start.span))

    if consumeIf(TokenKind.KwFunction) then
      consumeIf(TokenKind.Ampersand)
      val mname = advance().lexeme
      val params = parseParamList()
      val ret = if consumeIf(TokenKind.Colon) then parseTypeHint() else None
      val body =
        if check(TokenKind.LBrace) then Some(parseBlockStmts())
        else
          consumeIf(TokenKind.Semi)
          None
      return Some(Member.MethodDecl(mname, vis, isStatic, isAbstract, isFinal, params, ret, body, start.span))

    val typeHint =
      if !check(TokenKind.Variable) then parseTypeHint()
      else None

    if check(TokenKind.Variable) then
      val pname = advance().lexeme
      val defExpr = if consumeIf(TokenKind.Assign) then Some(parseExpr()) else None
      // Property hooks (PHP 8.4+) `{ get => ...; set => ...; }` or additional `, $b`
      if check(TokenKind.LBrace) then skipBalancedBraces()
      else
        while consumeIf(TokenKind.Comma) && check(TokenKind.Variable) do
          advance()
          if consumeIf(TokenKind.Assign) then parseExpr()
        consumeIf(TokenKind.Semi)
      return Some(Member.PropertyDecl(pname, vis, isStatic, isReadonly, typeHint, defExpr, start.span))

    synchronizeStmt()
    None

  private def skipBalancedBraces(): Unit =
    if consumeIf(TokenKind.LBrace) then
      var depth = 1
      while !atEnd && depth > 0 do
        peek().kind match
          case TokenKind.LBrace => depth += 1
          case TokenKind.RBrace => depth -= 1
          case _                => ()
        advance()

  private def parseFunctionDecl(): Decl.FunctionDecl =
    val start = advance()
    consumeIf(TokenKind.Ampersand)
    val name = advance().lexeme
    val params = parseParamList()
    val ret = if consumeIf(TokenKind.Colon) then parseTypeHint() else None
    val body = parseBlockStmts()
    Decl.FunctionDecl(name, params, ret, body, start.span)

  private def parseTopConstDecl(): Decl.ConstDecl =
    val start = advance()
    val name = advance().lexeme
    val expr =
      if consumeIf(TokenKind.Assign) then parseExpr()
      else Expr.LiteralExpr("null", "null", start.span)
    consumeIf(TokenKind.Semi)
    Decl.ConstDecl(name, expr, start.span)

  private def parseParamList(): List[Param] =
    val out = ListBuffer.empty[Param]
    if !consumeIf(TokenKind.LParen) then return Nil
    while !atEnd && !check(TokenKind.RParen) do
      val before = pos
      skipAttributes()
      val start = peek()
      var vis: Option[String] = None
      var isReadonly = false
      var mods = true
      while mods && !atEnd do
        peek().kind match
          case TokenKind.KwPublic    => vis = Some("public"); advance()
          case TokenKind.KwProtected => vis = Some("protected"); advance()
          case TokenKind.KwPrivate   => vis = Some("private"); advance()
          case TokenKind.KwReadonly  => isReadonly = true; advance()
          case _                     => mods = false
      val typeHint =
        if !check(TokenKind.Variable) && !check(TokenKind.Ellipsis) && !check(TokenKind.Ampersand) then
          parseTypeHint()
        else None
      val isVariadic = consumeIf(TokenKind.Ellipsis)
      consumeIf(TokenKind.Ampersand)
      if check(TokenKind.Variable) then
        val vname = advance().lexeme
        val defExpr = if consumeIf(TokenKind.Assign) then Some(parseExpr()) else None
        out += Param(vname, typeHint, defExpr, isVariadic, vis.isDefined || isReadonly, vis, isReadonly, start.span)
      consumeIf(TokenKind.Comma)
      if pos == before && !check(TokenKind.RParen) then advance()
    consumeIf(TokenKind.RParen)
    out.toList

  private def parseBlockStmts(): List[Stmt] =
    val out = ListBuffer.empty[Stmt]
    if !consumeIf(TokenKind.LBrace) then return Nil
    while !atEnd && !check(TokenKind.RBrace) do
      val before = pos
      out += parseStmt()
      if pos == before && !atEnd then advance()
    consumeIf(TokenKind.RBrace)
    out.toList

  private def parseStmtBody(): List[Stmt] =
    if check(TokenKind.LBrace) then parseBlockStmts()
    else List(parseStmt())

  private def parseStmt(): Stmt =
    skipHtmlAndTags()
    val tok = peek()
    tok.kind match
      case TokenKind.LBrace =>
        Stmt.Block(parseBlockStmts(), tok.span)
      case TokenKind.Semi =>
        advance()
        Stmt.Block(Nil, tok.span)
      case TokenKind.KwIf =>
        parseIfStmt()
      case TokenKind.KwWhile =>
        advance()
        val cond = parseParenExpr()
        val body = parseStmtBody()
        Stmt.WhileStmt(cond, body, tok.span)
      case TokenKind.KwDo =>
        advance()
        val body = parseStmtBody()
        consumeIf(TokenKind.KwWhile)
        val cond = parseParenExpr()
        consumeIf(TokenKind.Semi)
        Stmt.DoWhileStmt(body, cond, tok.span)
      case TokenKind.KwFor =>
        parseForStmt()
      case TokenKind.KwForeach =>
        parseForeachStmt()
      case TokenKind.KwSwitch =>
        parseSwitchStmt()
      case TokenKind.KwTry =>
        parseTryStmt()
      case TokenKind.KwReturn =>
        advance()
        val v =
          if check(TokenKind.Semi) || check(TokenKind.PhpClose) || check(TokenKind.RBrace) then None
          else Some(parseExpr())
        consumeIf(TokenKind.Semi)
        Stmt.ReturnStmt(v, tok.span)
      case TokenKind.KwThrow =>
        advance()
        val v = parseExpr()
        consumeIf(TokenKind.Semi)
        Stmt.ThrowStmt(v, tok.span)
      case TokenKind.KwBreak =>
        advance()
        if check(TokenKind.IntLit) then advance()
        consumeIf(TokenKind.Semi)
        Stmt.BreakStmt(tok.span)
      case TokenKind.KwContinue =>
        advance()
        if check(TokenKind.IntLit) then advance()
        consumeIf(TokenKind.Semi)
        Stmt.ContinueStmt(tok.span)
      case TokenKind.KwEcho =>
        advance()
        val exprs = ListBuffer.empty[Expr]
        var more = true
        while more && !atEnd && !check(TokenKind.Semi) && !check(TokenKind.PhpClose) do
          exprs += parseExpr()
          more = consumeIf(TokenKind.Comma)
        consumeIf(TokenKind.Semi)
        Stmt.EchoStmt(exprs.toList, tok.span)
      case TokenKind.KwGlobal =>
        advance()
        val vars = ListBuffer.empty[String]
        var more = true
        while more && !atEnd && check(TokenKind.Variable) do
          vars += advance().lexeme
          more = consumeIf(TokenKind.Comma)
        consumeIf(TokenKind.Semi)
        Stmt.GlobalStmt(vars.toList, tok.span)
      case TokenKind.KwFunction if peek(1).kind == TokenKind.Ident =>
        val d = parseFunctionDecl()
        Stmt.NestedDeclStmt(d, tok.span)
      case TokenKind.KwClass | TokenKind.KwAbstract | TokenKind.KwFinal | TokenKind.KwReadonly if isClassStartAhead() =>
        val d = parseClassDecl()
        Stmt.NestedDeclStmt(d, tok.span)
      case _ =>
        val e = parseExpr()
        consumeIf(TokenKind.Semi)
        Stmt.ExprStmt(e, tok.span)

  private def parseParenExpr(): Expr =
    consumeIf(TokenKind.LParen)
    val e = parseExpr()
    consumeIf(TokenKind.RParen)
    e

  private def parseIfStmt(): Stmt =
    val start = advance()
    val cond = parseParenExpr()
    val thenStmts = parseStmtBody()
    val elseIfs = ListBuffer.empty[(Expr, List[Stmt])]
    while check(TokenKind.KwElseIf) do
      advance()
      val ec = parseParenExpr()
      val eb = parseStmtBody()
      elseIfs += ((ec, eb))
    val elseStmts =
      if consumeIf(TokenKind.KwElse) then Some(parseStmtBody())
      else None
    Stmt.IfStmt(cond, thenStmts, elseIfs.toList, elseStmts, start.span)

  private def parseForStmt(): Stmt =
    val start = advance()
    consumeIf(TokenKind.LParen)
    val init = parseCommaExprsUntil(TokenKind.Semi)
    consumeIf(TokenKind.Semi)
    val cond = parseCommaExprsUntil(TokenKind.Semi)
    consumeIf(TokenKind.Semi)
    val step = parseCommaExprsUntil(TokenKind.RParen)
    consumeIf(TokenKind.RParen)
    val body = parseStmtBody()
    Stmt.ForStmt(init, cond, step, body, start.span)

  private def parseCommaExprsUntil(stop: TokenKind): List[Expr] =
    val out = ListBuffer.empty[Expr]
    while !atEnd && !check(stop) do
      val before = pos
      out += parseExpr()
      if !consumeIf(TokenKind.Comma) && pos == before then advance()
    out.toList

  private def parseForeachStmt(): Stmt =
    val start = advance()
    consumeIf(TokenKind.LParen)
    val iter = parseExpr()
    consumeIf(TokenKind.KwAs)
    consumeIf(TokenKind.Ampersand)
    val firstVar = if check(TokenKind.Variable) then advance().lexeme else "$_"
    val (keyVar, valVar) =
      if consumeIf(TokenKind.FatArrow) then
        consumeIf(TokenKind.Ampersand)
        val v = if check(TokenKind.Variable) then advance().lexeme else "$_"
        (Some(firstVar), v)
      else (None, firstVar)
    consumeIf(TokenKind.RParen)
    val body = parseStmtBody()
    Stmt.ForeachStmt(iter, keyVar, valVar, body, start.span)

  private def parseSwitchStmt(): Stmt =
    val start = advance()
    val expr = parseParenExpr()
    val cases = ListBuffer.empty[(Option[Expr], List[Stmt])]
    if consumeIf(TokenKind.LBrace) then
      while !atEnd && !check(TokenKind.RBrace) do
        val before = pos
        if consumeIf(TokenKind.KwCase) then
          val cond = parseExpr()
          consumeIf(TokenKind.Colon) || consumeIf(TokenKind.Semi)
          val stmts = parseCaseBody()
          cases += ((Some(cond), stmts))
        else if consumeIf(TokenKind.KwDefault) then
          consumeIf(TokenKind.Colon) || consumeIf(TokenKind.Semi)
          val stmts = parseCaseBody()
          cases += ((None, stmts))
        else advance()
        if pos == before && !atEnd then advance()
      consumeIf(TokenKind.RBrace)
    Stmt.SwitchStmt(expr, cases.toList, start.span)

  private def parseCaseBody(): List[Stmt] =
    val out = ListBuffer.empty[Stmt]
    while !atEnd && !check(TokenKind.KwCase) && !check(TokenKind.KwDefault) && !check(TokenKind.RBrace) do
      val before = pos
      out += parseStmt()
      if pos == before && !atEnd then advance()
    out.toList

  private def parseTryStmt(): Stmt =
    val start = advance()
    val body = parseBlockStmts()
    val catches = ListBuffer.empty[(List[String], Option[String], List[Stmt])]
    while consumeIf(TokenKind.KwCatch) do
      consumeIf(TokenKind.LParen)
      val types = ListBuffer.empty[String]
      var more = true
      while more && !atEnd && !check(TokenKind.Variable) && !check(TokenKind.RParen) do
        types += parseQualifiedName()
        more = check(TokenKind.BitOp) && peek().lexeme == "|" && { advance(); true }
      val varName = if check(TokenKind.Variable) then Some(advance().lexeme) else None
      consumeIf(TokenKind.RParen)
      val cbody = parseBlockStmts()
      catches += ((types.toList, varName, cbody))
    val fin = if consumeIf(TokenKind.KwFinally) then Some(parseBlockStmts()) else None
    Stmt.TryStmt(body, catches.toList, fin, start.span)

  // Expressions (lowest to highest precedence)
  private def parseExpr(): Expr = parseAssignExpr()

  private def parseAssignExpr(): Expr =
    if consumeIf(TokenKind.KwThrow) then
      val tok = peek(-1)
      return Expr.ThrowExpr(parseAssignExpr(), tok.span)
    val left = parseTernaryExpr()
    if check(TokenKind.Assign) || check(TokenKind.CompoundAssign) then
      val op = advance()
      val right = parseAssignExpr()
      Expr.AssignExpr(left, op.lexeme, right, op.span)
    else left

  private def parseTernaryExpr(): Expr =
    var expr = parsePipeExpr()
    while check(TokenKind.Question) do
      val q = advance()
      val thenOpt =
        if check(TokenKind.Colon) then None
        else Some(parseExpr())
      if consumeIf(TokenKind.Colon) then
        val elseExpr = parseTernaryExpr()
        expr = Expr.TernaryExpr(expr, thenOpt, elseExpr, q.span)
      else
        return expr
    expr

  private def parsePipeExpr(): Expr =
    var expr = parseNullCoalesceExpr()
    while check(TokenKind.PipeOp) do
      val op = advance()
      val rhs = parseNullCoalesceExpr()
      expr = Expr.PipeExpr(expr, rhs, op.span)
    expr

  private def parseNullCoalesceExpr(): Expr =
    val left = parseLogicOrExpr()
    if check(TokenKind.NullCoalesce) then
      val op = advance()
      val right = parseNullCoalesceExpr()
      Expr.BinaryExpr(op.lexeme, left, right, op.span)
    else left

  private def parseLogicOrExpr(): Expr =
    var left = parseLogicAndExpr()
    while check(TokenKind.LogicOp) && peek().lexeme == "||" do
      val op = advance()
      left = Expr.BinaryExpr(op.lexeme, left, parseLogicAndExpr(), op.span)
    left

  private def parseLogicAndExpr(): Expr =
    var left = parseBitOrExpr()
    while check(TokenKind.LogicOp) && peek().lexeme == "&&" do
      val op = advance()
      left = Expr.BinaryExpr(op.lexeme, left, parseBitOrExpr(), op.span)
    left

  private def parseBitOrExpr(): Expr =
    var left = parseBitXorExpr()
    while check(TokenKind.BitOp) && peek().lexeme == "|" do
      val op = advance()
      left = Expr.BinaryExpr(op.lexeme, left, parseBitXorExpr(), op.span)
    left

  private def parseBitXorExpr(): Expr =
    var left = parseBitAndExpr()
    while check(TokenKind.BitOp) && peek().lexeme == "^" do
      val op = advance()
      left = Expr.BinaryExpr(op.lexeme, left, parseBitAndExpr(), op.span)
    left

  private def parseBitAndExpr(): Expr =
    var left = parseEqExpr()
    while check(TokenKind.Ampersand) do
      val op = advance()
      left = Expr.BinaryExpr(op.lexeme, left, parseEqExpr(), op.span)
    left

  private def parseEqExpr(): Expr =
    var left = parseCmpExpr()
    while check(TokenKind.EqOp) || check(TokenKind.Spaceship) do
      val op = advance()
      left = Expr.BinaryExpr(op.lexeme, left, parseCmpExpr(), op.span)
    left

  private def parseCmpExpr(): Expr =
    var left = parseShiftExpr()
    while check(TokenKind.CmpOp) do
      val op = advance()
      left = Expr.BinaryExpr(op.lexeme, left, parseShiftExpr(), op.span)
    left

  private def parseShiftExpr(): Expr =
    var left = parseAddConcatExpr()
    while check(TokenKind.BitOp) && (peek().lexeme == "<<" || peek().lexeme == ">>") do
      val op = advance()
      left = Expr.BinaryExpr(op.lexeme, left, parseAddConcatExpr(), op.span)
    left

  private def parseAddConcatExpr(): Expr =
    var left = parseMulExpr()
    while check(TokenKind.PlusMinus) || check(TokenKind.Dot) do
      val op = advance()
      left = Expr.BinaryExpr(op.lexeme, left, parseMulExpr(), op.span)
    left

  private def parseMulExpr(): Expr =
    var left = parsePowExpr()
    while check(TokenKind.MulDivMod) do
      val op = advance()
      left = Expr.BinaryExpr(op.lexeme, left, parsePowExpr(), op.span)
    left

  private def parsePowExpr(): Expr =
    val left = parseUnaryExpr()
    if check(TokenKind.PowOp) then
      val op = advance()
      Expr.BinaryExpr(op.lexeme, left, parsePowExpr(), op.span)
    else left

  private def parseUnaryExpr(): Expr =
    peek().kind match
      case TokenKind.NotOp | TokenKind.PlusMinus | TokenKind.IncDec | TokenKind.At =>
        val op = advance()
        Expr.UnaryExpr(op.lexeme, parseUnaryExpr(), op.span)
      case TokenKind.BitOp if peek().lexeme == "~" =>
        val op = advance()
        Expr.UnaryExpr("~", parseUnaryExpr(), op.span)
      case TokenKind.KwClone =>
        val op = advance()
        Expr.UnaryExpr("clone", parseUnaryExpr(), op.span)
      case TokenKind.KwInclude | TokenKind.KwIncludeOnce | TokenKind.KwRequire | TokenKind.KwRequireOnce =>
        val kw = advance()
        Expr.IncludeExpr(kw.lexeme.toLowerCase, parseAssignExpr(), kw.span)
      case TokenKind.LParen if isCastLookahead() =>
        val lp = advance()
        val ty = advance().lexeme.toLowerCase
        consumeIf(TokenKind.RParen)
        Expr.CastExpr(ty, parseUnaryExpr(), lp.span)
      case _ =>
        parsePostfixExpr()

  private def isCastLookahead(): Boolean =
    val t1 = peek(1)
    val t2 = peek(2)
    t2.kind == TokenKind.RParen && (t1.kind == TokenKind.KwArray ||
      (t1.kind == TokenKind.Ident && Set("int", "integer", "bool", "boolean", "float", "double", "real", "string", "object", "unset").contains(t1.lexeme.toLowerCase)))

  private def parsePostfixExpr(): Expr =
    var expr = parsePrimaryExpr()
    var keepGoing = true
    while keepGoing && !atEnd do
      peek().kind match
        case TokenKind.LParen =>
          val args = parseArgList()
          expr = Expr.CallExpr(expr, args, exprSpan(expr))
        case TokenKind.LBracket =>
          val lb = advance()
          val idxExpr = if check(TokenKind.RBracket) then None else Some(parseExpr())
          consumeIf(TokenKind.RBracket)
          expr = Expr.ArrayAccessExpr(expr, idxExpr, lb.span)
        case TokenKind.ObjOp | TokenKind.NullSafeObj =>
          val op = advance()
          val nullSafe = op.kind == TokenKind.NullSafeObj
          val memberName =
            if check(TokenKind.LBrace) then
              skipBalancedBraces()
              "{dynamic}"
            else if !atEnd then advance().lexeme
            else ""
          if check(TokenKind.LParen) then
            val args = parseArgList()
            expr = Expr.MethodCallExpr(expr, memberName, args, nullSafe, op.span)
          else
            expr = Expr.PropertyAccessExpr(expr, memberName, nullSafe, op.span)
        case TokenKind.DoubleColon =>
          val dc = advance()
          val clsName = expr match
            case Expr.NameExpr(n, _) => n
            case Expr.VarExpr(v, _)  => v
            case _                   => "<expr>"
          val memberName = if !atEnd then advance().lexeme else ""
          if check(TokenKind.LParen) then
            val args = parseArgList()
            expr = Expr.StaticCallExpr(clsName, memberName, args, isCall = true, dc.span)
          else
            expr = Expr.StaticCallExpr(clsName, memberName, Nil, isCall = false, dc.span)
        case TokenKind.IncDec =>
          val op = advance()
          expr = Expr.UnaryExpr(op.lexeme + "_post", expr, op.span)
        case _ =>
          keepGoing = false
    expr

  private def exprSpan(e: Expr): Span = e match
    case Expr.VarExpr(_, s)            => s
    case Expr.NameExpr(_, s)           => s
    case Expr.LiteralExpr(_, _, s)     => s
    case Expr.InterpolatedExpr(_, _, _, s) => s
    case Expr.PartialPlaceholder(s)    => s
    case Expr.PipeExpr(_, _, s)        => s
    case Expr.AssignExpr(_, _, _, s)   => s
    case Expr.BinaryExpr(_, _, _, s)   => s
    case Expr.UnaryExpr(_, _, s)       => s
    case Expr.CastExpr(_, _, s)        => s
    case Expr.CallExpr(_, _, s)        => s
    case Expr.MethodCallExpr(_, _, _, _, s) => s
    case Expr.StaticCallExpr(_, _, _, _, s) => s
    case Expr.PropertyAccessExpr(_, _, _, s) => s
    case Expr.ArrayAccessExpr(_, _, s) => s
    case Expr.ArrayLitExpr(_, s)       => s
    case Expr.NewExpr(_, _, s)         => s
    case Expr.IncludeExpr(_, _, s)     => s
    case Expr.EvalExpr(_, s)           => s
    case Expr.ExitExpr(_, s)           => s
    case Expr.MatchExpr(_, _, _, s)    => s
    case Expr.ClosureExpr(_, _, _, _, _, s) => s
    case Expr.TernaryExpr(_, _, _, s)  => s
    case Expr.ThrowExpr(_, s)          => s

  private def parseArgList(): List[Arg] =
    val out = ListBuffer.empty[Arg]
    if !consumeIf(TokenKind.LParen) then return Nil
    while !atEnd && !check(TokenKind.RParen) do
      val before = pos
      val start = peek()
      val argName =
        if isNameLike(peek().kind) && peek(1).kind == TokenKind.Colon then
          val n = advance().lexeme
          advance()
          Some(n)
        else None
      if check(TokenKind.Ellipsis) && (peek(1).kind == TokenKind.RParen || peek(1).kind == TokenKind.Comma) then
        val ell = advance()
        out += Arg(argName, Expr.PartialPlaceholder(ell.span), isSpread = false, start.span)
      else
        val isSpread = consumeIf(TokenKind.Ellipsis)
        val value =
          if check(TokenKind.Question) && (peek(1).kind == TokenKind.Comma || peek(1).kind == TokenKind.RParen) then
            Expr.PartialPlaceholder(advance().span)
          else parseExpr()
        out += Arg(argName, value, isSpread, start.span)
      consumeIf(TokenKind.Comma)
      if pos == before && !check(TokenKind.RParen) then advance()
    consumeIf(TokenKind.RParen)
    out.toList

  private def parsePrimaryExpr(): Expr =
    val tok = peek()
    tok.kind match
      case TokenKind.Variable =>
        advance()
        Expr.VarExpr(tok.lexeme, tok.span)
      case TokenKind.IntLit =>
        advance()
        Expr.LiteralExpr("int", tok.lexeme, tok.span)
      case TokenKind.FloatLit =>
        advance()
        Expr.LiteralExpr("float", tok.lexeme, tok.span)
      case TokenKind.SingleString =>
        advance()
        Expr.LiteralExpr("string", tok.lexeme, tok.span)
      case TokenKind.DoubleString | TokenKind.HeredocString =>
        advance()
        if tok.interpolatedVars.nonEmpty then
          Expr.InterpolatedExpr(tok.lexeme, tok.interpolatedVars, isBacktick = false, tok.span)
        else
          Expr.LiteralExpr("string", tok.lexeme, tok.span)
      case TokenKind.BacktickString =>
        advance()
        Expr.InterpolatedExpr(tok.lexeme, tok.interpolatedVars, isBacktick = true, tok.span)
      case TokenKind.KwTrue | TokenKind.KwFalse =>
        advance()
        Expr.LiteralExpr("bool", tok.lexeme.toLowerCase, tok.span)
      case TokenKind.KwNull =>
        advance()
        Expr.LiteralExpr("null", "null", tok.span)
      case TokenKind.LParen =>
        advance()
        val inner = parseExpr()
        consumeIf(TokenKind.RParen)
        inner
      case TokenKind.LBracket =>
        parseBracketArrayLit()
      case TokenKind.KwArray =>
        advance()
        if check(TokenKind.LParen) then parseParenArrayLit(tok.span)
        else Expr.NameExpr("array", tok.span)
      case TokenKind.KwNew =>
        parseNewExpr()
      case TokenKind.KwMatch =>
        parseMatchExpr()
      case TokenKind.KwFn =>
        parseArrowFn()
      case TokenKind.KwFunction =>
        parseClosureFn()
      case TokenKind.KwStatic if peek(1).kind == TokenKind.KwFn || peek(1).kind == TokenKind.KwFunction =>
        advance()
        if check(TokenKind.KwFn) then parseArrowFn() else parseClosureFn()
      case TokenKind.KwExit | TokenKind.KwDie =>
        advance()
        val arg =
          if check(TokenKind.LParen) then
            advance()
            val e = if check(TokenKind.RParen) then None else Some(parseExpr())
            consumeIf(TokenKind.RParen)
            e
          else None
        Expr.ExitExpr(arg, tok.span)
      case TokenKind.KwPrint =>
        advance()
        val e = parseAssignExpr()
        Expr.CallExpr(Expr.NameExpr("print", tok.span), List(Arg(None, e, isSpread = false, tok.span)), tok.span)
      case TokenKind.Ident | TokenKind.Backslash | TokenKind.KwStatic | TokenKind.KwNamespace | TokenKind.KwList =>
        if tok.lexeme.equalsIgnoreCase("eval") && peek(1).kind == TokenKind.LParen then
          advance()
          val e = parseParenExpr()
          Expr.EvalExpr(e, tok.span)
        else
          val qn = parseQualifiedName()
          Expr.NameExpr(qn, tok.span)
      case _ =>
        advance()
        Expr.LiteralExpr("unknown", tok.lexeme, tok.span)

  private def parseBracketArrayLit(): Expr =
    val start = advance()
    val entries = ListBuffer.empty[(Option[Expr], Expr)]
    while !atEnd && !check(TokenKind.RBracket) do
      val before = pos
      if check(TokenKind.Comma) then advance()
      else
        val first = parseExpr()
        if consumeIf(TokenKind.FatArrow) then
          entries += ((Some(first), parseExpr()))
        else
          entries += ((None, first))
        consumeIf(TokenKind.Comma)
      if pos == before && !check(TokenKind.RBracket) then advance()
    consumeIf(TokenKind.RBracket)
    Expr.ArrayLitExpr(entries.toList, start.span)

  private def parseParenArrayLit(span: Span): Expr =
    advance() // (
    val entries = ListBuffer.empty[(Option[Expr], Expr)]
    while !atEnd && !check(TokenKind.RParen) do
      val before = pos
      val first = parseExpr()
      if consumeIf(TokenKind.FatArrow) then
        entries += ((Some(first), parseExpr()))
      else
        entries += ((None, first))
      consumeIf(TokenKind.Comma)
      if pos == before && !check(TokenKind.RParen) then advance()
    consumeIf(TokenKind.RParen)
    Expr.ArrayLitExpr(entries.toList, span)

  private def parseNewExpr(): Expr =
    val start = advance()
    if check(TokenKind.KwClass) then
      advance()
      val args = if check(TokenKind.LParen) then parseArgList() else Nil
      if consumeIf(TokenKind.KwExtends) then parseQualifiedName()
      if consumeIf(TokenKind.KwImplements) then
        var more = true
        while more && !atEnd do
          parseQualifiedName()
          more = consumeIf(TokenKind.Comma)
      parseMemberList()
      Expr.NewExpr("<anonymous>", args, start.span)
    else if check(TokenKind.Variable) then
      val v = advance().lexeme
      val args = if check(TokenKind.LParen) then parseArgList() else Nil
      Expr.NewExpr(v, args, start.span)
    else
      val name = parseQualifiedName()
      val args = if check(TokenKind.LParen) then parseArgList() else Nil
      Expr.NewExpr(name, args, start.span)

  private def parseMatchExpr(): Expr =
    val start = advance()
    val scrutinee = parseParenExpr()
    val arms = ListBuffer.empty[(List[Expr], Expr)]
    var defaultArm: Option[Expr] = None
    if consumeIf(TokenKind.LBrace) then
      while !atEnd && !check(TokenKind.RBrace) do
        val before = pos
        if consumeIf(TokenKind.KwDefault) then
          consumeIf(TokenKind.Comma)
          consumeIf(TokenKind.FatArrow)
          defaultArm = Some(parseExpr())
          consumeIf(TokenKind.Comma)
        else
          val conds = ListBuffer.empty[Expr]
          var more = true
          while more && !atEnd && !check(TokenKind.FatArrow) do
            conds += parseExpr()
            more = consumeIf(TokenKind.Comma)
          consumeIf(TokenKind.FatArrow)
          val res = parseExpr()
          consumeIf(TokenKind.Comma)
          arms += ((conds.toList, res))
        if pos == before && !check(TokenKind.RBrace) then advance()
      consumeIf(TokenKind.RBrace)
    Expr.MatchExpr(scrutinee, arms.toList, defaultArm, start.span)

  private def parseArrowFn(): Expr =
    val start = advance()
    val params = parseParamList()
    val ret = if consumeIf(TokenKind.Colon) then parseTypeHint() else None
    consumeIf(TokenKind.FatArrow)
    val bodyExpr = parseExpr()
    Expr.ClosureExpr(params, Nil, ret, List(Stmt.ReturnStmt(Some(bodyExpr), start.span)), isArrow = true, start.span)

  private def parseClosureFn(): Expr =
    val start = advance()
    val params = parseParamList()
    val uses = ListBuffer.empty[String]
    if consumeIf(TokenKind.KwUse) && consumeIf(TokenKind.LParen) then
      while !atEnd && !check(TokenKind.RParen) do
        consumeIf(TokenKind.Ampersand)
        if check(TokenKind.Variable) then uses += advance().lexeme
        if !consumeIf(TokenKind.Comma) && !check(TokenKind.RParen) then advance()
      consumeIf(TokenKind.RParen)
    val ret = if consumeIf(TokenKind.Colon) then parseTypeHint() else None
    val body = parseBlockStmts()
    Expr.ClosureExpr(params, uses.toList, ret, body, isArrow = false, start.span)
