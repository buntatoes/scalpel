package scalpel

import scala.collection.mutable.ListBuffer

object Lexer:

  private val keywords: Map[String, TokenKind] = Map(
    "namespace"    -> TokenKind.KwNamespace,
    "use"          -> TokenKind.KwUse,
    "as"           -> TokenKind.KwAs,
    "declare"      -> TokenKind.KwDeclare,
    "class"        -> TokenKind.KwClass,
    "interface"    -> TokenKind.KwInterface,
    "trait"        -> TokenKind.KwTrait,
    "enum"         -> TokenKind.KwEnum,
    "extends"      -> TokenKind.KwExtends,
    "implements"   -> TokenKind.KwImplements,
    "public"       -> TokenKind.KwPublic,
    "protected"    -> TokenKind.KwProtected,
    "private"      -> TokenKind.KwPrivate,
    "static"       -> TokenKind.KwStatic,
    "final"        -> TokenKind.KwFinal,
    "abstract"     -> TokenKind.KwAbstract,
    "readonly"     -> TokenKind.KwReadonly,
    "function"     -> TokenKind.KwFunction,
    "fn"           -> TokenKind.KwFn,
    "const"        -> TokenKind.KwConst,
    "case"         -> TokenKind.KwCase,
    "return"       -> TokenKind.KwReturn,
    "throw"        -> TokenKind.KwThrow,
    "if"           -> TokenKind.KwIf,
    "elseif"       -> TokenKind.KwElseIf,
    "else"         -> TokenKind.KwElse,
    "while"        -> TokenKind.KwWhile,
    "do"           -> TokenKind.KwDo,
    "for"          -> TokenKind.KwFor,
    "foreach"      -> TokenKind.KwForeach,
    "switch"       -> TokenKind.KwSwitch,
    "match"        -> TokenKind.KwMatch,
    "default"      -> TokenKind.KwDefault,
    "break"        -> TokenKind.KwBreak,
    "continue"     -> TokenKind.KwContinue,
    "try"          -> TokenKind.KwTry,
    "catch"        -> TokenKind.KwCatch,
    "finally"      -> TokenKind.KwFinally,
    "new"          -> TokenKind.KwNew,
    "clone"        -> TokenKind.KwClone,
    "echo"         -> TokenKind.KwEcho,
    "print"        -> TokenKind.KwPrint,
    "exit"         -> TokenKind.KwExit,
    "die"          -> TokenKind.KwDie,
    "include"      -> TokenKind.KwInclude,
    "include_once" -> TokenKind.KwIncludeOnce,
    "require"      -> TokenKind.KwRequire,
    "require_once" -> TokenKind.KwRequireOnce,
    "true"         -> TokenKind.KwTrue,
    "false"        -> TokenKind.KwFalse,
    "null"         -> TokenKind.KwNull,
    "array"        -> TokenKind.KwArray,
    "list"         -> TokenKind.KwList,
    "global"       -> TokenKind.KwGlobal,
    "yield"        -> TokenKind.KwYield
  )

  def tokenize(file: String, src: String): Vector[Token] =
    val out = ListBuffer.empty[Token]
    val n = src.length
    var idx = 0
    var line = 1
    var col = 1
    var inPhp = false

    def ch(offset: Int = 0): Char =
      val p = idx + offset
      if p >= 0 && p < n then src.charAt(p) else '\u0000'

    def startsWithAt(s: String, at: Int = idx): Boolean =
      src.regionMatches(at, s, 0, s.length)

    def startsWithIgnoreCase(s: String, at: Int = idx): Boolean =
      src.regionMatches(true, at, s, 0, s.length)

    def advanceOne(): Char =
      val c = src.charAt(idx)
      idx += 1
      if c == '\n' then
        line += 1
        col = 1
      else col += 1
      c

    def advanceN(k: Int): Unit =
      var i = 0
      while i < k && idx < n do
        advanceOne()
        i += 1

    def isIdentStart(c: Char): Boolean =
      (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_' || c.toInt >= 0x80

    def isIdentPart(c: Char): Boolean =
      isIdentStart(c) || (c >= '0' && c <= '9')

    def emit(
        kind: TokenKind,
        lexeme: String,
        sl: Int,
        sc: Int,
        vars: List[String] = Nil
    ): Unit =
      out += Token(kind, lexeme, Span(file, sl, sc, line, col), vars)

    def scanQuoted(quote: Char, kind: TokenKind): Unit =
      val sl = line
      val sc = col
      val start = idx
      advanceOne() // opening quote
      val buf = new StringBuilder
      while idx < n && ch() != quote do
        if ch() == '\\' && idx + 1 < n then
          buf.append(advanceOne())
          buf.append(advanceOne())
        else
          buf.append(advanceOne())
      if idx < n && ch() == quote then advanceOne()
      val raw = src.substring(start, idx)
      val vars =
        if quote == '"' || quote == '`' then extractInterpolatedVars(buf.toString)
        else Nil
      emit(kind, raw, sl, sc, vars)

    def scanHeredoc(): Unit =
      val sl = line
      val sc = col
      val start = idx
      advanceN(3) // <<<
      while idx < n && (ch() == ' ' || ch() == '\t') do advanceOne()
      val quoteChar = ch()
      val isNowdoc = quoteChar == '\''
      val hasQuote = quoteChar == '\'' || quoteChar == '"'
      if hasQuote then advanceOne()
      val labelBuf = new StringBuilder
      while idx < n && isIdentPart(ch()) do labelBuf.append(advanceOne())
      val label = labelBuf.toString
      if hasQuote && ch() == quoteChar then advanceOne()
      while idx < n && ch() != '\n' do advanceOne()
      if idx < n && ch() == '\n' then advanceOne()

      val body = new StringBuilder
      var closed = false
      while idx < n && !closed do
        val lineStart = idx
        var probe = lineStart
        while probe < n && (src.charAt(probe) == ' ' || src.charAt(probe) == '\t') do probe += 1
        if label.nonEmpty && src.regionMatches(probe, label, 0, label.length) then
          val after = probe + label.length
          val endChar = if after < n then src.charAt(after) else '\n'
          if endChar == '\n' || endChar == '\r' || endChar == ';' || endChar == ',' || endChar == ')' || endChar == ']' then
            advanceN(after - idx)
            closed = true
        if !closed then
          while idx < n && ch() != '\n' do body.append(advanceOne())
          if idx < n && ch() == '\n' then body.append(advanceOne())

      val raw = src.substring(start, idx)
      val vars = if isNowdoc then Nil else extractInterpolatedVars(body.toString)
      emit(TokenKind.HeredocString, raw, sl, sc, vars)

    def scanNumber(): Unit =
      val sl = line
      val sc = col
      val start = idx
      var isFloat = false
      if ch() == '0' && (ch(1) == 'x' || ch(1) == 'X' || ch(1) == 'b' || ch(1) == 'B' || ch(1) == 'o' || ch(1) == 'O') then
        advanceN(2)
        while idx < n && (ch().isLetterOrDigit || ch() == '_') do advanceOne()
      else
        while idx < n && (ch().isDigit || ch() == '_') do advanceOne()
        if ch() == '.' && ch(1).isDigit then
          isFloat = true
          advanceOne()
          while idx < n && (ch().isDigit || ch() == '_') do advanceOne()
        if (ch() == 'e' || ch() == 'E') && (ch(1).isDigit || ((ch(1) == '+' || ch(1) == '-') && ch(2).isDigit)) then
          isFloat = true
          advanceOne()
          if ch() == '+' || ch() == '-' then advanceOne()
          while idx < n && (ch().isDigit || ch() == '_') do advanceOne()
      emit(if isFloat then TokenKind.FloatLit else TokenKind.IntLit, src.substring(start, idx), sl, sc)

    while idx < n do
      if !inPhp then
        val sl = line
        val sc = col
        val start = idx
        while idx < n && !startsWithIgnoreCase("<?php") && !startsWithAt("<?=") do advanceOne()
        if idx > start then
          emit(TokenKind.HtmlChunk, src.substring(start, idx), sl, sc)
        if startsWithIgnoreCase("<?php") then
          val osl = line
          val osc = col
          advanceN(5)
          inPhp = true
          emit(TokenKind.PhpOpen, "<?php", osl, osc)
        else if startsWithAt("<?=") then
          val osl = line
          val osc = col
          advanceN(3)
          inPhp = true
          emit(TokenKind.PhpEchoOpen, "<?=", osl, osc)
      else
        val c = ch()
        if c == ' ' || c == '\t' || c == '\r' || c == '\n' then
          advanceOne()
        else if startsWithAt("?>") then
          val sl = line
          val sc = col
          advanceN(2)
          inPhp = false
          emit(TokenKind.PhpClose, "?>", sl, sc)
        else if startsWithAt("//") || (c == '#' && ch(1) != '[') then
          while idx < n && ch() != '\n' && !startsWithAt("?>") do advanceOne()
        else if startsWithAt("/*") then
          advanceN(2)
          while idx < n && !startsWithAt("*/") do advanceOne()
          if startsWithAt("*/") then advanceN(2)
        else if startsWithAt("#[") then
          val sl = line; val sc = col; advanceN(2)
          emit(TokenKind.AttrOpen, "#[", sl, sc)
        else if startsWithAt("<<<") then
          scanHeredoc()
        else if c == '\'' then
          scanQuoted('\'', TokenKind.SingleString)
        else if c == '"' then
          scanQuoted('"', TokenKind.DoubleString)
        else if c == '`' then
          scanQuoted('`', TokenKind.BacktickString)
        else if c == '$' && isIdentStart(ch(1)) then
          val sl = line; val sc = col; val start = idx
          advanceOne()
          while idx < n && isIdentPart(ch()) do advanceOne()
          emit(TokenKind.Variable, src.substring(start, idx), sl, sc)
        else if c.isDigit || (c == '.' && ch(1).isDigit) then
          scanNumber()
        else if isIdentStart(c) then
          val sl = line; val sc = col; val start = idx
          while idx < n && isIdentPart(ch()) do advanceOne()
          val lex = src.substring(start, idx)
          val kind = keywords.getOrElse(lex.toLowerCase, TokenKind.Ident)
          emit(kind, lex, sl, sc)
        else
          val sl = line; val sc = col
          val multi3 = Vector("===", "!==", "<=>", "??=", "**=", "<<=", ">>=", "...")
          val multi2 = Vector(
            "|>", "?->", "->", "::", "=>", "??", "**", "<<", ">>",
            "<=", ">=", "==", "!=", "<>", "&&", "||", "++", "--",
            "+=", "-=", "*=", "/=", ".=", "%=", "&=", "|=", "^="
          )
          multi3.find(startsWithAt(_)) match
            case Some(op) =>
              advanceN(op.length)
              val kind = op match
                case "===" | "!==" => TokenKind.EqOp
                case "<=>"         => TokenKind.Spaceship
                case "..."         => TokenKind.Ellipsis
                case _             => TokenKind.CompoundAssign
              emit(kind, op, sl, sc)
            case None =>
              multi2.find(startsWithAt(_)) match
                case Some(op) =>
                  advanceN(2)
                  val kind = op match
                    case "|>"  => TokenKind.PipeOp
                    case "?->" => TokenKind.NullSafeObj
                    case "->"  => TokenKind.ObjOp
                    case "::"  => TokenKind.DoubleColon
                    case "=>"  => TokenKind.FatArrow
                    case "??"  => TokenKind.NullCoalesce
                    case "**"  => TokenKind.PowOp
                    case "<<" | ">>" => TokenKind.BitOp
                    case "<=" | ">=" => TokenKind.CmpOp
                    case "==" | "!=" | "<>" => TokenKind.EqOp
                    case "&&" | "||" => TokenKind.LogicOp
                    case "++" | "--" => TokenKind.IncDec
                    case _ => TokenKind.CompoundAssign
                  emit(kind, op, sl, sc)
                case None =>
                  advanceOne()
                  val kind = c match
                    case '(' => TokenKind.LParen
                    case ')' => TokenKind.RParen
                    case '{' => TokenKind.LBrace
                    case '}' => TokenKind.RBrace
                    case '[' => TokenKind.LBracket
                    case ']' => TokenKind.RBracket
                    case ';' => TokenKind.Semi
                    case ',' => TokenKind.Comma
                    case ':' => TokenKind.Colon
                    case '.' => TokenKind.Dot
                    case '?' => TokenKind.Question
                    case '@' => TokenKind.At
                    case '&' => TokenKind.Ampersand
                    case '\\' => TokenKind.Backslash
                    case '=' => TokenKind.Assign
                    case '<' | '>' => TokenKind.CmpOp
                    case '+' | '-' => TokenKind.PlusMinus
                    case '*' | '/' | '%' => TokenKind.MulDivMod
                    case '|' | '^' | '~' => TokenKind.BitOp
                    case '!' => TokenKind.NotOp
                    case '$' => TokenKind.Ident
                    case _   => TokenKind.Ident
                  emit(kind, c.toString, sl, sc)

    emit(TokenKind.Eof, "", line, col)
    out.toVector

  private def extractInterpolatedVars(body: String): List[String] =
    val vars = ListBuffer.empty[String]
    var i = 0
    val len = body.length
    while i < len do
      val c = body.charAt(i)
      if c == '\\' then
        i += 2
      else if c == '$' && i + 1 < len then
        val next = body.charAt(i + 1)
        if (next >= 'a' && next <= 'z') || (next >= 'A' && next <= 'Z') || next == '_' then
          val start = i
          var j = i + 1
          while j < len && (body.charAt(j).isLetterOrDigit || body.charAt(j) == '_') do j += 1
          vars += body.substring(start, j)
          i = j
        else if next == '{' then
          var j = i + 2
          while j < len && (body.charAt(j).isLetterOrDigit || body.charAt(j) == '_') do j += 1
          if j > i + 2 then vars += ("$" + body.substring(i + 2, j))
          i = j
        else i += 1
      else i += 1
    vars.distinct.toList
