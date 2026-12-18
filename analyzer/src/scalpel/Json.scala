package scalpel

import scala.collection.mutable.ListBuffer

enum JsonVal:
  case JNull
  case JBool(value: Boolean)
  case JNum(value: Double)
  case JStr(value: String)
  case JArr(items: List[JsonVal])
  case JObj(fields: List[(String, JsonVal)])

  def asObj: Map[String, JsonVal] = this match
    case JObj(fs) => fs.toMap
    case _        => Map.empty

  def asArr: List[JsonVal] = this match
    case JArr(xs) => xs
    case _        => Nil

  def asStr: Option[String] = this match
    case JStr(s) => Some(s)
    case _       => None

  def asBool: Option[Boolean] = this match
    case JBool(b) => Some(b)
    case _        => None

  def asInt: Option[Int] = this match
    case JNum(d) => Some(d.toInt)
    case _       => None

object Json:

  def escape(s: String): String =
    val sb = new StringBuilder(s.length + 8)
    sb.append('"')
    var i = 0
    while i < s.length do
      s.charAt(i) match
        case '"'  => sb.append("\\\"")
        case '\\' => sb.append("\\\\")
        case '\b' => sb.append("\\b")
        case '\f' => sb.append("\\f")
        case '\n' => sb.append("\\n")
        case '\r' => sb.append("\\r")
        case '\t' => sb.append("\\t")
        case c if c < ' ' =>
          sb.append(f"\\u${c.toInt}%04x")
        case c => sb.append(c)
      i += 1
    sb.append('"')
    sb.toString

  def stringify(v: JsonVal, indent: Int = 2): String =
    val sb = new StringBuilder
    render(v, sb, 0, indent)
    sb.toString

  private def render(v: JsonVal, sb: StringBuilder, depth: Int, indent: Int): Unit =
    v match
      case JsonVal.JNull    => sb.append("null")
      case JsonVal.JBool(b) => sb.append(if b then "true" else "false")
      case JsonVal.JNum(d) =>
        if d.isWhole && d >= Long.MinValue && d <= Long.MaxValue then sb.append(d.toLong.toString)
        else sb.append(d.toString)
      case JsonVal.JStr(s) => sb.append(escape(s))
      case JsonVal.JArr(items) =>
        if items.isEmpty then sb.append("[]")
        else
          sb.append("[\n")
          val pad = " " * ((depth + 1) * indent)
          items.zipWithIndex.foreach { case (item, idx) =>
            sb.append(pad)
            render(item, sb, depth + 1, indent)
            if idx + 1 < items.length then sb.append(',')
            sb.append('\n')
          }
          sb.append(" " * (depth * indent)).append(']')
      case JsonVal.JObj(fields) =>
        if fields.isEmpty then sb.append("{}")
        else
          sb.append("{\n")
          val pad = " " * ((depth + 1) * indent)
          fields.zipWithIndex.foreach { case ((k, value), idx) =>
            sb.append(pad).append(escape(k)).append(": ")
            render(value, sb, depth + 1, indent)
            if idx + 1 < fields.length then sb.append(',')
            sb.append('\n')
          }
          sb.append(" " * (depth * indent)).append('}')

  def parse(input: String): Either[String, JsonVal] =
    val p = new JsonParser(input)
    p.parseRoot()

  private final class JsonParser(s: String):
    private var i = 0
    private val n = s.length

    private def skipWs(): Unit =
      while i < n && s.charAt(i).isWhitespace do i += 1

    def parseRoot(): Either[String, JsonVal] =
      try
        skipWs()
        val v = parseVal()
        skipWs()
        if i < n then Left(s"Trailing JSON input at index $i") else Right(v)
      catch case e: IllegalArgumentException => Left(e.getMessage)

    private def parseVal(): JsonVal =
      skipWs()
      if i >= n then throw IllegalArgumentException("Unexpected end of JSON")
      s.charAt(i) match
        case '{' => parseObj()
        case '[' => parseArr()
        case '"' => JsonVal.JStr(parseStr())
        case 't' => expect("true"); JsonVal.JBool(true)
        case 'f' => expect("false"); JsonVal.JBool(false)
        case 'n' => expect("null"); JsonVal.JNull
        case c if c == '-' || c.isDigit => parseNum()
        case c   => throw IllegalArgumentException(s"Unexpected char '$c' at $i")

    private def expect(lit: String): Unit =
      if !s.regionMatches(i, lit, 0, lit.length) then
        throw IllegalArgumentException(s"Expected '$lit' at $i")
      i += lit.length

    private def parseStr(): String =
      i += 1
      val sb = new StringBuilder
      while i < n && s.charAt(i) != '"' do
        val c = s.charAt(i)
        if c == '\\' then
          i += 1
          if i >= n then throw IllegalArgumentException("Unterminated escape")
          s.charAt(i) match
            case '"'  => sb.append('"'); i += 1
            case '\\' => sb.append('\\'); i += 1
            case '/'  => sb.append('/'); i += 1
            case 'b'  => sb.append('\b'); i += 1
            case 'f'  => sb.append('\f'); i += 1
            case 'n'  => sb.append('\n'); i += 1
            case 'r'  => sb.append('\r'); i += 1
            case 't'  => sb.append('\t'); i += 1
            case 'u' =>
              if i + 4 >= n then throw IllegalArgumentException("Bad unicode escape")
              val hex = s.substring(i + 1, i + 5)
              sb.append(Integer.parseInt(hex, 16).toChar)
              i += 5
            case o => throw IllegalArgumentException(s"Unknown escape '\\$o'")
        else
          sb.append(c)
          i += 1
      if i >= n then throw IllegalArgumentException("Unterminated JSON string")
      i += 1
      sb.toString

    private def parseNum(): JsonVal =
      val start = i
      if s.charAt(i) == '-' then i += 1
      while i < n && s.charAt(i).isDigit do i += 1
      if i < n && s.charAt(i) == '.' then
        i += 1
        while i < n && s.charAt(i).isDigit do i += 1
      if i < n && (s.charAt(i) == 'e' || s.charAt(i) == 'E') then
        i += 1
        if i < n && (s.charAt(i) == '+' || s.charAt(i) == '-') then i += 1
        while i < n && s.charAt(i).isDigit do i += 1
      JsonVal.JNum(s.substring(start, i).toDouble)

    private def parseArr(): JsonVal =
      i += 1
      skipWs()
      val buf = ListBuffer.empty[JsonVal]
      if i < n && s.charAt(i) == ']' then
        i += 1
        return JsonVal.JArr(Nil)
      var more = true
      while more do
        buf += parseVal()
        skipWs()
        if i < n && s.charAt(i) == ',' then i += 1
        else more = false
      skipWs()
      if i >= n || s.charAt(i) != ']' then throw IllegalArgumentException("Expected ']'")
      i += 1
      JsonVal.JArr(buf.toList)

    private def parseObj(): JsonVal =
      i += 1
      skipWs()
      val buf = ListBuffer.empty[(String, JsonVal)]
      if i < n && s.charAt(i) == '}' then
        i += 1
        return JsonVal.JObj(Nil)
      var more = true
      while more do
        skipWs()
        if i >= n || s.charAt(i) != '"' then throw IllegalArgumentException("Expected object key")
        val k = parseStr()
        skipWs()
        if i >= n || s.charAt(i) != ':' then throw IllegalArgumentException("Expected ':'")
        i += 1
        val v = parseVal()
        buf += ((k, v))
        skipWs()
        if i < n && s.charAt(i) == ',' then i += 1
        else more = false
      skipWs()
      if i >= n || s.charAt(i) != '}' then throw IllegalArgumentException("Expected '}'")
      i += 1
      JsonVal.JObj(buf.toList)
