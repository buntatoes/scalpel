package scalpel

final case class Span(
    file: String,
    startLine: Int,
    startCol: Int,
    endLine: Int,
    endCol: Int
):
  def format: String = s"$file:$startLine:$startCol"

enum TokenKind:
  case PhpOpen
  case PhpEchoOpen
  case PhpClose
  case HtmlChunk

  case Ident
  case Variable
  case IntLit
  case FloatLit
  case SingleString
  case DoubleString
  case HeredocString
  case BacktickString

  case KwNamespace, KwUse, KwAs, KwDeclare
  case KwClass, KwInterface, KwTrait, KwEnum, KwExtends, KwImplements
  case KwPublic, KwProtected, KwPrivate, KwStatic, KwFinal, KwAbstract, KwReadonly
  case KwFunction, KwFn, KwConst, KwCase, KwReturn, KwThrow
  case KwIf, KwElseIf, KwElse, KwWhile, KwDo, KwFor, KwForeach
  case KwSwitch, KwMatch, KwDefault, KwBreak, KwContinue
  case KwTry, KwCatch, KwFinally, KwNew, KwClone
  case KwEcho, KwPrint, KwExit, KwDie
  case KwInclude, KwIncludeOnce, KwRequire, KwRequireOnce
  case KwTrue, KwFalse, KwNull, KwArray, KwList, KwGlobal, KwYield

  case AttrOpen // #[
  case LParen, RParen
  case LBrace, RBrace
  case LBracket, RBracket
  case Semi, Comma, Colon, Dot, Question, At, Ampersand, Backslash

  case PipeOp      // |>
  case NullSafeObj // ?->
  case ObjOp       // ->
  case DoubleColon // ::
  case FatArrow    // =>
  case Ellipsis    // ...
  case NullCoalesce // ??
  case Spaceship   // <=>
  case Assign
  case CompoundAssign
  case EqOp
  case CmpOp
  case LogicOp
  case BitOp
  case IncDec
  case PlusMinus
  case MulDivMod
  case PowOp
  case NotOp
  case Eof

final case class Token(
    kind: TokenKind,
    lexeme: String,
    span: Span,
    interpolatedVars: List[String] = Nil
)
