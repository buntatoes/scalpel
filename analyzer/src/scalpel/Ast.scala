package scalpel

enum UseKind:
  case ClassUse
  case FunctionUse
  case ConstUse

final case class UseImport(
    fqn: String,
    alias: Option[String],
    kind: UseKind,
    span: Span
)

final case class Param(
    name: String,
    typeHint: Option[String],
    defaultExpr: Option[Expr],
    isVariadic: Boolean,
    isPromoted: Boolean,
    visibility: Option[String],
    isReadonly: Boolean,
    span: Span
)

final case class Arg(
    name: Option[String],
    value: Expr,
    isSpread: Boolean,
    span: Span
)

enum Member:
  case PropertyDecl(
      name: String,
      visibility: String,
      isStatic: Boolean,
      isReadonly: Boolean,
      typeHint: Option[String],
      defaultExpr: Option[Expr],
      span: Span
  )
  case MethodDecl(
      name: String,
      visibility: String,
      isStatic: Boolean,
      isAbstract: Boolean,
      isFinal: Boolean,
      params: List[Param],
      returnType: Option[String],
      body: Option[List[Stmt]],
      span: Span
  )
  case EnumCaseDecl(name: String, value: Option[Expr], span: Span)
  case ClassConstDecl(name: String, visibility: String, value: Expr, span: Span)
  case TraitUseDecl(names: List[String], span: Span)

enum Decl:
  case ClassDecl(
      name: String,
      modifiers: Set[String],
      extendsName: Option[String],
      implementsNames: List[String],
      members: List[Member],
      span: Span
  )
  case InterfaceDecl(
      name: String,
      extendsNames: List[String],
      members: List[Member],
      span: Span
  )
  case TraitDecl(name: String, members: List[Member], span: Span)
  case EnumDecl(
      name: String,
      backingType: Option[String],
      implementsNames: List[String],
      members: List[Member],
      span: Span
  )
  case FunctionDecl(
      name: String,
      params: List[Param],
      returnType: Option[String],
      body: List[Stmt],
      span: Span
  )
  case ConstDecl(name: String, value: Expr, span: Span)

enum Stmt:
  case Block(stmts: List[Stmt], span: Span)
  case IfStmt(
      cond: Expr,
      thenBranch: List[Stmt],
      elseIfs: List[(Expr, List[Stmt])],
      elseBranch: Option[List[Stmt]],
      span: Span
  )
  case WhileStmt(cond: Expr, body: List[Stmt], span: Span)
  case DoWhileStmt(body: List[Stmt], cond: Expr, span: Span)
  case ForStmt(init: List[Expr], cond: List[Expr], step: List[Expr], body: List[Stmt], span: Span)
  case ForeachStmt(iter: Expr, keyVar: Option[String], valVar: String, body: List[Stmt], span: Span)
  case SwitchStmt(expr: Expr, cases: List[(Option[Expr], List[Stmt])], span: Span)
  case TryStmt(
      body: List[Stmt],
      catches: List[(List[String], Option[String], List[Stmt])],
      finallyBody: Option[List[Stmt]],
      span: Span
  )
  case ReturnStmt(value: Option[Expr], span: Span)
  case ThrowStmt(value: Expr, span: Span)
  case BreakStmt(span: Span)
  case ContinueStmt(span: Span)
  case EchoStmt(exprs: List[Expr], span: Span)
  case ExprStmt(expr: Expr, span: Span)
  case DeclareStmt(directives: Map[String, String], span: Span)
  case GlobalStmt(vars: List[String], span: Span)
  case NestedDeclStmt(decl: Decl, span: Span)

enum Expr:
  case VarExpr(name: String, span: Span)
  case NameExpr(name: String, span: Span)
  case LiteralExpr(kind: String, value: String, span: Span)
  case InterpolatedExpr(raw: String, vars: List[String], isBacktick: Boolean, span: Span)
  case PartialPlaceholder(span: Span)
  case PipeExpr(lhs: Expr, rhs: Expr, span: Span)
  case AssignExpr(target: Expr, op: String, value: Expr, span: Span)
  case BinaryExpr(op: String, left: Expr, right: Expr, span: Span)
  case UnaryExpr(op: String, expr: Expr, span: Span)
  case CastExpr(targetType: String, expr: Expr, span: Span)
  case CallExpr(callee: Expr, args: List[Arg], span: Span)
  case MethodCallExpr(receiver: Expr, method: String, args: List[Arg], nullSafe: Boolean, span: Span)
  case StaticCallExpr(targetClass: String, member: String, args: List[Arg], isCall: Boolean, span: Span)
  case PropertyAccessExpr(receiver: Expr, prop: String, nullSafe: Boolean, span: Span)
  case ArrayAccessExpr(array: Expr, index: Option[Expr], span: Span)
  case ArrayLitExpr(entries: List[(Option[Expr], Expr)], span: Span)
  case NewExpr(className: String, args: List[Arg], span: Span)
  case IncludeExpr(kind: String, target: Expr, span: Span)
  case EvalExpr(code: Expr, span: Span)
  case ExitExpr(arg: Option[Expr], span: Span)
  case MatchExpr(scrutinee: Expr, arms: List[(List[Expr], Expr)], defaultArm: Option[Expr], span: Span)
  case ClosureExpr(
      params: List[Param],
      uses: List[String],
      returnType: Option[String],
      body: List[Stmt],
      isArrow: Boolean,
      span: Span
  )
  case TernaryExpr(cond: Expr, thenExpr: Option[Expr], elseExpr: Expr, span: Span)
  case ThrowExpr(expr: Expr, span: Span)

final case class PhpFile(
    path: String,
    hasStrictTypes: Boolean,
    namespace: Option[String],
    uses: List[UseImport],
    decls: List[Decl],
    topLevel: List[Stmt],
    attributesUsed: List[String],
    parseWarnings: List[String]
)
