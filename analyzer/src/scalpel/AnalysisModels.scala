package scalpel

enum Severity(val label: String, val rank: Int):
  case Error extends Severity("error", 3)
  case Warning extends Severity("warning", 2)
  case Info extends Severity("info", 1)

enum Category(val label: String):
  case Security extends Category("security")
  case Architecture extends Category("architecture")
  case TypeSafety extends Category("type-safety")
  case DeadCode extends Category("dead-code")

enum SinkKind(val ruleId: String, val label: String):
  case Sql extends SinkKind("SEC001", "SQL query")
  case Shell extends SinkKind("SEC002", "shell command")
  case Path extends SinkKind("SEC003", "file path")
  case Xss extends SinkKind("SEC005", "HTML output")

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

final case class DeclaredSymbol(
    fqn: String,
    shortName: String,
    kind: String,
    file: String,
    line: Int,
    isEntrypoint: Boolean
)

final case class CrossCallSite(
    callerName: String,
    targetClassOpt: Option[String],
    targetMethod: String,
    isStaticOrFunc: Boolean,
    argUnsafeSinks: List[Set[SinkKind]],
    file: String,
    line: Int,
    col: Int,
    snippet: String,
    context: List[ContextLine]
)

final case class CallableSummary(
    ownerFqcn: Option[String],
    name: String,
    file: String,
    line: Int,
    paramUnsafeSinks: Map[Int, Set[SinkKind]],
    returnFromParams: Set[Int],
    returnsRawTaint: Boolean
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
    edges: List[NamespaceEdge],
    declaredSymbols: List[DeclaredSymbol] = Nil,
    callableSummaries: List[CallableSummary] = Nil,
    callSites: List[CrossCallSite] = Nil,
    referencedSymbols: Set[String] = Set.empty,
    suppressedCount: Int = 0
)
