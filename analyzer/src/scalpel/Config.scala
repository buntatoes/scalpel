package scalpel

import java.nio.charset.StandardCharsets
import java.nio.file.{Files, Path}
import java.security.MessageDigest

final case class LayerRule(
    sourceLayer: String,
    forbiddenTargets: List[String],
    allowSuperglobals: Boolean
)

final case class AnalyzerConfig(
    excludeDirs: Set[String],
    disabledRules: Set[String],
    layers: List[LayerRule],
    maxComplexity: Int = 12,
    entrypoints: List[String] = AnalyzerConfig.defaultEntrypoints
):
  def configHash: String =
    val canonical =
      excludeDirs.toList.sorted.mkString(",") + "|" +
        disabledRules.toList.sorted.mkString(",") + "|" +
        maxComplexity.toString + "|" +
        entrypoints.mkString(",") + "|" +
        layers.map(l => s"${l.sourceLayer}:${l.forbiddenTargets.mkString(",")}:${l.allowSuperglobals}").mkString(";")
    val digest = MessageDigest.getInstance("SHA-256").digest(canonical.getBytes(StandardCharsets.UTF_8))
    digest.take(12).map(b => f"${b & 0xff}%02x").mkString

object AnalyzerConfig:

  val defaultEntrypoints: List[String] = List(
    "Controller", "Command", "Handler", "Test", "index.php", "run_tests.php", "scalpel-report.php"
  )

  val default: AnalyzerConfig = AnalyzerConfig(
    excludeDirs = Set("vendor", ".git", "node_modules", ".idea", "cache", "storage"),
    disabledRules = Set.empty,
    layers = List(
      LayerRule("Domain", List("Infrastructure", "Http", "Controller", "Delivery", "Ui"), allowSuperglobals = false),
      LayerRule("Application", List("Http", "Controller", "Delivery", "Ui"), allowSuperglobals = false),
      LayerRule("Infrastructure", List("Http", "Controller"), allowSuperglobals = false),
      LayerRule("Service", List("Controller", "Http"), allowSuperglobals = false),
      LayerRule("Repository", List("Controller", "Http"), allowSuperglobals = false)
    ),
    maxComplexity = 12,
    entrypoints = defaultEntrypoints
  )

  def load(path: Path): Either[String, AnalyzerConfig] =
    if !Files.exists(path) then Right(default)
    else
      val text = Files.readString(path, StandardCharsets.UTF_8)
      Json.parse(text).map { root =>
        val obj = root.asObj
        val excludes = obj
          .get("excludeDirs")
          .map(_.asArr.flatMap(_.asStr).toSet)
          .getOrElse(default.excludeDirs)
        val disabled = obj
          .get("disabledRules")
          .map(_.asArr.flatMap(_.asStr).toSet)
          .getOrElse(Set.empty)
        val parsedLayers = obj
          .get("layers")
          .map { arr =>
            arr.asArr.flatMap { item =>
              val m = item.asObj
              m.get("source").flatMap(_.asStr).map { src =>
                val forb = m.get("forbid").map(_.asArr.flatMap(_.asStr)).getOrElse(Nil)
                val allowSg = m.get("allowSuperglobals").flatMap(_.asBool).getOrElse(true)
                LayerRule(src, forb, allowSg)
              }
            }
          }
          .getOrElse(default.layers)
        val maxComplexity = obj
          .get("maxComplexity")
          .flatMap(_.asInt)
          .filter(_ > 0)
          .getOrElse(default.maxComplexity)
        val entrypoints = obj
          .get("entrypoints")
          .map(_.asArr.flatMap(_.asStr))
          .getOrElse(defaultEntrypoints)
        AnalyzerConfig(excludes, disabled, parsedLayers, maxComplexity, entrypoints)
      }
