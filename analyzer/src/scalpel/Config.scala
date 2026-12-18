package scalpel

import java.nio.charset.StandardCharsets
import java.nio.file.{Files, Path}

final case class LayerRule(
    sourceLayer: String,
    forbiddenTargets: List[String],
    allowSuperglobals: Boolean
)

final case class AnalyzerConfig(
    excludeDirs: Set[String],
    disabledRules: Set[String],
    layers: List[LayerRule],
    maxComplexity: Int = 12
)

object AnalyzerConfig:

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
    maxComplexity = 12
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
        AnalyzerConfig(excludes, disabled, parsedLayers, maxComplexity)
      }
