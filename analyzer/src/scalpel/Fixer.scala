package scalpel

import java.nio.charset.StandardCharsets
import java.nio.file.{Files, Path}
import scala.collection.mutable.ListBuffer

final case class FixResult(
    filesModified: Int,
    fixesApplied: Int,
    actions: List[String]
)

object Fixer:

  def applyFixes(targetRoot: Path, report: ProjectReport): FixResult =
    val normRoot = targetRoot.toAbsolutePath.normalize()
    val byFile = report.findings.groupBy(_.file)
    var filesModified = 0
    var fixesApplied = 0
    val actions = ListBuffer.empty[String]

    byFile.toList.sortBy(_._1).foreach { case (relFile, findings) =>
      val absPath =
        if Files.isRegularFile(normRoot) then normRoot
        else normRoot.resolve(relFile)

      if Files.isRegularFile(absPath) then
        val raw = Files.readString(absPath, StandardCharsets.UTF_8)
        val lineSep = if raw.contains("\r\n") then "\r\n" else "\n"
        val origLines = raw.split("\r?\n", -1).toBuffer
        val trailingNewline = raw.endsWith("\n")

        val linesToDelete = scala.collection.mutable.Set.empty[Int]
        var addStrictTypes = false

        findings.foreach { f =>
          if f.ruleId == "TYPE001" then addStrictTypes = true
          else if f.ruleId == "DEAD002" && f.message.startsWith("Unused import '") then
            val idx0 = f.line - 1
            if idx0 >= 0 && idx0 < origLines.length then
              val lineTrim = origLines(idx0).trim
              if lineTrim.startsWith("use ") && lineTrim.endsWith(";") && !lineTrim.contains("{") then
                linesToDelete += idx0
                actions += s"$relFile:${f.line}: removed unused import ($lineTrim)"
                fixesApplied += 1
        }

        val updatedLines = ListBuffer.empty[String]
        var insertedStrict = false

        origLines.zipWithIndex.foreach { case (line, idx0) =>
          if !linesToDelete.contains(idx0) then
            updatedLines += line
            if addStrictTypes && !insertedStrict && line.trim.startsWith("<?php") then
              updatedLines += ""
              updatedLines += "declare(strict_types=1);"
              insertedStrict = true
              actions += s"$relFile: added declare(strict_types=1);"
              fixesApplied += 1
        }

        if insertedStrict || linesToDelete.nonEmpty then
          val joined = updatedLines.mkString(lineSep)
          val finalText = if trailingNewline && !joined.endsWith(lineSep) then joined + lineSep else joined
          if finalText != raw then
            Files.writeString(absPath, finalText, StandardCharsets.UTF_8)
            filesModified += 1
    }

    FixResult(filesModified, fixesApplied, actions.toList)
