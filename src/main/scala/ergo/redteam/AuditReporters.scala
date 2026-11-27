package ergo.redteam

/**
  * Drop-in SARIF 2.1.0 (GitHub Code Scanning), JSON, and standalone HTML Audit Report Generators.
  */
object AuditReporters {

  private def escJson(s: String): String =
    "\"" + s
      .replace("\\", "\\\\")
      .replace("\"", "\\\"")
      .replace("\n", "\\n")
      .replace("\r", "")
      .replace("\t", "\\t") + "\""

  private def escHtml(s: String): String =
    s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace("\"", "&quot;")

  /** GitHub Code Scanning SARIF 2.1.0 report (`upload-sarif@v3` compatible). */
  def toSarif210(
      artifactUri: String,
      staticFindings: Seq[StaticAnalyzer.StaticFinding],
      fuzzReports: Seq[RedTeamFuzzer.AuditReport] = Seq.empty
  ): String = {
    val normUri = artifactUri.replace("\\", "/")
    val staticRuleObjs = (StaticAnalyzer.AllRules ++ ErgoTreeAstAnalyzer.AstRules).map { r =>
      s"""        {
         |          "id": ${escJson(r.ruleId)},
         |          "name": ${escJson(r.title)},
         |          "shortDescription": { "text": ${escJson(r.title)} },
         |          "fullDescription": { "text": ${escJson(r.shortHelp)} },
         |          "defaultConfiguration": { "level": ${escJson(r.severity.sarifLevel)} }
         |        }""".stripMargin
    }
    val fuzzRuleObj =
      """        {
        |          "id": "ERGO-FUZZ-BREACH",
        |          "name": "eUTXO Adversarial Mutation Breach",
        |          "shortDescription": { "text": "Hostile eUTXO transaction mutation bypassed contract verification." },
        |          "defaultConfiguration": { "level": "error" }
        |        }""".stripMargin

    val staticResultObjs = staticFindings.map { f =>
      s"""        {
         |          "ruleId": ${escJson(f.ruleId)},
         |          "level": ${escJson(f.severity.sarifLevel)},
         |          "message": { "text": ${escJson(s"${f.title}: ${f.message} Fix: ${f.remediation}")} },
         |          "locations": [
         |            {
         |              "physicalLocation": {
         |                "artifactLocation": { "uri": ${escJson(normUri)} },
         |                "region": { "startLine": ${f.line} }
         |              }
         |            }
         |          ]
         |        }""".stripMargin
    }

    val fuzzResultObjs = fuzzReports.flatMap { rep =>
      rep.exploited.map { m =>
        s"""        {
           |          "ruleId": "ERGO-FUZZ-BREACH",
           |          "level": "error",
           |          "message": { "text": ${escJson(s"[${rep.targetName}] ${m.id} (${m.category}): ${m.description} — ${m.detail}")} },
           |          "locations": [
           |            {
           |              "physicalLocation": {
           |                "artifactLocation": { "uri": ${escJson(normUri)} },
           |                "region": { "startLine": 1 }
           |              }
           |            }
           |          ]
           |        }""".stripMargin
      }
    }

    val allRules   = (staticRuleObjs :+ fuzzRuleObj).mkString(",\n")
    val allResults = (staticResultObjs ++ fuzzResultObjs).mkString(",\n")

    s"""{
       |  "$$schema": "https://json.schemastore.org/sarif-2.1.0.json",
       |  "version": "2.1.0",
       |  "runs": [
       |    {
       |      "tool": {
       |        "driver": {
       |          "name": "ergo-redteam-lab",
       |          "version": "0.5.0",
       |          "informationUri": "https://github.com/a-shannon/ergo-redteam-lab",
       |          "rules": [
       |$allRules
       |          ]
       |        }
       |      },
       |      "results": [
       |$allResults
       |      ]
       |    }
       |  ]
       |}
       |""".stripMargin
  }

  /** Machine-readable JSON report. */
  def toJson(
      target: String,
      ergoTreeBytesOpt: Option[Int],
      mainnetP2sOpt: Option[String],
      testnetP2sOpt: Option[String],
      staticFindings: Seq[StaticAnalyzer.StaticFinding],
      fuzzReports: Seq[RedTeamFuzzer.AuditReport] = Seq.empty
  ): String = {
    val sfJson = staticFindings.map { f =>
      s"""    {"ruleId": ${escJson(f.ruleId)}, "severity": ${escJson(f.severity.label)}, "line": ${f.line}, "title": ${escJson(f.title)}, "message": ${escJson(f.message)}, "remediation": ${escJson(f.remediation)}}"""
    }.mkString(",\n")

    val frJson = fuzzReports.map { r =>
      val exJson = r.exploited.map(m => escJson(s"${m.id}: ${m.description}")).mkString(", ")
      f"""    {"target": ${escJson(r.targetName)}, "ergoTreeBytes": ${r.ergoTreeBytes}, "honestVerified": ${r.honestVerified}, "honestCost": ${r.honestCost}, "hardeningScorePct": ${r.hardeningScorePct}%.1f, "blocked": ${r.blocked.size}, "applicable": ${r.applicable.size}, "breaches": [$exJson]}"""
    }.mkString(",\n")

    s"""{
       |  "tool": "ergo-redteam-lab",
       |  "version": "0.5.0",
       |  "target": ${escJson(target)},
       |  "compiled": ${ergoTreeBytesOpt.isDefined},
       |  "ergoTreeBytes": ${ergoTreeBytesOpt.map(_.toString).getOrElse("null")},
       |  "mainnetP2S": ${mainnetP2sOpt.map(escJson).getOrElse("null")},
       |  "testnetP2S": ${testnetP2sOpt.map(escJson).getOrElse("null")},
       |  "staticFindings": [
       |$sfJson
       |  ],
       |  "fuzzReports": [
       |$frJson
       |  ]
       |}
       |""".stripMargin
  }

  /** Standalone dark-mode HTML Audit Report. */
  def toHtml(
      target: String,
      ergoTreeBytesOpt: Option[Int],
      mainnetP2sOpt: Option[String],
      testnetP2sOpt: Option[String],
      staticFindings: Seq[StaticAnalyzer.StaticFinding],
      fuzzReports: Seq[RedTeamFuzzer.AuditReport] = Seq.empty
  ): String = {
    val staticRows = if (staticFindings.isEmpty) {
      """<tr><td colspan="4" style="color:#86efac;">No static eUTXO security issues detected across all 10 ERGO-SEC rules.</td></tr>"""
    } else {
      staticFindings.map { f =>
        val col = f.severity match {
          case StaticAnalyzer.Error   => "#fca5a5"
          case StaticAnalyzer.Warning => "#fde68a"
          case StaticAnalyzer.Note    => "#7dd3fc"
        }
        s"""<tr><td><code>${escHtml(f.ruleId)}</code></td><td style="color:$col;font-weight:700;">${f.severity.label}</td><td>L${f.line}</td><td><b>${escHtml(f.title)}</b><br>${escHtml(f.message)}<br><small style="color:#86efac;">Fix: ${escHtml(f.remediation)}</small></td></tr>"""
      }.mkString("\n")
    }

    val fuzzRows = if (fuzzReports.isEmpty) "" else {
      val rows = fuzzReports.map { r =>
        val col = if (r.exploited.isEmpty) "#86efac" else "#fca5a5"
        val br  = if (r.exploited.isEmpty) "None (100% hardened)" else r.exploited.map(_.id).mkString(", ")
        f"""<tr><td>${escHtml(r.targetName)}</td><td>${r.ergoTreeBytes} B</td><td style="color:$col;font-weight:700;">${r.hardeningScorePct}%.1f%% (${r.blocked.size}/${r.applicable.size})</td><td>${escHtml(br)}</td></tr>"""
      }.mkString("\n")
      s"""<h2>25-Mutator Adversarial Fuzzer Results</h2>
         |<table><thead><tr><th>Target</th><th>ErgoTree</th><th>Score</th><th>Breaches</th></tr></thead><tbody>$rows</tbody></table>""".stripMargin
    }

    s"""<!DOCTYPE html><html lang="en"><head><meta charset="UTF-8"><title>Ergo Red-Team Audit Report — ${escHtml(target)}</title>
       |<style>body{font-family:system-ui,sans-serif;background:#0b0f1a;color:#f1f5f9;margin:0;padding:28px;}
       |.wrap{max-width:1040px;margin:0 auto;}h1{margin:0 0 8px;}h2{margin-top:26px;}
       |.meta{background:#111a2e;border:1px solid #24355a;border-radius:12px;padding:14px;font-family:monospace;font-size:13px;}
       |table{width:100%;border-collapse:collapse;margin-top:12px;background:#111a2e;border-radius:10px;overflow:hidden;}
       |th,td{padding:10px 12px;border-bottom:1px solid #22304f;text-align:left;vertical-align:top;font-size:13px;}
       |th{background:#182442;color:#94a3b8;text-transform:uppercase;font-size:11px;}</style></head>
       |<body><div class="wrap"><h1>Ergo Red-Team Security Audit Report</h1>
       |<div class="meta">Target: <b>${escHtml(target)}</b><br>
       |Sigma v6 ErgoTree: <b>${ergoTreeBytesOpt.map(b => s"$b bytes").getOrElse("Not compiled / template constants missing")}</b><br>
       |Testnet P2S: <code>${escHtml(testnetP2sOpt.getOrElse("n/a"))}</code><br>
       |Mainnet P2S: <code>${escHtml(mainnetP2sOpt.getOrElse("n/a"))}</code></div>
       |<h2>Static &amp; Compiled AST Security Analysis (18 Rules)</h2>
       |<table><thead><tr><th>Rule</th><th>Severity</th><th>Line</th><th>Finding &amp; Remediation</th></tr></thead><tbody>$staticRows</tbody></table>
       |$fuzzRows
       |</div></body></html>""".stripMargin
  }

  /** Multi-file aggregated SARIF 2.1.0 report for `audit-dir` CI scans. */
  def toMultiSarif210(fileFindings: Seq[(String, Seq[StaticAnalyzer.StaticFinding])]): String = {
    val staticRuleObjs = (StaticAnalyzer.AllRules ++ ErgoTreeAstAnalyzer.AstRules).map { r =>
      s"""        {
         |          "id": ${escJson(r.ruleId)},
         |          "name": ${escJson(r.title)},
         |          "shortDescription": { "text": ${escJson(r.title)} },
         |          "fullDescription": { "text": ${escJson(r.shortHelp)} },
         |          "defaultConfiguration": { "level": ${escJson(r.severity.sarifLevel)} }
         |        }""".stripMargin
    }.mkString(",\n")

    val allResults = fileFindings.flatMap { case (uri, findings) =>
      val normUri = uri.replace("\\", "/")
      findings.map { f =>
        s"""        {
           |          "ruleId": ${escJson(f.ruleId)},
           |          "level": ${escJson(f.severity.sarifLevel)},
           |          "message": { "text": ${escJson(s"${f.title}: ${f.message} Fix: ${f.remediation}")} },
           |          "locations": [
           |            {
           |              "physicalLocation": {
           |                "artifactLocation": { "uri": ${escJson(normUri)} },
           |                "region": { "startLine": ${f.line} }
           |              }
           |            }
           |          ]
           |        }""".stripMargin
      }
    }.mkString(",\n")

    s"""{
       |  "$$schema": "https://json.schemastore.org/sarif-2.1.0.json",
       |  "version": "2.1.0",
       |  "runs": [
       |    {
       |      "tool": {
       |        "driver": {
       |          "name": "ergo-redteam-lab",
       |          "version": "0.5.0",
       |          "informationUri": "https://github.com/a-shannon/ergo-redteam-lab",
       |          "rules": [
       |$staticRuleObjs
       |          ]
       |        }
       |      },
       |      "results": [
       |$allResults
       |      ]
       |    }
       |  ]
       |}
       |""".stripMargin
  }

  /** Multi-file aggregated JSON report for `audit-dir`. */
  def toMultiJson(rootDir: String, fileFindings: Seq[(String, Option[Int], Seq[StaticAnalyzer.StaticFinding])]): String = {
    val entries = fileFindings.map { case (uri, bytesOpt, fs) =>
      val fJson = fs.map { f =>
        s"""{"ruleId": ${escJson(f.ruleId)}, "severity": ${escJson(f.severity.label)}, "line": ${f.line}, "title": ${escJson(f.title)}}"""
      }.mkString(", ")
      s"""    {"file": ${escJson(uri.replace("\\", "/"))}, "ergoTreeBytes": ${bytesOpt.map(_.toString).getOrElse("null")}, "findingsCount": ${fs.size}, "findings": [$fJson]}"""
    }.mkString(",\n")
    s"""{
       |  "tool": "ergo-redteam-lab",
       |  "version": "0.5.0",
       |  "rootDirectory": ${escJson(rootDir.replace("\\", "/"))},
       |  "filesScanned": ${fileFindings.size},
       |  "totalFindings": ${fileFindings.map(_._3.size).sum},
       |  "files": [
       |$entries
       |  ]
       |}
       |""".stripMargin
  }

  /** Multi-file standalone HTML report for `audit-dir`. */
  def toMultiHtml(rootDir: String, fileFindings: Seq[(String, Option[Int], Seq[StaticAnalyzer.StaticFinding])]): String = {
    val rows = fileFindings.flatMap { case (uri, _, fs) =>
      if (fs.isEmpty) {
        Seq(s"""<tr><td><code>${escHtml(uri)}</code></td><td style="color:#86efac;font-weight:700;">CLEAN</td><td>-</td><td>0 findings across 18 source + AST rules.</td></tr>""")
      } else {
        fs.map { f =>
          val col = f.severity match {
            case StaticAnalyzer.Error   => "#fca5a5"
            case StaticAnalyzer.Warning => "#fde68a"
            case StaticAnalyzer.Note    => "#7dd3fc"
          }
          s"""<tr><td><code>${escHtml(uri)}</code></td><td style="color:$col;font-weight:700;">${f.severity.label} (${escHtml(f.ruleId)})</td><td>L${f.line}</td><td><b>${escHtml(f.title)}</b><br>${escHtml(f.message)}</td></tr>"""
        }
      }
    }.mkString("\n")
    s"""<!DOCTYPE html><html lang="en"><head><meta charset="UTF-8"><title>Ergo Red-Team Directory Audit — ${escHtml(rootDir)}</title>
       |<style>body{font-family:system-ui,sans-serif;background:#0b0f1a;color:#f1f5f9;margin:0;padding:28px;}
       |.wrap{max-width:1100px;margin:0 auto;}table{width:100%;border-collapse:collapse;margin-top:14px;background:#111a2e;}
       |th,td{padding:9px 12px;border-bottom:1px solid #22304f;text-align:left;vertical-align:top;font-size:13px;}
       |th{background:#182442;color:#94a3b8;text-transform:uppercase;font-size:11px;}</style></head>
       |<body><div class="wrap"><h1>Ergo Red-Team v0.4.0 — Directory Security Audit</h1>
       |<p>Root: <code>${escHtml(rootDir)}</code> · Files scanned: <b>${fileFindings.size}</b> · Total findings: <b>${fileFindings.map(_._3.size).sum}</b></p>
       |<table><thead><tr><th>Contract File</th><th>Status / Rule</th><th>Line</th><th>Detail</th></tr></thead><tbody>$rows</tbody></table>
       |</div></body></html>""".stripMargin
  }
}
