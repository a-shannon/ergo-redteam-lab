package ergo.redteam

import scorex.crypto.hash.Blake2b256
import scorex.util.encode.Base16
import sigma.Extensions.ArrayOps
import sigma.data.CAnyValue
import sigma.serialization.ErgoTreeSerializer
import sigmastate.interpreter.Interpreter.ScriptEnv

import java.net.URI
import java.net.http.{HttpClient, HttpRequest, HttpResponse}
import java.nio.charset.StandardCharsets
import java.nio.file.{Files, Path, Paths}
import java.time.Duration
import scala.jdk.CollectionConverters._
import scala.util.{Failure, Success, Try}

/**
  * CLI for `ergo-redteam-lab` v0.4.0:
  *   - `demo`: runs the full 25-mutator eUTXO Red-Team Fuzzer across all 6 Vulnerable vs 6 Hardened CTF contracts.
  *   - `audit-file <path.es> [--env k=hex|long ...] [--config .ergoredteam.yml] [--fail-on-error] [--sarif out.sarif] [--report-json out.json] [--report-html out.html]`
  *   - `audit-dir <directory> [--config .ergoredteam.yml] [--fail-on-error] [--sarif out.sarif] [--report-json out.json] [--report-html out.html]`
  *       Recursively audits all `.es` files in a project and emits ONE aggregated multi-file SARIF 2.1.0 / JSON / HTML report.
  *   - `audit-live <P2S_or_boxId> [--network mainnet|testnet] [--api <url>] [--fail-on-error] [--sarif out.sarif] [--report-json out.json] [--report-html out.html]`
  *       Read-only live Explorer/Node inspector decoding any live Ergo Mainnet or Testnet boxId or P2S address directly at the AST bytecode level.
  *   - `audit-tree <ergoTreeHex>` / `audit-p2s <addr>`: offline bytecode AST structural audit.
  *   - `audit-ctf`: exports CTF fuzzer reports in SARIF/JSON/HTML.
  *   - `node-parity <nodeBaseUrl>`: verifies all 6 Hardened Sigma v6 contracts 100% byte-for-byte against `ergo-6.0.3.jar`.
  */
object RedTeamLabApp {

  final case class RedTeamConfig(
      ignoreRules: Set[String] = Set.empty,
      excludePaths: Seq[String] = Seq.empty,
      failOnError: Option[Boolean] = None
  )

  final case class LiveBoxMeta(
      ergoTreeHex: String,
      valueNano: Option[Long],
      creationHeight: Option[Int],
      assetsCount: Int
  )

  def main(args: Array[String]): Unit = {
    args.headOption.getOrElse("demo").toLowerCase match {
      case "demo"        => runDemo()
      case "audit-file"  => runAuditFile(args.drop(1))
      case "audit-dir"   => runAuditDir(args.drop(1))
      case "audit-live"  => runAuditLive(args.drop(1))
      case "audit-tree"  => runAuditTree(args.drop(1))
      case "audit-p2s"   => runAuditP2S(args.drop(1))
      case "init-fuzz"   => runInitFuzz(args.drop(1))
      case "audit-ctf"   => runAuditCtf(args.drop(1))
      case "node-parity" => runNodeParity(args.drop(1))
      case other =>
        System.err.println(s"Unknown command: $other (expected demo | audit-file | audit-dir | audit-live | audit-tree | audit-p2s | init-fuzz | audit-ctf | node-parity)")
        sys.exit(1)
    }
  }

  private def runDemo(): Unit = {
    println("=============================================================================================")
    println("  ERGO RED-TEAM LAB v0.5.0 — 25-MUTATOR FUZZER, 18-RULE SOURCE+AST AUDITOR, LIVE P2S & INIT-FUZZ")
    println("=============================================================================================")
    val pairs = WargameCatalog.buildAllChallenges()
    pairs.foreach { ch =>
      val vRep = RedTeamFuzzer.audit(ch.vulnerableScenario)
      val hRep = RedTeamFuzzer.audit(ch.hardenedScenario)
      println(f"\n[${ch.id}] ${ch.title} (${ch.vulnerabilityClass})")
      println(f"  VULNERABLE: score=${vRep.hardeningScorePct}%5.1f%% (${vRep.blocked.size}/${vRep.applicable.size} blocked) | BREACHES: ${vRep.exploited.map(_.id).mkString(", ")}")
      println(f"  HARDENED:   score=${hRep.hardeningScorePct}%5.1f%% (${hRep.blocked.size}/${hRep.applicable.size} blocked) | ErgoTree=${hRep.ergoTreeBytes}%3d B | Cost=${hRep.honestCost}%4d")
    }
  }

  private[redteam] def parseConfig(yamlText: String): RedTeamConfig = {
    val ignore  = scala.collection.mutable.HashSet.empty[String]
    val exclude = scala.collection.mutable.ArrayBuffer.empty[String]
    var failOpt = Option.empty[Boolean]
    var section = ""
    yamlText.replace("\r\n", "\n").split("\n").foreach { raw =>
      val line = raw.indexOf('#') match { case i if i >= 0 => raw.substring(0, i); case _ => raw }
      val t = line.trim
      if (t.nonEmpty) {
        if (t.startsWith("ignore-rules:")) {
          section = "ignore"
          val rest = t.stripPrefix("ignore-rules:").trim.stripPrefix("[").stripSuffix("]")
          rest.split(",").map(_.trim.stripPrefix("\"").stripSuffix("\"").stripPrefix("'").stripSuffix("'")).filter(_.nonEmpty).foreach(ignore += _)
        } else if (t.startsWith("exclude:")) {
          section = "exclude"
          val rest = t.stripPrefix("exclude:").trim.stripPrefix("[").stripSuffix("]")
          rest.split(",").map(_.trim.stripPrefix("\"").stripSuffix("\"").stripPrefix("'").stripSuffix("'")).filter(_.nonEmpty).foreach(exclude += _)
        } else if (t.startsWith("fail-on-error:")) {
          section = ""
          val v = t.stripPrefix("fail-on-error:").trim.toLowerCase
          if (v == "true" || v == "false") failOpt = Some(v == "true")
        } else if (t.startsWith("-")) {
          val item = t.stripPrefix("-").trim.stripPrefix("\"").stripSuffix("\"").stripPrefix("'").stripSuffix("'")
          if (item.nonEmpty) {
            if (section == "ignore") ignore += item
            else if (section == "exclude") exclude += item
          }
        }
      }
    }
    RedTeamConfig(ignore.toSet, exclude.toSeq, failOpt)
  }

  private def loadConfig(flags: Map[String, String], defaultBaseDir: Option[Path] = None): RedTeamConfig = {
    val cfgPathOpt = flags.get("--config").map(Paths.get(_)).orElse {
      defaultBaseDir.map(_.resolve(".ergoredteam.yml")).filter(Files.exists(_))
    }
    cfgPathOpt.filter(Files.exists(_)).map { p =>
      parseConfig(new String(Files.readAllBytes(p), StandardCharsets.UTF_8))
    }.getOrElse(RedTeamConfig())
  }

  private[redteam] def parseLiveBoxJson(json: String): Either[String, LiveBoxMeta] = {
    val treeOpt = """"ergoTree"\s*:\s*"([0-9a-fA-F]+)"""".r.findFirstMatchIn(json).map(_.group(1))
    treeOpt match {
      case None => Left("Response JSON did not contain an `ergoTree` hex field.")
      case Some(treeHex) =>
        val valOpt = """"value"\s*:\s*"?(\d+)"?""".r.findFirstMatchIn(json).flatMap(m => Try(m.group(1).toLong).toOption)
        val chOpt  = """"creationHeight"\s*:\s*(\d+)""".r.findFirstMatchIn(json).flatMap(m => Try(m.group(1).toInt).toOption)
        val assetsCnt = """"tokenId"\s*:""".r.findAllIn(json).size
        Right(LiveBoxMeta(treeHex, valOpt, chOpt, assetsCnt))
    }
  }

  private def parseFlags(args: Array[String]): (Seq[String], Map[String, String], Seq[String], Boolean) = {
    val positional = scala.collection.mutable.ArrayBuffer.empty[String]
    val flags      = scala.collection.mutable.Map.empty[String, String]
    val envPairs   = scala.collection.mutable.ArrayBuffer.empty[String]
    var failOnErr  = false
    var i          = 0
    while (i < args.length) {
      args(i) match {
        case "--fail-on-error" => failOnErr = true; i += 1
        case "--env" if i + 1 < args.length =>
          envPairs += args(i + 1); i += 2
        case f @ ("--sarif" | "--report-json" | "--report-html" | "--config" | "--network" | "--api" | "--out") if i + 1 < args.length =>
          flags(f) = args(i + 1); i += 2
        case other =>
          positional += other; i += 1
      }
    }
    (positional.toSeq, flags.toMap, envPairs.toSeq, failOnErr)
  }

  private def parseEnvPairs(pairs: Seq[String]): ScriptEnv =
    pairs.map { kv =>
      val idx = kv.indexOf('=')
      require(idx > 0, s"Invalid --env entry '$kv' (expected key=value)")
      val k = kv.substring(0, idx)
      val v = kv.substring(idx + 1)
      if (v.startsWith("0x")) k -> CAnyValue(Base16.decode(v.drop(2)).get.toColl)
      else if (v.endsWith("L") || v.forall(c => c.isDigit || c == '-')) k -> CAnyValue(v.stripSuffix("L").toLong)
      else k -> CAnyValue(Base16.decode(v).get.toColl)
    }.toMap

  private def writeFile(pathStr: String, content: String): Unit = {
    val p = Paths.get(pathStr)
    if (p.getParent != null) Files.createDirectories(p.getParent)
    Files.write(p, content.getBytes(StandardCharsets.UTF_8))
    println(s"  Wrote report -> $pathStr (${content.length} chars)")
  }

  private def runAuditFile(args: Array[String]): Unit = {
    val (pos, flags, envPairs, failOnErr) = parseFlags(args)
    val filePath = pos.headOption.getOrElse {
      System.err.println("Usage: audit-file <path.es> [--env key=0xHEX|123L] [--fail-on-error] [--sarif out.sarif] [--report-json out.json] [--report-html out.html]")
      sys.exit(1)
    }
    val source = new String(Files.readAllBytes(Paths.get(filePath)), StandardCharsets.UTF_8)
    val env    = parseEnvPairs(envPairs)

    println("=============================================================================================")
    println(s"  ERGO RED-TEAM AUDIT — $filePath")
    println("=============================================================================================")

    val compiledTry = Try(WargameCatalog.compileV6(source, env))
    val (bytesOpt, mainOpt, testOpt, astFindings) = compiledTry match {
      case Success((tree, bytes)) =>
        val m   = WargameCatalog.p2sAddress(tree, mainnet = true)
        val t   = WargameCatalog.p2sAddress(tree, mainnet = false)
        val ast = ErgoTreeAstAnalyzer.analyzeTree(tree, Some(bytes))
        println(s"  [COMPILE] Sigma v6 (treeVersion=3) OK | ErgoTree = ${bytes.length} bytes | Constants = ${ast.profile.constantsCount}")
        println(s"  [AST]     Capabilities: ${if (ast.profile.primitives.isEmpty) "none" else ast.profile.primitives.mkString(", ")}")
        println(s"  [P2S]     Testnet: $t")
        println(s"  [P2S]     Mainnet: $m")
        (Some(bytes.length), Some(m), Some(t), ast.findings)
      case Failure(ex) =>
        println(s"  [COMPILE] Skipped/Error (pass --env for template constants): ${ex.getMessage}")
        (None, None, None, Seq.empty)
    }

    val cfg = loadConfig(flags, Option(Paths.get(filePath).toAbsolutePath.getParent))
    val staticFindings = StaticAnalyzer.analyze(source)
    // Deduplicate overlapping AST rules when source rule already fired on same root cause
    val dedupAst = astFindings.filterNot { af =>
      (af.ruleId == "ERGO-AST-003" && staticFindings.exists(_.ruleId == "ERGO-SEC-002")) ||
      (af.ruleId == "ERGO-AST-004" && staticFindings.exists(_.ruleId == "ERGO-SEC-001")) ||
      (af.ruleId == "ERGO-AST-008" && staticFindings.exists(_.ruleId == "ERGO-SEC-009"))
    }
    val findings = (staticFindings ++ dedupAst).filterNot(f => cfg.ignoreRules.contains(f.ruleId))
    val errCount = findings.count(_.severity == StaticAnalyzer.Error)
    val wrnCount = findings.count(_.severity == StaticAnalyzer.Warning)
    println(s"  [AUDIT]   ${findings.size} finding(s): $errCount ERROR(s), $wrnCount WARNING(s) (${staticFindings.size} source + ${dedupAst.size} AST)")
    findings.foreach { f =>
      println(f"    [${f.severity.label}%-7s] ${f.ruleId} (L${f.line}%d) ${f.title}: ${f.message}")
      println(s"              Fix: ${f.remediation}")
    }

    flags.get("--sarif").foreach(p => writeFile(p, AuditReporters.toSarif210(filePath, findings)))
    flags.get("--report-json").foreach(p => writeFile(p, AuditReporters.toJson(filePath, bytesOpt, mainOpt, testOpt, findings)))
    flags.get("--report-html").foreach(p => writeFile(p, AuditReporters.toHtml(filePath, bytesOpt, mainOpt, testOpt, findings)))

    val effectiveFail = failOnErr || cfg.failOnError.getOrElse(false)
    if (effectiveFail && errCount > 0) {
      System.err.println(s"[FAIL] --fail-on-error triggered with $errCount ERROR finding(s).")
      sys.exit(2)
    }
  }

  private def runAuditDir(args: Array[String]): Unit = {
    val (pos, flags, envPairs, failOnErr) = parseFlags(args)
    val rootStr = pos.headOption.getOrElse {
      System.err.println("Usage: audit-dir <directory> [--config .ergoredteam.yml] [--fail-on-error] [--sarif out.sarif] [--report-json out.json] [--report-html out.html]")
      sys.exit(1)
    }
    val rootPath = Paths.get(rootStr).toAbsolutePath.normalize()
    require(Files.isDirectory(rootPath), s"Not a directory: $rootPath")
    val cfg = loadConfig(flags, Some(rootPath))
    val env = parseEnvPairs(envPairs)

    val stream = Files.walk(rootPath)
    val esFiles = try {
      stream.iterator().asScala.filter { p =>
        val rel = rootPath.relativize(p).toString.replace("\\", "/")
        Files.isRegularFile(p) &&
        rel.endsWith(".es") &&
        !rel.contains("/target/") && !rel.startsWith("target/") && !rel.contains("/.git/") &&
        !cfg.excludePaths.exists(ex => rel.contains(ex))
      }.toSeq.sortBy(_.toString)
    } finally { stream.close() }

    println("=============================================================================================")
    println(s"  ERGO RED-TEAM DIRECTORY AUDIT v0.4.0 — $rootStr (${esFiles.size} .es file(s))")
    println("=============================================================================================")
    if (cfg.ignoreRules.nonEmpty) println(s"  [CONFIG]  Ignoring rules: ${cfg.ignoreRules.toSeq.sorted.mkString(", ")}")

    val collected = esFiles.map { p =>
      val rel = rootPath.relativize(p).toString.replace("\\", "/")
      val src = new String(Files.readAllBytes(p), StandardCharsets.UTF_8)
      val (bytesOpt, astFs) = Try(WargameCatalog.compileV6(src, env)) match {
        case Success((tree, bytes)) => (Some(bytes.length), ErgoTreeAstAnalyzer.analyzeTree(tree, Some(bytes)).findings)
        case Failure(_)             => (None, Seq.empty)
      }
      val srcFs = StaticAnalyzer.analyze(src)
      val dedupAst = astFs.filterNot { af =>
        (af.ruleId == "ERGO-AST-003" && srcFs.exists(_.ruleId == "ERGO-SEC-002")) ||
        (af.ruleId == "ERGO-AST-004" && srcFs.exists(_.ruleId == "ERGO-SEC-001")) ||
        (af.ruleId == "ERGO-AST-008" && srcFs.exists(_.ruleId == "ERGO-SEC-009"))
      }
      val fs = (srcFs ++ dedupAst).filterNot(f => cfg.ignoreRules.contains(f.ruleId))
      val errs = fs.count(_.severity == StaticAnalyzer.Error)
      val wrns = fs.count(_.severity == StaticAnalyzer.Warning)
      val tag  = if (errs > 0) s"FAIL($errs ERR, $wrns WRN)" else if (wrns > 0) s"WARN($wrns WRN)" else "CLEAN"
      println(f"  [$tag%-16s] $rel%-44s | bytes=${bytesOpt.map(_.toString).getOrElse("tmpl")}%-5s | rules=${fs.map(_.ruleId).mkString(",")}")
      (rel, bytesOpt, fs)
    }

    val totalErrs = collected.flatMap(_._3).count(_.severity == StaticAnalyzer.Error)
    val totalWrns = collected.flatMap(_._3).count(_.severity == StaticAnalyzer.Warning)
    println(s"  [SUMMARY] Files=${collected.size} | Total ERRORs=$totalErrs | Total WARNINGs=$totalWrns")

    flags.get("--sarif").foreach(p => writeFile(p, AuditReporters.toMultiSarif210(collected.map(x => (x._1, x._3)))))
    flags.get("--report-json").foreach(p => writeFile(p, AuditReporters.toMultiJson(rootStr, collected)))
    flags.get("--report-html").foreach(p => writeFile(p, AuditReporters.toMultiHtml(rootStr, collected)))

    val effectiveFail = failOnErr || cfg.failOnError.getOrElse(false)
    if (effectiveFail && totalErrs > 0) {
      System.err.println(s"[FAIL] --fail-on-error triggered with $totalErrs ERROR finding(s) across ${collected.size} file(s).")
      sys.exit(2)
    }
  }

  private def httpGet(url: String): Try[String] = Try {
    val client = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(8)).followRedirects(HttpClient.Redirect.NORMAL).build()
    val req    = HttpRequest.newBuilder(URI.create(url)).timeout(Duration.ofSeconds(10)).GET().build()
    val res    = client.send(req, HttpResponse.BodyHandlers.ofString())
    if (res.statusCode() != 200) throw new RuntimeException(s"HTTP ${res.statusCode()} from $url")
    res.body()
  }

  private def runAuditLive(args: Array[String]): Unit = {
    val (pos, flags, _, failOnErr) = parseFlags(args)
    val target = pos.headOption.getOrElse {
      System.err.println("Usage: audit-live <P2S_or_boxId> [--network mainnet|testnet] [--api <url>] [--fail-on-error] [--sarif out.sarif] [--report-json out.json] [--report-html out.html]")
      sys.exit(1)
    }
    val isBoxId = target.matches("^[0-9a-fA-F]{64}$")
    if (isBoxId) {
      val net     = flags.getOrElse("--network", "mainnet").toLowerCase
      val apiBase = flags.getOrElse("--api", if (net == "testnet") "https://api-testnet.ergoplatform.com" else "https://api.ergoplatform.com").stripSuffix("/")
      val bodyTry = httpGet(s"$apiBase/api/v1/boxes/$target").recoverWith { case _ => httpGet(s"$apiBase/blockchain/box/byId/$target") }
      val body = bodyTry.getOrElse {
        System.err.println(s"[FAIL] Could not fetch boxId $target from $apiBase (check --network or --api).")
        sys.exit(1)
      }
      parseLiveBoxJson(body) match {
        case Left(err) =>
          System.err.println(s"[FAIL] $err")
          sys.exit(1)
        case Right(meta) =>
          val bytes = Base16.decode(meta.ergoTreeHex).get
          val tree  = ErgoTreeSerializer.DefaultSerializer.deserializeErgoTree(bytes)
          println(s"  [LIVE BOX]  api=$apiBase | boxId=${target.take(16)}... | value=${meta.valueNano.map(v => f"${v / 1e9}%.4f ERG").getOrElse("?")} | creationHeight=${meta.creationHeight.getOrElse(-1)} | tokens=${meta.assetsCount}")
          emitBytecodeReport(s"LIVE($net):box:${target.take(16)}...", tree, bytes, flags, failOnErr)
      }
    } else {
      val (tree, bytes, detectedNet) = ErgoTreeAstAnalyzer.decodeAddressToTree(target)
      val net     = flags.getOrElse("--network", detectedNet).toLowerCase
      val apiBase = flags.getOrElse("--api", if (net == "testnet") "https://api-testnet.ergoplatform.com" else "https://api.ergoplatform.com").stripSuffix("/")
      val liveCnt = httpGet(s"$apiBase/api/v1/boxes/unspent/byAddress/$target?limit=1")
        .toOption
        .flatMap(b => """"total"\s*:\s*(\d+)""".r.findFirstMatchIn(b).map(_.group(1)))
        .getOrElse("offline/n-a")
      println(s"  [LIVE P2S]  network=$net | api=$apiBase | unspentBoxes=$liveCnt")
      emitBytecodeReport(s"LIVE($net):P2S:${target.take(18)}...", tree, bytes, flags, failOnErr)
    }
  }

  private def runAuditTree(args: Array[String]): Unit = {
    val (pos, flags, _, failOnErr) = parseFlags(args)
    val hex = pos.headOption.getOrElse {
      System.err.println("Usage: audit-tree <ergoTreeHex> [--fail-on-error] [--sarif out.sarif] [--report-json out.json] [--report-html out.html]")
      sys.exit(1)
    }
    val bytes   = Base16.decode(hex.stripPrefix("0x")).get
    val tree    = ErgoTreeSerializer.DefaultSerializer.deserializeErgoTree(bytes)
    emitBytecodeReport("ergoTreeHex", tree, bytes, flags, failOnErr)
  }

  private def runAuditP2S(args: Array[String]): Unit = {
    val (pos, flags, _, failOnErr) = parseFlags(args)
    val addr = pos.headOption.getOrElse {
      System.err.println("Usage: audit-p2s <ergoP2SAddress> [--fail-on-error] [--sarif out.sarif] [--report-json out.json] [--report-html out.html]")
      sys.exit(1)
    }
    val (tree, bytes, net) = ErgoTreeAstAnalyzer.decodeAddressToTree(addr)
    emitBytecodeReport(s"P2S($net):${addr.take(18)}...", tree, bytes, flags, failOnErr)
  }

  private def emitBytecodeReport(
      targetLabel: String,
      tree: sigma.ast.ErgoTree,
      bytes: Array[Byte],
      flags: Map[String, String],
      failOnErr: Boolean
  ): Unit = {
    val testP2s = WargameCatalog.p2sAddress(tree, mainnet = false)
    val mainP2s = WargameCatalog.p2sAddress(tree, mainnet = true)
    val ast     = ErgoTreeAstAnalyzer.analyzeTree(tree, Some(bytes))
    val errCnt  = ast.findings.count(_.severity == StaticAnalyzer.Error)
    val wrnCnt  = ast.findings.count(_.severity == StaticAnalyzer.Warning)
    println("=============================================================================================")
    println(s"  ERGO RED-TEAM COMPILED BYTECODE / AST AUDIT — $targetLabel")
    println("=============================================================================================")
    println(s"  [ERGO-TREE] bytes=${ast.profile.bytes} | headerVersion=${ast.profile.headerVersion} | constants=${ast.profile.constantsCount} | segregated=${ast.profile.isConstantSegregated}")
    println(s"  [AST CAPS]  ${if (ast.profile.primitives.isEmpty) "none" else ast.profile.primitives.mkString(", ")}")
    println(s"  [TESTNET]   $testP2s")
    println(s"  [MAINNET]   $mainP2s")
    println(s"  [AST AUDIT] ${ast.findings.size} finding(s): $errCnt ERROR(s), $wrnCnt WARNING(s)")
    ast.findings.foreach { f =>
      println(f"    [${f.severity.label}%-7s] ${f.ruleId} ${f.title}: ${f.message}")
      println(s"              Fix: ${f.remediation}")
    }
    flags.get("--sarif").foreach(p => writeFile(p, AuditReporters.toSarif210(targetLabel, ast.findings)))
    flags.get("--report-json").foreach(p => writeFile(p, AuditReporters.toJson(targetLabel, Some(bytes.length), Some(mainP2s), Some(testP2s), ast.findings)))
    flags.get("--report-html").foreach(p => writeFile(p, AuditReporters.toHtml(targetLabel, Some(bytes.length), Some(mainP2s), Some(testP2s), ast.findings)))
    if (failOnErr && errCnt > 0) {
      System.err.println(s"[FAIL] --fail-on-error triggered with $errCnt AST ERROR finding(s).")
      sys.exit(2)
    }
  }

  private def runAuditCtf(args: Array[String]): Unit = {
    val (_, flags, _, _) = parseFlags(args)
    val pairs   = WargameCatalog.buildAllChallenges()
    val reports = pairs.flatMap(ch => Seq(RedTeamFuzzer.audit(ch.vulnerableScenario), RedTeamFuzzer.audit(ch.hardenedScenario)))
    println(s"  Audited ${reports.size} CTF scenarios (${reports.count(_.exploited.nonEmpty)} vulnerable breached, ${reports.count(_.exploited.isEmpty)} hardened 100%).")
    flags.get("--sarif").foreach(p => writeFile(p, AuditReporters.toSarif210("src/main/scala/ergo/redteam/WargameCatalog.scala", Seq.empty, reports)))
    flags.get("--report-json").foreach(p => writeFile(p, AuditReporters.toJson("CTF-Wargame-Suite", None, None, None, Seq.empty, reports)))
    flags.get("--report-html").foreach(p => writeFile(p, AuditReporters.toHtml("CTF-Wargame-Suite", None, None, None, Seq.empty, reports)))
  }

  private def runInitFuzz(args: Array[String]): Unit = {
    val (pos, flags, envPairs, _) = parseFlags(args)
    val filePath = pos.headOption.getOrElse {
      System.err.println("Usage: init-fuzz <path.es> [--out path/to/Spec.scala] [--env key=0xHEX|123L]")
      sys.exit(1)
    }
    val source  = new String(Files.readAllBytes(Paths.get(filePath)), StandardCharsets.UTF_8)
    val env     = parseEnvPairs(envPairs)
    val astCaps = Try(WargameCatalog.compileV6(source, env))
      .map { case (tree, bytes) => ErgoTreeAstAnalyzer.analyzeTree(tree, Some(bytes)).profile.primitives }
      .getOrElse(Seq.empty)
    val (spec, scalaCode) = FuzzHarnessGenerator.generateScalaTest(filePath, source, astCaps)
    val outPath = flags.getOrElse("--out", s"${spec.className}.scala")
    writeFile(outPath, scalaCode)
    println(s"  [INIT-FUZZ ✔] Generated 25-mutator ScalaTest harness -> $outPath (${spec.className})")
    println(s"  [DETECTED]    dataInputs=${spec.usesDataInputs} | tokens=${spec.usesTokens} | avlTree=${spec.usesAvlTree} | getVar=${spec.usesGetVar} | regs=${if (spec.registerRefs.isEmpty) "none" else spec.registerRefs.mkString(", ")}")
  }

  private def jsonString(s: String): String =
    "\"" + s.replace("\\", "\\\\").replace("\"", "\\\"").replace("\n", "\\n").replace("\r", "") + "\""

  private def runNodeParity(args: Array[String]): Unit = {
    val nodeUrl = args.headOption.getOrElse("http://127.0.0.1:9052").stripSuffix("/")
    val h32     = Base16.encode(Blake2b256.hash("REDTEAM_PARITY_CONST_32B".getBytes("UTF-8")))

    val contracts = Seq(
      "PayoutEscrow_Hard" -> s"""{\n  val sellerHash = fromBase16("$h32")\n  val price = 5000000000L\n${WargameCatalog.PayoutEscrowHard.stripPrefix("{")}""",
      "CounterVault_Hard" -> s"""{\n  val nftId = fromBase16("$h32")\n${WargameCatalog.CounterVaultHard.stripPrefix("{")}""",
      "RentRefresh_Hard"  -> s"""{\n  val nftId = fromBase16("$h32")\n${WargameCatalog.RentRefreshHard.stripPrefix("{")}""",
      "OracleVault_Hard"  -> s"""{\n  val oracleNftId = fromBase16("$h32")\n  val targetPrice = 100000L\n  val beneficiaryHash = fromBase16("$h32")\n${WargameCatalog.OracleVaultHard.stripPrefix("{")}""",
      "Nullifier_Hard"    -> s"""{\n  val nftId = fromBase16("$h32")\n${WargameCatalog.NullifierVaultHard.stripPrefix("{")}""",
      "HashLock_Hard"     -> s"""{\n  val targetHash = fromBase16("$h32")\n  val recipientHash = fromBase16("$h32")\n${WargameCatalog.HashLockHard.stripPrefix("{")}"""
    )

    val client = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(5)).build()
    contracts.foreach { case (name, src) =>
      val (localTree, localBytes) = WargameCatalog.compileV6(src)
      val localHex                = Base16.encode(localBytes)
      val localAddr               = WargameCatalog.p2sAddress(localTree, mainnet = false)

      val req1 = HttpRequest
        .newBuilder(URI.create(s"$nodeUrl/script/p2sAddress"))
        .timeout(Duration.ofSeconds(10))
        .header("Content-Type", "application/json")
        .POST(HttpRequest.BodyPublishers.ofString(s"""{"source": ${jsonString(src)}, "treeVersion": 3}"""))
        .build()
      val res1 = client.send(req1, HttpResponse.BodyHandlers.ofString())
      require(res1.statusCode() == 200, s"/script/p2sAddress HTTP ${res1.statusCode()}: ${res1.body()}")
      val nodeAddr = """"address"\s*:\s*"([^"]+)"""".r.findFirstMatchIn(res1.body()).get.group(1)

      val req2 = HttpRequest.newBuilder(URI.create(s"$nodeUrl/script/addressToTree/$nodeAddr")).GET().build()
      val res2 = client.send(req2, HttpResponse.BodyHandlers.ofString())
      require(res2.statusCode() == 200, s"/script/addressToTree HTTP ${res2.statusCode()}: ${res2.body()}")
      val nodeTreeHex = """"tree"\s*:\s*"([0-9a-fA-F]+)"""".r.findFirstMatchIn(res2.body()).get.group(1)

      val exact = nodeTreeHex.equalsIgnoreCase(localHex) && nodeAddr == localAddr
      println(f"  [$name%-20s] exactByteMatch=$exact%-5s | bytes=${localBytes.length}%4d | testnetP2S=${nodeAddr.take(24)}...")
      require(exact, s"Parity mismatch for $name!")
    }
    println("ALL 6/6 HARDENED WARGAME CONTRACTS VERIFIED 100% BYTE-FOR-BYTE AGAINST OFFICIAL ERGO v6 REFERENCE NODE!")
  }
}
