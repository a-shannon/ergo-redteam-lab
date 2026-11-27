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
import java.nio.file.{Files, Paths}
import java.time.Duration
import scala.util.{Failure, Success, Try}

/**
  * CLI for `ergo-redteam-lab` v0.2.0:
  *   - `demo`: runs the full 25-mutator eUTXO Red-Team Fuzzer across all 6 Vulnerable vs 6 Hardened CTF contracts.
  *   - `audit-file <path.es> [--env k=hex|long ...] [--fail-on-error] [--sarif out.sarif] [--report-json out.json] [--report-html out.html]`
  *       Runs 10 static eUTXO security rules + Sigma v6 compilation (`treeVersion = 3`) on ANY external ErgoScript file!
  *   - `audit-tree <ergoTreeHex>`: inspects and deserializes ANY compiled ErgoTree hex, reporting header version, byte size & P2S addresses.
  *   - `audit-ctf [--sarif out.sarif] [--report-json out.json] [--report-html out.html]`: exports CTF fuzzer reports in SARIF/JSON/HTML.
  *   - `node-parity <nodeBaseUrl>`: verifies all 6 Hardened Sigma v6 contracts 100% byte-for-byte against `ergo-6.0.3.jar`.
  */
object RedTeamLabApp {

  def main(args: Array[String]): Unit = {
    args.headOption.getOrElse("demo").toLowerCase match {
      case "demo"        => runDemo()
      case "audit-file"  => runAuditFile(args.drop(1))
      case "audit-tree"  => runAuditTree(args.drop(1))
      case "audit-p2s"   => runAuditP2S(args.drop(1))
      case "audit-ctf"   => runAuditCtf(args.drop(1))
      case "node-parity" => runNodeParity(args.drop(1))
      case other =>
        System.err.println(s"Unknown command: $other (expected demo | audit-file <path.es> | audit-tree <hex> | audit-p2s <addr> | audit-ctf | node-parity <url>)")
        sys.exit(1)
    }
  }

  private def runDemo(): Unit = {
    println("=============================================================================================")
    println("  ERGO RED-TEAM LAB v0.2.0 — 25-MUTATOR eUTXO ADVERSARIAL FUZZER & AUDIT CLI (Sigma v6)")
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
        case f @ ("--sarif" | "--report-json" | "--report-html") if i + 1 < args.length =>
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

    val staticFindings = StaticAnalyzer.analyze(source)
    // Deduplicate overlapping AST rules when source rule already fired on same root cause
    val dedupAst = astFindings.filterNot { af =>
      (af.ruleId == "ERGO-AST-003" && staticFindings.exists(_.ruleId == "ERGO-SEC-002")) ||
      (af.ruleId == "ERGO-AST-004" && staticFindings.exists(_.ruleId == "ERGO-SEC-001"))
    }
    val findings = staticFindings ++ dedupAst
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

    if (failOnErr && errCount > 0) {
      System.err.println(s"[FAIL] --fail-on-error triggered with $errCount ERROR finding(s).")
      sys.exit(2)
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
