package ergo.redteam

import org.scalatest.flatspec.AnyFlatSpec
import org.scalatest.matchers.should.Matchers

import java.nio.charset.StandardCharsets
import java.nio.file.{Files, Paths}

class RedTeamLabSpec extends AnyFlatSpec with Matchers {

  "RedTeamFuzzer (25-Mutator eUTXO Adversarial Engine)" should
    "automatically exploit all 6 vulnerable CTF contracts and prove 100.0% hardening across all 6 hardened contracts" in {
      val challenges = WargameCatalog.buildAllChallenges()
      challenges.size shouldBe 6

      challenges.foreach { ch =>
        val vRep = RedTeamFuzzer.audit(ch.vulnerableScenario)
        val hRep = RedTeamFuzzer.audit(ch.hardenedScenario)

        withClue(s"${ch.id} vulnerable honest tx must pass: ") {
          vRep.honestVerified shouldBe true
        }
        withClue(s"${ch.id} hardened honest tx must pass: ") {
          hRep.honestVerified shouldBe true
        }
        withClue(s"${ch.id} vulnerable MUST be exploited by ${ch.expectedMutatorId} (got ${vRep.exploited.map(_.id)}): ") {
          vRep.exploited.map(_.id) should contain(ch.expectedMutatorId)
        }
        withClue(s"${ch.id} hardened MUST have 0 breaches (got ${hRep.exploited.map(_.id)}): ") {
          hRep.exploited shouldBe empty
          hRep.hardeningScorePct shouldBe 100.0
        }
        vRep.results.size shouldBe 25
        hRep.results.size shouldBe 25
      }
    }

  "StaticAnalyzer & AuditReporters (Drop-In ErgoScript Audit CLI)" should
    "flag ERGO-SEC-001/002/003 on examples/vulnerable_escrow.es, pass examples/hardened_escrow.es with 0 findings, and emit valid SARIF 2.1.0 / JSON / HTML" in {
      val vulnSrc = new String(Files.readAllBytes(Paths.get("examples/vulnerable_escrow.es")), StandardCharsets.UTF_8)
      val hardSrc = new String(Files.readAllBytes(Paths.get("examples/hardened_escrow.es")), StandardCharsets.UTF_8)

      val vulnFindings = StaticAnalyzer.analyze(vulnSrc)
      vulnFindings.map(_.ruleId) should contain allOf ("ERGO-SEC-001", "ERGO-SEC-002", "ERGO-SEC-003")

      val hardFindings = StaticAnalyzer.analyze(hardSrc)
      hardFindings shouldBe empty

      val (tree, bytes) = WargameCatalog.compileV6(hardSrc)
      bytes.length should be > 30
      val sarif = AuditReporters.toSarif210("examples/vulnerable_escrow.es", vulnFindings)
      sarif should include(""""version": "2.1.0"""")
      sarif should include("ERGO-SEC-001")
      sarif should include("ERGO-SEC-002")

      val json = AuditReporters.toJson("examples/hardened_escrow.es", Some(bytes.length), Some(WargameCatalog.p2sAddress(tree, mainnet = true)), Some(WargameCatalog.p2sAddress(tree, mainnet = false)), hardFindings)
      json should include(""""compiled": true""")

      val html = AuditReporters.toHtml("examples/vulnerable_escrow.es", None, None, None, vulnFindings)
      html should include("ERGO-SEC-001")
    }

  "ErgoTreeAstAnalyzer (Compiled Bytecode / P2S AST Auditor v0.3.0)" should
    "detect ERGO-AST-001/003/004 directly from deserialized ErgoTree bytecode & P2S addresses and pass hardened contracts cleanly" in {
      val vulnSrc = new String(Files.readAllBytes(Paths.get("examples/vulnerable_escrow.es")), StandardCharsets.UTF_8)
      val hardSrc = new String(Files.readAllBytes(Paths.get("examples/hardened_escrow.es")), StandardCharsets.UTF_8)

      val (vTree, vBytes) = WargameCatalog.compileV6(vulnSrc)
      val vP2s = WargameCatalog.p2sAddress(vTree, mainnet = false)
      val (decTree, decBytes, net) = ErgoTreeAstAnalyzer.decodeAddressToTree(vP2s)
      net shouldBe "testnet"
      decBytes shouldBe vBytes
      val vAst = ErgoTreeAstAnalyzer.analyzeTree(decTree, Some(decBytes))
      vAst.profile.primitives should contain allOf ("DataInputs", "GetVar")
      vAst.findings.map(_.ruleId) should contain allOf ("ERGO-AST-003", "ERGO-AST-004")

      val (hTree, hBytes) = WargameCatalog.compileV6(hardSrc)
      val hAst = ErgoTreeAstAnalyzer.analyzeTree(hTree, Some(hBytes))
      hAst.profile.primitives should contain allOf ("DataInputs", "Tokens", "SelfIdBinding")
      hAst.findings shouldBe empty

      val (tTree, tBytes) = WargameCatalog.compileV6("{ sigmaProp(true) }")
      val tAst = ErgoTreeAstAnalyzer.analyzeTree(tTree, Some(tBytes))
      tAst.findings.map(_.ruleId) should contain("ERGO-AST-001")
    }

  "RedTeamLabApp v0.4.0 (audit-dir, .ergoredteam.yml, audit-live parser & ERGO-AST-006..008)" should
    "parse config/Explorer JSON, aggregate multi-file SARIF 2.1.0, and flag unguarded AvlTree/DHTuple bytecode" in {
      val cfg = RedTeamLabApp.parseConfig(
        """# sample config
          |ignore-rules:
          |  - ERGO-AST-004
          |  - ERGO-SEC-010
          |exclude: [wip/, scratch]
          |fail-on-error: true
          |""".stripMargin
      )
      cfg.ignoreRules shouldBe Set("ERGO-AST-004", "ERGO-SEC-010")
      cfg.excludePaths shouldBe Seq("wip/", "scratch")
      cfg.failOnError shouldBe Some(true)

      val parsed = RedTeamLabApp.parseLiveBoxJson("""{"boxId":"aa","value":5000000000,"creationHeight":1926000,"ergoTree":"0008cd02","assets":[{"tokenId":"bb","amount":1}]}""")
      parsed.isRight shouldBe true
      parsed.toOption.get.ergoTreeHex shouldBe "0008cd02"
      parsed.toOption.get.valueNano shouldBe Some(5000000000L)
      parsed.toOption.get.assetsCount shouldBe 1

      val multiSarif = AuditReporters.toMultiSarif210(Seq(
        "examples/vulnerable_escrow.es" -> StaticAnalyzer.analyze(new String(Files.readAllBytes(Paths.get("examples/vulnerable_escrow.es")), StandardCharsets.UTF_8)),
        "examples/hardened_escrow.es"   -> StaticAnalyzer.analyze(new String(Files.readAllBytes(Paths.get("examples/hardened_escrow.es")), StandardCharsets.UTF_8))
      ))
      multiSarif should include(""""version": "0.6.0"""")
      multiSarif should include("ERGO-AST-006")
      multiSarif should include("ERGO-AST-008")
      multiSarif should include("examples/vulnerable_escrow.es")

      // ERGO-AST-008: unguarded proveDHTuple in bytecode without NEQ/Exponentiate
      val (dhTree, dhBytes) = WargameCatalog.compileV6(
        """{
          |  val g = SELF.R4[GroupElement].get
          |  val h = SELF.R5[GroupElement].get
          |  val u = SELF.R6[GroupElement].get
          |  val v = SELF.R7[GroupElement].get
          |  proveDHTuple(g, h, u, v)
          |}""".stripMargin
      )
      ErgoTreeAstAnalyzer.analyzeTree(dhTree, Some(dhBytes)).findings.map(_.ruleId) should contain("ERGO-AST-008")

      // ERGO-AST-006: AvlTree mutation without propositionBytes check
      val (avlTree, avlBytes) = WargameCatalog.compileV6(
        """{
          |  val t = SELF.R4[AvlTree].get
          |  val k = getVar[Coll[Byte]](0).getOrElse(Coll[Byte]())
          |  val p = getVar[Coll[Byte]](1).getOrElse(Coll[Byte]())
          |  val n = t.insert(Coll((k, Coll(1.toByte))), p)
          |  sigmaProp(n.isDefined && OUTPUTS(0).R4[AvlTree].get == n.get)
          |}""".stripMargin
      )
      ErgoTreeAstAnalyzer.analyzeTree(avlTree, Some(avlBytes)).findings.map(_.ruleId) should contain("ERGO-AST-006")

      // v0.5.0 init-fuzz harness generator check
      val hardSrc = new String(Files.readAllBytes(Paths.get("examples/hardened_escrow.es")), StandardCharsets.UTF_8)
      val (genSpec, genCode) = FuzzHarnessGenerator.generateScalaTest("examples/hardened_escrow.es", hardSrc, Seq("DataInputs", "Tokens", "GetVar", "CreationInfo"))
      genSpec.className shouldBe "HardenedEscrowRedTeamFuzzSpec"
      genSpec.usesDataInputs shouldBe true
      genSpec.usesTokens shouldBe true
      genSpec.usesCreationInfo shouldBe true
      genCode should include("RedTeamFuzzer.TxScenario(")
      genCode should include("outputs = IndexedSeq(honestOut)")
      genCode should not include("AuditScenario")
      genCode should not include("honestOutputs")
      genCode should include("RedTeamFuzzer.audit(scenario)")
      genCode should include("report.hardeningScorePct shouldBe 100.0")
    }

  "StaticAnalyzer & ErgoTreeAstAnalyzer Precision Regressions" should
    "avoid whole-file/comment false negatives & false positives across ERGO-SEC-001/002/007/008 and ERGO-AST-003/005" in {
      // 1) ERGO-SEC-002 & ERGO-AST-003: MUST still fire on unauthenticated dataInputs even when SELF.tokens is checked!
      val diWithSelfTokSrc =
        """{
          |  val selfOk = SELF.tokens.size == 1 && SELF.tokens(0)._2 == 1L
          |  val price  = CONTEXT.dataInputs(0).R4[Long].getOrElse(0L)
          |  sigmaProp(selfOk && price >= 100L)
          |}""".stripMargin
      StaticAnalyzer.analyze(diWithSelfTokSrc).map(_.ruleId) should contain("ERGO-SEC-002")
      val (diTree, diBytes) = WargameCatalog.compileV6(diWithSelfTokSrc)
      ErgoTreeAstAnalyzer.analyzeTree(diTree, Some(diBytes)).findings.map(_.ruleId) should contain("ERGO-AST-003")

      // 2) ERGO-SEC-007 & ERGO-AST-005: MUST fire on CTF-05 NullifierVaultVuln (.digest == only) and pass NullifierVaultHard!
      StaticAnalyzer.analyze(WargameCatalog.NullifierVaultVuln).map(_.ruleId) should contain("ERGO-SEC-007")
      StaticAnalyzer.analyze(WargameCatalog.NullifierVaultHard).map(_.ruleId) should not contain("ERGO-SEC-007")
      val nftEnv = Map("nftId" -> sigma.data.CAnyValue(sigma.Extensions.ArrayOps(WargameCatalog.SingletonNft).toColl))
      val (nfVTree, nfVBytes) = WargameCatalog.compileV6(WargameCatalog.NullifierVaultVuln, nftEnv)
      val (nfHTree, nfHBytes) = WargameCatalog.compileV6(WargameCatalog.NullifierVaultHard, nftEnv)
      ErgoTreeAstAnalyzer.analyzeTree(nfVTree, Some(nfVBytes)).findings.map(_.ruleId) should contain("ERGO-AST-005")
      ErgoTreeAstAnalyzer.analyzeTree(nfHTree, Some(nfHBytes)).findings.map(_.ruleId) should not contain("ERGO-AST-005")

      // 3) ERGO-SEC-008: MUST NOT fire on comments (// or /* */) or substrings like current/parent/different!
      val commentAndWordSrc =
        """{
          |  // rent refresh immortal mentioned only in line comment
          |  /* storage rent refresh immortal in block comment */
          |  val current   = SELF.R4[Long].getOrElse(0L)
          |  val parent    = SELF.R5[Long].getOrElse(0L)
          |  val different = current != parent
          |  sigmaProp(different)
          |}""".stripMargin
      StaticAnalyzer.analyze(commentAndWordSrc).map(_.ruleId) should not contain("ERGO-SEC-008")
      val realRentSrc =
        """{
          |  val isRefresh = HEIGHT >= 1000 && OUTPUTS(0).value >= SELF.value
          |  sigmaProp(isRefresh)
          |}""".stripMargin
      StaticAnalyzer.analyze(realRentSrc).map(_.ruleId) should contain("ERGO-SEC-008")

      // 4) ERGO-SEC-001: top-level getVar.get -> ERROR, branch-local single-use -> WARNING, fail-closed remediation!
      val branchLocalSrc =
        """{
          |  val cond = HEIGHT > 1000
          |  val ok = if (cond) {
          |    getVar[Long](0).get > 5L
          |  } else {
          |    true
          |  }
          |  sigmaProp(ok)
          |}""".stripMargin
      val blSec001 = StaticAnalyzer.analyze(branchLocalSrc).filter(_.ruleId == "ERGO-SEC-001")
      blSec001 should not be empty
      blSec001.head.severity shouldBe StaticAnalyzer.Warning
      blSec001.head.remediation should include(".isDefined")

      // 5) Capability profile no longer mislabels CreationInfo as EIP-39
      val (ciTree, ciBytes) = WargameCatalog.compileV6("{ sigmaProp(SELF.creationInfo._1 > 0) }")
      val ciProf = ErgoTreeAstAnalyzer.analyzeTree(ciTree, Some(ciBytes)).profile
      ciProf.primitives should contain("CreationInfo")
      ciProf.primitives should not contain("CreationInfo(EIP-39)")

      // 6) ERGO-AST-003 lexical ValDef scope: sibling BlockValue slot reuse MUST NOT cause false positive OR false negative
      val siblingAuthSrc =
        """{
          |  val mode = getVar[Long](0).getOrElse(0L)
          |  val branchA = if (mode == 0L && CONTEXT.dataInputs.size > 0) {
          |    val oracle = CONTEXT.dataInputs(0)
          |    oracle.tokens.size > 0 && oracle.tokens(0)._1 == oracleNft && oracle.R4[Long].getOrElse(0L) > 0L
          |  } else {
          |    false
          |  }
          |  val branchB = if (mode == 1L) {
          |    val localA = SELF.value
          |    val localB = SELF.creationInfo._1
          |    localA > 0L && localB > 0
          |  } else {
          |    false
          |  }
          |  sigmaProp(branchA || branchB)
          |}""".stripMargin
      val (sibAuthTree, sibAuthBytes) = WargameCatalog.compileV6(
        siblingAuthSrc,
        Map("oracleNft" -> sigma.data.CAnyValue(sigma.Extensions.ArrayOps(WargameCatalog.SingletonNft).toColl))
      )
      ErgoTreeAstAnalyzer.analyzeTree(sibAuthTree, Some(sibAuthBytes)).findings.map(_.ruleId) should not contain "ERGO-AST-003"

      val siblingUnauthSrc =
        """{
          |  val mode = getVar[Long](0).getOrElse(0L)
          |  val branchA = if (mode == 0L && CONTEXT.dataInputs.size > 0) {
          |    val oracle = CONTEXT.dataInputs(0)
          |    oracle.R4[Long].getOrElse(0L) > 0L
          |  } else {
          |    false
          |  }
          |  val branchB = if (mode == 1L) {
          |    val selfBox = SELF
          |    selfBox.tokens.size > 0
          |  } else {
          |    false
          |  }
          |  sigmaProp(branchA || branchB)
          |}""".stripMargin
      val (sibUnauthTree, sibUnauthBytes) = WargameCatalog.compileV6(siblingUnauthSrc)
      ErgoTreeAstAnalyzer.analyzeTree(sibUnauthTree, Some(sibUnauthBytes)).findings.map(_.ruleId) should contain("ERGO-AST-003")

      // 7) v0.6.0 ERGO-SEC-011 / ERGO-AST-009: Tautological atLeast(0) ERROR, dynamic unguarded WARNING, guarded CLEAN
      val tautAtLeastSrc =
        """{
          |  val g1 = SELF.R4[GroupElement].get
          |  val g2 = SELF.R5[GroupElement].get
          |  atLeast(0, Coll(proveDlog(g1), proveDlog(g2)))
          |}""".stripMargin
      val tautSec = StaticAnalyzer.analyze(tautAtLeastSrc).filter(_.ruleId == "ERGO-SEC-011")
      tautSec should not be empty
      tautSec.head.severity shouldBe StaticAnalyzer.Error
      val (tautTree, tautBytes) = WargameCatalog.compileV6(tautAtLeastSrc)
      val tautAstRules = ErgoTreeAstAnalyzer.analyzeTree(tautTree, Some(tautBytes)).findings.map(_.ruleId)
      (tautAstRules.contains("ERGO-AST-009") || tautAstRules.contains("ERGO-AST-001")) shouldBe true

      val dynUnguardedAtLeastSrc =
        """{
          |  val k  = SELF.R4[Int].get
          |  val g1 = SELF.R5[GroupElement].get
          |  val g2 = SELF.R6[GroupElement].get
          |  atLeast(k, Coll(proveDlog(g1), proveDlog(g2)))
          |}""".stripMargin
      val dynSec = StaticAnalyzer.analyze(dynUnguardedAtLeastSrc).filter(_.ruleId == "ERGO-SEC-011")
      dynSec should not be empty
      dynSec.head.severity shouldBe StaticAnalyzer.Warning
      val (dynTree, dynBytes) = WargameCatalog.compileV6(dynUnguardedAtLeastSrc)
      ErgoTreeAstAnalyzer.analyzeTree(dynTree, Some(dynBytes)).findings.map(_.ruleId) should contain("ERGO-AST-009")

      val dynGuardedAtLeastSrc =
        """{
          |  val idPt = groupGenerator.exp(0.toBigInt)
          |  val k    = SELF.R4[Int].get
          |  val g1   = SELF.R5[GroupElement].get
          |  val g2   = SELF.R6[GroupElement].get
          |  sigmaProp(k >= 1 && k <= 2 && g1 != idPt && g2 != idPt && g1 != g2) &&
          |    atLeast(k, Coll(proveDlog(g1), proveDlog(g2)))
          |}""".stripMargin
      StaticAnalyzer.analyze(dynGuardedAtLeastSrc).map(_.ruleId) should not contain("ERGO-SEC-011")
      StaticAnalyzer.analyze(dynGuardedAtLeastSrc).map(_.ruleId) should not contain("ERGO-SEC-012")
      val (guardTree, guardBytes) = WargameCatalog.compileV6(dynGuardedAtLeastSrc)
      ErgoTreeAstAnalyzer.analyzeTree(guardTree, Some(guardBytes)).findings.map(_.ruleId) should not contain("ERGO-AST-009")
      ErgoTreeAstAnalyzer.analyzeTree(guardTree, Some(guardBytes)).findings.map(_.ruleId) should not contain("ERGO-AST-010")

      // 8) v0.6.0 ERGO-SEC-012 / ERGO-AST-010: Identity-point proveDlog(Ecp(INF)) ERROR & unguarded dynamic proveDlog WARNING
      val infGe: sigma.GroupElement = sigma.data.CGroupElement(sigma.crypto.CryptoConstants.dlogGroup.identity)
      val infConstEnv = Map("pk" -> sigma.data.CAnyValue(infGe))
      val (infTree, infBytes) = WargameCatalog.compileV6("{ proveDlog(pk) }", infConstEnv)
      val infAst = ErgoTreeAstAnalyzer.analyzeTree(infTree, Some(infBytes)).findings.filter(_.ruleId == "ERGO-AST-010")
      infAst should not be empty
      infAst.head.severity shouldBe StaticAnalyzer.Error

      val dynDlogSrc =
        """{
          |  val pk = SELF.R4[GroupElement].get
          |  proveDlog(pk)
          |}""".stripMargin
      StaticAnalyzer.analyze(dynDlogSrc).map(_.ruleId) should contain("ERGO-SEC-012")
      val (dynDlogTree, dynDlogBytes) = WargameCatalog.compileV6(dynDlogSrc)
      val dynDlogAst = ErgoTreeAstAnalyzer.analyzeTree(dynDlogTree, Some(dynDlogBytes)).findings.filter(_.ruleId == "ERGO-AST-010")
      dynDlogAst should not be empty
      dynDlogAst.head.severity shouldBe StaticAnalyzer.Warning
    }
}
