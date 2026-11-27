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
}
