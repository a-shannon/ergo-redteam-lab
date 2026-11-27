package ergo.redteam

import org.scalatest.flatspec.AnyFlatSpec
import org.scalatest.matchers.should.Matchers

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
}
