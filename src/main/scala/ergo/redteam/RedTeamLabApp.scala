package ergo.redteam

import scorex.crypto.hash.Blake2b256
import scorex.util.encode.Base16
import java.net.URI
import java.net.http.{HttpClient, HttpRequest, HttpResponse}
import java.time.Duration

/**
  * CLI for `ergo-redteam-lab`:
  *   - `demo`: runs the full 25-mutator eUTXO Red-Team Fuzzer across all 6 Vulnerable vs 6 Hardened CTF contracts!
  *   - `node-parity <nodeBaseUrl>`: verifies all 6 Hardened Sigma v6 contracts 100% byte-for-byte against `ergo-6.0.3.jar`.
  */
object RedTeamLabApp {

  def main(args: Array[String]): Unit = {
    args.headOption.getOrElse("demo").toLowerCase match {
      case "demo"        => runDemo()
      case "node-parity" => runNodeParity(args.drop(1))
      case other =>
        System.err.println(s"Unknown command: $other (expected demo | node-parity <url>)")
        sys.exit(1)
    }
  }

  private def runDemo(): Unit = {
    println("=============================================================================================")
    println("  ERGO RED-TEAM LAB — 25-MUTATOR eUTXO ADVERSARIAL FUZZER & WARGAME AUDIT (Sigma v6)")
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
