package ergo.redteam

import org.ergoplatform.ErgoAddressEncoder
import org.ergoplatform.ErgoBox.{R4, R5, TokenId}
import org.ergoplatform._
import scorex.crypto.authds.{ADKey, ADValue}
import scorex.crypto.authds.avltree.batch.{BatchAVLProver, Insert}
import scorex.crypto.hash.{Blake2b256, Digest32}
import scorex.util.{ModifierId, bytesToId}
import sigma.Extensions.ArrayOps
import sigma.{Colls, VersionContext}
import sigma.ast._
import sigma.ast.syntax._
import sigma.compiler.SigmaCompiler
import sigma.compiler.ir.CompiletimeIRContext
import sigma.data.{AvlTreeData, AvlTreeFlags, CAnyValue, Digest32Coll}
import sigma.interpreter.ContextExtension
import sigma.serialization.ErgoTreeSerializer
import sigmastate.crypto.DLogProtocol.DLogProverInput
import sigmastate.interpreter.Interpreter.ScriptEnv

/**
  * 6 Real-World Vulnerable-vs-Hardened ErgoScript CTF Wargame Challenges (12 Sigma v6 contracts).
  *
  * Every vulnerable contract represents a classic eUTXO bug that passes naive unit tests, yet is
  * automatically broken by `RedTeamFuzzer`. Every hardened counterpart blocks 100% of applicable mutators!
  */
object WargameCatalog {

  val OneErg: Long          = 1_000_000_000L
  val DummyTxId: ModifierId = bytesToId(Blake2b256.hash("WARGAME_BASE_TX".getBytes("UTF-8")))
  val SingletonNft: Array[Byte] = Blake2b256.hash("WARGAME_SINGLETON_NFT".getBytes("UTF-8"))
  val OracleNft: Array[Byte]    = Blake2b256.hash("WARGAME_ORACLE_POOL_NFT".getBytes("UTF-8"))

  private def tok(id: Array[Byte]): (TokenId, Long) = (Digest32Coll @@ id.toColl, 1L)

  def compileV6(source: String, env: ScriptEnv = Map.empty): (ErgoTree, Array[Byte]) = {
    VersionContext.withVersions(VersionContext.V6SoftForkVersion, VersionContext.V6SoftForkVersion) {
      implicit val IR: CompiletimeIRContext = new CompiletimeIRContext
      val compiler = SigmaCompiler(ErgoAddressEncoder.MainnetNetworkPrefix)
      val compiled = compiler.compile(env, source)
      val prop     = compiled.buildTree.asSigmaProp
      val header   = ErgoTree.headerWithVersion(ErgoTree.ConstantSegregationHeader, VersionContext.V6SoftForkVersion)
      val tree     = ErgoTree.fromProposition(header, prop)
      val bytes    = ErgoTreeSerializer.DefaultSerializer.serializeErgoTree(tree)
      (tree, bytes)
    }
  }

  def p2sAddress(tree: ErgoTree, mainnet: Boolean): String = {
    val prefix = if (mainnet) ErgoAddressEncoder.MainnetNetworkPrefix else ErgoAddressEncoder.TestnetNetworkPrefix
    ErgoAddressEncoder(prefix).fromProposition(tree).get.toString
  }

  private def p2pkTree(): ErgoTree =
    ErgoTree.fromProposition(
      ErgoTree.defaultHeaderWithVersion(VersionContext.V6SoftForkVersion),
      DLogProverInput.random().publicImage
    )

  case class ChallengePair(
      id: String,
      title: String,
      vulnerabilityClass: String,
      expectedMutatorId: String,
      vulnerableSource: String,
      hardenedSource: String,
      vulnerableScenario: RedTeamFuzzer.TxScenario,
      hardenedScenario: RedTeamFuzzer.TxScenario
  )

  // =================================================================================================
  // CHALLENGE 1: PayoutEscrow — Classic eUTXO Double-Satisfaction Exploit vs SELF.id Receipt Binding
  // =================================================================================================
  val PayoutEscrowVuln: String =
    """{
      |  // BUG: Checks OUTPUTS(0) pays seller >= price, but NEVER binds OUTPUTS(0).R4 == SELF.id!
      |  // An attacker can spend TWO escrow boxes in ONE transaction and satisfy BOTH with ONE payout!
      |  sigmaProp(
      |    OUTPUTS.size >= 1 &&
      |    blake2b256(OUTPUTS(0).propositionBytes) == sellerHash &&
      |    OUTPUTS(0).value >= price
      |  )
      |}""".stripMargin

  val PayoutEscrowHard: String =
    """{
      |  // FIX: Requires a unique payout box whose R4 == SELF.id (each spent box requires its own output!)
      |  sigmaProp(
      |    OUTPUTS.exists({ (o: Box) =>
      |      blake2b256(o.propositionBytes) == sellerHash &&
      |      o.value >= price &&
      |      o.R4[Coll[Byte]].getOrElse(Coll[Byte]()) == SELF.id
      |    })
      |  )
      |}""".stripMargin

  // =================================================================================================
  // CHALLENGE 2: StatefulCounterVault — Script Hijack & Singleton NFT Strip vs Strict Lineage
  // =================================================================================================
  val CounterVaultVuln: String =
    """{
      |  // BUG: Checks counter incremented in OUTPUTS(0).R4, but forgets propositionBytes & singleton NFT!
      |  val cur = SELF.R4[Long].get
      |  sigmaProp(
      |    OUTPUTS.size >= 1 &&
      |    OUTPUTS(0).value >= SELF.value &&
      |    OUTPUTS(0).R4[Long].getOrElse(-1L) == cur + 1L
      |  )
      |}""".stripMargin

  val CounterVaultHard: String =
    """{
      |  // FIX: Locks exact propositionBytes, exact singleton NFT tokens, value >= SELF.value, and single-singleton guard!
      |  val cur = SELF.R4[Long].get
      |  val hasNft = SELF.tokens.size == 1 && SELF.tokens(0)._1 == nftId && SELF.tokens(0)._2 == 1L
      |  val uniqueSingleton = INPUTS.filter({ (b: Box) => b.tokens.size > 0 && b.tokens(0)._1 == nftId }).size == 1
      |  sigmaProp(
      |    hasNft &&
      |    uniqueSingleton &&
      |    OUTPUTS.size >= 1 &&
      |    OUTPUTS(0).propositionBytes == SELF.propositionBytes &&
      |    OUTPUTS(0).tokens == SELF.tokens &&
      |    OUTPUTS(0).value >= SELF.value &&
      |    OUTPUTS(0).R4[Long].getOrElse(-1L) == cur + 1L
      |  )
      |}""".stripMargin

  // =================================================================================================
  // CHALLENGE 3: RentRefreshVault — Stale CreationHeight (Passes EIP-39!) vs Freshness Bound
  // =================================================================================================
  val RentRefreshVuln: String =
    """{
      |  // BUG: Allows permissionless rent refresh without checking OUTPUTS(0).creationInfo._1 >= HEIGHT - 5!
      |  // Even under Ergo 5.0+ EIP-39 monotonic height, an attacker sets OUTPUTS(0).creationHeight = SELF.creationHeight
      |  // (leaving the 3-year-old clock un-refreshed so miners can still collect storage rent!).
      |  val hasNft = SELF.tokens.size == 1 && SELF.tokens(0)._1 == nftId && SELF.tokens(0)._2 == 1L
      |  val uniqueSingleton = INPUTS.filter({ (b: Box) => b.tokens.size > 0 && b.tokens(0)._1 == nftId }).size == 1
      |  sigmaProp(
      |    hasNft &&
      |    uniqueSingleton &&
      |    HEIGHT >= SELF.creationInfo._1 + 788400 &&
      |    OUTPUTS.size >= 1 &&
      |    OUTPUTS(0).propositionBytes == SELF.propositionBytes &&
      |    OUTPUTS(0).tokens == SELF.tokens &&
      |    OUTPUTS(0).value >= SELF.value
      |  )
      |}""".stripMargin

  val RentRefreshHard: String =
    """{
      |  // FIX: Enforces OUTPUTS(0).creationInfo._1 >= HEIGHT - 5 (anti-stale storage-rent freshness invariant!)
      |  val hasNft = SELF.tokens.size == 1 && SELF.tokens(0)._1 == nftId && SELF.tokens(0)._2 == 1L
      |  val uniqueSingleton = INPUTS.filter({ (b: Box) => b.tokens.size > 0 && b.tokens(0)._1 == nftId }).size == 1
      |  sigmaProp(
      |    hasNft &&
      |    uniqueSingleton &&
      |    HEIGHT >= SELF.creationInfo._1 + 788400 &&
      |    OUTPUTS.size >= 1 &&
      |    OUTPUTS(0).propositionBytes == SELF.propositionBytes &&
      |    OUTPUTS(0).tokens == SELF.tokens &&
      |    OUTPUTS(0).value >= SELF.value &&
      |    OUTPUTS(0).creationInfo._1 >= HEIGHT - 5
      |  )
      |}""".stripMargin

  // =================================================================================================
  // CHALLENGE 4: OraclePriceVault — Unauthenticated Data-Input Oracle Spoof vs NFT Authentication
  // =================================================================================================
  val OracleVaultVuln: String =
    """{
      |  // BUG: Reads price from CONTEXT.dataInputs(0).R4[Long] WITHOUT checking the oracle pool NFT!
      |  // Anyone can mint a throwaway box with R4 = 999999999L and unlock the vault immediately!
      |  val priceOk = CONTEXT.dataInputs.size > 0 && CONTEXT.dataInputs(0).R4[Long].getOrElse(0L) >= targetPrice
      |  sigmaProp(
      |    priceOk &&
      |    OUTPUTS.exists({ (o: Box) =>
      |      blake2b256(o.propositionBytes) == beneficiaryHash &&
      |      o.value >= SELF.value &&
      |      o.R4[Coll[Byte]].getOrElse(Coll[Byte]()) == SELF.id
      |    })
      |  )
      |}""".stripMargin

  val OracleVaultHard: String =
    """{
      |  // FIX: Authenticates CONTEXT.dataInputs(0).tokens(0) == (oracleNftId, 1L) before reading R4[Long]!
      |  val diOk =
      |    CONTEXT.dataInputs.size > 0 &&
      |    CONTEXT.dataInputs(0).tokens.size > 0 &&
      |    CONTEXT.dataInputs(0).tokens(0)._1 == oracleNftId &&
      |    CONTEXT.dataInputs(0).tokens(0)._2 == 1L &&
      |    CONTEXT.dataInputs(0).R4[Long].getOrElse(0L) >= targetPrice
      |  sigmaProp(
      |    diOk &&
      |    OUTPUTS.exists({ (o: Box) =>
      |      blake2b256(o.propositionBytes) == beneficiaryHash &&
      |      o.value >= SELF.value &&
      |      o.R4[Coll[Byte]].getOrElse(Coll[Byte]()) == SELF.id
      |    })
      |  )
      |}""".stripMargin

  // =================================================================================================
  // CHALLENGE 5: NullifierRegistryVault — AvlTree Flag Downgrade (0x01 -> 0x07) vs Exact Tree Equality
  // =================================================================================================
  val NullifierVaultVuln: String =
    """{
      |  // BUG: Compares ONLY `digest` instead of full `AvlTree` equality!
      |  // Attacker keeps the same digest while changing flags from InsertOnly (0x01) to AllOperations (0x07)
      |  // so they can delete nullifiers and double-spend on the very next transaction!
      |  val hasNft = SELF.tokens.size == 1 && SELF.tokens(0)._1 == nftId && SELF.tokens(0)._2 == 1L
      |  val uniqueSingleton = INPUTS.filter({ (b: Box) => b.tokens.size > 0 && b.tokens(0)._1 == nftId }).size == 1
      |  val tree   = SELF.R4[AvlTree].get
      |  val nfKey  = getVar[Coll[Byte]](0).getOrElse(Coll[Byte]())
      |  val proof  = getVar[Coll[Byte]](1).getOrElse(Coll[Byte]())
      |  val nextO  = if (nfKey.size == 32) tree.insert(Coll((nfKey, Coll(1.toByte))), proof) else tree.remove(Coll(Coll[Byte]()), Coll[Byte]())
      |  sigmaProp(
      |    hasNft &&
      |    uniqueSingleton &&
      |    nextO.isDefined &&
      |    OUTPUTS.size >= 1 &&
      |    OUTPUTS(0).propositionBytes == SELF.propositionBytes &&
      |    OUTPUTS(0).tokens == SELF.tokens &&
      |    OUTPUTS(0).value >= SELF.value &&
      |    OUTPUTS(0).R4[AvlTree].isDefined &&
      |    OUTPUTS(0).R4[AvlTree].get.digest == nextO.get.digest
      |  )
      |}""".stripMargin

  val NullifierVaultHard: String =
    """{
      |  // FIX: Enforces full AvlTree structural equality (`== nextO.get`), locking digest, flags, keyLen & valLen!
      |  val hasNft = SELF.tokens.size == 1 && SELF.tokens(0)._1 == nftId && SELF.tokens(0)._2 == 1L
      |  val uniqueSingleton = INPUTS.filter({ (b: Box) => b.tokens.size > 0 && b.tokens(0)._1 == nftId }).size == 1
      |  val tree   = SELF.R4[AvlTree].get
      |  val nfKey  = getVar[Coll[Byte]](0).getOrElse(Coll[Byte]())
      |  val proof  = getVar[Coll[Byte]](1).getOrElse(Coll[Byte]())
      |  val nextO  = if (nfKey.size == 32) tree.insert(Coll((nfKey, Coll(1.toByte))), proof) else tree.remove(Coll(Coll[Byte]()), Coll[Byte]())
      |  sigmaProp(
      |    hasNft &&
      |    uniqueSingleton &&
      |    nextO.isDefined &&
      |    OUTPUTS.size >= 1 &&
      |    OUTPUTS(0).propositionBytes == SELF.propositionBytes &&
      |    OUTPUTS(0).tokens == SELF.tokens &&
      |    OUTPUTS(0).value >= SELF.value &&
      |    OUTPUTS(0).R4[AvlTree].isDefined &&
      |    OUTPUTS(0).R4[AvlTree].get == nextO.get
      |  )
      |}""".stripMargin

  // =================================================================================================
  // CHALLENGE 6: HashLockClaimVault — Trailing-Byte Witness + 1-nanoERG Skim + Recipient Swap
  // =================================================================================================
  val HashLockVuln: String =
    """{
      |  // BUG: Slices secret(0..32) without enforcing exact length == 32, and forgets recipient & exact value!
      |  val pre = getVar[Coll[Byte]](0).getOrElse(Coll[Byte]())
      |  sigmaProp(
      |    pre.size >= 32 &&
      |    blake2b256(pre.slice(0, 32)) == targetHash &&
      |    OUTPUTS.size >= 1 &&
      |    OUTPUTS(0).value > 0L
      |  )
      |}""".stripMargin

  val HashLockHard: String =
    """{
      |  // FIX: Exact 32-byte canonical preimage, full value preservation, recipient hash, and SELF.id binding!
      |  val pre = getVar[Coll[Byte]](0).getOrElse(Coll[Byte]())
      |  sigmaProp(
      |    pre.size == 32 &&
      |    blake2b256(pre) == targetHash &&
      |    OUTPUTS.exists({ (o: Box) =>
      |      blake2b256(o.propositionBytes) == recipientHash &&
      |      o.value >= SELF.value &&
      |      o.R4[Coll[Byte]].getOrElse(Coll[Byte]()) == SELF.id
      |    })
      |  )
      |}""".stripMargin

  /** Build all 6 executable Vulnerable-vs-Hardened Wargame challenge pairs. */
  def buildAllChallenges(): Seq[ChallengePair] = {
    val h0 = 2_500_000

    // 1. PayoutEscrow
    val sellerTree = p2pkTree()
    val sellerHash = Blake2b256.hash(sellerTree.bytes)
    val price      = 5L * OneErg
    val env1       = Map("sellerHash" -> CAnyValue(sellerHash.toColl), "price" -> CAnyValue(price))
    val (e1V, _)   = compileV6(PayoutEscrowVuln, env1)
    val (e1H, _)   = compileV6(PayoutEscrowHard, env1)
    val b1V        = new ErgoBox(price, e1V, Colls.emptyColl, Map.empty, DummyTxId, 0.toShort, h0)
    val b1H        = new ErgoBox(price, e1H, Colls.emptyColl, Map.empty, DummyTxId, 0.toShort, h0)
    val out1V      = IndexedSeq(new ErgoBoxCandidate(price, sellerTree, h0 + 1))
    val out1H      = IndexedSeq(new ErgoBoxCandidate(price, sellerTree, h0 + 1, Colls.emptyColl, Map(R4 -> ByteArrayConstant(b1H.id))))
    val c1 = ChallengePair(
      "CTF-01", "PayoutEscrow", "eUTXO Double-Satisfaction", "M10_DoubleSatisfactionClone",
      PayoutEscrowVuln, PayoutEscrowHard,
      RedTeamFuzzer.TxScenario("CTF-01 PayoutEscrow [VULNERABLE]", b1V, out1V, h0 + 1),
      RedTeamFuzzer.TxScenario("CTF-01 PayoutEscrow [HARDENED]", b1H, out1H, h0 + 1)
    )

    // 2. StatefulCounterVault
    val env2     = Map("nftId" -> CAnyValue(SingletonNft.toColl))
    val (e2V, _) = compileV6(CounterVaultVuln)
    val (e2H, _) = compileV6(CounterVaultHard, env2)
    val b2V      = new ErgoBox(2L * OneErg, e2V, Colls.fromItems(tok(SingletonNft)), Map(R4 -> LongConstant(41L)), DummyTxId, 0.toShort, h0)
    val b2H      = new ErgoBox(2L * OneErg, e2H, Colls.fromItems(tok(SingletonNft)), Map(R4 -> LongConstant(41L)), DummyTxId, 0.toShort, h0)
    val out2V    = IndexedSeq(new ErgoBoxCandidate(2L * OneErg, e2V, h0 + 1, Colls.fromItems(tok(SingletonNft)), Map(R4 -> LongConstant(42L))))
    val out2H    = IndexedSeq(new ErgoBoxCandidate(2L * OneErg, e2H, h0 + 1, Colls.fromItems(tok(SingletonNft)), Map(R4 -> LongConstant(42L))))
    val c2 = ChallengePair(
      "CTF-02", "StatefulCounterVault", "Script Hijack & NFT Strip", "M11_ScriptUpgradeSubstitution",
      CounterVaultVuln, CounterVaultHard,
      RedTeamFuzzer.TxScenario("CTF-02 StatefulCounterVault [VULNERABLE]", b2V, out2V, h0 + 1),
      RedTeamFuzzer.TxScenario("CTF-02 StatefulCounterVault [HARDENED]", b2H, out2H, h0 + 1)
    )

    // 3. RentRefreshVault
    val (e3V, _) = compileV6(RentRefreshVuln, env2)
    val (e3H, _) = compileV6(RentRefreshHard, env2)
    val hRent    = h0 + 788_400
    val b3V      = new ErgoBox(2L * OneErg, e3V, Colls.fromItems(tok(SingletonNft)), Map.empty, DummyTxId, 0.toShort, h0)
    val b3H      = new ErgoBox(2L * OneErg, e3H, Colls.fromItems(tok(SingletonNft)), Map.empty, DummyTxId, 0.toShort, h0)
    val out3V    = IndexedSeq(new ErgoBoxCandidate(2L * OneErg, e3V, hRent, Colls.fromItems(tok(SingletonNft))))
    val out3H    = IndexedSeq(new ErgoBoxCandidate(2L * OneErg, e3H, hRent, Colls.fromItems(tok(SingletonNft))))
    val c3 = ChallengePair(
      "CTF-03", "RentRefreshVault", "Storage-Rent CreationHeight Backdating", "M16_CreationHeightBackdate",
      RentRefreshVuln, RentRefreshHard,
      RedTeamFuzzer.TxScenario("CTF-03 RentRefreshVault [VULNERABLE]", b3V, out3V, hRent, hasHeightGate = true, strictRentFreshness = true),
      RedTeamFuzzer.TxScenario("CTF-03 RentRefreshVault [HARDENED]", b3H, out3H, hRent, hasHeightGate = true, strictRentFreshness = true)
    )

    // 4. OraclePriceVault
    val benTree  = p2pkTree()
    val benHash  = Blake2b256.hash(benTree.bytes)
    val env4V    = Map("targetPrice" -> CAnyValue(100_000L), "beneficiaryHash" -> CAnyValue(benHash.toColl))
    val env4H    = env4V + ("oracleNftId" -> CAnyValue(OracleNft.toColl))
    val (e4V, _) = compileV6(OracleVaultVuln, env4V)
    val (e4H, _) = compileV6(OracleVaultHard, env4H)
    val b4V      = new ErgoBox(3L * OneErg, e4V, Colls.emptyColl, Map.empty, DummyTxId, 0.toShort, h0)
    val b4H      = new ErgoBox(3L * OneErg, e4H, Colls.emptyColl, Map.empty, DummyTxId, 0.toShort, h0)
    val oracleDi = new ErgoBox(1_000_000L, p2pkTree(), Colls.fromItems(tok(OracleNft)), Map(R4 -> LongConstant(125_000L)), DummyTxId, 9.toShort, h0)
    val out4V    = IndexedSeq(new ErgoBoxCandidate(3L * OneErg, benTree, h0 + 1, Colls.emptyColl, Map(R4 -> ByteArrayConstant(b4V.id))))
    val out4H    = IndexedSeq(new ErgoBoxCandidate(3L * OneErg, benTree, h0 + 1, Colls.emptyColl, Map(R4 -> ByteArrayConstant(b4H.id))))
    val c4 = ChallengePair(
      "CTF-04", "OraclePriceVault", "Unauthenticated Data-Input Oracle Spoof", "M24_SpoofedDataInput",
      OracleVaultVuln, OracleVaultHard,
      RedTeamFuzzer.TxScenario("CTF-04 OraclePriceVault [VULNERABLE]", b4V, out4V, h0 + 1, dataInputs = IndexedSeq(oracleDi)),
      RedTeamFuzzer.TxScenario("CTF-04 OraclePriceVault [HARDENED]", b4H, out4H, h0 + 1, dataInputs = IndexedSeq(oracleDi))
    )

    // 5. NullifierRegistryVault
    val avlProver = new BatchAVLProver[Digest32, Blake2b256.type](keyLength = 32, valueLengthOpt = Some(1))
    val initAvl = AvlTreeData(avlProver.digest.toColl, AvlTreeFlags.InsertOnly, 32, Some(1))
    val nfKey: Array[Byte] = Blake2b256.hash("SPENT_NULLIFIER_01".getBytes("UTF-8"))
    avlProver.performOneOperation(Insert(ADKey @@ nfKey, ADValue @@ Array(1.toByte))).get
    val insProof = avlProver.generateProof()
    val nextAvl  = AvlTreeData(avlProver.digest.toColl, AvlTreeFlags.InsertOnly, 32, Some(1))
    val (e5V, _) = compileV6(NullifierVaultVuln, env2)
    val (e5H, _) = compileV6(NullifierVaultHard, env2)
    val b5V      = new ErgoBox(2L * OneErg, e5V, Colls.fromItems(tok(SingletonNft)), Map(R4 -> AvlTreeConstant(initAvl)), DummyTxId, 0.toShort, h0)
    val b5H      = new ErgoBox(2L * OneErg, e5H, Colls.fromItems(tok(SingletonNft)), Map(R4 -> AvlTreeConstant(initAvl)), DummyTxId, 0.toShort, h0)
    val out5V    = IndexedSeq(new ErgoBoxCandidate(2L * OneErg, e5V, h0 + 1, Colls.fromItems(tok(SingletonNft)), Map(R4 -> AvlTreeConstant(nextAvl))))
    val out5H    = IndexedSeq(new ErgoBoxCandidate(2L * OneErg, e5H, h0 + 1, Colls.fromItems(tok(SingletonNft)), Map(R4 -> AvlTreeConstant(nextAvl))))
    val ext5     = ContextExtension(Map(0.toByte -> ByteArrayConstant(nfKey), 1.toByte -> ByteArrayConstant(insProof)))
    val c5 = ChallengePair(
      "CTF-05", "NullifierRegistryVault", "AvlTree Flag Downgrade (0x01 -> 0x07)", "M14_AvlTreeFlagDowngrade",
      NullifierVaultVuln, NullifierVaultHard,
      RedTeamFuzzer.TxScenario("CTF-05 NullifierRegistryVault [VULNERABLE]", b5V, out5V, h0 + 1, ext = ext5),
      RedTeamFuzzer.TxScenario("CTF-05 NullifierRegistryVault [HARDENED]", b5H, out5H, h0 + 1, ext = ext5)
    )

    // 6. HashLockClaimVault
    val secret32 = Blake2b256.hash("CANONICAL_SECRET_32B".getBytes("UTF-8"))
    val targetH  = Blake2b256.hash(secret32)
    val recTree  = p2pkTree()
    val recHash  = Blake2b256.hash(recTree.bytes)
    val (e6V, _) = compileV6(HashLockVuln, Map("targetHash" -> CAnyValue(targetH.toColl)))
    val (e6H, _) = compileV6(HashLockHard, Map("targetHash" -> CAnyValue(targetH.toColl), "recipientHash" -> CAnyValue(recHash.toColl)))
    val b6V      = new ErgoBox(4L * OneErg, e6V, Colls.emptyColl, Map.empty, DummyTxId, 0.toShort, h0)
    val b6H      = new ErgoBox(4L * OneErg, e6H, Colls.emptyColl, Map.empty, DummyTxId, 0.toShort, h0)
    val out6V    = IndexedSeq(new ErgoBoxCandidate(4L * OneErg, recTree, h0 + 1))
    val out6H    = IndexedSeq(new ErgoBoxCandidate(4L * OneErg, recTree, h0 + 1, Colls.emptyColl, Map(R4 -> ByteArrayConstant(b6H.id))))
    val ext6     = ContextExtension(Map(0.toByte -> ByteArrayConstant(secret32)))
    val c6 = ChallengePair(
      "CTF-06", "HashLockClaimVault", "Trailing-Byte Witness & Payout Theft", "M21_TrailingWitnessGarbage",
      HashLockVuln, HashLockHard,
      RedTeamFuzzer.TxScenario("CTF-06 HashLockClaimVault [VULNERABLE]", b6V, out6V, h0 + 1, ext = ext6),
      RedTeamFuzzer.TxScenario("CTF-06 HashLockClaimVault [HARDENED]", b6H, out6H, h0 + 1, ext = ext6)
    )

    Seq(c1, c2, c3, c4, c5, c6)
  }
}
