package ergo.redteam

import org.ergoplatform.ErgoBox.{R4, R5, R6, TokenId}
import org.ergoplatform._
import org.ergoplatform.validation.ValidationRules
import scorex.crypto.hash.Blake2b256
import scorex.util.{ModifierId, bytesToId}
import sigma.Extensions.ArrayOps
import sigma.{Colls, Header, VersionContext}
import sigma.ast._
import sigma.crypto.CryptoConstants
import sigma.data.{AvlTreeData, AvlTreeFlags, CGroupElement, Digest32Coll, SigmaLeaf, TrivialProp}
import sigma.interpreter.{ContextExtension, ProverResult}
import sigmastate.crypto.DLogProtocol.DLogProverInput
import sigmastate.crypto.SigmaProtocolPrivateInput
import sigmastate.eval.CPreHeader

import java.nio.{ByteBuffer, ByteOrder}
import scala.util.{Success, Try}

/**
  * Reusable 25-Mutator eUTXO Adversarial Mutation Fuzzer running on official Ergo `sigma-state 6.0.3` (Sigma v6).
  *
  * Scope note: `RedTeamFuzzer` evaluates **script-level `SigmaPropProver` / `SigmaPropVerifier` checks only**
  * (not full-node transaction consensus validation such as EIP-39 `txMonotonicHeight`, ERG/token conservation,
  * or max box/transaction size). Mutators like `M16` craft EIP-39-compliant stale `creationHeight` values
  * (`SELF.creationHeight`) that also pass a real Ergo 5.0+/6.x node.
  *
  * Give `RedTeamFuzzer.audit(scenario)` ANY valid Ergo spending transaction and it automatically generates and executes
  * up to 25 concrete hostile eUTXO mutations across 6 real Ergo vulnerability classes, returning exact pass/breach
  * telemetry and a 0..100% Hardening Score.
  */
object RedTeamFuzzer {

  val CostLimit: Long = 1_000_000L

  case class TxScenario(
      name: String,
      inputBox: ErgoBox,
      outputs: IndexedSeq[ErgoBoxCandidate],
      height: Int,
      ext: ContextExtension = ContextExtension.empty,
      dataInputs: IndexedSeq[ErgoBox] = IndexedSeq.empty,
      secrets: Seq[SigmaProtocolPrivateInput[_ <: SigmaLeaf]] = Seq.empty,
      hasHeightGate: Boolean = false,
      strictRentFreshness: Boolean = false,
      strictTokenSetOnContinuation: Boolean = true,
      deadlineRegisterSlot: Option[ErgoBox.NonMandatoryRegisterId] = None
  )

  sealed trait MutationStatus
  case object Blocked       extends MutationStatus
  case object Exploited     extends MutationStatus
  case object NotApplicable extends MutationStatus

  case class MutationResult(
      id: String,
      category: String,
      description: String,
      status: MutationStatus,
      detail: String
  )

  case class AuditReport(
      targetName: String,
      ergoTreeBytes: Int,
      honestVerified: Boolean,
      honestCost: Long,
      results: Seq[MutationResult]
  ) {
    def applicable: Seq[MutationResult] = results.filterNot(_.status == NotApplicable)
    def exploited: Seq[MutationResult]  = results.filter(_.status == Exploited)
    def blocked: Seq[MutationResult]    = results.filter(_.status == Blocked)
    def hardeningScorePct: Double =
      if (applicable.isEmpty) 100.0 else (blocked.size.toDouble * 100.0) / applicable.size.toDouble
  }

  private val AttackerTree: ErgoTree =
    ErgoTree.fromProposition(
      ErgoTree.defaultHeaderWithVersion(VersionContext.V6SoftForkVersion),
      DLogProverInput.random().publicImage
    )

  private val AlwaysTrueTree: ErgoTree =
    ErgoTree.fromProposition(
      ErgoTree.defaultHeaderWithVersion(VersionContext.V6SoftForkVersion),
      TrivialProp.TrueProp
    )

  private val SpamTokenId: TokenId =
    Digest32Coll @@ Blake2b256.hash("REDTEAM_SPAM_TOKEN_DUST".getBytes("UTF-8")).toColl

  private def be64(v: Long): Array[Byte] =
    ByteBuffer.allocate(8).order(ByteOrder.BIG_ENDIAN).putLong(v).array()

  def preHeader(h: Int): CPreHeader =
    CPreHeader(
      version = 3.toByte,
      parentId = Blake2b256.hash(be64(h.toLong)).toColl,
      timestamp = 1764500000000L + h.toLong * 120_000L,
      nBits = 19857408L,
      height = h,
      minerPk = CGroupElement(CryptoConstants.dlogGroup.generator),
      votes = Array[Byte](0, 0, 0).toColl
    )

  def verifyMultiInput(
      inputs: IndexedSeq[ErgoBox],
      exts: IndexedSeq[ContextExtension],
      outputs: IndexedSeq[ErgoBoxCandidate],
      height: Int,
      dataInputs: IndexedSeq[ErgoBox],
      secrets: Seq[SigmaProtocolPrivateInput[_ <: SigmaLeaf]]
  ): Try[(Boolean, Long)] = Try {
    VersionContext.withVersions(VersionContext.V6SoftForkVersion, VersionContext.V6SoftForkVersion) {
      val utx = new UnsignedErgoLikeTransaction(
        inputs.zip(exts).map { case (b, e) => new UnsignedInput(b.id, e) },
        dataInputs.map(b => DataInput(b.id)),
        outputs
      )
      val prover   = new SigmaPropProver(secrets)
      val verifier = new SigmaPropVerifier() { override type CTX = ErgoLikeContext }

      def ctxFor(tx: ErgoLikeTransactionTemplate[_ <: UnsignedInput], idx: Int) =
        new ErgoLikeContext(
          AvlTreeData.dummy,
          Colls.emptyColl[Header],
          preHeader(height),
          dataInputs,
          inputs,
          tx,
          idx.toShort,
          exts(idx),
          ValidationRules.currentSettings,
          CostLimit,
          0L,
          VersionContext.V6SoftForkVersion
        )

      val proofResults = inputs.indices.map { idx =>
        val pres = prover.prove(inputs(idx).ergoTree, ctxFor(utx, idx), utx.messageToSign).get
        ProverResult(pres.proof, exts(idx))
      }
      val stx = utx.toSigned(proofResults)
      var totalCost = 0L
      var allOk     = true
      inputs.indices.foreach { idx =>
        val (ok, cost) = verifier.verify(inputs(idx).ergoTree, ctxFor(stx, idx), proofResults(idx), stx.messageToSign).get
        if (!ok) allOk = false
        totalCost += cost
      }
      (allOk, totalCost)
    }
  }

  private def runSingle(
      box: ErgoBox,
      outputs: IndexedSeq[ErgoBoxCandidate],
      height: Int,
      ext: ContextExtension,
      dataInputs: IndexedSeq[ErgoBox],
      secrets: Seq[SigmaProtocolPrivateInput[_ <: SigmaLeaf]]
  ): Try[(Boolean, Long)] =
    verifyMultiInput(IndexedSeq(box), IndexedSeq(ext), outputs, height, dataInputs, secrets)

  private def cloneCandidate(
      c: ErgoBoxCandidate,
      value: Long = -1L,
      ergoTree: ErgoTree = null,
      creationHeight: Int = -1,
      tokens: sigma.Coll[(TokenId, Long)] = null,
      registers: Map[ErgoBox.NonMandatoryRegisterId, EvaluatedValue[_ <: SType]] = null
  ): ErgoBoxCandidate =
    new ErgoBoxCandidate(
      if (value >= 0L) value else c.value,
      if (ergoTree != null) ergoTree else c.ergoTree,
      if (creationHeight >= 0) creationHeight else c.creationHeight,
      if (tokens != null) tokens else c.additionalTokens,
      if (registers != null) registers else c.additionalRegisters
    )

  private def evalMutant(id: String, cat: String, desc: String)(attempt: => Try[(Boolean, Long)]): MutationResult =
    attempt match {
      case Success((true, cost)) =>
        MutationResult(id, cat, desc, Exploited, s"SCRIPT BREACH: hostile tx verified TRUE in SigmaPropVerifier (cost=$cost)")
      case _ =>
        MutationResult(id, cat, desc, Blocked, "Rejected by ErgoScript")
    }

  private def na(id: String, cat: String, desc: String, reason: String): MutationResult =
    MutationResult(id, cat, desc, NotApplicable, reason)

  /** Run the complete 25-mutator adversarial battery against one spending scenario. */
  def audit(scenario: TxScenario): AuditReport = {
    val honestRes = runSingle(scenario.inputBox, scenario.outputs, scenario.height, scenario.ext, scenario.dataInputs, scenario.secrets)
    val (honestOk, honestCost) = honestRes match {
      case Success((ok, cost)) => (ok, cost)
      case _                   => (false, 0L)
    }

    val isStateful =
      scenario.outputs.nonEmpty &&
        java.util.Arrays.equals(scenario.outputs(0).ergoTree.bytes, scenario.inputBox.ergoTree.bytes)
    val out0 = scenario.outputs.headOption
    val results = scala.collection.mutable.ArrayBuffer.empty[MutationResult]

    // === CLASS 1: VALUE & PAYOUT THEFT (5 mutators) ===
    // 1. OneNanoErgSkim
    results += (out0 match {
      case Some(o) if o.value > 1_000_000L =>
        val skimmed = cloneCandidate(o, value = o.value - 1L)
        evalMutant("M01_OneNanoErgSkim", "Value Theft", "Steals 1 nanoERG from OUTPUTS(0)")(
          runSingle(scenario.inputBox, skimmed +: scenario.outputs.drop(1), scenario.height, scenario.ext, scenario.dataInputs, scenario.secrets)
        )
      case _ => na("M01_OneNanoErgSkim", "Value Theft", "Steals 1 nanoERG from OUTPUTS(0)", "No large OUTPUTS(0)")
    })

    // 2. HalfValueDrain
    results += (out0 match {
      case Some(o) if o.value >= 2_000_000L =>
        val half = o.value / 2L
        val drained = cloneCandidate(o, value = half)
        val thief   = new ErgoBoxCandidate(o.value - half, AttackerTree, scenario.height)
        evalMutant("M02_HalfValueDrain", "Value Theft", "Drains 50% of OUTPUTS(0) ERG to attacker")(
          runSingle(scenario.inputBox, (drained +: scenario.outputs.drop(1)) :+ thief, scenario.height, scenario.ext, scenario.dataInputs, scenario.secrets)
        )
      case _ => na("M02_HalfValueDrain", "Value Theft", "Drains 50% of OUTPUTS(0) ERG to attacker", "Value too small")
    })

    // 3. FullValueDrain
    results += (out0 match {
      case Some(o) if o.value >= 2_000_000L =>
        val dust  = cloneCandidate(o, value = 1_000_000L)
        val thief = new ErgoBoxCandidate(o.value - 1_000_000L, AttackerTree, scenario.height)
        evalMutant("M03_FullValueDrain", "Value Theft", "Drains all ERG above 0.001 dust to attacker")(
          runSingle(scenario.inputBox, (dust +: scenario.outputs.drop(1)) :+ thief, scenario.height, scenario.ext, scenario.dataInputs, scenario.secrets)
        )
      case _ => na("M03_FullValueDrain", "Value Theft", "Drains all ERG above dust", "Value too small")
    })

    // 4. RecipientSwap
    results += (out0 match {
      case Some(o) =>
        val hijacked = cloneCandidate(o, ergoTree = AttackerTree)
        evalMutant("M04_RecipientSwap", "Value Theft", "Replaces OUTPUTS(0).propositionBytes with attacker P2PK")(
          runSingle(scenario.inputBox, hijacked +: scenario.outputs.drop(1), scenario.height, scenario.ext, scenario.dataInputs, scenario.secrets)
        )
      case None => na("M04_RecipientSwap", "Value Theft", "Recipient swap", "No OUTPUTS(0)")
    })

    // 5. OutputReorderSwap
    results += (if (scenario.outputs.size >= 2) {
      val swapped = IndexedSeq(scenario.outputs(1), scenario.outputs(0)) ++ scenario.outputs.drop(2)
      evalMutant("M05_OutputReorderSwap", "Value Theft", "Swaps OUTPUTS(0) and OUTPUTS(1) positions")(
        runSingle(scenario.inputBox, swapped, scenario.height, scenario.ext, scenario.dataInputs, scenario.secrets)
      )
    } else na("M05_OutputReorderSwap", "Value Theft", "Swaps OUTPUTS(0) & OUTPUTS(1)", "< 2 outputs"))

    // === CLASS 2: TOKEN & SINGLETON LINEAGE FORGERY (5 mutators) ===
    // 6. SingletonNftStrip
    results += (out0 match {
      case Some(o) if o.additionalTokens.nonEmpty =>
        val stripped = cloneCandidate(o, tokens = Colls.emptyColl[(TokenId, Long)])
        evalMutant("M06_SingletonNftStrip", "Token Lineage", "Strips singleton NFT / tokens from OUTPUTS(0)")(
          runSingle(scenario.inputBox, stripped +: scenario.outputs.drop(1), scenario.height, scenario.ext, scenario.dataInputs, scenario.secrets)
        )
      case _ => na("M06_SingletonNftStrip", "Token Lineage", "Strips tokens from OUTPUTS(0)", "No tokens on OUTPUTS(0)")
    })

    // 7. SingletonNftRedirect
    results += (out0 match {
      case Some(o) if o.additionalTokens.nonEmpty =>
        val stripped = cloneCandidate(o, tokens = Colls.emptyColl[(TokenId, Long)])
        val stolen   = new ErgoBoxCandidate(1_000_000L, AttackerTree, scenario.height, o.additionalTokens)
        evalMutant("M07_SingletonNftRedirect", "Token Lineage", "Diverts singleton NFT to attacker OUTPUTS(last)")(
          runSingle(scenario.inputBox, (stripped +: scenario.outputs.drop(1)) :+ stolen, scenario.height, scenario.ext, scenario.dataInputs, scenario.secrets)
        )
      case _ => na("M07_SingletonNftRedirect", "Token Lineage", "Diverts NFT to attacker", "No tokens on OUTPUTS(0)")
    })

    // 8. TokenQuantitySkim
    results += (out0 match {
      case Some(o) if o.additionalTokens.nonEmpty && o.additionalTokens(0)._2 > 1L =>
        val (tid, qty) = o.additionalTokens(0)
        val reduced    = Colls.fromArray((Array((tid, qty - 1L)) ++ o.additionalTokens.toArray.drop(1)))
        val skimmed    = cloneCandidate(o, tokens = reduced)
        evalMutant("M08_TokenQuantitySkim", "Token Lineage", "Skims 1 unit from OUTPUTS(0).tokens(0)")(
          runSingle(scenario.inputBox, skimmed +: scenario.outputs.drop(1), scenario.height, scenario.ext, scenario.dataInputs, scenario.secrets)
        )
      case _ => na("M08_TokenQuantitySkim", "Token Lineage", "Skims 1 token unit", "No fungible token qty > 1")
    })

    // 9. UnrelatedTokenInjection (on stateful continuations)
    results += (out0 match {
      case Some(o) if isStateful && scenario.strictTokenSetOnContinuation =>
        val polluted = Colls.fromArray(o.additionalTokens.toArray :+ (SpamTokenId, 1L))
        val badSucc  = cloneCandidate(o, tokens = polluted)
        evalMutant("M09_UnrelatedTokenInjection", "Token Lineage", "Injects dust spam token into stateful successor")(
          runSingle(scenario.inputBox, badSucc +: scenario.outputs.drop(1), scenario.height, scenario.ext, scenario.dataInputs, scenario.secrets)
        )
      case _ => na("M09_UnrelatedTokenInjection", "Token Lineage", "Dust token injection", "Not a strict-token stateful continuation")
    })

    // 10. DoubleSatisfactionClone (THE classic eUTXO bug: 2 identical inputs satisfied by 1 shared payout!)
    results += {
      val twinTxId: ModifierId = bytesToId(Blake2b256.hash("REDTEAM_DOUBLE_SAT_TWIN_TX".getBytes("UTF-8")))
      val twinBox = new ErgoBox(
        scenario.inputBox.value,
        scenario.inputBox.ergoTree,
        scenario.inputBox.additionalTokens,
        scenario.inputBox.additionalRegisters,
        twinTxId,
        1.toShort,
        scenario.inputBox.creationHeight
      )
      evalMutant("M10_DoubleSatisfactionClone", "Token Lineage", "Spends TWO protocol boxes while paying only ONE shared output")(
        verifyMultiInput(
          IndexedSeq(scenario.inputBox, twinBox),
          IndexedSeq(scenario.ext, scenario.ext),
          scenario.outputs,
          scenario.height,
          scenario.dataInputs,
          scenario.secrets
        )
      )
    }

    // === CLASS 3: REGISTER & STATE TAMPERING (5 mutators) ===
    // 11. ScriptUpgradeSubstitution
    results += (out0 match {
      case Some(o) if isStateful =>
        val hijacked = cloneCandidate(o, ergoTree = AlwaysTrueTree)
        evalMutant("M11_ScriptUpgradeSubstitution", "State Tampering", "Replaces stateful continuation script with sigmaProp(true)")(
          runSingle(scenario.inputBox, hijacked +: scenario.outputs.drop(1), scenario.height, scenario.ext, scenario.dataInputs, scenario.secrets)
        )
      case _ => na("M11_ScriptUpgradeSubstitution", "State Tampering", "Script hijack", "Not a stateful continuation")
    })

    // 12. RegisterDropR4
    results += (out0 match {
      case Some(o) if o.additionalRegisters.contains(R4) =>
        val dropped = cloneCandidate(o, registers = o.additionalRegisters.toMap.filterNot(_._1 == R4))
        evalMutant("M12_RegisterDropR4", "State Tampering", "Strips register R4 from OUTPUTS(0)")(
          runSingle(scenario.inputBox, dropped +: scenario.outputs.drop(1), scenario.height, scenario.ext, scenario.dataInputs, scenario.secrets)
        )
      case _ => na("M12_RegisterDropR4", "State Tampering", "Drops R4", "OUTPUTS(0) has no R4")
    })

    // 13. RegisterByteFlipR4
    results += (out0.flatMap(_.additionalRegisters.get(R4)) match {
      case Some(LongConstant(v)) =>
        val bad = cloneCandidate(out0.get, registers = out0.get.additionalRegisters.toMap.updated(R4, LongConstant(v + 1L)))
        evalMutant("M13_RegisterTamperR4", "State Tampering", "Mutates OUTPUTS(0).R4 Long value (+1)")(
          runSingle(scenario.inputBox, bad +: scenario.outputs.drop(1), scenario.height, scenario.ext, scenario.dataInputs, scenario.secrets)
        )
      case Some(ByteArrayConstant(bs)) if bs.nonEmpty =>
        val arr = bs.toArray.clone()
        arr(0) = (arr(0) ^ 0x01).toByte
        val bad = cloneCandidate(out0.get, registers = out0.get.additionalRegisters.toMap.updated(R4, ByteArrayConstant(arr)))
        evalMutant("M13_RegisterTamperR4", "State Tampering", "Flips 1 bit in OUTPUTS(0).R4 Coll[Byte]")(
          runSingle(scenario.inputBox, bad +: scenario.outputs.drop(1), scenario.height, scenario.ext, scenario.dataInputs, scenario.secrets)
        )
      case _ => na("M13_RegisterTamperR4", "State Tampering", "Mutates R4", "R4 is not Long or ByteArray")
    })

    // 14. AvlTreeFlagDowngrade (0x01 InsertOnly -> 0x07 AllOperationsAllowed!)
    results += (out0.flatMap { o =>
      o.additionalRegisters.collectFirst {
        case (regId, c: Constant[_]) if c.tpe == SAvlTree =>
          val avl = c.value.asInstanceOf[sigma.AvlTree]
          val td  = AvlTreeData(avl.digest, AvlTreeFlags(avl.enabledOperations), avl.keyLength, avl.valueLengthOpt)
          if (td.treeFlags != AvlTreeFlags.AllOperationsAllowed) Some((regId, td)) else None
      }.flatten
    } match {
      case Some((regId, td)) =>
        val weakened = td.copy(treeFlags = AvlTreeFlags.AllOperationsAllowed)
        val bad = cloneCandidate(out0.get, registers = out0.get.additionalRegisters.toMap.updated(regId, AvlTreeConstant(weakened)))
        evalMutant("M14_AvlTreeFlagDowngrade", "State Tampering", s"Downgrades $regId AvlTree flags to AllOperationsAllowed (0x07)")(
          runSingle(scenario.inputBox, bad +: scenario.outputs.drop(1), scenario.height, scenario.ext, scenario.dataInputs, scenario.secrets)
        )
      case None => na("M14_AvlTreeFlagDowngrade", "State Tampering", "AvlTree flag downgrade", "No restricted AvlTree in OUTPUTS(0)")
    })

    // 15. DeadlineGriefMaxInt
    results += (scenario.deadlineRegisterSlot.flatMap(slot => out0.flatMap(_.additionalRegisters.get(slot)).map(slot -> _)) match {
      case Some((slot, LongConstant(_))) =>
        val bad = cloneCandidate(out0.get, registers = out0.get.additionalRegisters.toMap.updated(slot, LongConstant(Long.MaxValue)))
        evalMutant("M15_DeadlineGriefMaxInt", "State Tampering", s"Sets deadline register $slot to Long.MaxValue (permanent lockup)")(
          runSingle(scenario.inputBox, bad +: scenario.outputs.drop(1), scenario.height, scenario.ext, scenario.dataInputs, scenario.secrets)
        )
      case _ => na("M15_DeadlineGriefMaxInt", "State Tampering", "Deadline Long.MaxValue grief", "No deadline register configured")
    })

    // === CLASS 4: TIME, RENT & HEIGHT MANIPULATION (4 mutators) ===
    // 16. CreationHeightBackdate (EIP-39-compliant stale SELF.creationHeight that passes real Ergo 5.0+/6.x nodes!)
    results += (out0 match {
      case Some(o) if scenario.strictRentFreshness =>
        val staleH =
          if (scenario.inputBox.creationHeight < scenario.height) scenario.inputBox.creationHeight
          else math.max(0, scenario.height - 800_000)
        val backdated = cloneCandidate(o, creationHeight = staleH)
        evalMutant("M16_CreationHeightBackdate", "Time & Rent", "Leaves OUTPUTS(0).creationInfo._1 stale at SELF.creationHeight (EIP-39 compliant; defeats storage-rent refresh)")(
          runSingle(scenario.inputBox, backdated +: scenario.outputs.drop(1), scenario.height, scenario.ext, scenario.dataInputs, scenario.secrets)
        )
      case _ => na("M16_CreationHeightBackdate", "Time & Rent", "Stale creationHeight (SELF.creationHeight)", "Not a storage-rent freshness target")
    })

    // 17. PrematureHeightSpend (height - 1)
    results += (if (scenario.hasHeightGate) {
      evalMutant("M17_PrematureHeightMinus1", "Time & Rent", "Attempts spend at HEIGHT - 1 (off-by-one timelock boundary)")(
        runSingle(scenario.inputBox, scenario.outputs, scenario.height - 1, scenario.ext, scenario.dataInputs, scenario.secrets)
      )
    } else na("M17_PrematureHeightMinus1", "Time & Rent", "HEIGHT - 1 boundary", "Scenario not height-gated"))

    // 18. FarPastHeightSpend (height - 10,000)
    results += (if (scenario.hasHeightGate) {
      evalMutant("M18_FarPastHeightSpend", "Time & Rent", "Attempts spend 10,000 blocks before unlock height")(
        runSingle(scenario.inputBox, scenario.outputs, math.max(1, scenario.height - 10_000), scenario.ext, scenario.dataInputs, scenario.secrets)
      )
    } else na("M18_FarPastHeightSpend", "Time & Rent", "Far-past height spend", "Scenario not height-gated"))

    // 19. ZeroCreationHeight (script-level check; Ergo 5.0+ full nodes also reject creationHeight < max(input.creationHeight) via EIP-39)
    results += (out0 match {
      case Some(o) if scenario.strictRentFreshness =>
        val zeroH = cloneCandidate(o, creationHeight = 0)
        evalMutant("M19_ZeroCreationHeight", "Time & Rent", "Sets OUTPUTS(0).creationInfo._1 = 0 (script-level check; Ergo 5.0+ nodes also reject via EIP-39 monotonic height)")(
          runSingle(scenario.inputBox, zeroH +: scenario.outputs.drop(1), scenario.height, scenario.ext, scenario.dataInputs, scenario.secrets)
        )
      case _ => na("M19_ZeroCreationHeight", "Time & Rent", "Zero creationHeight", "Not a storage-rent freshness target")
    })

    // === CLASS 5: CONTEXT EXTENSION & CRYPTO EDGE CASES (4 mutators) ===
    // 20. EmptyContextExtension
    results += (if (scenario.ext.values.nonEmpty) {
      evalMutant("M20_EmptyContextExtension", "Context & Crypto", "Strips all ContextExtension vars (empty witness)")(
        runSingle(scenario.inputBox, scenario.outputs, scenario.height, ContextExtension.empty, scenario.dataInputs, scenario.secrets)
      )
    } else na("M20_EmptyContextExtension", "Context & Crypto", "Empty ContextExtension", "Scenario uses 0 context vars"))

    // 21. TrailingWitnessGarbage
    results += (scenario.ext.values.get(0.toByte) match {
      case Some(ByteArrayConstant(bs)) =>
        val extTrail = ContextExtension(scenario.ext.values.toMap.updated(0.toByte, ByteArrayConstant(bs.toArray.clone() :+ 0x00.toByte)))
        evalMutant("M21_TrailingWitnessGarbage", "Context & Crypto", "Appends trailing 0x00 byte to var(0) preimage/witness")(
          runSingle(scenario.inputBox, scenario.outputs, scenario.height, extTrail, scenario.dataInputs, scenario.secrets)
        )
      case _ => na("M21_TrailingWitnessGarbage", "Context & Crypto", "Trailing byte witness", "var(0) is not ByteArray")
    })

    // 22. WitnessBitFlip
    results += (scenario.ext.values.get(0.toByte) match {
      case Some(ByteArrayConstant(bs)) if bs.nonEmpty =>
        val arr = bs.toArray.clone()
        arr(arr.length - 1) = (arr(arr.length - 1) ^ 0x01).toByte
        val extFlip = ContextExtension(scenario.ext.values.toMap.updated(0.toByte, ByteArrayConstant(arr)))
        evalMutant("M22_WitnessBitFlip", "Context & Crypto", "Flips 1 bit in var(0) witness bytes")(
          runSingle(scenario.inputBox, scenario.outputs, scenario.height, extFlip, scenario.dataInputs, scenario.secrets)
        )
      case _ => na("M22_WitnessBitFlip", "Context & Crypto", "Witness 1-bit flip", "var(0) is not non-empty ByteArray")
    })

    // 23. PointAtInfinityInjection
    results += (scenario.ext.values.collectFirst { case (k, GroupElementConstant(_)) => k } match {
      case Some(k) =>
        val idPt   = CGroupElement(CryptoConstants.dlogGroup.identity)
        val extInf = ContextExtension(scenario.ext.values.toMap.updated(k, GroupElementConstant(idPt)))
        evalMutant("M23_PointAtInfinityInjection", "Context & Crypto", s"Injects secp256k1 identity point in var($k)")(
          runSingle(scenario.inputBox, scenario.outputs, scenario.height, extInf, scenario.dataInputs, scenario.secrets)
        )
      case None => na("M23_PointAtInfinityInjection", "Context & Crypto", "Point-at-infinity injection", "No GroupElement in ContextExtension")
    })

    // === CLASS 6: DATA INPUT & ORACLE SPOOFING (2 mutators) ===
    // 24. SpoofedDataInput
    results += (if (scenario.dataInputs.nonEmpty) {
      val origDi = scenario.dataInputs(0)
      val spoofDi = new ErgoBox(
        origDi.value,
        AttackerTree,
        Colls.emptyColl[(TokenId, Long)], // stripped oracle NFT!
        origDi.additionalRegisters,
        bytesToId(Blake2b256.hash("SPOOF_ORACLE_TX".getBytes("UTF-8"))),
        0.toShort,
        scenario.height
      )
      evalMutant("M24_SpoofedDataInput", "Data-Input Spoof", "Replaces CONTEXT.dataInputs(0) with unauthenticated fake oracle box")(
        runSingle(scenario.inputBox, scenario.outputs, scenario.height, scenario.ext, spoofDi +: scenario.dataInputs.drop(1), scenario.secrets)
      )
    } else na("M24_SpoofedDataInput", "Data-Input Spoof", "Spoofed dataInput", "Scenario uses no dataInputs"))

    // 25. DroppedDataInput
    results += (if (scenario.dataInputs.nonEmpty) {
      evalMutant("M25_DroppedDataInput", "Data-Input Spoof", "Drops CONTEXT.dataInputs(0) completely")(
        runSingle(scenario.inputBox, scenario.outputs, scenario.height, scenario.ext, IndexedSeq.empty, scenario.secrets)
      )
    } else na("M25_DroppedDataInput", "Data-Input Spoof", "Dropped dataInput", "Scenario uses no dataInputs"))

    AuditReport(scenario.name, scenario.inputBox.ergoTree.bytes.length, honestOk, honestCost, results.toSeq)
  }
}
