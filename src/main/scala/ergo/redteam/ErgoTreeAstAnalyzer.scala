package ergo.redteam

import org.ergoplatform.ErgoAddressEncoder
import sigma.ast._
import sigma.serialization.ErgoTreeSerializer

/**
  * Compiled ErgoTree / Sigma AST Structural Security Analyzer (v0.3.0).
  *
  * Walks the real deserialized `sigma.ast.ErgoTree` bytecode & `SValue` tree — completely immune
  * to comments, whitespace tricks, or variable renaming — and audits ANY compiled ErgoTree hex
  * OR deployed Mainnet/Testnet P2S address directly!
  */
object ErgoTreeAstAnalyzer {

  final case class CapabilityProfile(
      bytes: Int,
      headerVersion: Byte,
      isConstantSegregated: Boolean,
      constantsCount: Int,
      primitives: Seq[String]
  )

  final case class AstAuditResult(
      profile: CapabilityProfile,
      findings: Seq[StaticAnalyzer.StaticFinding]
  )

  val AstRules: Seq[StaticAnalyzer.RuleMeta] = Seq(
    StaticAnalyzer.RuleMeta("ERGO-AST-001", StaticAnalyzer.Error,   "Compiled Bytecode Contains Trivial TrueProp", "Deserialized ErgoTree AST contains a literal TrueLeaf / TrivialProp(true), risking an anyone-can-spend bypass."),
    StaticAnalyzer.RuleMeta("ERGO-AST-002", StaticAnalyzer.Warning, "Legacy ErgoTree Header or Byte-Budget Risk", "Contract uses pre-v6 ErgoTree version (< 3) or approaches Ergo's 4,096 B script size consensus limit."),
    StaticAnalyzer.RuleMeta("ERGO-AST-003", StaticAnalyzer.Error,   "Compiled AST Reads DataInputs Without Token Auth", "Bytecode accesses Context.dataInputs without any ExtractBoxTokens / .tokens check on a dataInputs-derived box."),
    StaticAnalyzer.RuleMeta("ERGO-AST-004", StaticAnalyzer.Warning, "Compiled AST Uses OptionGet(GetVar)", "Bytecode contains raw OptionGet over GetVar; single-use inside one untaken if/else arm is lazy in sigma-state 6.0.x, while top-level / shared outer val / allOf / anyOf / SigmaOr hoists and crashes 0-var branches."),
    StaticAnalyzer.RuleMeta("ERGO-AST-005", StaticAnalyzer.Warning, "Compiled AST Mutates AvlTree Without Full Equality", "Bytecode calls AvlTree insert/update/remove without an SAvlTree-typed EQ comparison or enabledOperations check pinning successor flags + digest."),
    StaticAnalyzer.RuleMeta("ERGO-AST-006", StaticAnalyzer.Warning, "AvlTree Mutation Without PropositionBytes Lock", "Bytecode mutates an AvlTree without referencing propositionBytes to lock stateful script continuation."),
    StaticAnalyzer.RuleMeta("ERGO-AST-007", StaticAnalyzer.Warning, "Output Token Inspection Without SELF Token Binding", "Bytecode inspects tokens on OUTPUTS without referencing SELF.tokens (or DataInputs), risking token-strip/injection."),
    StaticAnalyzer.RuleMeta("ERGO-AST-008", StaticAnalyzer.Warning, "ProveDHTuple Without Identity-Point Guard", "Compiled AST contains ProveDHTuple without an Exponentiate/NEQ/identity-point guard against point-at-infinity."),
    StaticAnalyzer.RuleMeta("ERGO-AST-009", StaticAnalyzer.Error,   "Compiled AST Contains Tautological or Unbounded AtLeast", "Deserialized ErgoTree AtLeast node has literal threshold <= 0 (always TrueProp) or a dynamic threshold without a > 0 / >= 1 bound."),
    StaticAnalyzer.RuleMeta("ERGO-AST-010", StaticAnalyzer.Error,   "Compiled AST Contains Identity-Point or Unguarded Dynamic ProveDlog", "Deserialized ErgoTree wraps secp256k1 point-at-infinity in ProveDlog (forged by DLogProverInput(0)) or passes a dynamic GroupElement without an identity-point guard.")
  )

  private def walkNodes(root: Any): Seq[Any] = {
    val visited = scala.collection.mutable.ArrayBuffer.empty[Any]
    val seenIds = scala.collection.mutable.HashSet.empty[Int]

    def loop(node: Any): Unit = {
      if (node == null) return
      node match {
        case p: Product =>
          val id = System.identityHashCode(p)
          if (!seenIds.add(id)) return
          visited += p
          p.productIterator.foreach(loop)
        case it: Iterable[_] =>
          it.foreach(loop)
        case arr: Array[_] =>
          arr.foreach(loop)
        case _ => ()
      }
    }
    loop(root)
    visited.toSeq
  }

  def analyzeTree(tree: ErgoTree, rawBytesOpt: Option[Array[Byte]] = None): AstAuditResult = {
    val rawBytes = rawBytesOpt.getOrElse(ErgoTreeSerializer.DefaultSerializer.serializeErgoTree(tree))
    val nodes    = walkNodes(tree.root) ++ walkNodes(tree.constants)
    val names    = nodes.map(_.getClass.getSimpleName).toSet
    val mcNames  = nodes.collect { case mc: MethodCall => mc.method.name }.toSet

    val prims = scala.collection.mutable.LinkedHashSet.empty[String]
    if (names.exists(n => n.contains("ProveDlog") || n.contains("SigmaPropConstant"))) prims += "ProveDlog"
    if (names.exists(_.contains("ProveDHTuple"))) prims += "ProveDHTuple"
    if (names.exists(_.contains("AtLeast"))) prims += "AtLeast"
    if (names.exists(_.contains("CalcBlake2b256"))) prims += "Blake2b256"
    if (names.exists(_.contains("CalcSha256"))) prims += "Sha256"
    if (names.exists(_.contains("DataInputs")) || mcNames.contains("dataInputs")) prims += "DataInputs"
    if (names.exists(_.contains("Headers")) || mcNames.contains("headers")) prims += "Headers"
    if (names.exists(_.contains("GetVar")) || mcNames.contains("getVar")) prims += "GetVar"
    if (names.exists(_.contains("AvlTree")) || nodes.exists { case mc: MethodCall => mc.method.objType.typeName.contains("AvlTree"); case _ => false })
      prims += "AvlTree"
    if (names.exists(_.contains("ExtractCreationInfo")) || mcNames.contains("creationInfo")) prims += "CreationInfo"
    if (names.exists(_.contains("ExtractScriptBytes")) || mcNames.contains("propositionBytes")) prims += "PropositionBytes"
    if (names.exists(_.contains("ExtractId")) || mcNames.contains("id")) prims += "SelfIdBinding"
    if (names.exists(_.contains("ExtractBoxTokens")) || mcNames.contains("tokens")) prims += "Tokens"

    val profile = CapabilityProfile(
      bytes = rawBytes.length,
      headerVersion = tree.version,
      isConstantSegregated = tree.isConstantSegregation,
      constantsCount = tree.constants.length,
      primitives = prims.toSeq
    )

    val out = scala.collection.mutable.ArrayBuffer.empty[StaticAnalyzer.StaticFinding]

    // ERGO-AST-001: Trivial TrueProp / BoolToSigmaProp(TrueLeaf) in compiled root or top-level SigmaOr!
    // Must dereference ConstantPlaceholder against tree.constants for segregated ErgoTrees (v1-v6).
    def resolveConst(v: Any): Any = v match {
      case cp: ConstantPlaceholder[_] if cp.id >= 0 && cp.id < tree.constants.length =>
        tree.constants(cp.id)
      case _ => v
    }
    def isTrivialTrueProp(v: Any): Boolean = resolveConst(v) match {
      case TrueLeaf => true
      case BoolToSigmaProp(inner) =>
        resolveConst(inner) match {
          case TrueLeaf => true
          case c: Constant[_] if c.value == true => true
          case _ => false
        }
      case SigmaPropConstant(p) =>
        val ps = p.toString
        ps.contains("TrueProp") || ps.contains("TrivialProp(true)")
      case c: Constant[_] =>
        val cs = String.valueOf(c.value)
        cs == "TrueProp" || cs.contains("TrivialProp(true)")
      case s =>
        val st = s.toString
        st == "TrueProp" || st == "SigmaPropConstant(TrueProp)" || st.contains("TrivialProp(true)")
    }
    val rootTrue = tree.root match {
      case Right(prop) if isTrivialTrueProp(prop) => true
      case Right(SigmaOr(children)) => children.exists(isTrivialTrueProp)
      case _ => false
    }
    if (rootTrue) {
      out += StaticAnalyzer.StaticFinding(
        "ERGO-AST-001", StaticAnalyzer.Error, 1,
        "Compiled Bytecode Contains Trivial TrueProp",
        "Compiled ErgoTree root is `TrueLeaf` or a top-level `SigmaOr` containing `TrueLeaf` — anyone can spend this box unconditionally!",
        "Remove the unconditional `sigmaProp(true)` branch and recompile."
      )
    }

    // ERGO-AST-002: Header version or approaching 4,096 B consensus limit
    if (rawBytes.length > 3072) {
      out += StaticAnalyzer.StaticFinding(
        "ERGO-AST-002", StaticAnalyzer.Warning, 1,
        "ErgoTree Approaching 4,096 B Consensus Ceiling",
        s"Compiled ErgoTree is ${rawBytes.length} bytes (> 75% of Ergo's 4,096 B script size limit).",
        "Deduplicate repeated sub-expressions into `val` bindings or move static arrays into registers/constants."
      )
    }

    // ERGO-AST-003: DataInputs read without checking .tokens on a DataInputs-derived box (lexically scoped, never silenced by SELF.tokens!)
    val readsDataInputs = prims.contains("DataInputs")
    val checksTokens = prims.contains("Tokens")
    def isDataInputDerived(node: Any, env: Map[Int, Any], lambdaIds: Set[Int], seen: Set[Int] = Set.empty): Boolean = node match {
      case null => false
      case vu: ValUse[_] =>
        if (lambdaIds.contains(vu.valId)) true
        else if (seen.contains(vu.valId)) false
        else env.get(vu.valId).exists(rhs => isDataInputDerived(rhs, env, lambdaIds, seen + vu.valId))
      case mc: MethodCall =>
        mc.method.name == "dataInputs" || isDataInputDerived(mc.obj, env, lambdaIds, seen)
      case bv: BlockValue =>
        var curEnv = env
        var curLambdaIds = lambdaIds
        bv.items.foreach {
          case vd: ValDef =>
            curEnv = curEnv + (vd.id -> vd.rhs)
            curLambdaIds = curLambdaIds - vd.id
          case _ => ()
        }
        isDataInputDerived(bv.result, curEnv, curLambdaIds, seen)
      case p: Product =>
        val nm = p.getClass.getSimpleName
        if (nm == "DataInputs") true
        else if ((nm == "ByIndex" || nm == "OptionGet" || nm == "OptionGetOrElse" || nm == "Filter" || nm == "Slice" || nm == "Take" || nm == "Drop") && p.productArity >= 1)
          isDataInputDerived(p.productElement(0), env, lambdaIds, seen)
        else if (nm == "If" && p.productArity >= 3)
          isDataInputDerived(p.productElement(1), env, lambdaIds, seen) || isDataInputDerived(p.productElement(2), env, lambdaIds, seen)
        else false
      case _ => false
    }
    def hasLexicalDataInputTokenCheck(node: Any, env: Map[Int, Any], lambdaIds: Set[Int]): Boolean = node match {
      case null => false
      case bv: BlockValue =>
        var curEnv = env
        var curLambdaIds = lambdaIds
        var found  = false
        bv.items.foreach {
          case vd: ValDef =>
            if (!found && hasLexicalDataInputTokenCheck(vd.rhs, curEnv, curLambdaIds)) found = true
            curEnv = curEnv + (vd.id -> vd.rhs)
            curLambdaIds = curLambdaIds - vd.id
          case other =>
            if (!found && hasLexicalDataInputTokenCheck(other, curEnv, curLambdaIds)) found = true
        }
        found || hasLexicalDataInputTokenCheck(bv.result, curEnv, curLambdaIds)
      case mc: MethodCall =>
        (mc.method.name == "tokens" && isDataInputDerived(mc.obj, env, lambdaIds)) ||
          hasLexicalDataInputTokenCheck(mc.obj, env, lambdaIds) ||
          mc.args.exists(a => hasLexicalDataInputTokenCheck(a, env, lambdaIds))
      case p: Product =>
        val nm = p.getClass.getSimpleName
        if (nm.contains("ExtractBoxTokens") && p.productArity >= 1 && isDataInputDerived(p.productElement(0), env, lambdaIds)) {
          true
        } else {
          val extraLambdaIds: Set[Int] =
            if (p.productArity >= 2 && isDataInputDerived(p.productElement(0), env, lambdaIds)) {
              p.productIterator.drop(1).collect { case fv: FuncValue =>
                fv.args.collect { case (argId, tpe) if tpe == SBox => argId }
              }.flatten.toSet
            } else Set.empty
          p.productIterator.exists {
            case fv: FuncValue =>
              val nextEnv = env -- fv.args.map(_._1)
              hasLexicalDataInputTokenCheck(fv.body, nextEnv, lambdaIds ++ extraLambdaIds)
            case child =>
              hasLexicalDataInputTokenCheck(child, env, lambdaIds)
          }
        }
      case seq: Iterable[_] => seq.exists(c => hasLexicalDataInputTokenCheck(c, env, lambdaIds))
      case arr: Array[_]    => arr.exists(c => hasLexicalDataInputTokenCheck(c, env, lambdaIds))
      case _                => false
    }
    val dataInputTokenChecked = readsDataInputs && hasLexicalDataInputTokenCheck(tree.root, Map.empty, Set.empty)
    if (readsDataInputs && !dataInputTokenChecked) {
      out += StaticAnalyzer.StaticFinding(
        "ERGO-AST-003", StaticAnalyzer.Error, 1,
        "Compiled AST Reads DataInputs Without Token Auth",
        "Compiled ErgoTree references `CONTEXT.dataInputs` without any `ExtractBoxTokens` / `.tokens` check on a data-input-derived box.",
        "Pin `CONTEXT.dataInputs(0).tokens(0)._1 == expectedOracleNftId` on the data-input box itself before trusting any register."
      )
    }

    // ERGO-AST-004: OptionGet directly wrapping GetVar in compiled AST
    val hasRawOptionGetVar = nodes.exists {
      case OptionGet(gv) if gv.getClass.getSimpleName.contains("GetVar") => true
      case _ => false
    }
    if (hasRawOptionGetVar) {
      out += StaticAnalyzer.StaticFinding(
        "ERGO-AST-004", StaticAnalyzer.Warning, 1,
        "Compiled AST Uses OptionGet(GetVar)",
        "Compiled ErgoTree contains `OptionGet(GetVar(...))`; single-use inside one untaken `if/else` arm is lazy in sigma-state 6.0.x, whereas top-level / shared outer `val` / `allOf` / `anyOf` / `SigmaOr` hoists and crashes 0-var branches.",
        "Keep `.get` single-use inside its guarded `if` arm, or fail closed with `.isDefined` / `.map(...).getOrElse(false)` (avoid permissive `.getOrElse(default)` fallbacks)."
      )
    }

    // ERGO-AST-005: AvlTree mutation without an SAvlTree-typed EQ comparison or enabledOperations check!
    val mutatesAvl = nodes.exists {
      case mc: MethodCall if Set("insert", "update", "remove").contains(mc.method.name) => true
      case _ => false
    }
    val hasAvlTreeEq = nodes.exists {
      case EQ(l, r) => l.tpe == SAvlTree || r.tpe == SAvlTree
      case _        => false
    }
    val hasEnabledOps = nodes.exists {
      case mc: MethodCall if mc.method.name == "enabledOperations" => true
      case p: Product if p.getClass.getSimpleName.contains("EnabledOperations") => true
      case _ => false
    }
    if (mutatesAvl && !hasAvlTreeEq && !hasEnabledOps) {
      out += StaticAnalyzer.StaticFinding(
        "ERGO-AST-005", StaticAnalyzer.Warning, 1,
        "Compiled AST Mutates AvlTree Without Full Equality",
        "Compiled ErgoTree executes an `AvlTree` mutation without an `SAvlTree`-typed `EQ` check or `enabledOperations` guard (e.g., comparing `.digest` alone allows `0x01 -> 0x07` flag downgrade).",
        "Verify `succ.R*[AvlTree].get == nextTreeO.get` to lock flags, keyLength, valueLengthOpt, and digest together."
      )
    }

    // ERGO-AST-006: AvlTree mutation without propositionBytes script continuation lock
    if (mutatesAvl && !prims.contains("PropositionBytes")) {
      out += StaticAnalyzer.StaticFinding(
        "ERGO-AST-006", StaticAnalyzer.Warning, 1,
        "AvlTree Mutation Without PropositionBytes Lock",
        "Compiled ErgoTree mutates an `AvlTree` without inspecting `propositionBytes`, risking covenant script substitution.",
        "Pin `OUTPUTS(0).propositionBytes == SELF.propositionBytes` alongside full `AvlTree` equality."
      )
    }

    // ERGO-AST-007: Inspects OUTPUTS + tokens without inspecting SELF.tokens (excluding DataInputs-only oracle reads)
    val inspectsOutputs = names.contains("Outputs") || mcNames.contains("OUTPUTS")
    val hasSelfTokens = nodes.exists {
      case p: Product if p.getClass.getSimpleName.contains("ExtractBoxTokens") && p.productIterator.exists(_.getClass.getSimpleName.contains("Self")) => true
      case mc: MethodCall if mc.method.name == "tokens" && mc.obj.getClass.getSimpleName.contains("Self") => true
      case _ => false
    }
    if (inspectsOutputs && checksTokens && !hasSelfTokens && !readsDataInputs && !prims.contains("SelfIdBinding")) {
      out += StaticAnalyzer.StaticFinding(
        "ERGO-AST-007", StaticAnalyzer.Warning, 1,
        "Output Token Inspection Without SELF Token Binding",
        "Compiled ErgoTree inspects `.tokens` and `OUTPUTS` without reading `SELF.tokens` or `SELF.id`, risking token stripping or unrelated token injection.",
        "Verify `SELF.tokens` preservation (`OUTPUTS(0).tokens == SELF.tokens`) or pin exact singleton NFT IDs on both `SELF` and successor."
      )
    }

    def isIdentityGroupElement(v: Any): Boolean = resolveConst(v) match {
      case c: Constant[_] =>
        c.value match {
          case ge: sigma.GroupElement => ge.isIdentity
          case pd: sigma.data.ProveDlog => pd.value.isInfinity
          case sp: sigma.SigmaProp =>
            sp.toString.contains("Infinity") || sp.toString.contains("000000000000000000000000000000000000000000000000000000000000000000")
          case _ => false
        }
      case SigmaPropConstant(pd: sigma.data.ProveDlog) => pd.value.isInfinity
      case pd: sigma.data.ProveDlog                    => pd.value.isInfinity
      case ge: sigma.GroupElement                      => ge.isIdentity
      case _                                           => false
    }

    // ERGO-AST-008: ProveDHTuple without identity-point / NEQ / Exponentiate guard
    val hasDh = prims.contains("ProveDHTuple")
    val hasIdentityGuard =
      names.exists(n => n.contains("Exponentiate") || n == "NEQ" || n.contains("GroupGenerator")) ||
      tree.constants.exists(isIdentityGroupElement)
    if (hasDh && !hasIdentityGuard) {
      out += StaticAnalyzer.StaticFinding(
        "ERGO-AST-008", StaticAnalyzer.Warning, 1,
        "ProveDHTuple Without Identity-Point Guard",
        "Compiled ErgoTree uses `proveDHTuple` without an observable `NEQ` / `Exponentiate` / point-at-infinity guard.",
        "Reject `pt == groupGenerator.exp(0.toBigInt)` before passing untrusted `GroupElement` values into `proveDHTuple`."
      )
    }

    // ERGO-AST-009: Tautological AtLeast(<= 0) ERROR or dynamic AtLeast(k) without GT/GE guard WARNING
    var emittedAst009Err  = false
    var emittedAst009Warn = false
    val hasOrderingGuard  = names.contains("GT") || names.contains("GE")
    nodes.foreach {
      case p: Product if p.getClass.getSimpleName == "AtLeast" && p.productArity >= 1 =>
        resolveConst(p.productElement(0)) match {
          case c: Constant[_] =>
            c.value match {
              case i: Int if i <= 0 && !emittedAst009Err =>
                emittedAst009Err = true
                out += StaticAnalyzer.StaticFinding(
                  "ERGO-AST-009", StaticAnalyzer.Error, 1,
                  "Compiled AST Contains Tautological AtLeast(<= 0)",
                  s"Compiled ErgoTree contains `AtLeast($i, ...)` which reduces unconditionally to `TrueProp` (0-signature bypass)!",
                  "Enforce a strictly positive threshold (`k >= 1`) and pairwise distinct non-identity keys."
                )
              case _ => ()
            }
          case _ if !hasOrderingGuard && !emittedAst009Warn =>
            emittedAst009Warn = true
            out += StaticAnalyzer.StaticFinding(
              "ERGO-AST-009", StaticAnalyzer.Warning, 1,
              "Compiled AST Uses Dynamic AtLeast Without Lower Bound",
              "Compiled ErgoTree evaluates `AtLeast` with a dynamic threshold without any observable `GT`/`GE` lower-bound check.",
              "Enforce `threshold >= 1 && threshold <= keys.size` before calling `atLeast(threshold, ...)`."
            )
          case _ => ()
        }
      case _ => ()
    }

    // ERGO-AST-010: Literal ProveDlog(Infinity) ERROR, or dynamic CreateProveDlog without identity-point guard WARNING
    val hasConstInfinityDlog = nodes.exists {
      case SigmaPropConstant(pd: sigma.data.ProveDlog) if pd.value.isInfinity => true
      case pd: sigma.data.ProveDlog if pd.value.isInfinity                    => true
      case p: Product if p.getClass.getSimpleName == "CreateProveDlog" && p.productArity >= 1 && isIdentityGroupElement(p.productElement(0)) => true
      case _ => false
    }
    val hasDynamicDlog = nodes.exists {
      case p: Product if p.getClass.getSimpleName == "CreateProveDlog" && p.productArity >= 1 =>
        !resolveConst(p.productElement(0)).isInstanceOf[Constant[_]]
      case _ => false
    }
    if (hasConstInfinityDlog) {
      out += StaticAnalyzer.StaticFinding(
        "ERGO-AST-010", StaticAnalyzer.Error, 1,
        "Compiled AST Contains Identity-Point ProveDlog(Infinity)",
        "Compiled ErgoTree embeds a `ProveDlog` wrapping the `secp256k1` point-at-infinity — trivially forged with `DLogProverInput(0)`!",
        "Replace the identity point with a valid non-infinity public key and reject `pk == groupGenerator.exp(0.toBigInt)`."
      )
    } else if (hasDynamicDlog && !hasIdentityGuard) {
      out += StaticAnalyzer.StaticFinding(
        "ERGO-AST-010", StaticAnalyzer.Warning, 1,
        "Compiled AST Uses Dynamic ProveDlog Without Identity-Point Guard",
        "Compiled ErgoTree constructs `CreateProveDlog` from a dynamic `GroupElement` without an observable `NEQ` / `Exponentiate` / point-at-infinity guard.",
        "Reject `pk == groupGenerator.exp(0.toBigInt)` before passing register/context `GroupElement` values into `proveDlog(...)`."
      )
    }

    AstAuditResult(profile, out.toSeq)
  }

  /** Decode any Ergo Mainnet or Testnet P2S/P2PK address directly into its compiled ErgoTree. */
  def decodeAddressToTree(address: String): (ErgoTree, Array[Byte], String) = {
    val trimmed = address.trim
    val mainTry = ErgoAddressEncoder(ErgoAddressEncoder.MainnetNetworkPrefix).fromString(trimmed)
    val (addrObj, net) = mainTry match {
      case scala.util.Success(a) => (a, "mainnet")
      case scala.util.Failure(_) =>
        val t = ErgoAddressEncoder(ErgoAddressEncoder.TestnetNetworkPrefix).fromString(trimmed)
          .getOrElse(throw new IllegalArgumentException(s"Invalid Ergo Mainnet/Testnet address: $trimmed"))
        (t, "testnet")
    }
    val tree  = addrObj.script
    val bytes = ErgoTreeSerializer.DefaultSerializer.serializeErgoTree(tree)
    (tree, bytes, net)
  }
}
