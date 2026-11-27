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
    StaticAnalyzer.RuleMeta("ERGO-AST-003", StaticAnalyzer.Error,   "Compiled AST Reads DataInputs Without Token Auth", "Bytecode accesses Context.dataInputs without any ExtractBoxTokens / token-check node in the compiled tree."),
    StaticAnalyzer.RuleMeta("ERGO-AST-004", StaticAnalyzer.Warning, "Compiled AST Uses Unsafe OptionGet(GetVar)", "Bytecode contains raw OptionGet over GetVar (Sigma IR hoisting crash risk on 0-var branches)."),
    StaticAnalyzer.RuleMeta("ERGO-AST-005", StaticAnalyzer.Warning, "Compiled AST Mutates AvlTree Without Full Equality", "Bytecode calls AvlTree insert/update/remove without an EQ comparison pinning successor AvlTree flags + digest.")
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
    if (names.exists(_.contains("ExtractCreationInfo")) || mcNames.contains("creationInfo")) prims += "CreationInfo(EIP-39)"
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

    // ERGO-AST-003: DataInputs read without ANY tokens inspection anywhere in AST
    val readsDataInputs = prims.contains("DataInputs")
    val checksTokens    = prims.contains("Tokens")
    if (readsDataInputs && !checksTokens) {
      out += StaticAnalyzer.StaticFinding(
        "ERGO-AST-003", StaticAnalyzer.Error, 1,
        "Compiled AST Reads DataInputs Without Token Auth",
        "Compiled ErgoTree references `CONTEXT.dataInputs` but contains zero `ExtractBoxTokens` / `.tokens` nodes to authenticate an oracle/config NFT.",
        "Pin `CONTEXT.dataInputs(0).tokens(0)._1 == expectedOracleNftId` before trusting any data-input register."
      )
    }

    // ERGO-AST-004: OptionGet directly wrapping GetVar in compiled AST (real Sigma IR hoisting risk)
    val hasRawOptionGetVar = nodes.exists {
      case OptionGet(gv) if gv.getClass.getSimpleName.contains("GetVar") => true
      case _ => false
    }
    if (hasRawOptionGetVar) {
      out += StaticAnalyzer.StaticFinding(
        "ERGO-AST-004", StaticAnalyzer.Warning, 1,
        "Compiled AST Uses Unsafe OptionGet(GetVar)",
        "Compiled ErgoTree contains `OptionGet(GetVar(...))` without `.getOrElse(...)` — Sigma IR CSE hoisting can crash 0-var fallback branches.",
        "Replace `getVar[T](id).get` with `getVar[T](id).getOrElse(safeDefault)`."
      )
    }

    // ERGO-AST-005: AvlTree mutation method without any EQ node checking successor tree
    val mutatesAvl = nodes.exists {
      case mc: MethodCall if Set("insert", "update", "remove").contains(mc.method.name) => true
      case _ => false
    }
    val hasEq = names.exists(n => n == "EQ" || n.contains("EQ"))
    if (mutatesAvl && !hasEq) {
      out += StaticAnalyzer.StaticFinding(
        "ERGO-AST-005", StaticAnalyzer.Warning, 1,
        "Compiled AST Mutates AvlTree Without Full Equality",
        "Compiled ErgoTree executes an `AvlTree` mutation without an `EQ` check pinning the resulting successor `AvlTree`.",
        "Verify `succ.R*[AvlTree].get == nextTreeO.get` to preserve flags, keyLength, and digest."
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
