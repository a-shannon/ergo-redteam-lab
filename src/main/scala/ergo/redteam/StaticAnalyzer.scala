package ergo.redteam

/**
  * Static eUTXO Security Analyzer for ErgoScript (`.es`) source files.
  *
  * Implements 12 high-signal, low-noise Ergo-specific security rules (`ERGO-SEC-001` .. `ERGO-SEC-012`)
  * distilled from real eUTXO audit incidents and Sigma v6 (`sigma-state 6.0.3`) compiler behavior.
  */
object StaticAnalyzer {

  sealed trait Severity { def label: String; def sarifLevel: String }
  case object Error   extends Severity { val label = "ERROR";   val sarifLevel = "error" }
  case object Warning extends Severity { val label = "WARNING"; val sarifLevel = "warning" }
  case object Note    extends Severity { val label = "NOTE";    val sarifLevel = "note" }

  final case class StaticFinding(
      ruleId: String,
      severity: Severity,
      line: Int,
      title: String,
      message: String,
      remediation: String
  )

  final case class RuleMeta(ruleId: String, severity: Severity, title: String, shortHelp: String)

  val AllRules: Seq[RuleMeta] = Seq(
    RuleMeta("ERGO-SEC-001", Error,   "Unguarded getVar().get Hoisting / Evaluation Trap", "Top-level or shared-val/allOf/anyOf/|| getVar.get evaluates eagerly (or hoists across branches), crashing 0-var fallback paths; single-use inside one untaken if/else arm is lazy in sigma-state 6.0.x."),
    RuleMeta("ERGO-SEC-002", Error,   "Unauthenticated CONTEXT.dataInputs Read", "Reading dataInputs without verifying a singleton NFT token on the data-input box allows any attacker to supply a spoofed oracle/config box."),
    RuleMeta("ERGO-SEC-003", Warning, "Potential eUTXO Double-Satisfaction", "Checking OUTPUTS payout without binding OUTPUTS(k).R* == SELF.id can let two inputs share one single output."),
    RuleMeta("ERGO-SEC-004", Error,   "Missing Covenant Script Continuation Check", "Stateful box validates OUTPUTS(0) value/registers without verifying OUTPUTS(0).propositionBytes == SELF.propositionBytes."),
    RuleMeta("ERGO-SEC-005", Warning, "Unchecked OUTPUTS(k) Index Access", "Accessing OUTPUTS(1) or higher without an explicit OUTPUTS.size guard can fail unexpectedly on minimal transactions."),
    RuleMeta("ERGO-SEC-006", Warning, "Unbounded Hash Preimage Length", "Hashing getVar witness bytes with sha256/blake2b256 without checking .size can expose witness malleability."),
    RuleMeta("ERGO-SEC-007", Warning, "Unchecked AvlTree Flags or Continuation", "Mutating an AvlTree without pinning enabledOperations or full successor AvlTree equality risks flag downgrade (0x01 -> 0x07), e.g. comparing .digest alone."),
    RuleMeta("ERGO-SEC-008", Warning, "Missing Storage-Rent Creation-Height Freshness Guard", "Long-lived rent/refresh covenant does not constrain OUTPUTS(0).creationInfo._1 >= HEIGHT - margin; EIP-39 only enforces monotonic output.creationHeight >= max(input.creationHeight), which still permits stale un-refreshed creationHeight."),
    RuleMeta("ERGO-SEC-009", Error,   "Unchecked GroupElement Point-at-Infinity", "Using proveDHTuple or GroupElement context vars without guarding against the identity point can weaken discrete-log checks."),
    RuleMeta("ERGO-SEC-010", Note,    "Unconditional Trivial sigmaProp(true)", "Found literal sigmaProp(true), which allows anyone to spend the box unconditionally if reachable."),
    RuleMeta("ERGO-SEC-011", Error,   "Tautological or Unbounded atLeast Threshold", "Passing threshold k <= 0 into atLeast(k, props) reduces unconditionally to sigmaProp(true); dynamic register/context thresholds must enforce k >= 1 (and distinct keys)."),
    RuleMeta("ERGO-SEC-012", Warning, "Unchecked Dynamic proveDlog Point-at-Infinity", "Register- or context-supplied GroupElement passed into proveDlog(...) without an identity-point guard can be forged with DLogProverInput(0) if initialized to Ecp(INF).")
  )

  private def stripComments(source: String): IndexedSeq[String] = {
    val norm    = source.replace("\r\n", "\n")
    val noBlock = """(?s)/\*.*?\*/""".r.replaceAllIn(norm, m => m.matched.map(c => if (c == '\n') '\n' else ' '))
    noBlock.split("\n", -1).map { line =>
      val idx = line.indexOf("//")
      if (idx >= 0) line.substring(0, idx) else line
    }.toIndexedSeq
  }

  private def firstMatchingLine(lines: Seq[String], pattern: scala.util.matching.Regex): Int = {
    lines.zipWithIndex.collectFirst { case (l, i) if pattern.findFirstIn(l).isDefined => i + 1 }.getOrElse(1)
  }

  def analyze(source: String): Seq[StaticFinding] = {
    val cleanLines = stripComments(source)
    val clean      = cleanLines.mkString("\n")
    val out        = scala.collection.mutable.ArrayBuffer.empty[StaticFinding]

    // ERGO-SEC-001: getVar[...](...).get (distinguish top-level/shared hoisting ERROR vs branch-local single-use WARNING)
    val getVarGetRe = """getVar\s*\[[^\]]+\]\s*\([^)]+\)\s*\.get\b""".r
    val inlineIfRe  = """\bif\s*\([^)]*\).*getVar\s*\[[^\]]+\]\s*\([^)]+\)\s*\.get\b""".r
    var braceDepth  = 0
    cleanLines.zipWithIndex.foreach { case (line, idx) =>
      val depthAtStart = braceDepth
      if (getVarGetRe.findFirstIn(line).isDefined) {
        val branchLocal = depthAtStart >= 2 || inlineIfRe.findFirstIn(line).isDefined
        val sev = if (branchLocal) Warning else Error
        val msg = if (branchLocal)
          "Branch-local `getVar(...).get` is lazy only when single-use inside an untaken `if/else` arm (sigma-state 6.0.x); outer shared `val` bindings, `allOf`/`anyOf`, or `||` hoist and crash 0-var paths."
        else
          "Top-level `getVar(...).get` evaluates eagerly (or hoists across branches/allOf/anyOf/|| in Sigma IR), crashing 0-var fallback paths with None.get."
        out += StaticFinding(
          "ERGO-SEC-001", sev, idx + 1,
          "Unguarded getVar().get Hoisting / Evaluation Trap",
          msg,
          "Keep `.get` single-use inside a guarded `if` arm, or fail closed with `.isDefined` / `.map(...).getOrElse(false)` (avoid weakening fail-closed checks with a permissive `.getOrElse(default)`)."
        )
      }
      braceDepth += line.count(_ == '{') - line.count(_ == '}')
    }

    // ERGO-SEC-002: dataInputs used without checking .tokens on a data-input receiver (never silenced by SELF.tokens!)
    val dataInRe = """dataInputs\s*(?:\(|\.(?:exists|forall|filter|map|fold)\b)""".r
    if (dataInRe.findFirstIn(clean).isDefined) {
      val directDiTokens = """dataInputs\s*\([^)]*\)\s*\.tokens\b""".r.findFirstIn(clean).isDefined
      val diCollAliases  = """\bval\s+(\w+)\s*=\s*(?:CONTEXT\.)?dataInputs\b(?!\s*\()""".r.findAllMatchIn(clean).map(_.group(1)).toSet
      val diElemAliases  = scala.collection.mutable.HashSet.empty[String]
      """\bval\s+(\w+)\s*=\s*(?:CONTEXT\.)?dataInputs\s*\(""".r.findAllMatchIn(clean).foreach(m => diElemAliases += m.group(1))
      """dataInputs\s*\.\s*(?:exists|forall|filter|map|fold)\s*\(\s*\{\s*\(\s*(\w+)""".r.findAllMatchIn(clean).foreach(m => diElemAliases += m.group(1))
      diCollAliases.foreach { col =>
        s"""\\bval\\s+(\\w+)\\s*=\\s*$col\\s*\\(""".r.findAllMatchIn(clean).foreach(m => diElemAliases += m.group(1))
        s"""\\b$col\\s*\\.\\s*(?:exists|forall|filter|map|fold)\\s*\\(\\s*\\{\\s*\\(\\s*(\\w+)""".r.findAllMatchIn(clean).foreach(m => diElemAliases += m.group(1))
      }
      val aliasCollTokens = diCollAliases.exists(c => s"""\\b$c\\s*\\([^)]*\\)\\s*\\.tokens\\b""".r.findFirstIn(clean).isDefined)
      val aliasElemTokens = diElemAliases.exists(e => s"""\\b$e\\s*\\.tokens\\b""".r.findFirstIn(clean).isDefined)
      val checksDiToken   = directDiTokens || aliasCollTokens || aliasElemTokens
      if (!checksDiToken) {
        out += StaticFinding(
          "ERGO-SEC-002", Error, firstMatchingLine(cleanLines, dataInRe),
          "Unauthenticated CONTEXT.dataInputs Read",
          "Contract reads from `CONTEXT.dataInputs` without checking `.tokens` on the data-input box to authenticate the oracle/config singleton NFT.",
          "Verify `oracle.tokens.size >= 1 && oracle.tokens(0)._1 == expectedOracleNftId && oracle.tokens(0)._2 == 1L` on the data-input box itself."
        )
      }
    }

    // ERGO-SEC-003: OUTPUTS payout check without SELF.id or singleton token
    val outValRe = """OUTPUTS\s*\(\s*\d+\s*\)\s*\.value""".r
    val outExistsVal = """OUTPUTS\.exists""".r
    if ((outValRe.findFirstIn(clean).isDefined || outExistsVal.findFirstIn(clean).isDefined) &&
        !clean.contains("SELF.id") && !clean.contains("SELF.tokens") && !clean.contains("SELF.propositionBytes")) {
      out += StaticFinding(
        "ERGO-SEC-003", Warning, firstMatchingLine(cleanLines, outValRe),
        "Potential eUTXO Double-Satisfaction",
        "Contract verifies an output payout without binding `SELF.id` (e.g. `out.R4 == SELF.id`) or a unique singleton NFT.",
        "Require `payoutOut.R4[Coll[Byte]].getOrElse(Coll[Byte]()) == SELF.id` so two protocol inputs cannot share one output."
      )
    }

    // ERGO-SEC-004: Stateful successor check (OUTPUTS(0).R4..R9 or SELF.value comparison) without propositionBytes == SELF.propositionBytes
    val succRegOrSelfVal = """(OUTPUTS\s*\(\s*0\s*\)\s*\.R[4-9]|succ\s*\.R[4-9])""".r
    if (succRegOrSelfVal.findFirstIn(clean).isDefined &&
        clean.contains("SELF.R") &&
        !clean.contains("propositionBytes == SELF.propositionBytes") &&
        !clean.contains("SELF.propositionBytes == ") &&
        !clean.contains("blake2b256(") &&
        !clean.contains("SELF.id")) {
      out += StaticFinding(
        "ERGO-SEC-004", Error, firstMatchingLine(cleanLines, succRegOrSelfVal),
        "Missing Covenant Script Continuation Check",
        "Contract inspects registers on a stateful successor box without pinning `OUTPUTS(0).propositionBytes == SELF.propositionBytes`.",
        "Enforce `OUTPUTS(0).propositionBytes == SELF.propositionBytes` (and preserve singleton NFTs) so attackers cannot substitute `sigmaProp(true)`."
      )
    }

    // ERGO-SEC-005: Unchecked OUTPUTS(1) / OUTPUTS(2) indexing without OUTPUTS.size
    val outHighIdxRe = """OUTPUTS\s*\(\s*[1-9]\d*\s*\)""".r
    if (outHighIdxRe.findFirstIn(clean).isDefined && !clean.contains("OUTPUTS.size")) {
      out += StaticFinding(
        "ERGO-SEC-005", Warning, firstMatchingLine(cleanLines, outHighIdxRe),
        "Unchecked OUTPUTS(k) Index Access",
        "Contract indexes `OUTPUTS(1+)` without guarding `OUTPUTS.size >= k + 1`.",
        "Add an explicit `OUTPUTS.size >= N` check before indexing `OUTPUTS(N - 1)`."
      )
    }

    // ERGO-SEC-006: Hashing getVar witness without .size check
    val hashRe = """(sha256|blake2b256)\s*\(""".r
    if (hashRe.findFirstIn(clean).isDefined && clean.contains("getVar[Coll[Byte]]") && !clean.contains(".size ==")) {
      out += StaticFinding(
        "ERGO-SEC-006", Warning, firstMatchingLine(cleanLines, hashRe),
        "Unbounded Hash Preimage Length",
        "Contract hashes `Coll[Byte]` witness bytes without checking exact `.size == N`.",
        "Enforce exact witness length (e.g. `preimage.size == 32`) before hashing to eliminate trailing-byte malleability."
      )
    }

    // ERGO-SEC-007: AvlTree mutation without full AvlTree equality or enabledOperations (catches .digest == flag downgrade!)
    val avlMutRe = """\.(insert|update|remove)\s*\(""".r
    if (avlMutRe.findFirstIn(clean).isDefined) {
      val checksEnabledOps = clean.contains("enabledOperations")
      val digestOnlyEq     = """\.digest\s*==|==\s*[^\n&|;]*\.digest\b""".r.findFirstIn(clean).isDefined
      val mutVars          = """\bval\s+(\w+)\s*=[^\n]*\.(?:insert|update|remove)\s*\(""".r.findAllMatchIn(clean).map(_.group(1)).toSet
      val regAvlEq =
        """R[4-9]\s*\[\s*AvlTree\s*\]\s*\.get\s*==""".r.findFirstIn(clean).isDefined ||
        """==\s*[^\n&|;]*R[4-9]\s*\[\s*AvlTree\s*\]\s*\.get(?!\s*\.)""".r.findFirstIn(clean).isDefined
      val mutVarFullEq = mutVars.exists { v =>
        s"""(?:==\\s*$v(?:\\.get)?(?!\\s*\\.)|\\b$v(?:\\.get)?\\s*==)""".r.findFirstIn(clean).isDefined
      }
      val hasFullAvlEq = regAvlEq || mutVarFullEq
      if (!checksEnabledOps && (digestOnlyEq || !hasFullAvlEq)) {
        out += StaticFinding(
          "ERGO-SEC-007", Warning, firstMatchingLine(cleanLines, avlMutRe),
          "Unchecked AvlTree Flags or Continuation",
          if (digestOnlyEq)
            "Contract mutates an `AvlTree` and compares `.digest` alone without checking `enabledOperations` or full `AvlTree` equality (vulnerable to `0x01 -> 0x07` flag downgrade)."
          else
            "Contract mutates an `AvlTree` without enforcing full successor `AvlTree` equality (preserving flags, keyLength, and digest).",
          "Compare `succ.R*[AvlTree].get == nextTreeO.get` (full `AvlTree` equality preserves `enabledOperations`, `keyLength`, and `digest`)."
        )
      }
    }

    // ERGO-SEC-008: Rent/refresh covenant code (comments stripped, word/camelCase boundaries!) without creationInfo
    val rentHintRe = """(?:\b(?i:rent|refresh|immortal)\b|[a-z](?:Rent|Refresh|Immortal)(?=[A-Z0-9_]|\b)|\b(?:rent|refresh|immortal)[A-Z])""".r
    if (rentHintRe.findFirstIn(clean).isDefined && !clean.contains("creationInfo")) {
      out += StaticFinding(
        "ERGO-SEC-008", Warning, firstMatchingLine(cleanLines, rentHintRe),
        "Missing Storage-Rent Creation-Height Freshness Guard",
        "Contract implements rent/refresh logic without constraining `OUTPUTS(0).creationInfo._1 >= HEIGHT - margin` (EIP-39 only enforces monotonic `output.creationHeight >= max(input.creationHeight)` and does not prevent stale un-refreshed height).",
        "Enforce `succ.creationInfo._1 >= HEIGHT - 50` so a keeper cannot leave `creationHeight` stale at `SELF.creationInfo._1` and leave the box open to storage-rent collection."
      )
    }

    // ERGO-SEC-009: proveDHTuple or getVar[GroupElement] without identity check
    val dhRe = """proveDHTuple\s*\(""".r
    if (dhRe.findFirstIn(clean).isDefined && !clean.contains("exp(0.toBigInt)") && !clean.contains("identity")) {
      out += StaticFinding(
        "ERGO-SEC-009", Error, firstMatchingLine(cleanLines, dhRe),
        "Unchecked GroupElement Point-at-Infinity",
        "Contract uses `proveDHTuple` without checking that supplied `GroupElement` points are not the `secp256k1` identity element.",
        "Reject `pt == groupGenerator.exp(0.toBigInt)` before passing external `GroupElement` values into `proveDHTuple`."
      )
    }

    // ERGO-SEC-010: Literal sigmaProp(true)
    val truePropRe = """sigmaProp\s*\(\s*true\s*\)""".r
    cleanLines.zipWithIndex.foreach { case (line, idx) =>
      if (truePropRe.findFirstIn(line).isDefined) {
        out += StaticFinding(
          "ERGO-SEC-010", Note, idx + 1,
          "Unconditional Trivial sigmaProp(true)",
          "Found literal `sigmaProp(true)` — verify this cannot short-circuit an OR branch into an anyone-can-spend backdoor.",
          "Guard every branch with explicit state, signature, or hash conditions."
        )
      }
    }

    // ERGO-SEC-011: Tautological atLeast(<= 0, ...) ERROR or unguarded dynamic atLeast(k, ...) WARNING
    val atLeastRe = """\batLeast\s*\(\s*([^,\n]+)\s*,""".r
    cleanLines.zipWithIndex.foreach { case (line, idx) =>
      atLeastRe.findAllMatchIn(line).foreach { m =>
        val arg = m.group(1).trim
        if ("""^-?\d+[lL]?$""".r.findFirstIn(arg).isDefined) {
          val n = arg.stripSuffix("L").stripSuffix("l").toLong
          if (n <= 0L) {
            out += StaticFinding(
              "ERGO-SEC-011", Error, idx + 1,
              "Tautological atLeast(<= 0) Threshold Bypass",
              s"Found `atLeast($arg, ...)` — threshold <= 0 reduces unconditionally to `sigmaProp(true)` (0-signature spend bypass)!",
              "Require a strictly positive threshold (`k >= 1`) and pairwise distinct non-identity guardian public keys."
            )
          }
        } else {
          val hasPosBound =
            """>=\s*1\b|>\s*0\b|\bmax\s*\([^)]*1\b""".r.findFirstIn(clean).isDefined
          if (!hasPosBound) {
            out += StaticFinding(
              "ERGO-SEC-011", Warning, idx + 1,
              "Unbounded Dynamic atLeast Threshold",
              s"Dynamic threshold `$arg` passed into `atLeast(...)` without an observable `>= 1` / `> 0` lower bound; if initialized to `0`, `atLeast(0, ...)` becomes anyone-can-spend.",
              "Enforce `threshold >= 1 && threshold <= keys.size` and verify guardian public keys are pairwise distinct and non-identity."
            )
          }
        }
      }
    }

    // ERGO-SEC-012: Register- or context-supplied GroupElement passed into proveDlog without identity-point guard
    val dynGeRe    = """(?:R[4-9]|getVar)\s*\[\s*(?:Coll\s*\[\s*)?GroupElement\b""".r
    val proveDlogRe = """\bproveDlog\s*\(""".r
    if (proveDlogRe.findFirstIn(clean).isDefined && dynGeRe.findFirstIn(clean).isDefined) {
      val hasIdGuard =
        """exp\s*\(\s*0(?:\.toBigInt)?\s*\)|Infinity|isIdentity|identity|idPt|groupGenerator""".r.findFirstIn(clean).isDefined
      if (!hasIdGuard) {
        out += StaticFinding(
          "ERGO-SEC-012", Warning, firstMatchingLine(cleanLines, proveDlogRe),
          "Unchecked Dynamic proveDlog Point-at-Infinity",
          "Contract passes a register- or context-supplied `GroupElement` into `proveDlog(...)` without an identity-point guard (`DLogProverInput(0)` satisfies `proveDlog(Ecp(INF))`).",
          "Reject `pk == groupGenerator.exp(0.toBigInt)` (or enforce `pk != idPt`) before using register/context keys in `proveDlog(...)`."
        )
      }
    }

    out.toSeq
  }
}
