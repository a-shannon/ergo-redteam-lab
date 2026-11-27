package ergo.redteam

/**
  * Static eUTXO Security Analyzer for ErgoScript (`.es`) source files.
  *
  * Implements 10 high-signal, low-noise Ergo-specific security rules (`ERGO-SEC-001` .. `ERGO-SEC-010`)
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
    RuleMeta("ERGO-SEC-001", Error,   "Unguarded getVar().get Hoisting Trap", "Sigma IR CSE/hoisting can evaluate getVar.get before branch guards, crashing fallback branches with None.get."),
    RuleMeta("ERGO-SEC-002", Error,   "Unauthenticated CONTEXT.dataInputs Read", "Reading dataInputs without verifying a singleton NFT token allows any attacker to supply a spoofed oracle/config box."),
    RuleMeta("ERGO-SEC-003", Warning, "Potential eUTXO Double-Satisfaction", "Checking OUTPUTS payout without binding OUTPUTS(k).R* == SELF.id can let two inputs share one single output."),
    RuleMeta("ERGO-SEC-004", Error,   "Missing Covenant Script Continuation Check", "Stateful box validates OUTPUTS(0) value/registers without verifying OUTPUTS(0).propositionBytes == SELF.propositionBytes."),
    RuleMeta("ERGO-SEC-005", Warning, "Unchecked OUTPUTS(k) Index Access", "Accessing OUTPUTS(1) or higher without an explicit OUTPUTS.size guard can fail unexpectedly on minimal transactions."),
    RuleMeta("ERGO-SEC-006", Warning, "Unbounded Hash Preimage Length", "Hashing getVar witness bytes with sha256/blake2b256 without checking .size can expose witness malleability."),
    RuleMeta("ERGO-SEC-007", Warning, "Unchecked AvlTree Flags or Continuation", "Mutating an AvlTree without pinning enabledOperations or verifying successor equality risks flag downgrade (0x01 -> 0x07)."),
    RuleMeta("ERGO-SEC-008", Warning, "Missing EIP-39 Storage-Rent Creation Height Guard", "Long-lived stateful covenant uses HEIGHT without constraining creationInfo._1, enabling storage-rent backdating grief."),
    RuleMeta("ERGO-SEC-009", Error,   "Unchecked GroupElement Point-at-Infinity", "Using proveDHTuple or GroupElement context vars without guarding against the identity point can weaken discrete-log checks."),
    RuleMeta("ERGO-SEC-010", Note,    "Unconditional Trivial sigmaProp(true)", "Found literal sigmaProp(true), which allows anyone to spend the box unconditionally if reachable.")
  )

  private def stripLineComment(line: String): String = {
    val idx = line.indexOf("//")
    if (idx >= 0) line.substring(0, idx) else line
  }

  private def firstMatchingLine(lines: Seq[String], pattern: scala.util.matching.Regex): Int = {
    lines.zipWithIndex.collectFirst { case (l, i) if pattern.findFirstIn(l).isDefined => i + 1 }.getOrElse(1)
  }

  def analyze(source: String): Seq[StaticFinding] = {
    val rawLines   = source.replace("\r\n", "\n").split("\n").toIndexedSeq
    val cleanLines = rawLines.map(stripLineComment)
    val clean      = cleanLines.mkString("\n")
    val out        = scala.collection.mutable.ArrayBuffer.empty[StaticFinding]

    // ERGO-SEC-001: getVar[...](...).get without getOrElse
    val getVarGetRe = """getVar\s*\[[^\]]+\]\s*\([^)]+\)\s*\.get\b""".r
    cleanLines.zipWithIndex.foreach { case (line, idx) =>
      if (getVarGetRe.findFirstIn(line).isDefined) {
        out += StaticFinding(
          "ERGO-SEC-001", Error, idx + 1,
          "Unguarded getVar().get Hoisting Trap",
          "Direct `.get` on `getVar` can be hoisted above branch `if` checks by Sigma IR, causing 0-var fallback branches to crash.",
          "Replace `getVar[T](id).get` with `getVar[T](id).getOrElse(safeDefault)`."
        )
      }
    }

    // ERGO-SEC-002: dataInputs used without .tokens check
    val dataInRe = """dataInputs\s*\(""".r
    if (dataInRe.findFirstIn(clean).isDefined) {
      val checksToken = clean.contains(".tokens")
      if (!checksToken) {
        out += StaticFinding(
          "ERGO-SEC-002", Error, firstMatchingLine(cleanLines, dataInRe),
          "Unauthenticated CONTEXT.dataInputs Read",
          "Contract reads from `CONTEXT.dataInputs` without checking `.tokens` to authenticate the oracle/config singleton NFT.",
          "Verify `oracle.tokens.size >= 1 && oracle.tokens(0)._1 == expectedOracleNftId && oracle.tokens(0)._2 == 1L`."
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

    // ERGO-SEC-007: AvlTree mutation without checking nextTree or enabledOperations
    val avlMutRe = """\.(insert|update|remove)\s*\(""".r
    if (avlMutRe.findFirstIn(clean).isDefined && !clean.contains("enabledOperations") && !clean.contains("nextTree") && !clean.contains("== ")) {
      out += StaticFinding(
        "ERGO-SEC-007", Warning, firstMatchingLine(cleanLines, avlMutRe),
        "Unchecked AvlTree Flags or Continuation",
        "Contract mutates an `AvlTree` without clearly enforcing exact successor `AvlTree` equality (preserving flags and digest).",
        "Compare `succ.R*[AvlTree].get == nextTreeO.get` (full `AvlTree` equality preserves `enabledOperations`, `keyLength`, and `digest`)."
      )
    }

    // ERGO-SEC-008: Long-lived stateful box mentioning storage rent / refresh without creationInfo
    val rentHintRe = """(?i)(refresh|rent|immortal)""".r
    if (rentHintRe.findFirstIn(source).isDefined && !clean.contains("creationInfo")) {
      out += StaticFinding(
        "ERGO-SEC-008", Warning, firstMatchingLine(rawLines, rentHintRe),
        "Missing EIP-39 Storage-Rent Creation Height Guard",
        "Contract mentions rent/refresh without constraining `OUTPUTS(0).creationInfo._1 >= HEIGHT - margin`.",
        "Enforce `succ.creationInfo._1 >= HEIGHT - 50` so a malicious keeper cannot backdate `creationHeight` to trigger premature storage-rent seizure."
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

    out.toSeq
  }
}
