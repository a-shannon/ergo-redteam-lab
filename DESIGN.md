# Fuzzer Architecture & eUTXO Threat Taxonomy — `ergo-redteam-lab`

## 1. Applicability Filtering (Zero-False-Positive Design)

Every mutator in `RedTeamFuzzer.audit(scenario)` classifies its outcome into one of three explicit states:
- **`Blocked`:** The mutated transaction failed proving or consensus verification (`SigmaPropProver` / `SigmaPropVerifier` rejected it).
- **`Exploited`:** The hostile mutated transaction **verified `true`** on official `sigma-state 6.0.3` — a confirmed security breach!
- **`NotApplicable`:** The mutator's precondition does not exist on the target scenario (e.g., `SpoofedDataInput` when a contract uses zero `dataInputs`, or `AvlTreeFlagDowngrade` when `OUTPUTS(0)` holds no restricted `AvlTree`).

`hardeningScorePct = 100.0 * blocked.size / applicable.size`, so developers receive crisp, actionable findings without noise.

---

## 2. Why `M10_DoubleSatisfactionClone` Catches Subtle eUTXO Bugs

In Ergo's eUTXO model, every input script runs independently against the **same** transaction `OUTPUTS`. If `PayoutEscrow` checks only:
```scala
OUTPUTS.exists(o => blake2b256(o.propositionBytes) == sellerHash && o.value >= price)
```
an attacker can spend **two** independent `PayoutEscrow` boxes (`boxA`, `boxB`) in the same transaction while producing only **one** payout output to the seller—stealing the second box completely!

`M10_DoubleSatisfactionClone` constructs a twin `ErgoBox` with a distinct `txId` and runs `verifyMultiInput(IndexedSeq(box, twinBox), ..., outputs)` on `sigma-state 6.0.3`. Binding `o.R4[Coll[Byte]].getOrElse(Coll[Byte]()) == SELF.id` (or enforcing `INPUTS.filter(singleton).size == 1` for singleton state machines) mathematically eliminates double satisfaction because `box.id != twinBox.id`.

---

## 3. Crucial Implementation Detail: Backing-Array Isolation

In `sigma-state`, `CollOverArray.toArray` can expose the underlying `Array[Byte]` without copying. `RedTeamFuzzer` always invokes `.toArray.clone()` before flipping bits in `M13_RegisterTamperR4`, `M21_TrailingWitnessGarbage`, and `M22_WitnessBitFlip` so mutating an output register or extension never aliases and corrupts `SELF.id` or the baseline `TxScenario`.

---

## 4. Extending the Mutator Battery

Adding a 26th mutator is a self-contained `evalMutant(...)` block in `RedTeamFuzzer.scala`—for example, testing `CONTEXT.headers` spoofing, token-minting output injection (`OUTPUTS(0).tokens(0)._1 == INPUTS(0).id`), or multi-branch OR-bypass checks.
