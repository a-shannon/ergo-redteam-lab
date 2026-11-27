# Ergo Red-Team Lab — 25-Mutator eUTXO Adversarial Fuzzer & Security Wargame

> **Automated adversarial transaction mutation engine (`sigma-state 6.0.3`) and 6 interactive Vulnerable-vs-Hardened ErgoScript CTF challenges for Ergo smart-contract developers and auditors.**

[![CI](https://github.com/a-shannon/ergo-redteam-lab/actions/workflows/ci.yml/badge.svg)](https://github.com/a-shannon/ergo-redteam-lab/actions/workflows/ci.yml)
[![Play Interactive Wargame](https://img.shields.io/badge/Play-Red--Team%20Wargame-ef4444)](https://a-shannon.github.io/ergo-redteam-lab/)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

## Why eUTXO Needs Its Own Red-Team Fuzzer

Classic ErgoScript bugs—**Double-Satisfaction** (draining two boxes with one payout), **`AvlTree` flag downgrades** (`InsertOnly 0x01 → AllOperations 0x07`), **storage-rent `creationInfo._1` backdating**, **unauthenticated `dataInputs(0)` oracle spoofs**, and **trailing-byte witness malleability**—pass naive unit tests because happy-path tests never construct hostile multi-input or register-mutated transactions.

`RedTeamFuzzer` takes **any valid Ergo spending scenario** (`TxScenario`) and automatically fires **25 real hostile mutations across 6 eUTXO vulnerability classes** on official `sigma-state 6.0.3`, reporting every breach and an exact **Hardening Score (%)**.

---

## Live Audit Results: 6 Vulnerable vs 6 Hardened CTF Contracts

| Challenge | Plain Vulnerability Class | Vulnerable Score & Automatic Breaches | Hardened Score | Hardened ErgoTree & Cost |
| :--- | :--- | :--- | ---: | ---: |
| **`CTF-01` `PayoutEscrow`** | eUTXO Double-Satisfaction | **80.0%** (`4/5`) — Breached by `M10_DoubleSatisfactionClone` | **100.0%** (`7/7`) | `77 B` · `28` cost |
| **`CTF-02` `StatefulCounterVault`** | Script Hijack & Singleton NFT Strip | **45.5%** (`5/11`) — Breached by `M04`, `M06`, `M07`, `M09`, `M10`, `M11` | **100.0%** (`11/11`) | `206 B` · `110` cost |
| **`CTF-03` `RentRefreshVault`** | Storage-Rent `creationHeight` Backdating | **84.6%** (`11/13`) — Breached by `M16_CreationHeightBackdate`, `M19_ZeroCreationHeight` | **100.0%** (`13/13`) | `211 B` · `115` cost |
| **`CTF-04` `OraclePriceVault`** | Unauthenticated `dataInputs(0)` Spoof | **88.9%** (`8/9`) — Breached by `M24_SpoofedDataInput` | **100.0%** (`9/9`) | `213 B` · `90` cost |
| **`CTF-05` `NullifierRegistryVault`** | `AvlTree` Flag Downgrade (`0x01 → 0x07`) | **92.9%** (`13/14`) — Breached by `M14_AvlTreeFlagDowngrade` | **100.0%** (`14/14`) | `283 B` · `172` cost |
| **`CTF-06` `HashLockClaimVault`** | Trailing-Byte Witness & 1-nanoERG Skim | **25.0%** (`2/8`) — Breached by `M01`, `M02`, `M03`, `M04`, `M10`, `M21` | **100.0%** (`10/10`) | `136 B` · `48` cost |

> **Reference Node Parity:** All **6/6** Hardened contracts are verified **100% byte-for-byte identical** against the official Ergo v6 reference node (`ergo-6.0.3.jar` `/script/p2sAddress` `treeVersion = 3` and `/script/addressToTree`).

---

## The 25 Automated eUTXO Mutators

1. **Value Theft (`M01`–`M05`):** `OneNanoErgSkim`, `HalfValueDrain`, `FullValueDrain`, `RecipientSwap`, `OutputReorderSwap`.
2. **Token & Singleton Lineage (`M06`–`M10`):** `SingletonNftStrip`, `SingletonNftRedirect`, `TokenQuantitySkim`, `UnrelatedTokenInjection`, `DoubleSatisfactionClone` (multi-input twin spend!).
3. **Register & State Tampering (`M11`–`M15`):** `ScriptUpgradeSubstitution`, `RegisterDropR4`, `RegisterTamperR4`, `AvlTreeFlagDowngrade`, `DeadlineGriefMaxInt`.
4. **Time & Storage Rent (`M16`–`M19`):** `CreationHeightBackdate`, `PrematureHeightMinus1`, `FarPastHeightSpend`, `ZeroCreationHeight`.
5. **Context Extension & Crypto (`M20`–`M23`):** `EmptyContextExtension`, `TrailingWitnessGarbage`, `WitnessBitFlip`, `PointAtInfinityInjection`.
6. **Data Input & Oracle Spoofing (`M24`–`M25`):** `SpoofedDataInput`, `DroppedDataInput`.

---

## Live Interactive Browser Wargame

Play all 6 challenges in the **[Ergo Red-Team Wargame](https://a-shannon.github.io/ergo-redteam-lab/)**: inspect vulnerable ErgoScript source, fire any of the 25 mutators to exploit the flaw, compare side-by-side with the Hardened patch, and run through the eUTXO Audit Checklist!

---

## Quick Start & Plugging In Your Own Contract

```bash
# Run the full 25-mutator Red-Team test suite + audit all 6 CTF pairs
sbt "test" "run demo"

# Optional: Verify 6/6 hardened ErgoTree parity against a local Ergo v6 node
sbt "run node-parity http://127.0.0.1:9052"
```

To audit your own ErgoScript contract in Scala tests:
```scala
val report = RedTeamFuzzer.audit(
  RedTeamFuzzer.TxScenario(
    name = "MyVault",
    inputBox = myBox,
    outputs = honestOutputs,
    height = h,
    ext = honestExt,
    dataInputs = honestDataInputs,
    hasHeightGate = true,
    strictRentFreshness = true
  )
)
assert(report.exploited.isEmpty, s"Breaches found: ${report.exploited.map(_.id)}")
```

## Scope & Honest Limitations

- A **100.0% Hardening Score** proves resistance against this 25-mutator battery for the tested branch; it does **not** replace a full human protocol audit, economic threat modeling, or multi-stage state-machine verification.
- Reference educational & testing library; vulnerable contracts are intentionally insecure for training and must never be deployed.

## License

MIT — see [LICENSE](LICENSE).
