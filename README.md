# Ergo Red-Team Lab — Drop-In ErgoScript Audit CLI, SARIF 2.1.0 Scanner & 25-Mutator eUTXO Fuzzer

[![CI](https://github.com/a-shannon/ergo-redteam-lab/actions/workflows/ci.yml/badge.svg)](https://github.com/a-shannon/ergo-redteam-lab/actions/workflows/ci.yml)
[![SARIF Demo](https://github.com/a-shannon/ergo-redteam-lab/actions/workflows/redteam-sarif.yml/badge.svg)](https://github.com/a-shannon/ergo-redteam-lab/actions/workflows/redteam-sarif.yml)
[![GitHub Marketplace](https://img.shields.io/badge/Marketplace-Ergo%20Red--Team%20v0.6.0-38bdf8?logo=github)](https://github.com/marketplace/actions/ergo-red-team-security-audit)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

**Live Interactive Wargame & Browser ErgoScript Static Auditor:** [https://a-shannon.github.io/ergo-redteam-lab/](https://a-shannon.github.io/ergo-redteam-lab/)

A practical, reusable open-source security toolkit for **Ergo Sigma v6 (`treeVersion = 3`)** smart-contract teams:
1. **Drop-In `audit-file` / `audit-dir` / `audit-live` CLI & 22-Rule Static + Compiled ErgoTree AST Analyzer (`12 ERGO-SEC + 10 ERGO-AST`)** — scans ANY external `.es` contract or compiled Mainnet/Testnet P2S bytecode for Ergo-specific eUTXO traps (Sigma IR `getVar.get` hoisting/evaluation crashes, unauthenticated `CONTEXT.dataInputs` with lexically scoped `BlockValue`/`ValDef` AST tracking, double-satisfaction, missing covenant continuation, unchecked `OUTPUTS(k)`, unbounded preimage length, `AvlTree` `.digest`-only flag downgrade, stale storage-rent `creationHeight`, `secp256k1` point-at-infinity in `proveDHTuple` & `proveDlog`, tautological `atLeast(<= 0)` / unguarded dynamic `atLeast(k)`, trivial `sigmaProp(true)`), compiles on `sigma-state 6.0.3`, outputs exact Mainnet/Testnet P2S addresses, and emits **GitHub Code Scanning SARIF 2.1.0**, **JSON**, and **HTML** audit reports!
2. **Reusable 25-Mutator eUTXO Adversarial Fuzzer (`RedTeamFuzzer.audit(scenario)`)** — drop any honest spending transaction into `RedTeamFuzzer.audit(...)` in Scala tests to automatically bombard your contract with 25 hostile mutations across 6 real Ergo vulnerability classes (note: runs script-level `SigmaPropProver`/`SigmaPropVerifier` checks only, not full-node tx consensus rules such as EIP-39 `txMonotonicHeight` or ERG/token conservation).
3. **6 Vulnerable-vs-Hardened CTF Wargame Challenges** — 6/6 vulnerable contracts automatically broken (`25.0%–92.9%`), 6/6 hardened counterparts `100.0%` clean & verified **6/6 byte-for-byte against official `ergo-6.0.3.jar`**.

---

## Drop-In Usage on Your Own ErgoScript Contracts

### Option A — 1-Line Composite GitHub Action (`v0.6.0` — Zero `sbt`, ~2s in CI!)

```yaml
- uses: a-shannon/ergo-redteam-lab@v0.6.0
  with:
    directory: contracts                 # or contract: file.es | p2s-address: <P2S> | live-target: <boxId|P2S>
    sarif: ergo-redteam.sarif
    fail-on-error: 'true'
```

### Option B — Instant Standalone Fat JAR (`v0.6.0`)

Download the prebuilt fat JAR from **[GitHub Releases (`v0.6.0`)](https://github.com/a-shannon/ergo-redteam-lab/releases/tag/v0.6.0)** and run directly with Java 17+:

```bash
curl -fsSL -o ergo-redteam-lab.jar \
  https://github.com/a-shannon/ergo-redteam-lab/releases/download/v0.6.0/ergo-redteam-lab-0.6.0.jar

# 1. Audit an entire directory of .es contracts (12 source + 10 compiled AST rules) into ONE SARIF 2.1.0 report:
java -jar ergo-redteam-lab.jar audit-dir contracts/ --sarif report.sarif --report-html report.html --fail-on-error

# 2. Audit ANY live Ergo Mainnet or Testnet boxId or P2S address directly (read-only Explorer/Node API):
java -jar ergo-redteam-lab.jar audit-live <MAINNET_OR_TESTNET_BOX_ID_OR_P2S> --network mainnet

# 3. Generate a ready-to-run 25-mutator ScalaTest Red-Team fuzz harness for ANY external .es contract!
java -jar ergo-redteam-lab.jar init-fuzz contracts/my_vault.es --out src/test/scala/MyVaultRedTeamFuzzSpec.scala

# 4. Audit a single .es file or offline P2S / ErgoTree hex:
java -jar ergo-redteam-lab.jar audit-file your_contract.es --sarif report.sarif --fail-on-error
java -jar ergo-redteam-lab.jar audit-p2s <ergoP2SAddress>
```

Calibrated across **30 unique live Ergo Mainnet P2S contracts (> 964,000 ERG combined)** and **5 live Testnet Sigma v6 covenants (35 live on-chain contracts total)** with **100% parse rate and 0 false-positive ERRORs** — see [BENCHMARK_MAINNET.md](BENCHMARK_MAINNET.md), live SARIF workflow [`.github/workflows/redteam-sarif.yml`](.github/workflows/redteam-sarif.yml), and [examples/.ergoredteam.yml](examples/.ergoredteam.yml).

### Option C — Docker (GHCR, Zero Java Setup)

```bash
docker run --rm -v "$PWD:/workspace" ghcr.io/a-shannon/ergo-redteam-lab:0.6.0 \
  audit-dir /workspace/contracts --sarif /workspace/report.sarif --fail-on-error
```

### Option D — `pre-commit` Hook (Catch eUTXO Bugs Before Committing)

Add to your project's `.pre-commit-config.yaml`:

```yaml
repos:
  - repo: https://github.com/a-shannon/ergo-redteam-lab
    rev: v0.6.0
    hooks:
      - id: ergo-redteam-audit
```

### Add the Badge to Your Ergo Repository

```markdown
[![Audited by Ergo Red-Team](https://img.shields.io/badge/Audited_by-Ergo_Red--Team_v0.6-38bdf8?logo=github)](https://github.com/marketplace/actions/ergo-red-team-security-audit)
```

### Option E — From Source (`sbt`)

```bash
sbt "run audit-file examples/vulnerable_escrow.es --sarif report.sarif --report-json report.json --report-html report.html"
sbt "run audit-file examples/hardened_escrow.es --fail-on-error"
sbt "run audit-ctf --sarif ctf.sarif --report-html ctf.html"
sbt "test" "run demo"
sbt "run node-parity http://127.0.0.1:9052"
sbt assembly   # rebuild standalone fat JAR
```

See [examples/reusable-redteam-ci.yml](examples/reusable-redteam-ci.yml) to drop **GitHub Code Scanning SARIF** directly into your own Ergo repository's CI!

---

## Reusable 12 Static Rules (`StaticAnalyzer.scala`) + 10 Compiled AST Rules (`ErgoTreeAstAnalyzer.scala`)

| Rule ID | Severity | Vulnerability Class Caught |
| :--- | :---: | :--- |
| `ERGO-SEC-001` | ERROR / WARN | Unguarded `getVar[T](id).get` (top-level / shared-val hoisting vs branch-local single-use) |
| `ERGO-SEC-002` | ERROR | Unauthenticated `CONTEXT.dataInputs` oracle/config read (missing `.tokens` NFT check on data-input receiver) |
| `ERGO-SEC-003` | WARNING | Potential eUTXO Double-Satisfaction (payout without `SELF.id` receipt binding) |
| `ERGO-SEC-004` | ERROR | Missing covenant script continuation (`OUTPUTS(0).propositionBytes == SELF.propositionBytes`) |
| `ERGO-SEC-005` | WARNING | Unchecked `OUTPUTS(1+)` indexing without `OUTPUTS.size` guard |
| `ERGO-SEC-006` | WARNING | Unbounded hash preimage length (trailing-byte witness malleability) |
| `ERGO-SEC-007` | WARNING | `AvlTree` mutation without verifying `enabledOperations` / full successor `AvlTree` equality (catches `.digest ==` alone) |
| `ERGO-SEC-008` | WARNING | Missing `creationInfo._1` storage-rent freshness guard on rent/refresh covenants |
| `ERGO-SEC-009` | ERROR | `proveDHTuple` without `secp256k1` identity / point-at-infinity guard |
| `ERGO-SEC-010` | NOTE | Literal `sigmaProp(true)` branch audit notice |
| `ERGO-SEC-011` | ERROR / WARN | Tautological `atLeast(<= 0, ...)` 0-sig bypass (`ERROR`) or unguarded dynamic `atLeast(k, ...)` (`WARNING`) |
| `ERGO-SEC-012` | WARNING | Register- or context-supplied `GroupElement` passed into `proveDlog(...)` without identity-point (`Ecp(INF)`) guard |
| `ERGO-AST-001..008` | ERROR / WARN | Compiled ErgoTree bytecode checks: trivial `TrueProp`, `4,096 B` ceiling, lexically scoped `DataInputs` token auth, `OptionGet(GetVar)`, `AvlTree` full equality & `PropositionBytes`, `OUTPUTS` vs `SELF` tokens, `ProveDHTuple` identity guard |
| `ERGO-AST-009` | ERROR / WARN | Compiled bytecode `AtLeast(<= 0)` tautology (`ERROR`) or dynamic `AtLeast(k)` without `GT`/`GE` lower bound (`WARNING`) |
| `ERGO-AST-010` | ERROR / WARN | Compiled bytecode `ProveDlog(Infinity)` constant (`ERROR`, forged by `DLogProverInput(0)`) or unguarded dynamic `CreateProveDlog` (`WARNING`) |

---

## Scope & Disclaimer

Open-source MIT developer security toolkit and educational wargame. Passing automated static rules and 25 mutators significantly raises confidence against common eUTXO bugs but does not replace a full manual protocol audit before deploying live mainnet funds.
