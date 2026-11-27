# Ergo Mainnet & Testnet Bytecode Calibration Benchmark (`ergo-redteam-lab v0.4.0`)

**Measured:** 2026-11-27 via read-only `java -jar ergo-redteam-lab-0.4.0.jar audit-live <boxId> --network mainnet` against `https://api.ergoplatform.com` (Mainnet height `#1,926,182`) and `audit-p2s` against 5 live deployed Ergo Testnet Sigma v6 covenants.

> **Responsible Disclosure Policy:** This benchmark records **only** public compiled bytecode capability profiles, ErgoTree header versions, byte sizes, and rule calibration telemetry (crash rate and false-positive `ERROR` rate). No uncoordinated third-party vulnerability claims are published here.

---

## 1. Live Ergo Mainnet P2S Calibration Sample (10 Contracts, > 962,000 ERG Combined)

| Sample | Box Value (ERG) | ErgoTree Size | Header Ver | Constants | Segregated | Observed Bytecode Capabilities (`ErgoTreeAstAnalyzer`) | AST `ERROR`s |
| :--- | ---: | ---: | :---: | ---: | :---: | :--- | :---: |
| `OraclePool_ERG_USD_v2` (`63c38a68…`) | 0.05 | 358 B | `v0` | 9 | `true` | `Blake2b256, PropositionBytes, Tokens` | **0** |
| `Spectrum_ERG_SigUSD_Pool` (`e0a58e06…`) | 151,746.95 | 412 B | `v1` | 15 | `true` | `PropositionBytes, Tokens` | **0** |
| `Mainnet_Live_P2S_3` (`a91880b4…`) | 809,301.00 | 228 B | `v0` | 16 | `true` | `ProveDlog, CreationInfo(EIP-39), PropositionBytes` | **0** |
| `Mainnet_Live_P2S_4` (`658fa85b…`) | 9.00 | 54 B | `v0` | 2 | `true` | `ProveDlog, CreationInfo(EIP-39)` | **0** |
| `Mainnet_Live_P2S_5` (`ca538267…`) | 0.01 | 428 B | `v1` | 15 | `true` | `PropositionBytes, Tokens` | **0** |
| `Mainnet_Live_P2S_6` (`21206dfa…`) | 1,026.90 | 2,113 B | `v3` (Sigma v6) | 101 | `true` | `Blake2b256, GetVar, PropositionBytes, SelfIdBinding, Tokens` | **0** |
| `Mainnet_Live_P2S_7` (`163ae6b7…`) | 0.01 | 209 B | `v0` | 10 | `true` | `ProveDlog, GetVar, PropositionBytes, Tokens` | **0** |
| `Mainnet_Live_P2S_8` (`9a25866c…`) | 0.01 | 104 B | `v0` | 4 | `true` | `Tokens` | **0** |
| `Mainnet_Live_P2S_9` (`12ebc636…`) | 0.01 | 553 B | `v0` | 22 | `true` | `ProveDlog, GetVar, CreationInfo(EIP-39), PropositionBytes, Tokens` | **0** |
| `Mainnet_Live_P2S_10` (`debf5b1d…`) | 0.01 | 209 B | `v0` | 10 | `true` | `ProveDlog, GetVar, PropositionBytes, Tokens` | **0** |

### Mainnet Calibration Telemetry
- **Deserialization & AST Walk Success Rate:** **10 / 10 (100%)** across ErgoTree `v0`, `v1`, and `v3` (Sigma v6), from `54 B` to `2,113 B`.
- **False-Positive `ERROR` Rate (`ERGO-AST-001..008`):** **0 / 10 (0.0%)** — zero `--fail-on-error` false breaks on production Mainnet contracts.
- **Signal Precision:** `ERGO-AST-004` (`WARNING`: raw `OptionGet(GetVar)`) fired only on the 4 contracts genuinely containing `OptionGet(GetVar)` nodes in bytecode; `ERGO-AST-005..008` produced `0` false positives across all 10 contracts.

---

## 2. Live Ergo Testnet Deployed Sigma v6 P2S Calibration (5 Contracts)

| Deployed Testnet Covenant | ErgoTree Size | Header Ver | Observed Bytecode Capabilities | AST `ERROR`s |
| :--- | ---: | :---: | :--- | :---: |
| `Single-Device Hash Vault L1-128` (Block `#670,037`) | 1,380 B | `v3` | `Blake2b256, GetVar, CreationInfo(EIP-39), PropositionBytes, Tokens` (**ZERO `ProveDlog`!**) | **0** |
| `ScriptlessAdaptorSwap` PTLC (Block `#669,944`) | 83 B | `v3` | `ProveDlog` (**ZERO hash primitives!**) | **0** |
| `CrossChainHashSwap` HTLC (Block `#669,944`) | 255 B | `v3` | `ProveDlog, Blake2b256, Sha256, GetVar, PropositionBytes, SelfIdBinding, Tokens` | **0** |
| `DailyLimitVault` (Block `#669,944`) | 284 B | `v3` | `ProveDlog, GetVar, PropositionBytes, Tokens` | **0** |
| `SocialRecoveryWallet` (Block `#669,946`) | 444 B | `v3` | `ProveDlog, AtLeast, GetVar, PropositionBytes, Tokens` | **0** |

---

## 3. Reproduce Locally

```bash
# Audit any live Mainnet boxId or P2S address directly (read-only):
java -jar ergo-redteam-lab-0.4.0.jar audit-live 63c38a6831e61f0d355539e0612c9887fed476331bf586fe4e4ce205f4bc27c5 --network mainnet

# Audit an entire directory of .es contracts into ONE unified SARIF 2.1.0 report:
java -jar ergo-redteam-lab-0.4.0.jar audit-dir examples/ --sarif report.sarif --report-html report.html
```
