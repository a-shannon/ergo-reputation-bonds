# Ergo Reputation Bonds — Soulbound Non-Transferable Badges & Anti-Ghosting Freelance Escrow (Sigma v6)

[![CI](https://github.com/a-shannon/ergo-reputation-bonds/actions/workflows/ci.yml/badge.svg)](https://github.com/a-shannon/ergo-reputation-bonds/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

**Live Interactive Lab:** [https://a-shannon.github.io/ergo-reputation-bonds/](https://a-shannon.github.io/ergo-reputation-bonds/)

Two trustless work & reputation primitives built natively on **Ergo Sigma v6 (`treeVersion = 3`)**:
1. **`SoulboundReputationVault` (`627 B`)** — True **non-transferable Soulbound Token (SBT)** covenant! The badge NFT (`tokens(0)`) is permanently bound to immutable non-identity `R4 = holderPk` across every spend (`INPUTS(0)` pinned). Accredited attesters (`R5`) append positive/negative score deltas while inserting each 32-byte `jobHash` into `R6: AvlTree (InsertOnly 0x01, keyLen=32, valLen=Some(1))` to prevent duplicate reputation farming, and holders retain a **Right-to-be-Forgotten Self-Burn** (`mode == 1L`) that destroys the badge without ever allowing transfer!
2. **`FreelanceMilestoneEscrow` (`1,030 B`)** — Bilateral client/freelancer service escrow (`INPUTS(0)` pinned) with instant client approval, mutual 2-of-2 cancel, freelancer deliverable submission (`R8` 32B hash + mempool-safe bounded `reviewDeadline` window + exact `succ.tokens == SELF.tokens`), **0-signature anti-ghosting optimistic auto-release** (`0.06%` block cost) if a client disappears past `reviewDeadline`, and **pairwise-distinct 2-of-3 arbiter dispute splits** (`0.18%`).

Both reference contracts are verified **`0 ERROR(s)`** by `ErgoTreeAstAnalyzer` and pass `7/7` tests on `sigma-state 6.0.3`.

---

## Measured Benchmarks (`sigma-state 6.0.3`)

| Contract | Action | ErgoTree Size | Worst-Case `ErgoBox` | Measured Execution Cost (1M Block Limit) |
| :--- | :--- | :---: | :---: | :--- |
| **`SoulboundReputationVault`** | `+50` Job Attestation (`InsertOnly 0x01` AVL+) | **627 B** | **823 B** (`<= 4,096 B`) | **910** (`0.09%`) · `N=1,000` jobs: `409 B` proof, **931** (`0.09%`) |
| **`SoulboundReputationVault`** | Holder Right-to-be-Forgotten Self-Burn | **627 B** | **823 B** | **684** (`0.07%`) |
| **`FreelanceMilestoneEscrow`** | Freelancer Deliverable Submission (`phase 0 -> 1`) | **1,030 B** | **1,395 B** (`<= 4,096 B`) | **1,077** (`0.11%`) |
| **`FreelanceMilestoneEscrow`** | Anti-Ghosting Optimistic Auto-Release | **1,030 B** | **1,395 B** | **566** (`0.06%`, **0 B proof / 0 sigs!**) |
| **`FreelanceMilestoneEscrow`** | 2-of-3 Arbiter Fair Dispute Split (`60/40`) | **1,030 B** | **1,395 B** | **1,808** (`0.18%`) |

> **`AvlTree` Scaling (`SoulboundReputationVault` Job Attest):** `N=1`: `102 B` proof / `147 B` ContextExt / `910` cost (`0.09%`); `N=100`: `306 B` proof / `352 B` ContextExt / `923` cost (`0.09%`); `N=1,000`: `409 B` proof / `455 B` ContextExt / `931` cost (`0.09%`).

---

## Quick Start

```bash
sbt "test" "run demo"
sbt "run node-parity http://127.0.0.1:9052"
```

See [DESIGN.md](DESIGN.md) for the non-transferable SBT covenant invariants and anti-ghosting state transitions.

---

## Scope & Disclaimer

Open-source MIT reference implementation, executable `sigma-state 6.0.3` test suite, and educational simulator — not externally audited or deployed with live mainnet funds.
