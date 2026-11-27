# Ergo Reputation Bonds — Soulbound Non-Transferable Badges & Anti-Ghosting Freelance Escrow (Sigma v6)

[![CI](https://github.com/a-shannon/ergo-reputation-bonds/actions/workflows/ci.yml/badge.svg)](https://github.com/a-shannon/ergo-reputation-bonds/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

**Live Interactive Lab:** [https://a-shannon.github.io/ergo-reputation-bonds/](https://a-shannon.github.io/ergo-reputation-bonds/)

Two trustless work & reputation primitives built natively on **Ergo Sigma v6 (`treeVersion = 3`)**:
1. **`SoulboundReputationVault` (`427 B`)** — True **non-transferable Soulbound Token (SBT)** covenant! The badge NFT (`tokens(0)`) is permanently bound to immutable `R4 = holderPk` across every spend. Accredited attesters (`R5`) append positive/negative score deltas while inserting each 32-byte `jobHash` into `R6: AvlTree (InsertOnly 0x01)` to prevent duplicate reputation farming, and holders retain a **Right-to-be-Forgotten Self-Burn** (`mode == 1L`) that destroys the badge without ever allowing transfer!
2. **`FreelanceMilestoneEscrow` (`589 B`)** — Bilateral client/freelancer service escrow with instant client approval, mutual 2-of-2 cancel, freelancer deliverable submission (`R8` 32B hash), **0-signature anti-ghosting optimistic auto-release** (`0.02%` block cost) if a client disappears past `reviewDeadline`, and **2-of-3 arbiter dispute splits** (`0.14%`).

Both reference contracts are verified **100% byte-for-byte** against the official Ergo v6 reference node (`ergo-6.0.3.jar`).

---

## Measured Benchmarks (`sigma-state 6.0.3` / `ergo-6.0.3.jar`)

| Contract | Action | ErgoTree Size | Measured Execution Cost (1M Block Limit) |
| :--- | :--- | :---: | :--- |
| **`SoulboundReputationVault`** | `+50` Job Attestation (`InsertOnly 0x01` AVL+) | **427 B** | **684** (`0.07%`) |
| **`SoulboundReputationVault`** | Holder Right-to-be-Forgotten Self-Burn | **427 B** | **501** (`0.05%`) |
| **`FreelanceMilestoneEscrow`** | Freelancer Deliverable Submission (`phase 0 -> 1`) | **589 B** | **628** (`0.06%`) |
| **`FreelanceMilestoneEscrow`** | Anti-Ghosting Optimistic Auto-Release | **589 B** | **192** (`0.02%`, **0 B proof / 0 sigs!**) |
| **`FreelanceMilestoneEscrow`** | 2-of-3 Arbiter Fair Dispute Split (`60/40`) | **589 B** | **1,419** (`0.14%`) |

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
