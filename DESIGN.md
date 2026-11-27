# Architecture & Security Invariants — Ergo Reputation Bonds

## 1. `SoulboundReputationVault` (`427 B`) — Consensus Non-Transferable SBT

- **Immutable Holder Binding (`mode == 0L`):** Accredited attester (`proveDlog(attesterPk)`) updates `(score, completedJobs, slashedJobs)` while preserving `succ.propositionBytes == SELF.propositionBytes`, `succ.tokens == SELF.tokens`, and `succ.R4 == holderPk`.
- **Anti-Replay Farming (`R6: AvlTree InsertOnly 0x01`):** Every attestation inserts `(jobHash, 0x01)`. Replaying the same `jobHash` to farm reputation twice fails at the AVL+ verifier layer.
- **Right-to-be-Forgotten Without Transfer (`mode == 1L`):** `proveDlog(holderPk)` succeeds **only** if `OUTPUTS.forall(out => out.tokens.forall(t => t._1 != badgeId))` — proving the badge NFT was genuinely burned on-chain and cannot be transferred to a buyer!

---

## 2. `FreelanceMilestoneEscrow` (`589 B`) — Anti-Ghosting Escrow

- **Phase 0 -> Phase 1 (`mode == 2L`, `proveDlog(freePk)`):** Freelancer commits a 32-byte `workDeliverableHash` in `R8` and starts a fixed review countdown `reviewDeadline = HEIGHT + reviewBlocks`.
- **Optimistic Anti-Ghosting Release (`mode == 3L`, default when `var 0` omitted):** If `phase == 1L && HEIGHT >= reviewDeadline && delivHash.size == 32`, **anyone** releases 100% of the escrowed ERG to `freelancerPayHash` (`R4 == SELF.id`, `0 B` proof, `192` cost = `0.02%`).
- **2-of-3 Arbiter Dispute Split (`mode == 4L`):** `atLeast(2, arbiters.map(proveDlog))` splits `OUTPUTS(0)` (client) + `OUTPUTS(1)` (freelancer) `>= SELF.value - maxFee`, both bound to `R4 == SELF.id`.
