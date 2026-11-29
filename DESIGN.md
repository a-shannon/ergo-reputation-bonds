# Architecture & Security Invariants — Ergo Reputation Bonds

## 1. `SoulboundReputationVault` (`627 B`) — Consensus Non-Transferable SBT

- **Immutable Holder Binding (`mode == 0L`, `INPUTS(0)` pinned):** Accredited attester (`proveDlog(attesterPk)`) updates bounded `(score, completedJobs, slashedJobs)` while preserving `succ.propositionBytes == SELF.propositionBytes`, `succ.tokens == SELF.tokens`, non-identity `R4 == holderPk`, and `R5 == attesterPk` (explicit `.isDefined` — no `.getOrElse` mask).
- **Anti-Replay Farming (`R6: AvlTree InsertOnly 0x01`):** Enforces `enabledOperations == 1 && keyLength == 32 && valueLengthOpt == Some(1)` and inserts `(jobHash, 0x01)`. Replaying the same `jobHash` to farm reputation twice fails at the AVL+ verifier layer.
- **Right-to-be-Forgotten Without Transfer (`mode == 1L`):** `proveDlog(holderPk)` succeeds **only** if `OUTPUTS.forall(out => out.tokens.forall(t => t._1 != badgeId))` — proving the badge NFT was genuinely burned on-chain and cannot be transferred to a buyer!

---

## 2. `FreelanceMilestoneEscrow` (`1,030 B`) — Anti-Ghosting Escrow

- **Phase 0 -> Phase 1 (`mode == 2L`, `proveDlog(freePk)`):** Freelancer commits a 32-byte `workDeliverableHash` in `R8`, preserves `succ.tokens == SELF.tokens`, and starts a mempool-safe bounded review deadline `reviewDeadline ∈ [HEIGHT + revBlocks, HEIGHT + revBlocks + 20]` (with `revBlocks ∈ [10, 100000]`).
- **Optimistic Anti-Ghosting Release (`mode == 3L`, default when `var 0` omitted):** If `phase == 1L && HEIGHT >= reviewDeadline && delivHash.size == 32` (with bounded `maxFee < SELF.value && maxFee <= 0.1 ERG`), **anyone** releases 100% of the escrowed ERG to `freelancerPayHash` (`R4 == SELF.id`, `0 B` proof, `566` cost = `0.06%`).
- **Pairwise-Distinct 2-of-3 Arbiter Dispute Split (`mode == 4L`):** Enforces 3 pairwise-distinct non-identity arbiter keys (`arb0 != arb1 != arb2`), `atLeast(2, arbiters.map(proveDlog))`, and `BigInt`-safe `(cOut.value + fOut.value) >= SELF.value - maxFee`, both bound to `R4 == SELF.id`.
