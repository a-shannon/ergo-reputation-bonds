package ergo.reputation

import org.ergoplatform.ErgoAddressEncoder
import sigma.VersionContext
import sigma.ast.ErgoTree
import sigma.ast.syntax._
import sigma.compiler.SigmaCompiler
import sigma.compiler.ir.CompiletimeIRContext
import sigma.serialization.ErgoTreeSerializer
import sigmastate.interpreter.Interpreter.ScriptEnv

/**
  * Soulbound Non-Transferable Reputation Badges & Optimistic Freelance Service Escrow on Ergo Sigma v6 (`treeVersion = 3`).
  *
  * Two plain-purpose reference contracts:
  *   1. `SoulboundReputationVaultScript`:
  *        True non-transferable Soulbound Token (SBT) covenant!
  *        - Badge NFT (`tokens(0)`) is permanently bound to immutable `R4 = holderPk` inside the covenant script;
  *          it can NEVER be sold or transferred to another public key.
  *        - Accredited attester (`R5 = attesterPk`) records positive or negative job score deltas while inserting
  *          each 32-byte `jobHash` into `R6: AvlTree (InsertOnly 0x01)` so a single job can NEVER be replayed to
  *          farm fake reputation!
  *        - Right-to-be-Forgotten Self-Burn (`mode == 1L`): holder (`proveDlog(holderPk)`) can permanently destroy
  *          their own badge (`OUTPUTS.forall` contains zero units of `badgeTokenId`), never transfer it.
  *        - Any DeFi lending or marketplace contract can read `SoulboundReputationVault` via `CONTEXT.dataInputs(0)`.
  *   2. `FreelanceMilestoneEscrowScript`:
  *        Anti-ghosting bilateral freelance escrow with 5 clean resolution paths:
  *        - Instant client approval (`mode == 0L`), mutual 2-of-2 cancel (`mode == 1L`), freelancer deliverable
  *          submission starting a review timer (`mode == 2L`), **0-signature optimistic auto-release** when a
  *          client ghosts past `reviewDeadline` (`mode == 3L`), and **2-of-3 arbiter dispute split** (`mode == 4L`).
  */
object ReputationContracts {

  def compileV6(source: String, env: ScriptEnv = Map.empty): (ErgoTree, Array[Byte]) = {
    VersionContext.withVersions(VersionContext.V6SoftForkVersion, VersionContext.V6SoftForkVersion) {
      implicit val IR: CompiletimeIRContext = new CompiletimeIRContext
      val compiler = SigmaCompiler(ErgoAddressEncoder.MainnetNetworkPrefix)
      val compiled = compiler.compile(env, source)
      val prop     = compiled.buildTree.asSigmaProp
      val header   = ErgoTree.headerWithVersion(ErgoTree.ConstantSegregationHeader, VersionContext.V6SoftForkVersion)
      val tree     = ErgoTree.fromProposition(header, prop)
      val bytes    = ErgoTreeSerializer.DefaultSerializer.serializeErgoTree(tree)
      (tree, bytes)
    }
  }

  def p2sAddress(tree: ErgoTree, mainnet: Boolean): String = {
    val prefix = if (mainnet) ErgoAddressEncoder.MainnetNetworkPrefix else ErgoAddressEncoder.TestnetNetworkPrefix
    ErgoAddressEncoder(prefix).fromProposition(tree).get.toString
  }

  // =================================================================================================
  // 1. SOULBOUND REPUTATION VAULT (Non-Transferable SBT + InsertOnly Anti-Replay + Self-Burn)
  // =================================================================================================
  val SoulboundReputationVaultScript: String =
    """{
      |  // tokens(0): (badgeNftId, 1L) — PERMANENTLY bound to holderPk (never transferable!), pinned at INPUTS(0)
      |  // R4: GroupElement — IMMUTABLE `holderPk` (!= identity)
      |  // R5: GroupElement — accredited `attesterPk` (!= identity)
      |  // R6: AvlTree (InsertOnly 0x01, key=32B jobHash, val=1B 0x01) — prevents replay farming!
      |  // R7: Coll(reputationScore, completedJobs, slashedJobs)
      |  val hasBadge   = SELF.tokens.size == 1 && SELF.tokens(0)._2 == 1L
      |  val pinnedIn0  = INPUTS(0).id == SELF.id
      |  val badgeId    = SELF.tokens(0)._1
      |  val holderPk   = SELF.R4[GroupElement].get
      |  val attesterPk = SELF.R5[GroupElement].get
      |  val jobTree    = SELF.R6[AvlTree].get
      |  val st         = SELF.R7[Coll[Long]].get
      |  val identityPt = groupGenerator.exp(0.toBigInt)
      |
      |  val score      = st(0)
      |  val completed  = st(1)
      |  val slashed    = st(2)
      |  val maxCounter = 1000000000000L
      |  val avlOk      = jobTree.enabledOperations == 1.toByte && jobTree.keyLength == 32 && jobTree.valueLengthOpt.getOrElse(0) == 1
      |  val stateOk    =
      |    hasBadge &&
      |    pinnedIn0 &&
      |    avlOk &&
      |    holderPk != identityPt &&
      |    attesterPk != identityPt &&
      |    st.size == 3 &&
      |    score >= 0L && score <= maxCounter &&
      |    completed >= 0L && completed < maxCounter &&
      |    slashed >= 0L && slashed < maxCounter &&
      |    OUTPUTS.size >= 1
      |
      |  val mode       = getVar[Long](0).getOrElse(-1L)
      |
      |  // Branch 0: Accredited Attester Records Positive or Negative Job Attestation (InsertOnly AVL+ prevents replay!)
      |  val attestStateOk = if (stateOk && mode == 0L) {
      |    val jobOpt   = getVar[Coll[Byte]](1)
      |    val deltaOpt = getVar[Long](2)
      |    val proofOpt = getVar[Coll[Byte]](3)
      |    if (jobOpt.isDefined && deltaOpt.isDefined && proofOpt.isDefined) {
      |      val jobHash    = jobOpt.get
      |      val scoreDelta = deltaOpt.get
      |      val avlProof   = proofOpt.get
      |      if (jobHash.size == 32 && scoreDelta != 0L && scoreDelta >= -100L && scoreDelta <= 100L) {
      |        val succ      = OUTPUTS(0)
      |        val nextTreeO = jobTree.insert(Coll((jobHash, Coll(1.toByte))), avlProof)
      |        val rawScore  = score + scoreDelta
      |        val nextScore = if (rawScore > 0L) (if (rawScore <= maxCounter) rawScore else maxCounter) else 0L
      |        val nextComp  = if (scoreDelta > 0L) completed + 1L else completed
      |        val nextSlash = if (scoreDelta < 0L) slashed + 1L else slashed
      |        nextTreeO.isDefined &&
      |        succ.propositionBytes == SELF.propositionBytes &&
      |        succ.tokens == SELF.tokens &&
      |        succ.value >= SELF.value &&
      |        succ.R4[GroupElement].isDefined && succ.R4[GroupElement].get == holderPk &&
      |        succ.R5[GroupElement].isDefined && succ.R5[GroupElement].get == attesterPk &&
      |        succ.R6[AvlTree].isDefined && succ.R6[AvlTree].get == nextTreeO.get &&
      |        succ.R7[Coll[Long]].isDefined && succ.R7[Coll[Long]].get == Coll(nextScore, nextComp, nextSlash)
      |      } else false
      |    } else false
      |  } else false
      |
      |  // Branch 1: Right-to-be-Forgotten Self-Burn (Holder can ONLY destroy badgeTokenId, NEVER transfer it!)
      |  val burnStateOk =
      |    stateOk && mode == 1L &&
      |    OUTPUTS.forall({ (out: Box) => out.tokens.forall({ (t: (Coll[Byte], Long)) => t._1 != badgeId }) })
      |
      |  (sigmaProp(attestStateOk) && proveDlog(attesterPk)) ||
      |  (sigmaProp(burnStateOk) && proveDlog(holderPk))
      |}""".stripMargin

  // =================================================================================================
  // 2. FREELANCE MILESTONE ESCROW (Anti-Ghosting Optimistic Auto-Release + 2-of-3 Arbiter Split)
  // =================================================================================================
  val FreelanceMilestoneEscrowScript: String =
    """{
      |  // R4: Coll(clientPk, freelancerPk) — pinned at INPUTS(0)
      |  // R5: Coll(clientPayHash, freelancerPayHash) — 32B each
      |  // R6: Coll[GroupElement] — 3 pairwise-distinct non-identity arbiters (`atLeast(2, ...)`)
      |  // R7: Coll(phase, reviewBlocks, reviewDeadline, maxFee)
      |  //     phase: 0 = FUNDED_IN_PROGRESS, 1 = WORK_SUBMITTED_IN_REVIEW
      |  // R8: Coll[Byte] — 32B workDeliverableHash (empty in phase 0, pinned in phase 1!)
      |  val parties    = SELF.R4[Coll[GroupElement]].get
      |  val payHashes  = SELF.R5[Coll[Coll[Byte]]].get
      |  val arbiters   = SELF.R6[Coll[GroupElement]].get
      |  val st         = SELF.R7[Coll[Long]].get
      |  val delivHash  = SELF.R8[Coll[Byte]].get
      |  val identityPt = groupGenerator.exp(0.toBigInt)
      |
      |  val pinnedIn0  = INPUTS(0).id == SELF.id
      |  val shapeOk    = pinnedIn0 && parties.size == 2 && payHashes.size == 2 && arbiters.size == 3 && st.size == 4 && OUTPUTS.size >= 1
      |  val clientPk   = if (shapeOk) parties(0) else identityPt
      |  val freePk     = if (shapeOk) parties(1) else identityPt
      |  val clientHash = if (shapeOk) payHashes(0) else Coll[Byte]()
      |  val freeHash   = if (shapeOk) payHashes(1) else Coll[Byte]()
      |  val phase      = if (shapeOk) st(0) else -1L
      |  val revBlocks  = if (shapeOk) st(1) else 0L
      |  val revDead    = if (shapeOk) st(2) else 0L
      |  val maxFee     = if (shapeOk) st(3) else 0L
      |
      |  val arbsOk     =
      |    shapeOk &&
      |    arbiters(0) != identityPt && arbiters(1) != identityPt && arbiters(2) != identityPt &&
      |    arbiters(0) != arbiters(1) && arbiters(0) != arbiters(2) && arbiters(1) != arbiters(2)
      |  val stateOk    =
      |    arbsOk &&
      |    clientPk != identityPt && freePk != identityPt &&
      |    clientHash.size == 32 && freeHash.size == 32 &&
      |    (phase == 0L || phase == 1L) &&
      |    revBlocks >= 10L && revBlocks <= 100000L &&
      |    revDead >= 0L && revDead <= 1000000000L &&
      |    maxFee >= 0L && maxFee < SELF.value && maxFee <= 100000000L &&
      |    SELF.value <= 100000000000000000L
      |
      |  val mode = getVar[Long](0).getOrElse(3L)
      |
      |  // Branch 0: Client Approves Delivery -> Instant 100% Payout to Freelancer
      |  val clientApproveOk = if (stateOk && mode == 0L) {
      |    val out = OUTPUTS(0)
      |    blake2b256(out.propositionBytes) == freeHash &&
      |    out.value >= SELF.value - maxFee &&
      |    out.R4[Coll[Byte]].isDefined && out.R4[Coll[Byte]].get == SELF.id
      |  } else false
      |
      |  // Branch 1: Mutual 2-of-2 Cancel -> Instant Refund to Client
      |  val mutualCancelOk = stateOk && mode == 1L
      |
      |  // Branch 2: Freelancer Submits 32B Deliverable Hash (phase 0 -> 1, mempool-safe bounded reviewDeadline!)
      |  val submitWorkOk = if (stateOk && mode == 2L && phase == 0L) {
      |    val succ = OUTPUTS(0)
      |    val r7O  = succ.R7[Coll[Long]]
      |    val r8O  = succ.R8[Coll[Byte]]
      |    if (r7O.isDefined && r8O.isDefined) {
      |      val nextSt = r7O.get
      |      val dOut   = r8O.get
      |      succ.propositionBytes == SELF.propositionBytes &&
      |      succ.tokens == SELF.tokens &&
      |      succ.value >= SELF.value &&
      |      succ.R4[Coll[GroupElement]].isDefined && succ.R4[Coll[GroupElement]].get == parties &&
      |      succ.R5[Coll[Coll[Byte]]].isDefined && succ.R5[Coll[Coll[Byte]]].get == payHashes &&
      |      succ.R6[Coll[GroupElement]].isDefined && succ.R6[Coll[GroupElement]].get == arbiters &&
      |      nextSt.size == 4 &&
      |      nextSt(0) == 1L &&
      |      nextSt(1) == revBlocks &&
      |      nextSt(2) >= HEIGHT.toLong + revBlocks &&
      |      nextSt(2) <= HEIGHT.toLong + revBlocks + 20L &&
      |      nextSt(3) == maxFee &&
      |      dOut.size == 32
      |    } else false
      |  } else false
      |
      |  // Branch 3: Permissionless 0-Sig Anti-Ghosting Optimistic Auto-Release (phase == 1 && HEIGHT >= reviewDeadline!)
      |  val optimisticReleaseOk = if (stateOk && mode == 3L && phase == 1L && HEIGHT.toLong >= revDead && delivHash.size == 32) {
      |    val out = OUTPUTS(0)
      |    blake2b256(out.propositionBytes) == freeHash &&
      |    out.value >= SELF.value - maxFee &&
      |    out.R4[Coll[Byte]].isDefined && out.R4[Coll[Byte]].get == SELF.id
      |  } else false
      |
      |  // Branch 4: 2-of-3 Arbiter Fair Dispute Split (clientShare + freeShare >= SELF.value - maxFee, both R4 == SELF.id!)
      |  val disputeSplitOk = if (stateOk && mode == 4L && OUTPUTS.size >= 2) {
      |    val cOut = OUTPUTS(0)
      |    val fOut = OUTPUTS(1)
      |    blake2b256(cOut.propositionBytes) == clientHash &&
      |    blake2b256(fOut.propositionBytes) == freeHash &&
      |    (cOut.value.toBigInt + fOut.value.toBigInt) >= (SELF.value - maxFee).toBigInt &&
      |    cOut.R4[Coll[Byte]].isDefined && cOut.R4[Coll[Byte]].get == SELF.id &&
      |    fOut.R4[Coll[Byte]].isDefined && fOut.R4[Coll[Byte]].get == SELF.id
      |  } else false
      |
      |  val arbiterProp =
      |    if (disputeSplitOk) atLeast(2, arbiters.map({ (pk: GroupElement) => proveDlog(pk) }))
      |    else sigmaProp(false)
      |
      |  (sigmaProp(clientApproveOk) && proveDlog(clientPk)) ||
      |  (sigmaProp(mutualCancelOk) && proveDlog(clientPk) && proveDlog(freePk)) ||
      |  (sigmaProp(submitWorkOk) && proveDlog(freePk)) ||
      |  sigmaProp(optimisticReleaseOk) ||
      |  arbiterProp
      |}""".stripMargin
}
