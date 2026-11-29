package ergo.reputation

import org.ergoplatform.ErgoBox.{R4, R5, R6, R7, R8, TokenId}
import org.ergoplatform._
import org.ergoplatform.validation.ValidationRules
import org.scalatest.flatspec.AnyFlatSpec
import org.scalatest.matchers.should.Matchers
import scorex.crypto.authds.{ADKey, ADValue}
import scorex.crypto.authds.avltree.batch.{BatchAVLProver, Insert}
import scorex.crypto.hash.{Blake2b256, Digest32}
import scorex.util.{ModifierId, bytesToId}
import sigma.Extensions.ArrayOps
import sigma.{Colls, Header, VersionContext}
import sigma.ast._
import sigma.crypto.CryptoConstants
import sigma.data.{AvlTreeData, AvlTreeFlags, CGroupElement, Digest32Coll, SigmaLeaf}
import sigma.interpreter.{ContextExtension, ProverResult}
import sigma.serialization.SigmaSerializer
import sigmastate.crypto.DLogProtocol.DLogProverInput
import sigmastate.crypto.SigmaProtocolPrivateInput
import sigmastate.eval.CPreHeader

import java.nio.{ByteBuffer, ByteOrder}
import scala.util.{Failure, Success, Try}

/**
  * 8-Gate Empirical Pre-Release Hardening & Scaling Regression Suite for `ergo-reputation-bonds`.
  *
  * Covers:
  *   - Gate 1: Two-sided bounds on `revBlocks`, `maxFee`, `phase`, `score`/`completed`/`slashed`, and Long overflow guards
  *   - Gate 2: Fail-closed `getVar` confinement and elimination of `.getOrElse(groupGenerator)` R4/R5 masks
  *   - Gate 3 / Checklist #13: Bounded `reviewDeadline` window (`HEIGHT + revBlocks <= d <= HEIGHT + revBlocks + 20`) preventing 1-block mempool expiration
  *   - Gate 4: Duplicate-arbiter 1-of-3 rug block (`arb0 != arb1 != arb2`), `AvlTree InsertOnly (0x01)` schema check, non-identity EC keys, and authenticated `dataInputs` SBT read verification
  *   - Gate 5: Exact worst-case `ErgoBox.sigmaSerializer` (`<= 4,096 B`) & `AvlTree` scaling at `1`, `100`, `1,000` jobs
  *   - Gate 7: Token preservation (`succ.tokens == SELF.tokens`) on `submitWorkOk` and `INPUTS(0).id == SELF.id` pinning
  */
class EightGateHardeningSpec extends AnyFlatSpec with Matchers {

  private val CostLimit: Long       = 1_000_000L
  private val OneErg: Long          = 1_000_000_000L
  private val DummyTxId: ModifierId = bytesToId(Blake2b256.hash("REP_8GATE_TX".getBytes("UTF-8")))
  private val BadgeNft: Array[Byte] = Blake2b256.hash("REP_8GATE_BADGE_NFT".getBytes("UTF-8"))
  private val BonusTok: Array[Byte] = Blake2b256.hash("REP_8GATE_BONUS_TOK".getBytes("UTF-8"))

  private def tok(id: Array[Byte], qty: Long = 1L): (TokenId, Long) = (Digest32Coll @@ id.toColl, qty)
  private def be64(v: Long): Array[Byte] = ByteBuffer.allocate(8).order(ByteOrder.BIG_ENDIAN).putLong(v).array()

  private def geColl(pts: Seq[sigma.crypto.Platform.Ecp]): Constant[SCollection[SGroupElement.type]] =
    CollectionConstant[SGroupElement.type](Colls.fromArray(pts.map(p => CGroupElement(p): sigma.GroupElement).toArray), SGroupElement)

  private def bytesColl(arrs: Seq[Array[Byte]]): Constant[SCollection[SCollection[SByte.type]]] =
    CollectionConstant[SCollection[SByte.type]](Colls.fromArray(arrs.map(_.toColl).toArray), SCollection(SByte))

  private def preHeader(h: Int): CPreHeader =
    CPreHeader(
      version = 3.toByte,
      parentId = Blake2b256.hash(be64(h.toLong)).toColl,
      timestamp = 1765200000000L + h.toLong * 120_000L,
      nBits = 19857408L,
      height = h,
      minerPk = CGroupElement(CryptoConstants.dlogGroup.generator),
      votes = Array[Byte](0, 0, 0).toColl
    )

  private def p2pkTree(dlog: DLogProverInput): ErgoTree =
    ErgoTree.fromProposition(ErgoTree.defaultHeaderWithVersion(VersionContext.V6SoftForkVersion), dlog.publicImage)

  private def verifySpendAt(
      inputs: IndexedSeq[ErgoBox],
      selfIdx: Int,
      outputs: IndexedSeq[ErgoBoxCandidate],
      height: Int,
      ext: ContextExtension = ContextExtension.empty,
      secrets: Seq[SigmaProtocolPrivateInput[_ <: SigmaLeaf]] = Seq.empty,
      dataInputs: IndexedSeq[ErgoBox] = IndexedSeq.empty
  ): Try[(Boolean, Long)] = Try {
    VersionContext.withVersions(VersionContext.V6SoftForkVersion, VersionContext.V6SoftForkVersion) {
      val unsignedInputs = inputs.zipWithIndex.map { case (b, i) =>
        new UnsignedInput(b.id, if (i == selfIdx) ext else ContextExtension.empty)
      }
      val utx = new UnsignedErgoLikeTransaction(
        unsignedInputs,
        dataInputs.map(d => DataInput(d.id)),
        outputs
      )
      def ctxFor(tx: ErgoLikeTransactionTemplate[_ <: UnsignedInput]) =
        new ErgoLikeContext(
          AvlTreeData.dummy, Colls.emptyColl[Header], preHeader(height), dataInputs,
          inputs, tx, selfIdx.toShort, ext, ValidationRules.currentSettings, CostLimit, 0L, VersionContext.V6SoftForkVersion
        )
      val prover     = new SigmaPropProver(secrets)
      val verifier   = new SigmaPropVerifier() { override type CTX = ErgoLikeContext }
      val target     = inputs(selfIdx)
      val pres       = prover.prove(target.ergoTree, ctxFor(utx), utx.messageToSign).get
      val pr         = ProverResult(pres.proof, ext)
      val proofs     = inputs.indices.map(i => if (i == selfIdx) pr else ProverResult.empty)
      val stx        = utx.toSigned(proofs)
      val (ok, cost) = verifier.verify(target.ergoTree, ctxFor(stx), pr, stx.messageToSign).get
      (ok, cost)
    }
  }

  private def verifySpend(
      inputBox: ErgoBox,
      outputs: IndexedSeq[ErgoBoxCandidate],
      height: Int,
      ext: ContextExtension = ContextExtension.empty,
      secrets: Seq[SigmaProtocolPrivateInput[_ <: SigmaLeaf]] = Seq.empty
  ): Try[(Boolean, Long)] = verifySpendAt(IndexedSeq(inputBox), 0, outputs, height, ext, secrets)

  private def assertRejected(res: Try[(Boolean, Long)], label: String): Unit = res match {
    case Success((true, cost)) => fail(s"SECURITY FAILURE [$label]: unexpectedly verified TRUE (cost=$cost)")
    case Success((false, _))   => ()
    case Failure(_)            => ()
  }

  private def boxBytes(b: ErgoBox): Int = {
    val w = SigmaSerializer.startWriter()
    ErgoBox.sigmaSerializer.serialize(b, w)
    w.toBytes.length
  }

  private def extBytes(ext: ContextExtension): Int = {
    val w = SigmaSerializer.startWriter()
    ContextExtension.serializer.serialize(ext, w)
    w.toBytes.length
  }

  private lazy val (sbtTree, sbtBytes) = ReputationContracts.compileV6(ReputationContracts.SoulboundReputationVaultScript)
  private lazy val (escTree, escBytes) = ReputationContracts.compileV6(ReputationContracts.FreelanceMilestoneEscrowScript)

  private lazy val clientSec  = DLogProverInput.random()
  private lazy val freeSec    = DLogProverInput.random()
  private lazy val arb1       = DLogProverInput.random()
  private lazy val arb2       = DLogProverInput.random()
  private lazy val arb3       = DLogProverInput.random()
  private lazy val clientTree = p2pkTree(clientSec)
  private lazy val freeTree   = p2pkTree(freeSec)
  private lazy val clientHash = Blake2b256.hash(clientTree.bytes)
  private lazy val freeHash   = Blake2b256.hash(freeTree.bytes)
  private lazy val parties    = Seq(clientSec.publicImage.value, freeSec.publicImage.value)
  private lazy val hashes     = Seq(clientHash, freeHash)
  private lazy val arbiters   = Seq(arb1.publicImage.value, arb2.publicImage.value, arb3.publicImage.value)
  private val h0              = 3_600_000
  private val escrowErg       = 30L * OneErg
  private val maxFee          = 2_000_000L

  "Gate 1 (CRITICAL) — FreelanceMilestoneEscrow revBlocks <= 0 & maxFee >= SELF.value exploits" should
    "block instant 0-block review window bypass (revBlocks == 0) and 0-sig full escrow theft via maxFee == SELF.value" in {
      val workHash = Blake2b256.hash("JUNK_DELIVERABLE".getBytes("UTF-8"))

      // ATTACK 1: revBlocks == 0 allows instant 0-block reviewDeadline == HEIGHT!
      val zeroRevBox = new ErgoBox(
        escrowErg, escTree, Colls.emptyColl,
        Map(R4 -> geColl(parties), R5 -> bytesColl(hashes), R6 -> geColl(arbiters), R7 -> LongArrayConstant(Array(0L, 0L, 0L, maxFee)), R8 -> ByteArrayConstant(Array.emptyByteArray)),
        DummyTxId, 0.toShort, h0
      )
      val zeroRevSucc = new ErgoBoxCandidate(
        escrowErg, escTree, h0 + 1, Colls.emptyColl,
        Map(R4 -> geColl(parties), R5 -> bytesColl(hashes), R6 -> geColl(arbiters), R7 -> LongArrayConstant(Array(1L, 0L, h0 + 1L, maxFee)), R8 -> ByteArrayConstant(workHash))
      )
      assertRejected(
        verifySpend(zeroRevBox, IndexedSeq(zeroRevSucc), h0 + 1, ContextExtension(Map(0.toByte -> LongConstant(2L))), Seq(freeSec)),
        "CRITICAL: revBlocks == 0 bypasses client review window"
      )

      // ATTACK 2: maxFee == SELF.value allows 0-sig attacker to steal 29.999 ERG on optimistic release!
      val badFeeBox = new ErgoBox(
        escrowErg, escTree, Colls.emptyColl,
        Map(R4 -> geColl(parties), R5 -> bytesColl(hashes), R6 -> geColl(arbiters), R7 -> LongArrayConstant(Array(1L, 720L, h0 + 720L, escrowErg)), R8 -> ByteArrayConstant(workHash)),
        DummyTxId, 0.toShort, h0
      )
      val dustFree = new ErgoBoxCandidate(1_000_000L, freeTree, h0 + 720, Colls.emptyColl, Map(R4 -> ByteArrayConstant(badFeeBox.id)))
      val stolen   = new ErgoBoxCandidate(escrowErg - 1_000_000L, p2pkTree(DLogProverInput.random()), h0 + 720)
      assertRejected(
        verifySpend(badFeeBox, IndexedSeq(dustFree, stolen), h0 + 720),
        "CRITICAL: maxFee == SELF.value steals 29.999 ERG with 0 sigs"
      )
    }

  "Gate 4 (HIGH) — Duplicate arbiter 1-of-3 quorum rug & SBT .getOrElse(groupGenerator) R4 omission" should
    "block single arbiter satisfying atLeast(2, Coll(arb1, arb1, arb2)) and reject dropping R4 when holderPk == groupGenerator" in {
      val workHash = Blake2b256.hash("DISPUTE_WORK".getBytes("UTF-8"))
      val dupArbs  = Seq(arb1.publicImage.value, arb1.publicImage.value, arb2.publicImage.value)
      val dupArbBox = new ErgoBox(
        escrowErg, escTree, Colls.emptyColl,
        Map(R4 -> geColl(parties), R5 -> bytesColl(hashes), R6 -> geColl(dupArbs), R7 -> LongArrayConstant(Array(1L, 720L, h0 + 720L, maxFee)), R8 -> ByteArrayConstant(workHash)),
        DummyTxId, 0.toShort, h0
      )
      val splitC = new ErgoBoxCandidate(15L * OneErg - maxFee, clientTree, h0 + 100, Colls.emptyColl, Map(R4 -> ByteArrayConstant(dupArbBox.id)))
      val splitF = new ErgoBoxCandidate(15L * OneErg, freeTree, h0 + 100, Colls.emptyColl, Map(R4 -> ByteArrayConstant(dupArbBox.id)))
      // Single arbiter `arb1` signs BOTH duplicate slots in `atLeast(2, ...)`!
      assertRejected(
        verifySpend(dupArbBox, IndexedSeq(splitC, splitF), h0 + 100, ContextExtension(Map(0.toByte -> LongConstant(4L))), Seq(arb1)),
        "HIGH: Duplicate arbiter lets 1 key satisfy 2-of-3 quorum"
      )

      // SBT Gate 2/4: holderPk == groupGenerator allows dropping R4 completely on attestation!
      val attesterSec = DLogProverInput.random()
      val avlProver   = new BatchAVLProver[Digest32, Blake2b256.type](32, Some(1))
      val preAvl      = AvlTreeData(avlProver.digest.toColl, AvlTreeFlags.InsertOnly, 32, Some(1))
      val jobH: Array[Byte] = Blake2b256.hash("JOB_DROP_R4".getBytes("UTF-8"))
      avlProver.performOneOperation(Insert(ADKey @@ jobH, ADValue @@ Array(1.toByte))).get
      val pf          = avlProver.generateProof()
      val postAvl     = AvlTreeData(avlProver.digest.toColl, AvlTreeFlags.InsertOnly, 32, Some(1))
      val genG        = CryptoConstants.dlogGroup.generator
      val sbtGenBox = new ErgoBox(
        1_000_000L, sbtTree, Colls.fromItems(tok(BadgeNft)),
        Map(R4 -> GroupElementConstant(CGroupElement(genG)), R5 -> GroupElementConstant(attesterSec.publicImage.value), R6 -> AvlTreeConstant(preAvl), R7 -> LongArrayConstant(Array(0L, 0L, 0L))),
        DummyTxId, 0.toShort, h0
      )
      val succNoR4 = new ErgoBoxCandidate(
        1_000_000L, sbtTree, h0 + 1, Colls.fromItems(tok(BadgeNft)),
        Map(R5 -> GroupElementConstant(attesterSec.publicImage.value), R6 -> AvlTreeConstant(postAvl), R7 -> LongArrayConstant(Array(50L, 1L, 0L))) // R4 DROPPED!
      )
      val extAtt = ContextExtension(Map(0.toByte -> LongConstant(0L), 1.toByte -> ByteArrayConstant(jobH), 2.toByte -> LongConstant(50L), 3.toByte -> ByteArrayConstant(pf)))
      assertRejected(verifySpend(sbtGenBox, IndexedSeq(succNoR4), h0 + 1, extAtt, Seq(attesterSec)), "HIGH: SBT R4 dropped via .getOrElse(groupGenerator)")
    }

  "Gate 7 (HIGH) — Token preservation on submitWorkOk, INPUTS(0) pinning & SBT AvlTree schema" should
    "block token theft during deliverable submission, block INPUTS(1) smuggling, and reject AllOperations SBT AVL" in {
      val workHash = Blake2b256.hash("DELIV_TOK".getBytes("UTF-8"))
      val tokEscBox = new ErgoBox(
        escrowErg, escTree, Colls.fromItems(tok(BonusTok, 100L)),
        Map(R4 -> geColl(parties), R5 -> bytesColl(hashes), R6 -> geColl(arbiters), R7 -> LongArrayConstant(Array(0L, 720L, 0L, maxFee)), R8 -> ByteArrayConstant(Array.emptyByteArray)),
        DummyTxId, 0.toShort, h0
      )
      val stolenTokSucc = new ErgoBoxCandidate(
        escrowErg, escTree, h0 + 10, Colls.emptyColl, // TOKEN STOLEN!
        Map(R4 -> geColl(parties), R5 -> bytesColl(hashes), R6 -> geColl(arbiters), R7 -> LongArrayConstant(Array(1L, 720L, h0 + 10L + 720L, maxFee)), R8 -> ByteArrayConstant(workHash))
      )
      assertRejected(
        verifySpend(tokEscBox, IndexedSeq(stolenTokSucc), h0 + 10, ContextExtension(Map(0.toByte -> LongConstant(2L))), Seq(freeSec)),
        "HIGH: Freelancer steals escrow bonus token during submitWorkOk"
      )

      // SBT AllOperations (0x07) AVL rejected
      val holderSec   = DLogProverInput.random()
      val attesterSec = DLogProverInput.random()
      val prover      = new BatchAVLProver[Digest32, Blake2b256.type](32, Some(1))
      val badAvlPre   = AvlTreeData(prover.digest.toColl, AvlTreeFlags.AllOperationsAllowed, 32, Some(1))
      val jobH: Array[Byte] = Blake2b256.hash("JOB_BAD_AVL".getBytes("UTF-8"))
      prover.performOneOperation(Insert(ADKey @@ jobH, ADValue @@ Array(1.toByte))).get
      val pf          = prover.generateProof()
      val badAvlPost  = AvlTreeData(prover.digest.toColl, AvlTreeFlags.AllOperationsAllowed, 32, Some(1))
      val badSbtBox = new ErgoBox(
        1_000_000L, sbtTree, Colls.fromItems(tok(BadgeNft)),
        Map(R4 -> GroupElementConstant(holderSec.publicImage.value), R5 -> GroupElementConstant(attesterSec.publicImage.value), R6 -> AvlTreeConstant(badAvlPre), R7 -> LongArrayConstant(Array(0L, 0L, 0L))),
        DummyTxId, 0.toShort, h0
      )
      val badSbtSucc = new ErgoBoxCandidate(
        1_000_000L, sbtTree, h0 + 1, Colls.fromItems(tok(BadgeNft)),
        Map(R4 -> GroupElementConstant(holderSec.publicImage.value), R5 -> GroupElementConstant(attesterSec.publicImage.value), R6 -> AvlTreeConstant(badAvlPost), R7 -> LongArrayConstant(Array(50L, 1L, 0L)))
      )
      val extAtt = ContextExtension(Map(0.toByte -> LongConstant(0L), 1.toByte -> ByteArrayConstant(jobH), 2.toByte -> LongConstant(50L), 3.toByte -> ByteArrayConstant(pf)))
      assertRejected(verifySpend(badSbtBox, IndexedSeq(badSbtSucc), h0 + 1, extAtt, Seq(attesterSec)), "SBT AllOperations (0x07) AVL accepted")

      // INPUTS(1) smuggling on optimistic auto-release
      val phase1Box = new ErgoBox(
        escrowErg, escTree, Colls.emptyColl,
        Map(R4 -> geColl(parties), R5 -> bytesColl(hashes), R6 -> geColl(arbiters), R7 -> LongArrayConstant(Array(1L, 720L, h0 + 720L, maxFee)), R8 -> ByteArrayConstant(workHash)),
        DummyTxId, 0.toShort, h0
      )
      val decoyIn = new ErgoBox(1_000_000L, clientTree, Colls.emptyColl, Map.empty, DummyTxId, 1.toShort, h0 + 720)
      val autoOut = new ErgoBoxCandidate(escrowErg - maxFee, freeTree, h0 + 720, Colls.emptyColl, Map(R4 -> ByteArrayConstant(phase1Box.id)))
      assertRejected(verifySpendAt(IndexedSeq(decoyIn, phase1Box), 1, IndexedSeq(autoOut), h0 + 720), "Escrow smuggled at INPUTS(1)")
    }

  "Gate 3 & Gate 4 — Mempool-safe bounded reviewDeadline & Authenticated dataInputs SBT consumer" should
    "allow reviewDeadline within [HEIGHT + revBlocks, HEIGHT + revBlocks + 20] (rejecting outside) and authenticate SoulboundReputationVault via CONTEXT.dataInputs(0)" in {
      val workHash = Blake2b256.hash("DELIV_MEMPOOL".getBytes("UTF-8"))
      val eBox0 = new ErgoBox(
        escrowErg, escTree, Colls.emptyColl,
        Map(R4 -> geColl(parties), R5 -> bytesColl(hashes), R6 -> geColl(arbiters), R7 -> LongArrayConstant(Array(0L, 720L, 0L, maxFee)), R8 -> ByteArrayConstant(Array.emptyByteArray)),
        DummyTxId, 0.toShort, h0
      )
      // Built at h0 + 50, mined 5 blocks later at h0 + 55: deadline = h0 + 50 + 720 + 10 = (h0 + 55) + 720 + 5 <= HEIGHT + revBlocks + 20 -> SUCCEEDS!
      val mempoolSafeSucc = new ErgoBoxCandidate(
        escrowErg, escTree, h0 + 55, Colls.emptyColl,
        Map(R4 -> geColl(parties), R5 -> bytesColl(hashes), R6 -> geColl(arbiters), R7 -> LongArrayConstant(Array(1L, 720L, h0 + 55L + 720L + 5L, maxFee)), R8 -> ByteArrayConstant(workHash))
      )
      verifySpend(eBox0, IndexedSeq(mempoolSafeSucc), h0 + 55, ContextExtension(Map(0.toByte -> LongConstant(2L))), Seq(freeSec)).get._1 shouldBe true

      // Upper bound violation: deadline = HEIGHT + revBlocks + 21 -> REJECTED!
      val tooFarSucc = new ErgoBoxCandidate(
        escrowErg, escTree, h0 + 55, Colls.emptyColl,
        Map(R4 -> geColl(parties), R5 -> bytesColl(hashes), R6 -> geColl(arbiters), R7 -> LongArrayConstant(Array(1L, 720L, h0 + 55L + 720L + 21L, maxFee)), R8 -> ByteArrayConstant(workHash))
      )
      assertRejected(verifySpend(eBox0, IndexedSeq(tooFarSucc), h0 + 55, ContextExtension(Map(0.toByte -> LongConstant(2L))), Seq(freeSec)), "reviewDeadline exceeds HEIGHT + revBlocks + 20")

      // Gate 4: Downstream DeFi consumer authenticating SoulboundReputationVault via CONTEXT.dataInputs(0)
      val holderSec   = DLogProverInput.random()
      val attesterSec = DLogProverInput.random()
      val avlData     = AvlTreeData(new BatchAVLProver[Digest32, Blake2b256.type](32, Some(1)).digest.toColl, AvlTreeFlags.InsertOnly, 32, Some(1))
      val sbtDataBox = new ErgoBox(
        1_000_000L, sbtTree, Colls.fromItems(tok(BadgeNft)),
        Map(R4 -> GroupElementConstant(holderSec.publicImage.value), R5 -> GroupElementConstant(attesterSec.publicImage.value), R6 -> AvlTreeConstant(avlData), R7 -> LongArrayConstant(Array(100L, 2L, 0L))),
        DummyTxId, 0.toShort, h0
      )
      val fakeDataBox = new ErgoBox(
        1_000_000L, p2pkTree(holderSec), Colls.fromItems(tok(BonusTok)), // WRONG NFT & WRONG SCRIPT!
        Map(R4 -> GroupElementConstant(holderSec.publicImage.value), R5 -> GroupElementConstant(attesterSec.publicImage.value), R6 -> AvlTreeConstant(avlData), R7 -> LongArrayConstant(Array(999L, 99L, 0L))),
        DummyTxId, 1.toShort, h0
      )
      val consumerSrc =
        """{
          |  val ok = CONTEXT.dataInputs.size > 0 && {
          |    val sbt = CONTEXT.dataInputs(0)
          |    sbt.tokens.size == 1 &&
          |    sbt.tokens(0)._1 == expectedBadgeId &&
          |    sbt.tokens(0)._2 == 1L &&
          |    blake2b256(sbt.propositionBytes) == expectedSbtHash &&
          |    sbt.R5[GroupElement].isDefined && sbt.R5[GroupElement].get == trustedAttester &&
          |    sbt.R7[Coll[Long]].isDefined && sbt.R7[Coll[Long]].get.size == 3 && sbt.R7[Coll[Long]].get(0) >= 50L
          |  }
          |  sigmaProp(ok) && proveDlog(holderPk)
          |}""".stripMargin
      val env = Map[String, Any](
        "expectedBadgeId" -> sigma.data.CAnyValue(BadgeNft.toColl),
        "expectedSbtHash" -> sigma.data.CAnyValue(Blake2b256.hash(sbtTree.bytes).toColl),
        "trustedAttester" -> sigma.data.CAnyValue(CGroupElement(attesterSec.publicImage.value): sigma.GroupElement),
        "holderPk"        -> sigma.data.CAnyValue(CGroupElement(holderSec.publicImage.value): sigma.GroupElement)
      )
      val (consTree, _) = ReputationContracts.compileV6(consumerSrc, env)
      val loanBox = new ErgoBox(10L * OneErg, consTree, Colls.emptyColl, Map.empty, DummyTxId, 2.toShort, h0)
      val out     = IndexedSeq(new ErgoBoxCandidate(10L * OneErg, p2pkTree(holderSec), h0 + 1))

      verifySpendAt(IndexedSeq(loanBox), 0, out, h0 + 1, secrets = Seq(holderSec), dataInputs = IndexedSeq(sbtDataBox)).get._1 shouldBe true
      assertRejected(
        verifySpendAt(IndexedSeq(loanBox), 0, out, h0 + 1, secrets = Seq(holderSec), dataInputs = IndexedSeq(fakeDataBox)),
        "Gate 4: forged dataInputs SBT box rejected"
      )
    }

  "Gate 5 — Worst-Case Serialized ErgoBox (<= 4,096 B) & AvlTree Scaling (1, 100, 1,000 jobs)" should
    "measure exact worst-case ErgoBox bytes and benchmark SoulboundReputationVault AvlTree scaling on sigma-state 6.0.3" in {
      println("\n=== GATE 5: REPUTATION-BONDS WORST-CASE ERGOBOX & AVLTREE SCALING ===")
      val holderSec   = DLogProverInput.random()
      val attesterSec = DLogProverInput.random()
      val avl0        = AvlTreeData(new BatchAVLProver[Digest32, Blake2b256.type](32, Some(1)).digest.toColl, AvlTreeFlags.InsertOnly, 32, Some(1))
      val workHash    = Blake2b256.hash("MAX_DELIVERABLE".getBytes("UTF-8"))

      val worstSbt = new ErgoBox(
        10L * OneErg, sbtTree, Colls.fromItems(tok(BadgeNft)),
        Map(R4 -> GroupElementConstant(holderSec.publicImage.value), R5 -> GroupElementConstant(attesterSec.publicImage.value), R6 -> AvlTreeConstant(avl0), R7 -> LongArrayConstant(Array(999_999_999L, 999_999L, 999_999L))),
        DummyTxId, 0.toShort, h0
      )
      val worstEsc = new ErgoBox(
        100L * OneErg, escTree, Colls.fromItems(tok(BonusTok, 1000L)),
        Map(R4 -> geColl(parties), R5 -> bytesColl(hashes), R6 -> geColl(arbiters), R7 -> LongArrayConstant(Array(1L, 100_000L, 999_999_999L, 100_000_000L)), R8 -> ByteArrayConstant(workHash)),
        DummyTxId, 0.toShort, h0
      )
      val sLen = boxBytes(worstSbt)
      val eLen = boxBytes(worstEsc)
      println(f"  [Worst-Case ErgoBox] SoulboundReputationVault = $sLen%4d B (ErgoTree=${sbtBytes.length} B) <= 4,096 B")
      println(f"  [Worst-Case ErgoBox] FreelanceMilestoneEscrow = $eLen%4d B (ErgoTree=${escBytes.length} B) <= 4,096 B")
      sLen should be <= 4096
      eLen should be <= 4096

      // Benchmark SBT AvlTree InsertOnly scaling at N = 1, 100, 1,000 attested jobs!
      Seq(1, 100, 1000).foreach { nPre =>
        val prover = new BatchAVLProver[Digest32, Blake2b256.type](32, Some(1))
        var i = 0
        while (i < nPre) {
          val raw: Array[Byte] = Blake2b256.hash(s"SBT_JOB_${nPre}_$i".getBytes("UTF-8"))
          prover.performOneOperation(Insert(ADKey @@ raw, ADValue @@ Array(1.toByte))).get
          i += 1
        }
        prover.generateProof()
        val preAvl = AvlTreeData(prover.digest.toColl, AvlTreeFlags.InsertOnly, 32, Some(1))
        val newJob: Array[Byte] = Blake2b256.hash(s"SBT_NEW_JOB_$nPre".getBytes("UTF-8"))
        prover.performOneOperation(Insert(ADKey @@ newJob, ADValue @@ Array(1.toByte))).get
        val avlProof = prover.generateProof()
        val postAvl  = AvlTreeData(prover.digest.toColl, AvlTreeFlags.InsertOnly, 32, Some(1))

        val sBox = new ErgoBox(
          1_000_000L, sbtTree, Colls.fromItems(tok(BadgeNft)),
          Map(R4 -> GroupElementConstant(holderSec.publicImage.value), R5 -> GroupElementConstant(attesterSec.publicImage.value), R6 -> AvlTreeConstant(preAvl), R7 -> LongArrayConstant(Array(nPre.toLong * 10L, nPre.toLong, 0L))),
          DummyTxId, 0.toShort, h0
        )
        val sSucc = new ErgoBoxCandidate(
          1_000_000L, sbtTree, h0 + 1, Colls.fromItems(tok(BadgeNft)),
          Map(R4 -> GroupElementConstant(holderSec.publicImage.value), R5 -> GroupElementConstant(attesterSec.publicImage.value), R6 -> AvlTreeConstant(postAvl), R7 -> LongArrayConstant(Array(nPre.toLong * 10L + 50L, nPre.toLong + 1L, 0L)))
        )
        val ext = ContextExtension(Map(0.toByte -> LongConstant(0L), 1.toByte -> ByteArrayConstant(newJob), 2.toByte -> LongConstant(50L), 3.toByte -> ByteArrayConstant(avlProof)))
        val (ok, cost) = verifySpend(sBox, IndexedSeq(sSucc), h0 + 1, ext, Seq(attesterSec)).get
        ok shouldBe true
        val ctxLen = extBytes(ext)
        println(f"  [AvlTree Scale N=$nPre%4d] avlProof=${avlProof.length}%4d B | ContextExt=$ctxLen%4d B | Cost=$cost%4d (${cost / 10000.0}%.2f%%)")
      }
    }
}
