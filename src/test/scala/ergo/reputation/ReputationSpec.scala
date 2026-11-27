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
import sigmastate.crypto.DLogProtocol.DLogProverInput
import sigmastate.crypto.SigmaProtocolPrivateInput
import sigmastate.eval.CPreHeader

import java.nio.{ByteBuffer, ByteOrder}
import scala.util.{Failure, Success, Try}

class ReputationSpec extends AnyFlatSpec with Matchers {

  private val CostLimit: Long       = 1_000_000L
  private val OneErg: Long          = 1_000_000_000L
  private val DummyTxId: ModifierId = bytesToId(Blake2b256.hash("REP_DUMMY_TX".getBytes("UTF-8")))
  private val BadgeNft: Array[Byte] = Blake2b256.hash("ERGO_SOULBOUND_BUILDER_BADGE_001".getBytes("UTF-8"))

  private def tok(id: Array[Byte]): (TokenId, Long) = (Digest32Coll @@ id.toColl, 1L)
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
    ErgoTree.fromProposition(
      ErgoTree.defaultHeaderWithVersion(VersionContext.V6SoftForkVersion),
      dlog.publicImage
    )

  private def verifySpend(
      inputBox: ErgoBox,
      outputs: IndexedSeq[ErgoBoxCandidate],
      height: Int,
      ext: ContextExtension = ContextExtension.empty,
      secrets: Seq[SigmaProtocolPrivateInput[_ <: SigmaLeaf]] = Seq.empty
  ): Try[(Boolean, Long, Int)] = Try {
    VersionContext.withVersions(VersionContext.V6SoftForkVersion, VersionContext.V6SoftForkVersion) {
      val utx = new UnsignedErgoLikeTransaction(
        IndexedSeq(new UnsignedInput(inputBox.id, ext)),
        IndexedSeq.empty,
        outputs
      )
      def ctxFor(tx: ErgoLikeTransactionTemplate[_ <: UnsignedInput]) =
        new ErgoLikeContext(
          AvlTreeData.dummy,
          Colls.emptyColl[Header],
          preHeader(height),
          IndexedSeq.empty,
          IndexedSeq(inputBox),
          tx,
          0,
          ext,
          ValidationRules.currentSettings,
          CostLimit,
          0L,
          VersionContext.V6SoftForkVersion
        )
      val prover     = new SigmaPropProver(secrets)
      val verifier   = new SigmaPropVerifier() { override type CTX = ErgoLikeContext }
      val pres       = prover.prove(inputBox.ergoTree, ctxFor(utx), utx.messageToSign).get
      val pr         = ProverResult(pres.proof, ext)
      val stx        = utx.toSigned(IndexedSeq(pr))
      val (ok, cost) = verifier.verify(inputBox.ergoTree, ctxFor(stx), pr, stx.messageToSign).get
      (ok, cost, pres.proof.length)
    }
  }

  private def assertRejected(res: Try[(Boolean, Long, Int)], label: String): Unit = res match {
    case Success((true, cost, _)) => fail(s"SECURITY FAILURE [$label]: unexpectedly verified true (cost=$cost)")
    case Success((false, _, _))   => ()
    case Failure(_)               => ()
  }

  // =================================================================================================
  // SUITE 1: SoulboundReputationVault — Non-Transferable SBT + Anti-Replay Attestation + Self-Burn
  // =================================================================================================
  "SoulboundReputationVault (Non-Transferable SBT + Anti-Replay AVL+)" should
    "record positive/negative attestations, block duplicate job replay & SBT transfer, and allow holder right-to-be-forgotten burn" in {
      println("\n=== 1. SOULBOUND REPUTATION VAULT (Non-Transferable SBT + InsertOnly AVL+) ===")
      val (tree, bytes) = ReputationContracts.compileV6(ReputationContracts.SoulboundReputationVaultScript)
      bytes.length should be < 4096

      val holderSec   = DLogProverInput.random()
      val attesterSec = DLogProverInput.random()
      val buyerSec    = DLogProverInput.random()
      val h0          = 3_500_000

      val avlProver = new BatchAVLProver[Digest32, Blake2b256.type](keyLength = 32, valueLengthOpt = Some(1))
      def avlData   = AvlTreeData(avlProver.digest.toColl, AvlTreeFlags.InsertOnly, 32, Some(1))

      val sbtBox0 = new ErgoBox(
        1_000_000L, tree, Colls.fromItems(tok(BadgeNft)),
        Map(
          R4 -> GroupElementConstant(holderSec.publicImage.value),
          R5 -> GroupElementConstant(attesterSec.publicImage.value),
          R6 -> AvlTreeConstant(avlData),
          R7 -> LongArrayConstant(Array(0L, 0L, 0L))
        ),
        DummyTxId, 0.toShort, h0
      )

      // 1) Accredited attester records +50 reputation for Job #1
      val job1Hash: Array[Byte] = Blake2b256.hash("DELIVERED_AUDIT_JOB_001".getBytes("UTF-8"))
      avlProver.performOneOperation(Insert(ADKey @@ job1Hash, ADValue @@ Array(1.toByte))).get
      val pfJob1 = avlProver.generateProof()
      val cand1 = new ErgoBoxCandidate(
        sbtBox0.value, tree, h0 + 5, Colls.fromItems(tok(BadgeNft)),
        Map(
          R4 -> GroupElementConstant(holderSec.publicImage.value),
          R5 -> GroupElementConstant(attesterSec.publicImage.value),
          R6 -> AvlTreeConstant(avlData),
          R7 -> LongArrayConstant(Array(50L, 1L, 0L))
        )
      )
      val extJ1 = ContextExtension(Map(0.toByte -> LongConstant(0L), 1.toByte -> ByteArrayConstant(job1Hash), 2.toByte -> LongConstant(50L), 3.toByte -> ByteArrayConstant(pfJob1)))
      val (ok1, cost1, _) = verifySpend(sbtBox0, IndexedSeq(cand1), h0 + 5, extJ1, Seq(attesterSec)).get
      ok1 shouldBe true
      println(f"[SoulboundVault +50 Job Attest]     ErgoTree=${bytes.length}%4d B | BlockCost=$cost1%4d (${cost1 / 10000.0}%.2f%% of 1M)")

      val sbtBox1 = cand1.toBox(DummyTxId, 0.toShort)

      // NEGATIVE 1: Replaying Job #1 to farm +50 reputation twice -> InsertOnly AVL+ REJECTS!
      val candReplay = new ErgoBoxCandidate(
        sbtBox1.value, tree, h0 + 6, Colls.fromItems(tok(BadgeNft)),
        Map(R4 -> sbtBox1.additionalRegisters(R4), R5 -> sbtBox1.additionalRegisters(R5), R6 -> sbtBox1.additionalRegisters(R6), R7 -> LongArrayConstant(Array(100L, 2L, 0L)))
      )
      assertRejected(verifySpend(sbtBox1, IndexedSeq(candReplay), h0 + 6, extJ1, Seq(attesterSec)), "Duplicate job reputation farming")

      // NEGATIVE 2: Holder tries to SELL / TRANSFER their Soulbound Badge to a buyer (keeping BadgeNft in outputs) -> REJECTED!
      val sellOut = new ErgoBoxCandidate(sbtBox1.value, p2pkTree(buyerSec), h0 + 6, Colls.fromItems(tok(BadgeNft)))
      assertRejected(verifySpend(sbtBox1, IndexedSeq(sellOut), h0 + 6, ContextExtension(Map(0.toByte -> LongConstant(1L))), Seq(holderSec)), "Transferring non-transferable Soulbound Token")

      // 2) Right-to-be-Forgotten Self-Burn: Holder destroys BadgeNft cleanly (0 units of BadgeNft in any output!)
      val burnOut = new ErgoBoxCandidate(sbtBox1.value - 100_000L, p2pkTree(holderSec), h0 + 6)
      val (okBurn, costBurn, _) = verifySpend(sbtBox1, IndexedSeq(burnOut), h0 + 6, ContextExtension(Map(0.toByte -> LongConstant(1L))), Seq(holderSec)).get
      okBurn shouldBe true
      println(f"[SoulboundVault Holder Self-Burn]   Badge Destroyed | BlockCost=$costBurn%4d (${costBurn / 10000.0}%.2f%% of 1M)")
    }

  // =================================================================================================
  // SUITE 2: FreelanceMilestoneEscrow — Optimistic Anti-Ghosting Release + 2-of-3 Arbiter Split
  // =================================================================================================
  "FreelanceMilestoneEscrow (Anti-Ghosting Optimistic Release + 2-of-3 Arbiters)" should
    "let freelancer submit deliverable, auto-release 100% with 0 sigs if client ghosts, block premature release, and allow 2-of-3 arbiter dispute split" in {
      println("\n=== 2. FREELANCE MILESTONE ESCROW (Anti-Ghosting 0-Sig Release + 2-of-3 Arbiters) ===")
      val (tree, bytes) = ReputationContracts.compileV6(ReputationContracts.FreelanceMilestoneEscrowScript)
      bytes.length should be < 4096

      val clientSec  = DLogProverInput.random()
      val freeSec    = DLogProverInput.random()
      val arb1       = DLogProverInput.random()
      val arb2       = DLogProverInput.random()
      val arb3       = DLogProverInput.random()
      val clientTree = p2pkTree(clientSec)
      val freeTree   = p2pkTree(freeSec)
      val clientHash = Blake2b256.hash(clientTree.bytes)
      val freeHash   = Blake2b256.hash(freeTree.bytes)
      val parties    = Seq(clientSec.publicImage.value, freeSec.publicImage.value)
      val hashes     = Seq(clientHash, freeHash)
      val arbiters   = Seq(arb1.publicImage.value, arb2.publicImage.value, arb3.publicImage.value)

      val h0         = 3_600_000
      val revBlocks  = 720L // ~24h client review window
      val maxFee     = 2_000_000L
      val escrowErg  = 30L * OneErg

      val eBox0 = new ErgoBox(
        escrowErg, tree, Colls.emptyColl,
        Map(
          R4 -> geColl(parties),
          R5 -> bytesColl(hashes),
          R6 -> geColl(arbiters),
          R7 -> LongArrayConstant(Array(0L, revBlocks, 0L, maxFee)),
          R8 -> ByteArrayConstant(Array.emptyByteArray)
        ),
        DummyTxId, 0.toShort, h0
      )

      // 1) Freelancer submits 32-byte deliverable hash (mode == 2L, phase 0 -> 1, starts review timer!)
      val workHash = Blake2b256.hash("FREELANCE_DELIVERABLE_ARCHIVE_SHA256_V1".getBytes("UTF-8"))
      val subCand = new ErgoBoxCandidate(
        escrowErg, tree, h0 + 50, Colls.emptyColl,
        Map(
          R4 -> geColl(parties), R5 -> bytesColl(hashes), R6 -> geColl(arbiters),
          R7 -> LongArrayConstant(Array(1L, revBlocks, h0 + 50L + revBlocks, maxFee)),
          R8 -> ByteArrayConstant(workHash)
        )
      )
      val (okSub, costSub, _) = verifySpend(eBox0, IndexedSeq(subCand), h0 + 50, ContextExtension(Map(0.toByte -> LongConstant(2L))), Seq(freeSec)).get
      okSub shouldBe true
      println(f"[FreelanceEscrow Submit Delivery]   ErgoTree=${bytes.length}%4d B | BlockCost=$costSub%4d (${costSub / 10000.0}%.2f%% of 1M)")

      val eBox1 = subCand.toBox(DummyTxId, 0.toShort)

      // NEGATIVE 1: Freelancer tries optimistic release 1 block before reviewDeadline -> REJECTED!
      val earlyAutoOut = new ErgoBoxCandidate(escrowErg - maxFee, freeTree, (h0 + 50L + revBlocks - 1L).toInt, Colls.emptyColl, Map(R4 -> ByteArrayConstant(eBox1.id)))
      assertRejected(verifySpend(eBox1, IndexedSeq(earlyAutoOut), (h0 + 50L + revBlocks - 1L).toInt), "Premature optimistic auto-release")

      // 2) Client ghosts past reviewDeadline -> PERMISSIONLESS 0-SIG OPTIMISTIC AUTO-RELEASE! (0 vars, 0 sigs!)
      val autoOut = new ErgoBoxCandidate(escrowErg - maxFee, freeTree, (h0 + 50L + revBlocks).toInt, Colls.emptyColl, Map(R4 -> ByteArrayConstant(eBox1.id)))
      val (okAuto, costAuto, pfAuto) = verifySpend(eBox1, IndexedSeq(autoOut), (h0 + 50L + revBlocks).toInt).get
      okAuto shouldBe true
      pfAuto shouldBe 0
      println(f"[FreelanceEscrow 0-Sig AutoRelease] Proof=${pfAuto}%2d B | BlockCost=$costAuto%4d (${costAuto / 10000.0}%.2f%% of 1M)")

      // 3) Disputed Case: 2-of-3 Arbiters rule 60/40 split (18 ERG to Freelancer, 12 ERG - fee to Client)!
      val splitClient = new ErgoBoxCandidate(12L * OneErg - maxFee, clientTree, h0 + 100, Colls.emptyColl, Map(R4 -> ByteArrayConstant(eBox1.id)))
      val splitFree   = new ErgoBoxCandidate(18L * OneErg, freeTree, h0 + 100, Colls.emptyColl, Map(R4 -> ByteArrayConstant(eBox1.id)))
      val (okArb, costArb, _) = verifySpend(eBox1, IndexedSeq(splitClient, splitFree), h0 + 100, ContextExtension(Map(0.toByte -> LongConstant(4L))), Seq(arb1, arb2)).get
      okArb shouldBe true
      println(f"[FreelanceEscrow 2-of-3 Dispute]    Split 60/40 | BlockCost=$costArb%4d (${costArb / 10000.0}%.2f%% of 1M)")

      // NEGATIVE 2: Only 1-of-3 arbiter tries dispute split -> REJECTED!
      assertRejected(verifySpend(eBox1, IndexedSeq(splitClient, splitFree), h0 + 100, ContextExtension(Map(0.toByte -> LongConstant(4L))), Seq(arb1)), "Single arbiter cannot rule dispute")
    }
}
