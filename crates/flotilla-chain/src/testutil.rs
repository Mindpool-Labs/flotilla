//! Test fixtures: a bundle writer with real signatures, and an in-memory settlement chain.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::fs;
use std::path::Path;
use std::sync::Mutex;

use alloy::primitives::U256;
use flotilla_protocol::eip712::{Eip712Domain, Receipt};
use flotilla_protocol::ledger::{leaf_hash, MerkleTree, PayoutLeaf, PayoutTree};
use flotilla_protocol::{keccak256, Address, Bytes32, ModelId, PrivacyClass, SigningKey};

use crate::bundle::{
    epoch_dir, Manifest, ModelRate, PayoutProofEntry, PayoutProofs, PricingPolicy, ReceiptLine,
    VerifyParams, MANIFEST_FILE, PROOFS_FILE, RECEIPTS_FILE, SCHEMA_VERSION,
};
use crate::client::{
    BlockRef, ChainError, EpochAnchorView, PendingRootView, PostedRootLog, SettlementChain,
};

pub(crate) const CHAIN_ID: u64 = 31_337;
pub(crate) const CONTRACT: Address = [0x5e; 20];

/// The model every fixture receipt names.
pub(crate) const MODEL: &str = "llama-3.1-8b-instruct";

/// The pricing a fixture receipt follows when its fee is 10 percent of its amount, rounded
/// down: one micro-USD per prompt token, generated tokens free, a 10 percent fee and a
/// 10 percent holdback. A fixture receipt's prompt token count is its amount.
pub(crate) fn fixture_pricing() -> PricingPolicy {
    PricingPolicy {
        fee_bps: 1_000,
        holdback_bps: 1_000,
        models: BTreeMap::from([(
            MODEL.to_owned(),
            ModelRate {
                input_micro_usd_per_million: 1_000_000,
                output_micro_usd_per_million: 0,
            },
        )]),
    }
}

pub(crate) fn key(label: &str) -> SigningKey {
    SigningKey::from_bytes(&keccak256(label.as_bytes())).unwrap()
}

pub(crate) fn receipt(epoch: u64, index: u64, provider: Address, coordinator: Address) -> Receipt {
    Receipt {
        epoch,
        job_hash: keccak256(format!("job-{epoch}-{index}").as_bytes()),
        model_id: ModelId::new(MODEL).unwrap(),
        privacy_class: PrivacyClass::P0,
        input_tokens: 100 + index,
        output_tokens: 200 + index,
        provider,
        consumer_id: format!("consumer-{index}"),
        coordinator,
        started_at: 1_700_000_000 + epoch * 1_000 + index,
        completed_at: 1_700_000_010 + epoch * 1_000 + index,
    }
}

/// One fixture receipt: provider index, amount, fee, and an optional job hash override.
pub(crate) type ReceiptPlan = (usize, u64, u64, Option<Bytes32>);

/// The rebuilt values of one fixture epoch.
#[derive(Debug, Clone, Copy)]
pub(crate) struct FixtureEpoch {
    pub receipt_root: Bytes32,
    pub receipt_count: u64,
    pub payout_root: Bytes32,
    pub leaf_count: u64,
    pub total: u128,
}

/// Writes signed epoch bundles exactly as the format describes.
pub(crate) struct Fixture {
    dir: tempfile::TempDir,
    fee_address: Address,
    coordinator: SigningKey,
    providers: Vec<SigningKey>,
    balances: BTreeMap<Address, u128>,
    epochs: Vec<FixtureEpoch>,
}

impl Fixture {
    pub(crate) fn new(fee_address: Address) -> Self {
        Self {
            dir: tempfile::tempdir().unwrap(),
            fee_address,
            coordinator: key("coordinator"),
            providers: (0..3).map(|i| key(&format!("provider-{i}"))).collect(),
            balances: BTreeMap::new(),
            epochs: Vec::new(),
        }
    }

    pub(crate) fn root(&self) -> &Path {
        self.dir.path()
    }

    pub(crate) fn coordinator(&self) -> Address {
        self.coordinator.address()
    }

    pub(crate) fn provider(&self, i: usize) -> Address {
        self.providers[i].address()
    }

    pub(crate) fn params(&self) -> VerifyParams {
        VerifyParams::new(CHAIN_ID, CONTRACT, self.coordinator())
    }

    /// The parameters with [`fixture_pricing`] pinned.
    pub(crate) fn priced_params(&self) -> VerifyParams {
        VerifyParams {
            pricing: Some(fixture_pricing()),
            ..self.params()
        }
    }

    pub(crate) fn domain(&self) -> Eip712Domain {
        Eip712Domain {
            chain_id: CHAIN_ID,
            verifying_contract: CONTRACT,
        }
    }

    pub(crate) fn epoch(&self, epoch: u64) -> FixtureEpoch {
        self.epochs[epoch as usize]
    }

    pub(crate) fn job_hash(&self, epoch: u64, index: u64) -> Bytes32 {
        keccak256(format!("job-{epoch}-{index}").as_bytes())
    }

    fn line_with(
        &self,
        coordinator: &SigningKey,
        epoch: u64,
        index: u64,
        (provider, amount, fee, job_hash): ReceiptPlan,
    ) -> ReceiptLine {
        let provider_key = &self.providers[provider];
        let mut r = receipt(epoch, index, provider_key.address(), coordinator.address());
        r.input_tokens = amount;
        if let Some(job) = job_hash {
            r.job_hash = job;
        }
        let domain = self.domain();
        let credit = amount - fee;
        let holdback = credit / 10;
        ReceiptLine {
            provider_signature: provider_key
                .sign_receipt(&domain, &r)
                .unwrap()
                .to_bytes()
                .to_vec(),
            coordinator_signature: coordinator
                .sign_countersignature(&domain, &r)
                .unwrap()
                .to_bytes()
                .to_vec(),
            receipt: r,
            chain_id: CHAIN_ID,
            verifying_contract: CONTRACT,
            amount_micro_usd: amount,
            fee_micro_usd: fee,
            available_micro_usd: credit - holdback,
            holdback_micro_usd: holdback,
        }
    }

    /// A correctly signed line whose coordinator is a stranger.
    pub(crate) fn foreign_line(
        &self,
        epoch: u64,
        provider: usize,
        amount: u64,
        fee: u64,
    ) -> ReceiptLine {
        self.line_with(&key("stranger"), epoch, 0, (provider, amount, fee, None))
    }

    /// Adds the next epoch with one receipt per `(provider, amount, fee)`.
    pub(crate) fn add_epoch(&mut self, plans: &[(usize, u64, u64)]) -> u64 {
        let plans: Vec<_> = plans.iter().map(|&(p, a, f)| (p, a, f, None)).collect();
        self.add_epoch_with_jobs(&plans)
    }

    /// Adds the next epoch with one receipt per `(provider, amount, fee, job hash)`.
    pub(crate) fn add_epoch_with_jobs(&mut self, plans: &[ReceiptPlan]) -> u64 {
        let epoch = self.epochs.len() as u64;
        let coordinator = key("coordinator");
        let mut lines: Vec<ReceiptLine> = plans
            .iter()
            .enumerate()
            .map(|(i, &plan)| self.line_with(&coordinator, epoch, i as u64, plan))
            .collect();
        lines.sort_by_key(|l| l.receipt.struct_hash());
        for line in &lines {
            let credit = u128::from(line.available_micro_usd + line.holdback_micro_usd);
            *self.balances.entry(line.receipt.provider).or_default() += credit;
            if self.fee_address != [0; 20] {
                *self.balances.entry(self.fee_address).or_default() +=
                    u128::from(line.fee_micro_usd);
            }
        }
        let receipt_tree = MerkleTree::from_leaf_hashes(
            lines
                .iter()
                .map(|l| leaf_hash(&l.receipt.struct_hash()))
                .collect(),
        );
        let payout =
            PayoutTree::build(self.balances.iter().filter(|(_, v)| **v > 0).map(|(a, v)| {
                PayoutLeaf {
                    account: *a,
                    cumulative_amount: *v,
                }
            }))
            .unwrap();

        let dir = epoch_dir(self.root(), epoch);
        fs::create_dir_all(&dir).unwrap();
        let mut jsonl = String::new();
        for line in &lines {
            jsonl.push_str(&serde_json::to_string(line).unwrap());
            jsonl.push('\n');
        }
        fs::write(dir.join(RECEIPTS_FILE), jsonl).unwrap();
        let manifest = Manifest {
            schema_version: SCHEMA_VERSION,
            epoch,
            chain_id: CHAIN_ID,
            verifying_contract: CONTRACT,
            coordinator: coordinator.address(),
            fee_address: self.fee_address,
            receipt_root: receipt_tree.root(),
            receipt_count: receipt_tree.leaf_count(),
            cumulative_payout_root: payout.root(),
            cumulative_leaf_count: payout.leaf_count(),
            cumulative_total: payout.total(),
        };
        fs::write(
            dir.join(MANIFEST_FILE),
            serde_json::to_vec_pretty(&manifest).unwrap(),
        )
        .unwrap();
        let proofs = PayoutProofs {
            epoch,
            root: payout.root(),
            leaf_count: payout.leaf_count(),
            total: payout.total(),
            proofs: (0..payout.leaf_count())
                .map(|i| {
                    let p = payout.proof_at(i).unwrap();
                    PayoutProofEntry {
                        index: i,
                        account: p.leaf.account,
                        cumulative_amount: p.leaf.cumulative_amount,
                        siblings: p.siblings,
                    }
                })
                .collect(),
        };
        fs::write(
            dir.join(PROOFS_FILE),
            serde_json::to_vec_pretty(&proofs).unwrap(),
        )
        .unwrap();
        self.epochs.push(FixtureEpoch {
            receipt_root: receipt_tree.root(),
            receipt_count: receipt_tree.leaf_count(),
            payout_root: payout.root(),
            leaf_count: payout.leaf_count(),
            total: payout.total(),
        });
        epoch
    }
}

/// The mutable state of a [`MockChain`].
pub(crate) struct MockState {
    pub chain_id: u64,
    pub expected_chain_id: u64,
    pub contract: Address,
    pub domain_separator: Bytes32,
    pub coordinator: Address,
    pub blocks: Vec<BlockRef>,
    pub finalized: u64,
    pub latest_timestamp: Option<u64>,
    pub logs: Vec<PostedRootLog>,
    pub injected: Vec<PostedRootLog>,
    pub pending: PendingRootView,
    pub anchors: HashMap<(Address, u64), EpochAnchorView>,
    pub effective_claimable_at: u64,
    pub log_ranges: Vec<(u64, u64)>,
    pub fail_logs_from: Option<u64>,
    /// A block number and a new hash for it, applied at the next log request.
    pub reorg_on_logs: Option<(u64, Bytes32)>,
    /// Pending roots that replace the current one, one after each pending root read.
    pub pending_script: VecDeque<PendingRootView>,
    /// Coordinators that replace the current one, one after each coordinator read.
    pub coordinator_script: VecDeque<Address>,
    /// The sponsor of each bounty campaign.
    pub sponsors: HashMap<Bytes32, Address>,
    /// The cumulative funding of each bounty campaign.
    pub funded: HashMap<Bytes32, U256>,
    /// The number of campaign sponsor reads.
    pub sponsor_reads: u64,
    next_log_index: u64,
}

/// An in-memory settlement chain.
pub(crate) struct MockChain {
    state: Mutex<MockState>,
}

impl std::fmt::Debug for MockChain {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("MockChain")
    }
}

pub(crate) fn block_hash(number: u64, fork: u8) -> Bytes32 {
    keccak256(format!("block-{number}-{fork}").as_bytes())
}

impl MockChain {
    pub(crate) fn new(chain_id: u64, contract: Address, head: u64) -> Self {
        let blocks = (0..=head)
            .map(|n| BlockRef {
                number: n,
                hash: block_hash(n, 0),
                timestamp: 1_000 + 12 * n,
            })
            .collect();
        Self {
            state: Mutex::new(MockState {
                chain_id,
                expected_chain_id: chain_id,
                contract,
                domain_separator: Eip712Domain {
                    chain_id,
                    verifying_contract: contract,
                }
                .domain_separator(),
                coordinator: key("coordinator").address(),
                blocks,
                finalized: head,
                latest_timestamp: None,
                logs: Vec::new(),
                injected: Vec::new(),
                pending: PendingRootView::default(),
                anchors: HashMap::new(),
                effective_claimable_at: 0,
                log_ranges: Vec::new(),
                fail_logs_from: None,
                reorg_on_logs: None,
                pending_script: VecDeque::new(),
                coordinator_script: VecDeque::new(),
                sponsors: HashMap::new(),
                sponsor_reads: 0,
                funded: HashMap::new(),
                next_log_index: 0,
            }),
        }
    }

    pub(crate) fn with<T>(&self, f: impl FnOnce(&mut MockState) -> T) -> T {
        f(&mut self.state.lock().unwrap())
    }

    /// Extends the chain to `head` and finalizes it.
    pub(crate) fn grow(&self, head: u64) {
        self.with(|s| {
            for n in s.blocks.len() as u64..=head {
                s.blocks.push(BlockRef {
                    number: n,
                    hash: block_hash(n, 0),
                    timestamp: 1_000 + 12 * n,
                });
            }
            s.finalized = head;
        });
    }

    pub(crate) fn make_log(
        &self,
        block: u64,
        root: Bytes32,
        epoch: u64,
        leaf_count: u64,
        total: u128,
    ) -> PostedRootLog {
        self.with(|s| {
            s.next_log_index += 1;
            PostedRootLog {
                block_number: Some(block),
                block_hash: Some(s.blocks[block as usize].hash),
                transaction_hash: Some(keccak256(&s.next_log_index.to_be_bytes())),
                log_index: Some(s.next_log_index),
                removed: false,
                coordinator: s.coordinator,
                epoch,
                root,
                leaf_count,
                total: U256::from(total),
                delta: U256::from(total),
                claimable_at: 1_000 + 12 * block + 86_400,
            }
        })
    }

    pub(crate) fn post_log(
        &self,
        block: u64,
        root: Bytes32,
        epoch: u64,
        leaf_count: u64,
        total: u128,
    ) {
        let log = self.make_log(block, root, epoch, leaf_count, total);
        self.with(|s| s.logs.push(log));
    }

    pub(crate) fn log_ranges(&self) -> Vec<(u64, u64)> {
        self.with(|s| s.log_ranges.clone())
    }

    /// Anchors and posts every fixture epoch, honestly, and leaves the last one pending.
    pub(crate) fn publish(&self, fixture: &Fixture, epochs: u64, first_block: u64) {
        for e in 0..epochs {
            let fe = fixture.epoch(e);
            self.with(|s| {
                s.anchors.insert(
                    (fixture.coordinator(), e),
                    EpochAnchorView {
                        receipt_root: fe.receipt_root,
                        receipt_count: fe.receipt_count,
                        anchored_at: 500 + e,
                    },
                )
            });
            self.post_log(
                first_block + e * 5,
                fe.payout_root,
                e,
                fe.leaf_count,
                fe.total,
            );
        }
        let last = fixture.epoch(epochs - 1);
        self.with(|s| {
            s.pending = PendingRootView {
                exists: true,
                epoch: epochs - 1,
                root: last.payout_root,
                leaf_count: last.leaf_count,
                total: U256::from(last.total),
                delta: U256::from(last.total),
                posted_at: 1_000,
                claimable_at: 1_000 + 86_400,
                paused_at_post: 0,
            };
            s.effective_claimable_at = 1_000 + 86_400;
        });
    }

    fn check(&self) -> Result<(), ChainError> {
        self.with(|s| {
            if s.chain_id != s.expected_chain_id {
                return Err(ChainError::ChainIdMismatch {
                    expected: s.expected_chain_id,
                    actual: s.chain_id,
                });
            }
            Ok(())
        })
    }
}

impl SettlementChain for MockChain {
    fn expected_chain_id(&self) -> u64 {
        self.with(|s| s.expected_chain_id)
    }

    fn settlement_contract(&self) -> Address {
        self.with(|s| s.contract)
    }

    async fn chain_id(&self) -> Result<u64, ChainError> {
        Ok(self.with(|s| s.chain_id))
    }

    async fn domain_separator(&self) -> Result<Bytes32, ChainError> {
        self.check()?;
        Ok(self.with(|s| s.domain_separator))
    }

    async fn coordinator(&self) -> Result<Address, ChainError> {
        self.check()?;
        Ok(self.with(|s| {
            let current = s.coordinator;
            if let Some(next) = s.coordinator_script.pop_front() {
                s.coordinator = next;
            }
            current
        }))
    }

    async fn finalized_block(&self) -> Result<BlockRef, ChainError> {
        self.check()?;
        Ok(self.with(|s| s.blocks[s.finalized as usize]))
    }

    async fn latest_block(&self) -> Result<BlockRef, ChainError> {
        self.check()?;
        Ok(self.with(|s| {
            let mut b = *s.blocks.last().unwrap();
            if let Some(t) = s.latest_timestamp {
                b.timestamp = t;
            }
            b
        }))
    }

    async fn block_by_number(&self, number: u64) -> Result<Option<BlockRef>, ChainError> {
        self.check()?;
        Ok(self.with(|s| s.blocks.get(number as usize).copied()))
    }

    async fn posted_root_logs(
        &self,
        from_block: u64,
        to_block: u64,
    ) -> Result<Vec<PostedRootLog>, ChainError> {
        self.check()?;
        self.with(|s| {
            s.log_ranges.push((from_block, to_block));
            if let Some((number, hash)) = s.reorg_on_logs.take() {
                s.blocks[number as usize].hash = hash;
            }
            if s.fail_logs_from.is_some_and(|f| from_block >= f) {
                return Err(ChainError::Backend("injected log failure".into()));
            }
            let mut out: Vec<PostedRootLog> = s
                .logs
                .iter()
                .filter(|l| {
                    l.block_number
                        .is_some_and(|n| n >= from_block && n <= to_block)
                })
                .cloned()
                .collect();
            out.extend(s.injected.iter().cloned());
            Ok(out)
        })
    }

    async fn pending_root(&self) -> Result<PendingRootView, ChainError> {
        self.check()?;
        Ok(self.with(|s| {
            let current = s.pending;
            if let Some(next) = s.pending_script.pop_front() {
                s.pending = next;
            }
            current
        }))
    }

    async fn epoch_anchor(
        &self,
        coordinator: Address,
        epoch: u64,
    ) -> Result<EpochAnchorView, ChainError> {
        self.check()?;
        Ok(self.with(|s| {
            s.anchors
                .get(&(coordinator, epoch))
                .copied()
                .unwrap_or_default()
        }))
    }

    async fn effective_claimable_at(&self) -> Result<u64, ChainError> {
        self.check()?;
        Ok(self.with(|s| s.effective_claimable_at))
    }
}

impl crate::client::BountyChain for MockChain {
    async fn campaign_sponsor(&self, campaign_hash: Bytes32) -> Result<Address, ChainError> {
        self.check()?;
        Ok(self.with(|s| {
            s.sponsor_reads += 1;
            s.sponsors.get(&campaign_hash).copied().unwrap_or_default()
        }))
    }

    async fn campaign_funded(&self, campaign_hash: Bytes32) -> Result<U256, ChainError> {
        self.check()?;
        Ok(self.with(|s| s.funded.get(&campaign_hash).copied().unwrap_or_default()))
    }
}
