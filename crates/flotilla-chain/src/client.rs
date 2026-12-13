//! The settlement client: typed JSON-RPC calls to the settlement contract.
//!
//! A [`SettlementClient`] is read-only, or it holds a local signer for the mutating calls.
//! Before every operation it asks the endpoint for its chain id and refuses to continue when
//! the id is not the one the client was built for, so a misrouted endpoint can neither sign
//! for nor report on the wrong chain. The signer and every transaction it signs are bound to
//! the expected chain id as well, so a signed transaction is not valid on another chain.
//!
//! The [`SettlementChain`] trait is the read surface the guardian watcher needs. The client
//! implements it over JSON-RPC, and a test can implement it in memory.

use std::collections::BTreeMap;
use std::future::Future;

use alloy::contract::SolCallBuilder;
use alloy::network::EthereumWallet;
use alloy::primitives::{Bytes, U256};
use alloy::providers::{DynProvider, PendingTransactionError, Provider, ProviderBuilder};
use alloy::rpc::types::{BlockNumberOrTag, Filter, Log, TransactionReceipt};
use alloy::signers::local::PrivateKeySigner;
use alloy::signers::Signer as _;
use alloy::sol_types::{SolCall, SolEvent};
use alloy::transports::http::reqwest::Url;
use alloy::transports::TransportError;
use flotilla_protocol::{eip712, format_hex, Address, Bytes32};
use serde::Serialize;

use crate::abi::{
    evm_address, protocol_address, word, FlotillaBountySettlement, FlotillaSettlement, IERC20,
};

/// A chain operation that failed or that the client refused.
#[derive(Debug, thiserror::Error)]
pub enum ChainError {
    /// The RPC URL does not parse.
    #[error("the RPC URL is not valid: {0}")]
    InvalidUrl(String),
    /// The endpoint serves another chain.
    #[error("the RPC endpoint serves chain {actual}, but chain {expected} is required")]
    ChainIdMismatch {
        /// The chain id the client was built for.
        expected: u64,
        /// The chain id the endpoint reported.
        actual: u64,
    },
    /// A mutating call was made on a client with no signing key.
    #[error("this client has no signing key, so it cannot send transactions")]
    ReadOnly,
    /// The transport failed or the endpoint returned an error.
    #[error("RPC transport: {0}")]
    Transport(#[from] TransportError),
    /// A contract call failed, reverted or returned data that does not decode.
    #[error("contract call: {0}")]
    Contract(#[from] alloy::contract::Error),
    /// A sent transaction could not be followed to its receipt.
    #[error("pending transaction: {0}")]
    Pending(#[from] PendingTransactionError),
    /// A transaction was mined but reverted.
    #[error("transaction {} reverted", format_hex(.tx_hash))]
    Reverted {
        /// The hash of the transaction.
        tx_hash: Bytes32,
    },
    /// The endpoint reports no finalized block.
    #[error("the RPC endpoint reports no finalized block")]
    NoFinalizedBlock,
    /// The endpoint has no block at a number below its finalized head.
    #[error("the RPC endpoint has no block {0}")]
    MissingBlock(u64),
    /// The endpoint answered a block request with another block.
    #[error("the RPC endpoint returned block {returned} when block {requested} was requested")]
    WrongBlock {
        /// The block number requested.
        requested: u64,
        /// The block number returned.
        returned: u64,
    },
    /// A log scan was asked for an empty or reversed block range.
    #[error("the block range {from}..={to} is empty")]
    InvalidRange {
        /// The first block.
        from: u64,
        /// The last block.
        to: u64,
    },
    /// A log scan was asked for chunks of zero blocks.
    #[error("the log chunk size must be at least one block")]
    ZeroChunkSize,
    /// The endpoint returned a log marked as removed by a reorganization.
    #[error("the RPC endpoint returned a removed log (block {block:?})")]
    RemovedLog {
        /// The block the log names, if any.
        block: Option<u64>,
    },
    /// The endpoint returned a log with no block number or block hash.
    #[error("the RPC endpoint returned a log with no block number or block hash")]
    LogWithoutBlock,
    /// The endpoint returned a log outside the requested range.
    #[error("the RPC endpoint returned a log from block {block}, outside {from}..={to}")]
    LogOutOfRange {
        /// The block the log names.
        block: u64,
        /// The first block requested.
        from: u64,
        /// The last block requested.
        to: u64,
    },
    /// A log names a block hash that is not the canonical hash at its block number.
    #[error("a log names a block hash that is not the canonical hash of block {block}")]
    LogBlockHashMismatch {
        /// The block number.
        block: u64,
    },
    /// The endpoint returned one log twice.
    #[error("the RPC endpoint returned log {log_index:?} of block {block} twice")]
    DuplicateLog {
        /// The block number.
        block: u64,
        /// The position of the log in its block.
        log_index: Option<u64>,
    },
    /// The endpoint returned a log from another contract.
    #[error("the RPC endpoint returned a log from {}, not the settlement contract", format_hex(.address))]
    ForeignLog {
        /// The contract that emitted the log.
        address: Address,
    },
    /// A log does not decode as the expected event.
    #[error("a log does not decode as the expected event: {0}")]
    Decode(String),
    /// Another chain implementation failed.
    #[error("chain backend: {0}")]
    Backend(String),
}

/// A block number with its hash and timestamp.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct BlockRef {
    /// The block number.
    pub number: u64,
    /// The block hash.
    #[serde(with = "flotilla_protocol::types::serde_hex::fixed")]
    pub hash: Bytes32,
    /// The block timestamp, in seconds since the Unix epoch.
    pub timestamp: u64,
}

/// One `PayoutRootPosted` log.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PostedRootLog {
    /// The block the log is in.
    pub block_number: Option<u64>,
    /// The hash of that block.
    #[serde(with = "crate::util::opt_word")]
    pub block_hash: Option<Bytes32>,
    /// The transaction that emitted the log.
    #[serde(with = "crate::util::opt_word")]
    pub transaction_hash: Option<Bytes32>,
    /// The position of the log in its block.
    pub log_index: Option<u64>,
    /// Whether a reorganization removed the log.
    pub removed: bool,
    /// The coordinator that posted the root.
    #[serde(with = "flotilla_protocol::types::serde_hex::fixed")]
    pub coordinator: Address,
    /// The epoch of the root.
    pub epoch: u64,
    /// The cumulative payout root.
    #[serde(with = "flotilla_protocol::types::serde_hex::fixed")]
    pub root: Bytes32,
    /// The number of leaves under the root.
    pub leaf_count: u64,
    /// The cumulative total under the root.
    #[serde(with = "crate::util::u256_dec")]
    pub total: U256,
    /// The increase over the active total.
    #[serde(with = "crate::util::u256_dec")]
    pub delta: U256,
    /// When the root becomes claimable, before any pause extends it.
    pub claimable_at: u64,
}

/// The contract's pending payout root.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize)]
pub struct PendingRootView {
    /// Whether a root is pending.
    pub exists: bool,
    /// The epoch of the pending root.
    pub epoch: u64,
    /// The pending root.
    #[serde(with = "flotilla_protocol::types::serde_hex::fixed")]
    pub root: Bytes32,
    /// The number of leaves under the root.
    pub leaf_count: u64,
    /// The cumulative total under the root.
    #[serde(with = "crate::util::u256_dec")]
    pub total: U256,
    /// The increase over the active total.
    #[serde(with = "crate::util::u256_dec")]
    pub delta: U256,
    /// When the root was posted.
    pub posted_at: u64,
    /// When the root becomes claimable, before any pause extends it.
    pub claimable_at: u64,
    /// The pause accumulator when the root was posted.
    pub paused_at_post: u64,
}

/// The contract's active payout root.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize)]
pub struct ActiveRootView {
    /// Whether a root is active.
    pub has_active_root: bool,
    /// The epoch of the active root.
    pub epoch: u64,
    /// The active root.
    #[serde(with = "flotilla_protocol::types::serde_hex::fixed")]
    pub root: Bytes32,
    /// The number of leaves under the root.
    pub leaf_count: u64,
    /// The cumulative total under the root.
    #[serde(with = "crate::util::u256_dec")]
    pub total: U256,
}

/// One coordinator's anchor for one epoch. An unanchored epoch has `anchored_at == 0`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize)]
pub struct EpochAnchorView {
    /// The receipt root.
    #[serde(with = "flotilla_protocol::types::serde_hex::fixed")]
    pub receipt_root: Bytes32,
    /// The number of receipts under the root.
    pub receipt_count: u64,
    /// When the anchor was written, or zero.
    pub anchored_at: u64,
}

impl EpochAnchorView {
    /// Whether the epoch is anchored.
    pub fn is_anchored(&self) -> bool {
        self.anchored_at != 0
    }
}

/// A mined, successful transaction.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct TxOutcome {
    /// The transaction hash.
    #[serde(with = "flotilla_protocol::types::serde_hex::fixed")]
    pub tx_hash: Bytes32,
    /// The block the transaction is in.
    pub block_number: Option<u64>,
    /// The gas the transaction used.
    pub gas_used: u64,
}

/// The read surface of a settlement deployment that the guardian watcher uses.
///
/// Every method that reads the chain must refuse to answer for a chain other than
/// [`SettlementChain::expected_chain_id`].
pub trait SettlementChain: Send + Sync {
    /// The chain id this implementation is bound to.
    fn expected_chain_id(&self) -> u64;

    /// The settlement contract this implementation reads.
    fn settlement_contract(&self) -> Address;

    /// The chain id the endpoint reports.
    fn chain_id(&self) -> impl Future<Output = Result<u64, ChainError>> + Send;

    /// The contract's EIP-712 domain separator.
    fn domain_separator(&self) -> impl Future<Output = Result<Bytes32, ChainError>> + Send;

    /// The coordinator the contract accepts payout roots from.
    fn coordinator(&self) -> impl Future<Output = Result<Address, ChainError>> + Send;

    /// The newest finalized block.
    fn finalized_block(&self) -> impl Future<Output = Result<BlockRef, ChainError>> + Send;

    /// The newest block.
    fn latest_block(&self) -> impl Future<Output = Result<BlockRef, ChainError>> + Send;

    /// The canonical block at `number`, or `None` if the chain has no such block.
    fn block_by_number(
        &self,
        number: u64,
    ) -> impl Future<Output = Result<Option<BlockRef>, ChainError>> + Send;

    /// The raw `PayoutRootPosted` logs of the contract in `from_block..=to_block`, unchecked.
    fn posted_root_logs(
        &self,
        from_block: u64,
        to_block: u64,
    ) -> impl Future<Output = Result<Vec<PostedRootLog>, ChainError>> + Send;

    /// The pending payout root.
    fn pending_root(&self) -> impl Future<Output = Result<PendingRootView, ChainError>> + Send;

    /// The anchor `coordinator` wrote for `epoch`.
    fn epoch_anchor(
        &self,
        coordinator: Address,
        epoch: u64,
    ) -> impl Future<Output = Result<EpochAnchorView, ChainError>> + Send;

    /// When the pending root becomes claimable, with time spent paused added.
    fn effective_claimable_at(&self) -> impl Future<Output = Result<u64, ChainError>> + Send;
}

impl<T: SettlementChain + ?Sized> SettlementChain for std::sync::Arc<T> {
    fn expected_chain_id(&self) -> u64 {
        (**self).expected_chain_id()
    }

    fn settlement_contract(&self) -> Address {
        (**self).settlement_contract()
    }

    fn chain_id(&self) -> impl Future<Output = Result<u64, ChainError>> + Send {
        (**self).chain_id()
    }

    fn domain_separator(&self) -> impl Future<Output = Result<Bytes32, ChainError>> + Send {
        (**self).domain_separator()
    }

    fn coordinator(&self) -> impl Future<Output = Result<Address, ChainError>> + Send {
        (**self).coordinator()
    }

    fn finalized_block(&self) -> impl Future<Output = Result<BlockRef, ChainError>> + Send {
        (**self).finalized_block()
    }

    fn latest_block(&self) -> impl Future<Output = Result<BlockRef, ChainError>> + Send {
        (**self).latest_block()
    }

    fn block_by_number(
        &self,
        number: u64,
    ) -> impl Future<Output = Result<Option<BlockRef>, ChainError>> + Send {
        (**self).block_by_number(number)
    }

    fn posted_root_logs(
        &self,
        from_block: u64,
        to_block: u64,
    ) -> impl Future<Output = Result<Vec<PostedRootLog>, ChainError>> + Send {
        (**self).posted_root_logs(from_block, to_block)
    }

    fn pending_root(&self) -> impl Future<Output = Result<PendingRootView, ChainError>> + Send {
        (**self).pending_root()
    }

    fn epoch_anchor(
        &self,
        coordinator: Address,
        epoch: u64,
    ) -> impl Future<Output = Result<EpochAnchorView, ChainError>> + Send {
        (**self).epoch_anchor(coordinator, epoch)
    }

    fn effective_claimable_at(&self) -> impl Future<Output = Result<u64, ChainError>> + Send {
        (**self).effective_claimable_at()
    }
}

/// Checks the logs of one requested range and returns them in chain order.
///
/// A log is refused when it is marked removed, has no block number or hash, lies outside
/// `from_block..=to_block`, appears twice, or names a block hash that is not the canonical hash
/// at its number.
pub async fn verify_chunk_logs<C: SettlementChain + ?Sized>(
    chain: &C,
    from_block: u64,
    to_block: u64,
    mut logs: Vec<PostedRootLog>,
) -> Result<Vec<PostedRootLog>, ChainError> {
    let mut canonical: BTreeMap<u64, Bytes32> = BTreeMap::new();
    for log in &logs {
        if log.removed {
            return Err(ChainError::RemovedLog {
                block: log.block_number,
            });
        }
        let (Some(number), Some(hash)) = (log.block_number, log.block_hash) else {
            return Err(ChainError::LogWithoutBlock);
        };
        if number < from_block || number > to_block {
            return Err(ChainError::LogOutOfRange {
                block: number,
                from: from_block,
                to: to_block,
            });
        }
        let expected = match canonical.get(&number) {
            Some(h) => *h,
            None => {
                let block = chain
                    .block_by_number(number)
                    .await?
                    .ok_or(ChainError::MissingBlock(number))?;
                canonical.insert(number, block.hash);
                block.hash
            }
        };
        if expected != hash {
            return Err(ChainError::LogBlockHashMismatch { block: number });
        }
    }
    logs.sort_by_key(|l| (l.block_number, l.log_index));
    for pair in logs.windows(2) {
        if (pair[0].block_number, pair[0].log_index) == (pair[1].block_number, pair[1].log_index) {
            return Err(ChainError::DuplicateLog {
                block: pair[0].block_number.unwrap_or_default(),
                log_index: pair[0].log_index,
            });
        }
    }
    Ok(logs)
}

/// Scans `from_block..=to_block` for `PayoutRootPosted` logs in chunks of `chunk_size`
/// blocks, checking every chunk with [`verify_chunk_logs`].
pub async fn scan_posted_roots<C: SettlementChain + ?Sized>(
    chain: &C,
    from_block: u64,
    to_block: u64,
    chunk_size: u64,
) -> Result<Vec<PostedRootLog>, ChainError> {
    if chunk_size == 0 {
        return Err(ChainError::ZeroChunkSize);
    }
    if from_block > to_block {
        return Err(ChainError::InvalidRange {
            from: from_block,
            to: to_block,
        });
    }
    let mut out = Vec::new();
    let mut start = from_block;
    loop {
        let end = start.saturating_add(chunk_size - 1).min(to_block);
        let raw = chain.posted_root_logs(start, end).await?;
        out.extend(verify_chunk_logs(chain, start, end, raw).await?);
        if end == to_block {
            return Ok(out);
        }
        start = end + 1;
    }
}

/// A JSON-RPC client for one settlement contract on one chain.
#[derive(Clone)]
pub struct SettlementClient {
    provider: DynProvider,
    contract: FlotillaSettlement::FlotillaSettlementInstance<DynProvider>,
    bounty: FlotillaBountySettlement::FlotillaBountySettlementInstance<DynProvider>,
    contract_address: Address,
    expected_chain_id: u64,
    signer: Option<Address>,
}

impl std::fmt::Debug for SettlementClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SettlementClient")
            .field("contract", &format_hex(&self.contract_address))
            .field("expected_chain_id", &self.expected_chain_id)
            .field("signer", &self.signer.as_ref().map(format_hex))
            .finish()
    }
}

/// `signer`, bound to sign for `chain_id` only.
pub fn bind_chain_id(signer: PrivateKeySigner, chain_id: u64) -> PrivateKeySigner {
    signer.with_chain_id(Some(chain_id))
}

fn parse_url(rpc_url: &str) -> Result<Url, ChainError> {
    rpc_url
        .parse::<Url>()
        .map_err(|e| ChainError::InvalidUrl(e.to_string()))
}

impl SettlementClient {
    /// A client with no signing key, for reads and the watcher.
    pub fn read_only(
        rpc_url: &str,
        contract: Address,
        expected_chain_id: u64,
    ) -> Result<Self, ChainError> {
        let provider = ProviderBuilder::new()
            .connect_http(parse_url(rpc_url)?)
            .erased();
        Ok(Self::from_provider(
            provider,
            contract,
            expected_chain_id,
            None,
        ))
    }

    /// A client that signs transactions with `signer`, bound to `expected_chain_id`.
    pub fn with_signer(
        rpc_url: &str,
        contract: Address,
        expected_chain_id: u64,
        signer: PrivateKeySigner,
    ) -> Result<Self, ChainError> {
        let signer = bind_chain_id(signer, expected_chain_id);
        let address = protocol_address(signer.address());
        let provider = ProviderBuilder::new()
            .wallet(EthereumWallet::from(signer))
            .connect_http(parse_url(rpc_url)?)
            .erased();
        Ok(Self::from_provider(
            provider,
            contract,
            expected_chain_id,
            Some(address),
        ))
    }

    /// A client over an existing provider. `signer` names the account the provider signs
    /// for, or `None` for a read-only client.
    pub fn from_provider(
        provider: DynProvider,
        contract: Address,
        expected_chain_id: u64,
        signer: Option<Address>,
    ) -> Self {
        let instance = FlotillaSettlement::new(evm_address(contract), provider.clone());
        let bounty = FlotillaBountySettlement::new(evm_address(contract), provider.clone());
        Self {
            provider,
            contract: instance,
            bounty,
            contract_address: contract,
            expected_chain_id,
            signer,
        }
    }

    /// The settlement contract.
    pub fn contract_address(&self) -> Address {
        self.contract_address
    }

    /// The chain id the client requires.
    pub fn expected_chain_id(&self) -> u64 {
        self.expected_chain_id
    }

    /// The signing account, if the client has one.
    pub fn signer_address(&self) -> Option<Address> {
        self.signer
    }

    /// Asks the endpoint for its chain id and refuses any other than the expected one.
    pub async fn ensure_chain(&self) -> Result<(), ChainError> {
        let actual = self.provider.get_chain_id().await?;
        if actual != self.expected_chain_id {
            return Err(ChainError::ChainIdMismatch {
                expected: self.expected_chain_id,
                actual,
            });
        }
        Ok(())
    }

    async fn ensure_signer(&self) -> Result<(), ChainError> {
        if self.signer.is_none() {
            return Err(ChainError::ReadOnly);
        }
        self.ensure_chain().await
    }

    async fn submit<C>(
        &self,
        call: SolCallBuilder<&DynProvider, C>,
    ) -> Result<TxOutcome, ChainError>
    where
        C: SolCall + Send + Sync,
    {
        Ok(self.submit_for_receipt(call).await?.0)
    }

    async fn submit_for_receipt<C>(
        &self,
        call: SolCallBuilder<&DynProvider, C>,
    ) -> Result<(TxOutcome, TransactionReceipt), ChainError>
    where
        C: SolCall + Send + Sync,
    {
        let pending = call.chain_id(self.expected_chain_id).send().await?;
        let receipt = pending.get_receipt().await?;
        let tx_hash = receipt.transaction_hash.0;
        if !receipt.status() {
            return Err(ChainError::Reverted { tx_hash });
        }
        Ok((
            TxOutcome {
                tx_hash,
                block_number: receipt.block_number,
                gas_used: receipt.gas_used,
            },
            receipt,
        ))
    }

    /// Writes the receipt root of `epoch` under the signing account.
    pub async fn anchor_epoch(
        &self,
        epoch: u64,
        receipt_root: Bytes32,
        receipt_count: u64,
        bundle_uri: &str,
    ) -> Result<TxOutcome, ChainError> {
        self.ensure_signer().await?;
        self.submit(self.contract.anchorEpoch(
            epoch,
            word(receipt_root),
            receipt_count,
            bundle_uri.to_owned(),
        ))
        .await
    }

    /// Posts a cumulative payout root for `epoch`.
    pub async fn post_payout_root(
        &self,
        epoch: u64,
        root: Bytes32,
        leaf_count: u64,
        new_cumulative_total: U256,
    ) -> Result<TxOutcome, ChainError> {
        self.ensure_signer().await?;
        self.submit(self.contract.postPayoutRoot(
            epoch,
            word(root),
            leaf_count,
            new_cumulative_total,
        ))
        .await
    }

    /// Promotes a matured pending root to the active root.
    pub async fn activate_pending_root(&self) -> Result<TxOutcome, ChainError> {
        self.ensure_signer().await?;
        self.submit(self.contract.activatePendingRoot()).await
    }

    /// Claims the unpaid part of `cumulative_amount` for `account`.
    pub async fn claim(
        &self,
        index: u64,
        account: Address,
        cumulative_amount: U256,
        proof: &[Bytes32],
    ) -> Result<TxOutcome, ChainError> {
        self.ensure_signer().await?;
        self.submit(self.contract.claim(
            U256::from(index),
            evm_address(account),
            cumulative_amount,
            proof.iter().copied().map(word).collect(),
        ))
        .await
    }

    /// Vetoes whatever root is pending. Only the guardian may do this.
    ///
    /// Prefer [`SettlementClient::veto_pending_root_for`], which cannot discard a root that
    /// replaced the one the guardian checked.
    pub async fn veto_pending_root(&self) -> Result<TxOutcome, ChainError> {
        self.ensure_signer().await?;
        self.submit(self.contract.vetoPendingRoot()).await
    }

    /// Vetoes the pending root only if it is `expected_root` for `expected_epoch`. The contract
    /// reverts with `PendingRootMismatch` otherwise. Only the guardian may do this.
    pub async fn veto_pending_root_for(
        &self,
        expected_epoch: u64,
        expected_root: Bytes32,
    ) -> Result<TxOutcome, ChainError> {
        self.ensure_signer().await?;
        self.submit(
            self.contract
                .vetoPendingRootFor(expected_epoch, word(expected_root)),
        )
        .await
    }

    /// Asks the contract whether a dual-signed receipt is under its coordinator's anchor.
    pub async fn verify_anchored_receipt(
        &self,
        receipt: &eip712::Receipt,
        index: u64,
        proof: &[Bytes32],
        provider_signature: &[u8],
        coordinator_signature: &[u8],
    ) -> Result<bool, ChainError> {
        self.ensure_chain().await?;
        Ok(self
            .contract
            .verifyAnchoredReceipt(
                receipt.into(),
                U256::from(index),
                proof.iter().copied().map(word).collect(),
                Bytes::copy_from_slice(provider_signature),
                Bytes::copy_from_slice(coordinator_signature),
            )
            .call()
            .await?)
    }

    /// The contract's struct hash of `receipt`.
    pub async fn receipt_struct_hash(
        &self,
        receipt: &eip712::Receipt,
    ) -> Result<Bytes32, ChainError> {
        self.ensure_chain().await?;
        Ok(self
            .contract
            .receiptStructHash(receipt.into())
            .call()
            .await?
            .0)
    }

    /// The anchor `coordinator` wrote for `epoch`. An epoch with no anchor, for which the
    /// contract reverts with `NotAnchored`, has the default view with `anchored_at == 0`.
    pub async fn get_epoch_anchor(
        &self,
        coordinator: Address,
        epoch: u64,
    ) -> Result<EpochAnchorView, ChainError> {
        self.ensure_chain().await?;
        let a = match self
            .contract
            .anchorOf(evm_address(coordinator), epoch)
            .call()
            .await
        {
            Ok(a) => a,
            Err(e)
                if e.as_decoded_error::<FlotillaSettlement::NotAnchored>()
                    .is_some() =>
            {
                return Ok(EpochAnchorView::default())
            }
            Err(e) => return Err(e.into()),
        };
        Ok(EpochAnchorView {
            receipt_root: a.receiptRoot.0,
            receipt_count: a.receiptCount,
            anchored_at: a.anchoredAt,
        })
    }

    /// The active payout root.
    pub async fn get_active_root(&self) -> Result<ActiveRootView, ChainError> {
        self.ensure_chain().await?;
        let has_active_root = self.contract.hasActiveRoot().call().await?;
        let root = self.contract.activeRoot().call().await?;
        let leaf_count = self.contract.activeLeafCount().call().await?;
        let epoch = self.contract.activeEpoch().call().await?;
        let total = self.contract.activeTotal().call().await?;
        Ok(ActiveRootView {
            has_active_root,
            epoch,
            root: root.0,
            leaf_count,
            total,
        })
    }

    /// The pending payout root.
    pub async fn get_pending_root(&self) -> Result<PendingRootView, ChainError> {
        self.ensure_chain().await?;
        let p = self.contract.pendingRoot().call().await?;
        Ok(PendingRootView {
            exists: p.exists,
            epoch: p.epoch,
            root: p.root.0,
            leaf_count: p.leafCount,
            total: p.total,
            delta: p.delta,
            posted_at: p.postedAt,
            claimable_at: p.claimableAt,
            paused_at_post: p.pausedAtPost,
        })
    }

    /// When the pending root becomes claimable, with time spent paused added.
    pub async fn effective_claimable_at(&self) -> Result<u64, ChainError> {
        self.ensure_chain().await?;
        Ok(self.contract.effectiveClaimableAt().call().await?)
    }

    /// The cumulative amount `account` has claimed.
    pub async fn claimed_of(&self, account: Address) -> Result<U256, ChainError> {
        self.ensure_chain().await?;
        Ok(self.contract.claimed(evm_address(account)).call().await?)
    }

    /// The coordinator the contract accepts payout roots from.
    pub async fn get_coordinator(&self) -> Result<Address, ChainError> {
        self.ensure_chain().await?;
        Ok(protocol_address(self.contract.coordinator().call().await?))
    }

    /// The guardian account.
    pub async fn get_guardian(&self) -> Result<Address, ChainError> {
        self.ensure_chain().await?;
        Ok(protocol_address(self.contract.guardian().call().await?))
    }

    /// The contract's EIP-712 domain separator.
    pub async fn get_domain_separator(&self) -> Result<Bytes32, ChainError> {
        self.ensure_chain().await?;
        Ok(self.contract.DOMAIN_SEPARATOR().call().await?.0)
    }

    /// The USDC balance of `account`, read from the token the contract pays in.
    pub async fn usdc_balance_of(&self, account: Address) -> Result<U256, ChainError> {
        self.ensure_chain().await?;
        let token = self.contract.USDC().call().await?;
        let erc20 = IERC20::new(token, self.provider.clone());
        Ok(erc20.balanceOf(evm_address(account)).call().await?)
    }

    /// The `PayoutRootPosted` logs in `from_block..=to_block`, scanned in chunks and checked.
    pub async fn scan_posted_roots(
        &self,
        from_block: u64,
        to_block: u64,
        chunk_size: u64,
    ) -> Result<Vec<PostedRootLog>, ChainError> {
        scan_posted_roots(self, from_block, to_block, chunk_size).await
    }

    /// Approves `spender` to move `amount` of the vault's token from the signing account.
    pub async fn approve_usdc(
        &self,
        spender: Address,
        amount: U256,
    ) -> Result<TxOutcome, ChainError> {
        self.ensure_signer().await?;
        let token = self.contract.USDC().call().await?;
        let erc20 = IERC20::new(token, self.provider.clone());
        self.submit(erc20.approve(evm_address(spender), amount))
            .await
    }

    /// Funds the bounty campaign `keccak256(abi.encode(signer, campaign_id_hash))` with
    /// `amount` of the vault's token, and returns the `CampaignFunded` log.
    pub async fn fund_campaign(
        &self,
        campaign_id_hash: Bytes32,
        amount: U256,
    ) -> Result<FundOutcome, ChainError> {
        self.ensure_signer().await?;
        let (transaction, receipt) = self
            .submit_for_receipt(self.bounty.fundCampaign(word(campaign_id_hash), amount))
            .await?;
        let funded = receipt
            .inner
            .logs()
            .iter()
            .filter(|l| {
                l.topic0() == Some(&FlotillaBountySettlement::CampaignFunded::SIGNATURE_HASH)
            })
            .map(|l| decode_campaign_funded(self.contract_address, l))
            .next()
            .ok_or_else(|| {
                ChainError::Decode("the transaction emitted no CampaignFunded log".into())
            })??;
        Ok(FundOutcome {
            transaction,
            funded,
        })
    }

    /// The sponsor pinned for a bounty campaign, or zero if it was never funded.
    pub async fn get_campaign_sponsor(
        &self,
        campaign_hash: Bytes32,
    ) -> Result<Address, ChainError> {
        self.ensure_chain().await?;
        Ok(protocol_address(
            self.bounty
                .campaignSponsor(word(campaign_hash))
                .call()
                .await?,
        ))
    }

    /// The cumulative funding of a bounty campaign.
    pub async fn get_campaign_funded(&self, campaign_hash: Bytes32) -> Result<U256, ChainError> {
        self.ensure_chain().await?;
        Ok(self
            .bounty
            .campaignFunded(word(campaign_hash))
            .call()
            .await?)
    }

    /// The cumulative funding of every bounty campaign.
    pub async fn get_total_campaign_funded(&self) -> Result<U256, ChainError> {
        self.ensure_chain().await?;
        Ok(self.bounty.totalCampaignFunded().call().await?)
    }

    /// Asks the bounty vault whether a dual-signed bounty receipt is under its coordinator's
    /// anchor.
    pub async fn verify_anchored_bounty_receipt(
        &self,
        receipt: &flotilla_protocol::bounty::BountyReceipt,
        index: u64,
        proof: &[Bytes32],
        contributor_signature: &[u8],
        coordinator_signature: &[u8],
    ) -> Result<bool, ChainError> {
        self.ensure_chain().await?;
        Ok(self
            .bounty
            .verifyAnchoredBountyReceipt(
                receipt.into(),
                U256::from(index),
                proof.iter().copied().map(word).collect(),
                Bytes::copy_from_slice(contributor_signature),
                Bytes::copy_from_slice(coordinator_signature),
            )
            .call()
            .await?)
    }

    /// The bounty vault's struct hash of `receipt`.
    pub async fn bounty_receipt_struct_hash(
        &self,
        receipt: &flotilla_protocol::bounty::BountyReceipt,
    ) -> Result<Bytes32, ChainError> {
        self.ensure_chain().await?;
        Ok(self
            .bounty
            .bountyReceiptStructHash(receipt.into())
            .call()
            .await?
            .0)
    }

    /// The `CampaignFunded` logs in `from_block..=to_block`.
    pub async fn campaign_funded_logs(
        &self,
        from_block: u64,
        to_block: u64,
    ) -> Result<Vec<CampaignFundedLog>, ChainError> {
        self.ensure_chain().await?;
        if from_block > to_block {
            return Err(ChainError::InvalidRange {
                from: from_block,
                to: to_block,
            });
        }
        let filter = Filter::new()
            .address(evm_address(self.contract_address))
            .event_signature(FlotillaBountySettlement::CampaignFunded::SIGNATURE_HASH)
            .from_block(from_block)
            .to_block(to_block);
        let logs = self.provider.get_logs(&filter).await?;
        logs.iter()
            .map(|log| decode_campaign_funded(self.contract_address, log))
            .collect()
    }

    /// The newest finalized block.
    pub async fn finalized_block(&self) -> Result<BlockRef, ChainError> {
        self.ensure_chain().await?;
        self.fetch_block(BlockNumberOrTag::Finalized)
            .await?
            .ok_or(ChainError::NoFinalizedBlock)
    }

    /// The newest block.
    pub async fn latest_block(&self) -> Result<BlockRef, ChainError> {
        self.ensure_chain().await?;
        self.fetch_block(BlockNumberOrTag::Latest)
            .await?
            .ok_or(ChainError::Backend(
                "the endpoint has no latest block".into(),
            ))
    }

    /// The canonical block at `number`, or `None`.
    pub async fn block_by_number(&self, number: u64) -> Result<Option<BlockRef>, ChainError> {
        self.ensure_chain().await?;
        let block = self.fetch_block(BlockNumberOrTag::Number(number)).await?;
        if let Some(b) = block {
            if b.number != number {
                return Err(ChainError::WrongBlock {
                    requested: number,
                    returned: b.number,
                });
            }
        }
        Ok(block)
    }

    async fn fetch_block(&self, tag: BlockNumberOrTag) -> Result<Option<BlockRef>, ChainError> {
        let block = self.provider.get_block_by_number(tag).await?;
        Ok(block.map(|b| BlockRef {
            number: b.header.number,
            hash: b.header.hash.0,
            timestamp: b.header.timestamp,
        }))
    }

    async fn fetch_posted_root_logs(
        &self,
        from_block: u64,
        to_block: u64,
    ) -> Result<Vec<PostedRootLog>, ChainError> {
        self.ensure_chain().await?;
        if from_block > to_block {
            return Err(ChainError::InvalidRange {
                from: from_block,
                to: to_block,
            });
        }
        let filter = Filter::new()
            .address(evm_address(self.contract_address))
            .event_signature(FlotillaSettlement::PayoutRootPosted::SIGNATURE_HASH)
            .from_block(from_block)
            .to_block(to_block);
        let logs = self.provider.get_logs(&filter).await?;
        logs.iter()
            .map(|log| decode_posted_root(self.contract_address, log))
            .collect()
    }
}

/// Decodes one raw `PayoutRootPosted` log of `contract`.
pub fn decode_posted_root(contract: Address, log: &Log) -> Result<PostedRootLog, ChainError> {
    let emitter = protocol_address(log.address());
    if emitter != contract {
        return Err(ChainError::ForeignLog { address: emitter });
    }
    let decoded = log
        .log_decode::<FlotillaSettlement::PayoutRootPosted>()
        .map_err(|e| ChainError::Decode(e.to_string()))?;
    let event = &decoded.inner.data;
    Ok(PostedRootLog {
        block_number: log.block_number,
        block_hash: log.block_hash.map(|h| h.0),
        transaction_hash: log.transaction_hash.map(|h| h.0),
        log_index: log.log_index,
        removed: log.removed,
        coordinator: protocol_address(event.coordinator),
        epoch: event.epoch,
        root: event.root.0,
        leaf_count: event.leafCount,
        total: event.total,
        delta: event.delta,
        claimable_at: event.claimableAt,
    })
}

/// One `CampaignFunded` log.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CampaignFundedLog {
    /// The block the log is in.
    pub block_number: Option<u64>,
    /// The transaction that emitted the log.
    #[serde(with = "crate::util::opt_word")]
    pub transaction_hash: Option<Bytes32>,
    /// The position of the log in its block.
    pub log_index: Option<u64>,
    /// Whether a reorganization removed the log.
    pub removed: bool,
    /// The campaign.
    #[serde(with = "flotilla_protocol::types::serde_hex::fixed")]
    pub campaign_hash: Bytes32,
    /// The sponsor that funded it.
    #[serde(with = "flotilla_protocol::types::serde_hex::fixed")]
    pub sponsor: Address,
    /// The amount of this deposit.
    #[serde(with = "crate::util::u256_dec")]
    pub amount: U256,
    /// The campaign's funding after this deposit.
    #[serde(with = "crate::util::u256_dec")]
    pub cumulative_funded: U256,
}

/// A funded campaign: the transaction and its `CampaignFunded` log.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FundOutcome {
    /// The funding transaction.
    pub transaction: TxOutcome,
    /// The decoded log.
    pub funded: CampaignFundedLog,
}

/// Decodes one raw `CampaignFunded` log of `contract`.
pub fn decode_campaign_funded(
    contract: Address,
    log: &Log,
) -> Result<CampaignFundedLog, ChainError> {
    let emitter = protocol_address(log.address());
    if emitter != contract {
        return Err(ChainError::ForeignLog { address: emitter });
    }
    let decoded = log
        .log_decode::<FlotillaBountySettlement::CampaignFunded>()
        .map_err(|e| ChainError::Decode(e.to_string()))?;
    let event = &decoded.inner.data;
    Ok(CampaignFundedLog {
        block_number: log.block_number,
        transaction_hash: log.transaction_hash.map(|h| h.0),
        log_index: log.log_index,
        removed: log.removed,
        campaign_hash: event.campaignHash.0,
        sponsor: protocol_address(event.sponsor),
        amount: event.amount,
        cumulative_funded: event.cumulativeFunded,
    })
}

/// The bounty vault's campaign reads, on top of the shared settlement reads.
pub trait BountyChain: SettlementChain {
    /// The sponsor pinned for a campaign, or zero if it was never funded.
    fn campaign_sponsor(
        &self,
        campaign_hash: Bytes32,
    ) -> impl Future<Output = Result<Address, ChainError>> + Send;

    /// The cumulative funding of a campaign.
    fn campaign_funded(
        &self,
        campaign_hash: Bytes32,
    ) -> impl Future<Output = Result<U256, ChainError>> + Send;
}

impl<T: BountyChain + ?Sized> BountyChain for std::sync::Arc<T> {
    fn campaign_sponsor(
        &self,
        campaign_hash: Bytes32,
    ) -> impl Future<Output = Result<Address, ChainError>> + Send {
        (**self).campaign_sponsor(campaign_hash)
    }

    fn campaign_funded(
        &self,
        campaign_hash: Bytes32,
    ) -> impl Future<Output = Result<U256, ChainError>> + Send {
        (**self).campaign_funded(campaign_hash)
    }
}

impl BountyChain for SettlementClient {
    async fn campaign_sponsor(&self, campaign_hash: Bytes32) -> Result<Address, ChainError> {
        self.get_campaign_sponsor(campaign_hash).await
    }

    async fn campaign_funded(&self, campaign_hash: Bytes32) -> Result<U256, ChainError> {
        self.get_campaign_funded(campaign_hash).await
    }
}

impl SettlementChain for SettlementClient {
    fn expected_chain_id(&self) -> u64 {
        self.expected_chain_id
    }

    fn settlement_contract(&self) -> Address {
        self.contract_address
    }

    async fn chain_id(&self) -> Result<u64, ChainError> {
        Ok(self.provider.get_chain_id().await?)
    }

    async fn domain_separator(&self) -> Result<Bytes32, ChainError> {
        self.get_domain_separator().await
    }

    async fn coordinator(&self) -> Result<Address, ChainError> {
        self.get_coordinator().await
    }

    async fn finalized_block(&self) -> Result<BlockRef, ChainError> {
        SettlementClient::finalized_block(self).await
    }

    async fn latest_block(&self) -> Result<BlockRef, ChainError> {
        SettlementClient::latest_block(self).await
    }

    async fn block_by_number(&self, number: u64) -> Result<Option<BlockRef>, ChainError> {
        SettlementClient::block_by_number(self, number).await
    }

    async fn posted_root_logs(
        &self,
        from_block: u64,
        to_block: u64,
    ) -> Result<Vec<PostedRootLog>, ChainError> {
        self.fetch_posted_root_logs(from_block, to_block).await
    }

    async fn pending_root(&self) -> Result<PendingRootView, ChainError> {
        self.get_pending_root().await
    }

    async fn epoch_anchor(
        &self,
        coordinator: Address,
        epoch: u64,
    ) -> Result<EpochAnchorView, ChainError> {
        self.get_epoch_anchor(coordinator, epoch).await
    }

    async fn effective_claimable_at(&self) -> Result<u64, ChainError> {
        SettlementClient::effective_claimable_at(self).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::MockChain;
    use alloy::primitives::{LogData, B256, U64};
    use alloy::providers::mock::Asserter;
    use alloy::sol_types::SolValue as _;

    const CONTRACT: Address = [0x5e; 20];

    fn mocked(chain_id: u64, signer: Option<Address>) -> (SettlementClient, Asserter) {
        let asserter = Asserter::new();
        let provider = ProviderBuilder::new()
            .disable_recommended_fillers()
            .connect_mocked_client(asserter.clone())
            .erased();
        (
            SettlementClient::from_provider(provider, CONTRACT, chain_id, signer),
            asserter,
        )
    }

    #[tokio::test]
    async fn every_read_refuses_another_chain_before_calling_the_contract() {
        let (client, asserter) = mocked(137, None);
        asserter.push_success(&U64::from(1));
        match client.get_pending_root().await {
            Err(ChainError::ChainIdMismatch { expected, actual }) => {
                assert_eq!((expected, actual), (137, 1))
            }
            other => panic!("{other:?}"),
        }
        // Only the chain id answer was consumed; no contract call followed it.
        assert!(asserter.read_q().is_empty());

        asserter.push_success(&U64::from(31_337));
        assert!(matches!(
            client.finalized_block().await,
            Err(ChainError::ChainIdMismatch { .. })
        ));
        asserter.push_success(&U64::from(31_337));
        assert!(matches!(
            client.get_epoch_anchor([1; 20], 0).await,
            Err(ChainError::ChainIdMismatch { .. })
        ));
    }

    #[tokio::test]
    async fn a_read_only_client_refuses_every_mutating_call_without_a_request() {
        let (client, asserter) = mocked(137, None);
        assert!(matches!(
            client.anchor_epoch(0, [0; 32], 0, "").await,
            Err(ChainError::ReadOnly)
        ));
        assert!(matches!(
            client.post_payout_root(0, [0; 32], 0, U256::ZERO).await,
            Err(ChainError::ReadOnly)
        ));
        assert!(matches!(
            client.activate_pending_root().await,
            Err(ChainError::ReadOnly)
        ));
        assert!(matches!(
            client.claim(0, [1; 20], U256::from(1), &[]).await,
            Err(ChainError::ReadOnly)
        ));
        assert!(matches!(
            client.veto_pending_root().await,
            Err(ChainError::ReadOnly)
        ));
        assert!(matches!(
            client.veto_pending_root_for(0, [1; 32]).await,
            Err(ChainError::ReadOnly)
        ));
        assert!(asserter.read_q().is_empty());

        let (signing, asserter) = mocked(137, Some([9; 20]));
        asserter.push_success(&U64::from(1));
        assert!(matches!(
            signing.veto_pending_root().await,
            Err(ChainError::ChainIdMismatch { .. })
        ));
        asserter.push_success(&U64::from(1));
        assert!(matches!(
            signing.veto_pending_root_for(0, [1; 32]).await,
            Err(ChainError::ChainIdMismatch { .. })
        ));
    }

    #[test]
    fn a_bound_signer_signs_for_the_expected_chain_only() {
        let signer =
            PrivateKeySigner::from_bytes(&B256::from(flotilla_protocol::keccak256(b"guardian")))
                .unwrap();
        assert_eq!(signer.chain_id(), None);
        assert_eq!(bind_chain_id(signer, 31_337).chain_id(), Some(31_337));
    }

    #[tokio::test]
    async fn an_epoch_with_no_anchor_reads_as_unanchored() {
        use alloy::sol_types::SolError as _;
        let (client, asserter) = mocked(137, None);
        let revert = |data: Vec<u8>| {
            serde_json::from_value(serde_json::json!({
                "code": 3,
                "message": "execution reverted",
                "data": format!("0x{}", hex::encode(data)),
            }))
            .unwrap()
        };
        asserter.push_success(&U64::from(137));
        asserter.push_failure(revert(FlotillaSettlement::NotAnchored {}.abi_encode()));
        let view = client.get_epoch_anchor([2; 20], 9).await.unwrap();
        assert_eq!(view, EpochAnchorView::default());
        assert!(!view.is_anchored());

        // Any other revert is an error.
        asserter.push_success(&U64::from(137));
        asserter.push_failure(revert(FlotillaSettlement::NotGuardian {}.abi_encode()));
        assert!(matches!(
            client.get_epoch_anchor([2; 20], 9).await,
            Err(ChainError::Contract(_))
        ));
    }

    #[tokio::test]
    async fn views_decode_the_contract_return_data() {
        let (client, asserter) = mocked(137, None);
        let pending = (
            true,
            4u64,
            B256::from([0xab; 32]),
            3u64,
            U256::from(900u64),
            U256::from(100u64),
            1_000u64,
            87_400u64,
            5u64,
        );
        asserter.push_success(&U64::from(137));
        asserter.push_success(&Bytes::from(pending.abi_encode_params()));
        let view = client.get_pending_root().await.unwrap();
        assert_eq!(
            view,
            PendingRootView {
                exists: true,
                epoch: 4,
                root: [0xab; 32],
                leaf_count: 3,
                total: U256::from(900u64),
                delta: U256::from(100u64),
                posted_at: 1_000,
                claimable_at: 87_400,
                paused_at_post: 5,
            }
        );

        let anchor = (B256::from([0x0c; 32]), 12u64, 77u64);
        asserter.push_success(&U64::from(137));
        asserter.push_success(&Bytes::from(anchor.abi_encode_params()));
        let view = client.get_epoch_anchor([2; 20], 1).await.unwrap();
        assert_eq!(view.receipt_root, [0x0c; 32]);
        assert_eq!((view.receipt_count, view.anchored_at), (12, 77));
        assert!(view.is_anchored());

        asserter.push_success(&U64::from(137));
        asserter.push_success(&Bytes::from(U256::from(87_500u64).abi_encode()));
        assert_eq!(client.effective_claimable_at().await.unwrap(), 87_500);

        asserter.push_success(&U64::from(137));
        asserter.push_success(&Bytes::from(true.abi_encode()));
        let r = crate::testutil::receipt(0, 1, [1; 20], [2; 20]);
        assert!(client
            .verify_anchored_receipt(&r, 0, &[], &[0; 65], &[0; 65])
            .await
            .unwrap());
    }

    fn raw_posted_log(emitter: Address, epoch: u64) -> Log {
        let event = FlotillaSettlement::PayoutRootPosted {
            coordinator: evm_address([0xc0; 20]),
            epoch,
            root: B256::from([0x77; 32]),
            leafCount: 2,
            total: U256::from(36u64),
            delta: U256::from(36u64),
            claimableAt: 86_400,
        };
        let data: LogData = event.encode_log_data();
        Log {
            inner: alloy::primitives::Log {
                address: evm_address(emitter),
                data,
            },
            block_hash: Some(B256::from([0xbb; 32])),
            block_number: Some(9),
            block_timestamp: None,
            transaction_hash: Some(B256::from([0xdd; 32])),
            transaction_index: Some(0),
            log_index: Some(1),
            removed: false,
        }
    }

    #[test]
    fn posted_root_logs_decode_and_foreign_logs_are_refused() {
        let decoded = decode_posted_root(CONTRACT, &raw_posted_log(CONTRACT, 5)).unwrap();
        assert_eq!(decoded.coordinator, [0xc0; 20]);
        assert_eq!(decoded.epoch, 5);
        assert_eq!(decoded.root, [0x77; 32]);
        assert_eq!(decoded.leaf_count, 2);
        assert_eq!(decoded.total, U256::from(36u64));
        assert_eq!(decoded.claimable_at, 86_400);
        assert_eq!(decoded.block_number, Some(9));
        assert_eq!(decoded.block_hash, Some([0xbb; 32]));
        assert!(matches!(
            decode_posted_root(CONTRACT, &raw_posted_log([0x01; 20], 5)),
            Err(ChainError::ForeignLog { address }) if address == [0x01; 20]
        ));
        let mut wrong_topic = raw_posted_log(CONTRACT, 5);
        let mut topics = wrong_topic.inner.data.topics().to_vec();
        topics[0] = FlotillaSettlement::Claimed::SIGNATURE_HASH;
        wrong_topic.inner.data =
            LogData::new_unchecked(topics, wrong_topic.inner.data.data.clone());
        assert!(matches!(
            decode_posted_root(CONTRACT, &wrong_topic),
            Err(ChainError::Decode(_))
        ));
    }

    #[tokio::test]
    async fn scanning_walks_chunks_and_checks_each_log() {
        let chain = MockChain::new(137, CONTRACT, 20);
        chain.post_log(3, [1; 32], 0, 1, 10);
        chain.post_log(7, [2; 32], 1, 1, 20);
        chain.post_log(12, [3; 32], 2, 1, 30);
        let logs = scan_posted_roots(&chain, 0, 12, 5).await.unwrap();
        assert_eq!(
            logs.iter().map(|l| l.epoch).collect::<Vec<_>>(),
            vec![0, 1, 2]
        );
        assert_eq!(chain.log_ranges(), vec![(0, 4), (5, 9), (10, 12)]);

        assert!(matches!(
            scan_posted_roots(&chain, 0, 12, 0).await,
            Err(ChainError::ZeroChunkSize)
        ));
        assert!(matches!(
            scan_posted_roots(&chain, 5, 4, 10).await,
            Err(ChainError::InvalidRange { .. })
        ));
        // A chunk that reaches u64::MAX ends without overflowing.
        let tiny = MockChain::new(137, CONTRACT, 0);
        assert!(scan_posted_roots(&tiny, 0, 0, u64::MAX)
            .await
            .unwrap()
            .is_empty());
    }

    #[tokio::test]
    async fn chunk_checks_refuse_removed_foreign_range_and_hash_mismatches() {
        let chain = MockChain::new(137, CONTRACT, 20);
        let good = chain.make_log(5, [1; 32], 0, 1, 10);

        let removed = PostedRootLog {
            removed: true,
            ..good.clone()
        };
        assert!(matches!(
            verify_chunk_logs(&chain, 0, 9, vec![removed]).await,
            Err(ChainError::RemovedLog { block: Some(5) })
        ));
        assert!(matches!(
            verify_chunk_logs(&chain, 6, 9, vec![good.clone()]).await,
            Err(ChainError::LogOutOfRange { block: 5, .. })
        ));
        let no_block = PostedRootLog {
            block_hash: None,
            ..good.clone()
        };
        assert!(matches!(
            verify_chunk_logs(&chain, 0, 9, vec![no_block]).await,
            Err(ChainError::LogWithoutBlock)
        ));
        let forked = PostedRootLog {
            block_hash: Some([0xee; 32]),
            ..good.clone()
        };
        assert!(matches!(
            verify_chunk_logs(&chain, 0, 9, vec![forked]).await,
            Err(ChainError::LogBlockHashMismatch { block: 5 })
        ));
        assert!(matches!(
            verify_chunk_logs(&chain, 0, 9, vec![good.clone(), good.clone()]).await,
            Err(ChainError::DuplicateLog { block: 5, .. })
        ));
        let beyond = PostedRootLog {
            block_number: Some(30),
            ..good.clone()
        };
        assert!(matches!(
            verify_chunk_logs(&chain, 0, 40, vec![beyond]).await,
            Err(ChainError::MissingBlock(30))
        ));
        assert_eq!(
            verify_chunk_logs(&chain, 0, 9, vec![good.clone()])
                .await
                .unwrap(),
            vec![good]
        );
    }
}
