use crate::{sha256, Address, Bytes32};
/// The denominator of a basis-point rate.
pub const BPS_DENOMINATOR: u64 = 10_000;

/// The domain byte of a leaf hash.
pub const LEAF_DOMAIN: u8 = 0x00;

/// The domain byte of an interior node hash.
pub const NODE_DOMAIN: u8 = 0x01;

/// The domain byte of the root of an empty tree.
pub const EMPTY_DOMAIN: u8 = 0x02;

/// The domain byte of a forfeiture.
pub const FORFEIT_LEAF_DOMAIN: u8 = 0x03;
/// The domain byte of a campaign refund.
pub const REFUND_LEAF_DOMAIN: u8 = 0x04;
/// The domain byte of a cumulative payout leaf hash.
pub const PAYOUT_LEAF_DOMAIN: u8 = 0x05;

/// The domain byte of the root of an empty cumulative payout tree.
pub const PAYOUT_EMPTY_DOMAIN: u8 = 0x06;

/// The charge for one receipt and its parts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PayoutSplit {
    /// The gross amount.
    pub gross: u64,
    /// The network fee.
    pub fee: u64,
    /// The provider's credit after the fee.
    pub credit: u64,
    /// The part of the credit held back.
    pub holdback: u64,
    /// The part of the credit available now.
    pub available: u64,
}

/// A split that cannot be computed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum LedgerError {
    /// The fee rate is above 100 percent.
    #[error("the fee rate is above 10000 basis points")]
    FeeBpsAboveOne,
    /// The holdback rate is above 100 percent.
    #[error("the holdback rate is above 10000 basis points")]
    HoldbackBpsAboveOne,
    /// An amount does not fit in `u64`.
    #[error("the amount does not fit in 64 bits")]
    AmountOverflow,
}

/// Split a gross award. Both divisions round down.
pub fn split_gross(
    gross: u64,
    fee_bps: u64,
    holdback_bps: u64,
) -> Result<PayoutSplit, LedgerError> {
    if fee_bps > BPS_DENOMINATOR {
        return Err(LedgerError::FeeBpsAboveOne);
    }
    if holdback_bps > BPS_DENOMINATOR {
        return Err(LedgerError::HoldbackBpsAboveOne);
    }
    let fee = bps_of(gross, fee_bps);
    let credit = gross - fee;
    let holdback = bps_of(credit, holdback_bps);
    Ok(PayoutSplit {
        gross,
        fee,
        credit,
        holdback,
        available: credit - holdback,
    })
}

/// `floor(value * bps / 10_000)` for `bps <= 10_000`, which is never above `value`.
fn bps_of(value: u64, bps: u64) -> u64 {
    let part = u128::from(value) * u128::from(bps) / u128::from(BPS_DENOMINATOR);
    u64::try_from(part).expect("a rate of at most 100 percent does not exceed the value")
}

/// The hash of one leaf: `sha256(0x00 || leaf)`.
pub fn leaf_hash(leaf: &[u8]) -> Bytes32 {
    domain_leaf_hash(LEAF_DOMAIN, leaf)
}
/// Hash a payload with its one-byte leaf domain.
pub fn domain_leaf_hash(domain: u8, leaf: &[u8]) -> Bytes32 {
    let mut bytes = Vec::with_capacity(1 + leaf.len());
    bytes.push(domain);
    bytes.extend_from_slice(leaf);
    sha256(&bytes)
}

/// The hash of an interior node: `sha256(0x01 || left || right)`.
pub fn node_hash(left: &Bytes32, right: &Bytes32) -> Bytes32 {
    let mut bytes = [0u8; 65];
    bytes[0] = NODE_DOMAIN;
    bytes[1..33].copy_from_slice(left);
    bytes[33..].copy_from_slice(right);
    sha256(&bytes)
}

/// The root of a tree with no leaves: `sha256(0x02)`.
pub fn empty_root() -> Bytes32 {
    sha256(&[EMPTY_DOMAIN])
}

/// A binary SHA-256 Merkle tree over byte-string leaves.
///
/// Leaves and nodes are hashed under different domain bytes, so a leaf can never pass as a
/// node. At each level, an odd last node has no sibling and is promoted to the next level
/// unchanged. The leaf count is not part of the root, so a verifier must know it from
/// elsewhere and pass it to [`verify_proof`].
///
/// ```text
///            root
///           /    \
///         n01     c        <- c is promoted
///        /   \    |
///       a     b   c
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MerkleTree {
    levels: Vec<Vec<Bytes32>>,
}

/// The sibling hashes from a leaf to the root.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MerkleProof {
    /// The leaf's position, from 0.
    pub index: u64,
    /// The sibling at each level where the path has one, from the leaf upward.
    pub siblings: Vec<Bytes32>,
}

impl MerkleTree {
    /// Builds the tree over `leaves`, in order.
    pub fn from_leaves<L: AsRef<[u8]>>(leaves: &[L]) -> Self {
        Self::from_leaf_hashes(leaves.iter().map(|l| leaf_hash(l.as_ref())).collect())
    }

    /// Builds the tree over leaf hashes the caller has already computed with [`leaf_hash`].
    pub fn from_leaf_hashes(leaf_hashes: Vec<Bytes32>) -> Self {
        let mut levels = vec![leaf_hashes];
        while levels.last().map_or(0, Vec::len) > 1 {
            let below = levels.last().expect("at least one level");
            let above: Vec<Bytes32> = below
                .chunks(2)
                .map(|pair| match pair {
                    [left, right] => node_hash(left, right),
                    [single] => *single,
                    _ => unreachable!("chunks(2) yields one or two items"),
                })
                .collect();
            levels.push(above);
        }
        Self { levels }
    }

    /// The number of leaves.
    pub fn leaf_count(&self) -> u64 {
        self.levels[0].len() as u64
    }

    /// The root hash. A tree with no leaves has the [`empty_root`].
    pub fn root(&self) -> Bytes32 {
        match self.levels.last().and_then(|top| top.first()) {
            Some(root) => *root,
            None => empty_root(),
        }
    }

    /// The proof for the leaf at `index`, or `None` if there is no such leaf.
    pub fn proof(&self, index: u64) -> Option<MerkleProof> {
        let mut position = usize::try_from(index).ok()?;
        if position >= self.levels[0].len() {
            return None;
        }
        let mut siblings = Vec::new();
        for level in &self.levels[..self.levels.len() - 1] {
            let sibling = position ^ 1;
            if sibling < level.len() {
                siblings.push(level[sibling]);
            }
            position /= 2;
        }
        Some(MerkleProof { index, siblings })
    }
}

/// Checks that `leaf` is the leaf at `proof.index` of a tree of `leaf_count` leaves with `root`.
///
/// The proof must hold exactly one sibling for each level where the path has one, and no
/// more.
pub fn verify_proof(root: &Bytes32, leaf_count: u64, leaf: &[u8], proof: &MerkleProof) -> bool {
    verify_leaf_hash(root, leaf_count, &leaf_hash(leaf), proof)
}

/// Like [`verify_proof`], for a leaf the caller has already hashed with [`leaf_hash`].
pub fn verify_leaf_hash(
    root: &Bytes32,
    leaf_count: u64,
    leaf_hash: &Bytes32,
    proof: &MerkleProof,
) -> bool {
    if proof.index >= leaf_count {
        return false;
    }
    let mut position = proof.index;
    let mut width = leaf_count;
    let mut hash = *leaf_hash;
    let mut siblings = proof.siblings.iter();
    while width > 1 {
        let sibling = position ^ 1;
        if sibling < width {
            let Some(other) = siblings.next() else {
                return false;
            };
            hash = if position.is_multiple_of(2) {
                node_hash(&hash, other)
            } else {
                node_hash(other, &hash)
            };
        }
        position /= 2;
        width = width.div_ceil(2);
    }
    siblings.next().is_none() && hash == *root
}

/// One cumulative payout entry for an EVM account.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct PayoutLeaf {
    /// The account that receives USDC when this leaf is claimed.
    pub account: Address,
    /// The cumulative micro-USD earned by `account` through this epoch.
    pub cumulative_amount: u128,
}

/// Why a cumulative payout tree could not be built.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum PayoutBuildError {
    /// Two leaves named the same account.
    #[error("two payout leaves name the same account")]
    DuplicateAccount,
    /// A payout leaf had a zero cumulative amount.
    #[error("a payout leaf must have a positive cumulative amount")]
    ZeroAmount,
    /// The sum of cumulative amounts overflowed `u128`.
    #[error("cumulative payout total overflowed 128 bits")]
    TotalOverflow,
}

/// The hash of one cumulative payout leaf: `sha256(0x05 || account || uint256_be(amount))`.
pub fn payout_leaf_hash(leaf: &PayoutLeaf) -> Bytes32 {
    let mut bytes = [0u8; 53];
    bytes[0] = PAYOUT_LEAF_DOMAIN;
    bytes[1..21].copy_from_slice(&leaf.account);
    bytes[37..53].copy_from_slice(&leaf.cumulative_amount.to_be_bytes());
    sha256(&bytes)
}

/// The root of a cumulative payout tree with no leaves: `sha256(0x06)`.
pub fn empty_payout_root() -> Bytes32 {
    sha256(&[PAYOUT_EMPTY_DOMAIN])
}

/// A Merkle inclusion proof for one cumulative payout leaf.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PayoutProof {
    /// The leaf's position in the sorted account set.
    pub index: u64,
    /// The account and cumulative micro-USD amount.
    pub leaf: PayoutLeaf,
    /// The sibling hashes from leaf to root.
    pub siblings: Vec<Bytes32>,
}

/// A sorted SHA-256 Merkle tree over cumulative `(account, cumulative_amount)` leaves.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PayoutTree {
    leaves: Vec<PayoutLeaf>,
    tree: MerkleTree,
    total: u128,
}

impl PayoutTree {
    /// Sorts leaves by account, refuses duplicates or zero amounts, and builds the tree.
    pub fn build(leaves: impl IntoIterator<Item = PayoutLeaf>) -> Result<Self, PayoutBuildError> {
        let mut sorted: Vec<PayoutLeaf> = leaves.into_iter().collect();
        sorted.sort_unstable_by_key(|leaf| leaf.account);
        let mut total = 0u128;
        for (i, leaf) in sorted.iter().enumerate() {
            if leaf.cumulative_amount == 0 {
                return Err(PayoutBuildError::ZeroAmount);
            }
            if i > 0 && sorted[i - 1].account == leaf.account {
                return Err(PayoutBuildError::DuplicateAccount);
            }
            total = total
                .checked_add(leaf.cumulative_amount)
                .ok_or(PayoutBuildError::TotalOverflow)?;
        }
        let hashes = sorted.iter().map(payout_leaf_hash).collect();
        let tree = MerkleTree::from_leaf_hashes(hashes);
        Ok(Self {
            leaves: sorted,
            tree,
            total,
        })
    }

    /// The sorted leaves.
    pub fn leaves(&self) -> &[PayoutLeaf] {
        &self.leaves
    }

    /// The number of leaves.
    pub fn leaf_count(&self) -> u64 {
        self.leaves.len() as u64
    }

    /// The sum of all cumulative amounts.
    pub fn total(&self) -> u128 {
        self.total
    }

    /// The root hash, or [`empty_payout_root`] when empty.
    pub fn root(&self) -> Bytes32 {
        if self.leaves.is_empty() {
            empty_payout_root()
        } else {
            self.tree.root()
        }
    }

    /// The proof for the leaf at `index`.
    pub fn proof_at(&self, index: u64) -> Option<PayoutProof> {
        let pos = usize::try_from(index).ok()?;
        let leaf = *self.leaves.get(pos)?;
        let proof = self.tree.proof(index)?;
        Some(PayoutProof {
            index,
            leaf,
            siblings: proof.siblings,
        })
    }

    /// The proof for `account`, if present.
    pub fn proof_for(&self, account: &Address) -> Option<PayoutProof> {
        let pos = self
            .leaves
            .binary_search_by_key(account, |leaf| leaf.account)
            .ok()?;
        self.proof_at(pos as u64)
    }
}

/// Checks a cumulative payout proof against a trusted `(root, leaf_count)`.
pub fn verify_payout_proof(root: &Bytes32, leaf_count: u64, proof: &PayoutProof) -> bool {
    if proof.leaf.cumulative_amount == 0 {
        return false;
    }
    let merkle_proof = MerkleProof {
        index: proof.index,
        siblings: proof.siblings.clone(),
    };
    verify_leaf_hash(
        root,
        leaf_count,
        &payout_leaf_hash(&proof.leaf),
        &merkle_proof,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gross_is_conserved_at_rounding_and_integer_boundaries() {
        for gross in [0, 1, 9999, 10000, 10001, u64::MAX] {
            for fee in [0, 1, 333, 9999, 10000] {
                for hold in [0, 1, 2500, 9999, 10000] {
                    let s = split_gross(gross, fee, hold).unwrap();
                    assert_eq!(s.gross, gross);
                    assert_eq!(s.fee + s.available + s.holdback, gross);
                    assert_eq!(s.available + s.holdback, s.credit);
                    assert_eq!(
                        u128::from(s.fee),
                        u128::from(gross) * u128::from(fee) / 10000
                    );
                    assert_eq!(
                        u128::from(s.holdback),
                        u128::from(s.credit) * u128::from(hold) / 10000
                    );
                }
            }
        }
        assert_eq!(split_gross(0, 10001, 0), Err(LedgerError::FeeBpsAboveOne));
        assert_eq!(
            split_gross(0, 0, 10001),
            Err(LedgerError::HoldbackBpsAboveOne)
        );
    }

    #[test]
    fn mixed_epoch_proofs_bind_the_record_domain() {
        let hashes = [LEAF_DOMAIN, FORFEIT_LEAF_DOMAIN, REFUND_LEAF_DOMAIN]
            .map(|d| domain_leaf_hash(d, &[7; 32]));
        let tree = MerkleTree::from_leaf_hashes(hashes.to_vec());
        for i in 0..3 {
            let proof = tree.proof(i).unwrap();
            for (j, hash) in hashes.iter().enumerate() {
                assert_eq!(
                    verify_leaf_hash(&tree.root(), 3, hash, &proof),
                    i as usize == j
                );
            }
        }
    }
}
