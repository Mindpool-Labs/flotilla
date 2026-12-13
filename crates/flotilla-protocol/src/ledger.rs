//! Integer micro-USD accounting for one receipt, and a SHA-256 Merkle tree.
//!
//! All amounts are whole micro-USD in `u64`. Every product is formed in `u128` and every
//! division rounds down, so the split of a receipt is exact and the same everywhere.
//!
//! ```text
//! amount    = floor((input * input_price + output * output_price) / 1_000_000)
//! fee       = floor(amount * fee_bps / 10_000)
//! credit    = amount - fee
//! holdback  = floor(credit * holdback_bps / 10_000)
//! available = credit - holdback
//! ```

use crate::types::ModelId;
pub use flotilla_settlement_core::ledger::*;
/// The number of tokens a price is quoted for.
pub const TOKENS_PER_PRICE_UNIT: u64 = 1_000_000;

/// The price of one model, in micro-USD per million tokens.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModelPrice {
    /// The model.
    pub model_id: ModelId,
    /// The price of a million prompt tokens, in micro-USD.
    pub input_micro_usd_per_million: u64,
    /// The price of a million generated tokens, in micro-USD.
    pub output_micro_usd_per_million: u64,
}

/// The charge for one receipt and its parts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReceiptSplit {
    /// The consumer's full charge.
    pub amount: u64,
    /// The network fee.
    pub fee: u64,
    /// The provider's credit after the fee.
    pub credit: u64,
    /// The part of the credit held back.
    pub holdback: u64,
    /// The part of the credit available now.
    pub available: u64,
}

/// Splits the charge for one receipt into fee, holdback and available credit.
pub fn split_receipt(
    fee_bps: u64,
    holdback_bps: u64,
    price: &ModelPrice,
    input_tokens: u64,
    output_tokens: u64,
) -> Result<ReceiptSplit, LedgerError> {
    if fee_bps > BPS_DENOMINATOR {
        return Err(LedgerError::FeeBpsAboveOne);
    }
    if holdback_bps > BPS_DENOMINATOR {
        return Err(LedgerError::HoldbackBpsAboveOne);
    }
    // Each product of two u64 values fits in u128; only their sum can overflow.
    let input = u128::from(input_tokens) * u128::from(price.input_micro_usd_per_million);
    let output = u128::from(output_tokens) * u128::from(price.output_micro_usd_per_million);
    let total = input
        .checked_add(output)
        .ok_or(LedgerError::AmountOverflow)?;
    let amount = u64::try_from(total / u128::from(TOKENS_PER_PRICE_UNIT))
        .map_err(|_| LedgerError::AmountOverflow)?;
    let split = split_gross(amount, fee_bps, holdback_bps)?;
    Ok(ReceiptSplit {
        amount,
        fee: split.fee,
        credit: split.credit,
        holdback: split.holdback,
        available: split.available,
    })
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{sha256, Bytes32};

    fn price(input: u64, output: u64) -> ModelPrice {
        ModelPrice {
            model_id: ModelId::new("m").unwrap(),
            input_micro_usd_per_million: input,
            output_micro_usd_per_million: output,
        }
    }

    #[test]
    fn the_split_applies_each_floor() {
        let p = price(3_000_001, 7_000_003);
        assert_eq!(
            split_receipt(333, 1_001, &p, 1, 1).unwrap(),
            ReceiptSplit {
                amount: 10,
                fee: 0,
                credit: 10,
                holdback: 1,
                available: 9
            }
        );
        // 1M in at 2 USD and 500k out at 6 USD = 2_000_000 + 3_000_000 micro-USD.
        let p = price(2_000_000, 6_000_000);
        assert_eq!(
            split_receipt(1_000, 2_000, &p, 1_000_000, 500_000).unwrap(),
            ReceiptSplit {
                amount: 5_000_000,
                fee: 500_000,
                credit: 4_500_000,
                holdback: 900_000,
                available: 3_600_000
            }
        );
    }

    #[test]
    fn sub_micro_usd_dust_is_dropped() {
        assert_eq!(
            split_receipt(0, 0, &price(999_999, 0), 1, 0)
                .unwrap()
                .amount,
            0
        );
        assert_eq!(
            split_receipt(0, 0, &price(1_000_000, 0), 1, 0)
                .unwrap()
                .amount,
            1
        );
        assert_eq!(
            split_receipt(500, 500, &price(0, 0), 10, 10).unwrap(),
            ReceiptSplit {
                amount: 0,
                fee: 0,
                credit: 0,
                holdback: 0,
                available: 0
            }
        );
    }

    #[test]
    fn the_parts_always_add_up() {
        let p = price(1_234_567, 7_654_321);
        for (fee, hold, i, o) in [
            (0, 0, 17, 33),
            (10_000, 0, 1_000, 1_000),
            (0, 10_000, 1_000, 1_000),
            (9_999, 9_999, 123_456, 654_321),
            (250, 1_500, 999_999_999, 1),
        ] {
            let s = split_receipt(fee, hold, &p, i, o).unwrap();
            assert_eq!(s.fee + s.credit, s.amount);
            assert_eq!(s.holdback + s.available, s.credit);
        }
        let all_fee = split_receipt(10_000, 10_000, &p, 1_000_000, 0).unwrap();
        assert_eq!((all_fee.fee, all_fee.credit), (1_234_567, 0));
    }

    #[test]
    fn out_of_range_rates_and_overflow_are_refused() {
        let p = price(1, 1);
        assert_eq!(
            split_receipt(10_001, 0, &p, 1, 1),
            Err(LedgerError::FeeBpsAboveOne)
        );
        assert_eq!(
            split_receipt(0, 10_001, &p, 1, 1),
            Err(LedgerError::HoldbackBpsAboveOne)
        );
        let max = price(u64::MAX, u64::MAX);
        assert_eq!(
            split_receipt(0, 0, &max, u64::MAX, u64::MAX),
            Err(LedgerError::AmountOverflow)
        );
        assert_eq!(
            split_receipt(0, 0, &price(u64::MAX, 0), u64::MAX, 0),
            Err(LedgerError::AmountOverflow)
        );
        // The largest amount that fits is accepted.
        let fits = split_receipt(0, 0, &price(TOKENS_PER_PRICE_UNIT, 0), u64::MAX, 0).unwrap();
        assert_eq!(fits.amount, u64::MAX);
    }

    #[test]
    fn domain_bytes_separate_leaves_nodes_and_the_empty_tree() {
        assert_eq!(leaf_hash(b"a"), sha256(&[0x00, b'a']));
        let (l, r) = ([1u8; 32], [2u8; 32]);
        let mut node = vec![0x01];
        node.extend_from_slice(&l);
        node.extend_from_slice(&r);
        assert_eq!(node_hash(&l, &r), sha256(&node));
        assert_eq!(empty_root(), sha256(&[0x02]));
        assert_eq!(
            hex::encode(empty_root()),
            "dbc1b4c900ffe48d575b5da5c638040125f65db0fe3e24494b76ea986457d986"
        );

        let empty: MerkleTree = MerkleTree::from_leaves::<&[u8]>(&[]);
        assert_eq!(empty.root(), empty_root());
        assert_eq!(empty.leaf_count(), 0);
        assert!(empty.proof(0).is_none());

        // A leaf whose bytes are two node hashes still hashes as a leaf, not as their node.
        let mut forged = Vec::new();
        forged.extend_from_slice(&l);
        forged.extend_from_slice(&r);
        assert_ne!(leaf_hash(&forged), node_hash(&l, &r));
    }

    #[test]
    fn the_root_has_the_drawn_shape() {
        let leaves: [&[u8]; 3] = [b"a", b"b", b"c"];
        let tree = MerkleTree::from_leaves(&leaves);
        let (a, b, c) = (leaf_hash(b"a"), leaf_hash(b"b"), leaf_hash(b"c"));
        assert_eq!(tree.root(), node_hash(&node_hash(&a, &b), &c));

        let one = MerkleTree::from_leaves(&[b"x"]);
        assert_eq!(one.root(), leaf_hash(b"x"));

        let five: Vec<Vec<u8>> = (0..5u8).map(|i| vec![i]).collect();
        let tree = MerkleTree::from_leaves(&five);
        let h: Vec<Bytes32> = five.iter().map(|l| leaf_hash(l)).collect();
        let n01 = node_hash(&h[0], &h[1]);
        let n23 = node_hash(&h[2], &h[3]);
        assert_eq!(tree.root(), node_hash(&node_hash(&n01, &n23), &h[4]));
    }

    #[test]
    fn every_proof_verifies_for_every_tree_size() {
        for count in 1..=33u64 {
            let leaves: Vec<Vec<u8>> = (0..count).map(|i| i.to_be_bytes().to_vec()).collect();
            let tree = MerkleTree::from_leaves(&leaves);
            assert_eq!(tree.leaf_count(), count);
            let root = tree.root();
            for (i, leaf) in leaves.iter().enumerate() {
                let proof = tree.proof(i as u64).unwrap();
                assert!(
                    verify_proof(&root, count, leaf, &proof),
                    "count {count} leaf {i}"
                );
                assert!(!verify_proof(&root, count, b"other", &proof));
            }
            assert!(tree.proof(count).is_none());
        }
    }

    #[test]
    fn a_proof_is_refused_under_any_other_claim() {
        let leaves: Vec<Vec<u8>> = (0..6u8).map(|i| vec![i]).collect();
        let tree = MerkleTree::from_leaves(&leaves);
        let root = tree.root();
        let proof = tree.proof(4).unwrap();
        assert!(verify_proof(&root, 6, &leaves[4], &proof));

        // The verifier's own leaf count decides the path; a wrong count does not verify.
        assert!(!verify_proof(&root, 5, &leaves[4], &proof));
        assert!(!verify_proof(&root, 7, &leaves[4], &proof));
        assert!(!verify_proof(&root, 4, &leaves[4], &proof));

        // Another index, an extra sibling, a missing sibling, a changed sibling or root.
        let moved = MerkleProof {
            index: 5,
            ..proof.clone()
        };
        assert!(!verify_proof(&root, 6, &leaves[4], &moved));
        let mut long = proof.clone();
        long.siblings.push([0; 32]);
        assert!(!verify_proof(&root, 6, &leaves[4], &long));
        let mut short = proof.clone();
        short.siblings.pop();
        assert!(!verify_proof(&root, 6, &leaves[4], &short));
        let mut changed = proof.clone();
        changed.siblings[0][0] ^= 1;
        assert!(!verify_proof(&root, 6, &leaves[4], &changed));
        let mut other_root = root;
        other_root[31] ^= 1;
        assert!(!verify_proof(&other_root, 6, &leaves[4], &proof));
        let out_of_range = MerkleProof {
            index: 6,
            siblings: vec![],
        };
        assert!(!verify_proof(&root, 6, &leaves[4], &out_of_range));
        assert!(!verify_proof(&root, 0, &leaves[4], &proof));
    }

    #[test]
    fn an_interior_node_cannot_pass_as_a_leaf() {
        let leaves: Vec<Vec<u8>> = (0..4u8).map(|i| vec![i]).collect();
        let tree = MerkleTree::from_leaves(&leaves);
        let n01 = node_hash(&leaf_hash(&leaves[0]), &leaf_hash(&leaves[1]));
        let n23 = node_hash(&leaf_hash(&leaves[2]), &leaf_hash(&leaves[3]));
        // Claiming n01 is leaf 0 of a two-leaf tree with sibling n23 fails: the leaf is rehashed.
        let proof = MerkleProof {
            index: 0,
            siblings: vec![n23],
        };
        assert!(!verify_proof(&tree.root(), 2, &n01, &proof));
        // The same claim with the node passed as a pre-hashed leaf does reproduce the root, which
        // is why `verify_leaf_hash` takes only hashes made by `leaf_hash`.
        assert!(verify_leaf_hash(&tree.root(), 2, &n01, &proof));
    }

    #[test]
    fn payout_tree_sorts_verifies_and_refuses_bad_inputs() {
        assert_eq!(empty_payout_root(), sha256(&[0x06]));
        let empty = PayoutTree::build(Vec::new()).unwrap();
        assert_eq!(empty.root(), empty_payout_root());
        assert_eq!(empty.leaf_count(), 0);
        assert_eq!(empty.total(), 0);
        assert!(empty.proof_at(0).is_none());

        let a = PayoutLeaf {
            account: [0x11; 20],
            cumulative_amount: 100,
        };
        let b = PayoutLeaf {
            account: [0x22; 20],
            cumulative_amount: 250,
        };
        let c = PayoutLeaf {
            account: [0x33; 20],
            cumulative_amount: 500,
        };
        let t1 = PayoutTree::build([c, a, b]).unwrap();
        let t2 = PayoutTree::build([a, b, c]).unwrap();
        assert_eq!(t1.root(), t2.root());
        assert_eq!(t1.total(), 850);
        assert_eq!(t1.leaf_count(), 3);
        assert_eq!(t1.leaves(), &[a, b, c]);

        for leaf in [a, b, c] {
            let proof = t1.proof_for(&leaf.account).unwrap();
            assert!(verify_payout_proof(&t1.root(), 3, &proof));
            let mut wrong = proof.clone();
            wrong.leaf.cumulative_amount += 1;
            assert!(!verify_payout_proof(&t1.root(), 3, &wrong));
        }

        assert_eq!(
            PayoutTree::build([a, a]),
            Err(PayoutBuildError::DuplicateAccount)
        );
        assert_eq!(
            PayoutTree::build([PayoutLeaf {
                account: [0x01; 20],
                cumulative_amount: 0,
            }]),
            Err(PayoutBuildError::ZeroAmount)
        );
        assert_eq!(
            PayoutTree::build([
                PayoutLeaf {
                    account: [0x01; 20],
                    cumulative_amount: u128::MAX,
                },
                PayoutLeaf {
                    account: [0x02; 20],
                    cumulative_amount: 1,
                },
            ]),
            Err(PayoutBuildError::TotalOverflow)
        );
    }
}
