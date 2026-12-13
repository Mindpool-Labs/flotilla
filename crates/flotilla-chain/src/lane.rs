//! The settlement lanes and their signing domains.
//!
//! | lane | contract | EIP-712 domain |
//! |---|---|---|
//! | `inference` | `FlotillaSettlement` | `Flotilla`, version `1` |
//! | `bounty` | `FlotillaBountySettlement` | `FlotillaBounty`, version `1` |
//!
//! Both contracts share the anchor, payout root, claim and veto functions. Only the domain
//! separator tells them apart, so every command checks it before it acts.

use std::fmt;

use flotilla_protocol::eip712::Eip712Domain;
use flotilla_protocol::{format_hex, Address, Bytes32, SettlementDomain};

use crate::client::{ChainError, SettlementChain};

/// A settlement lane.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, clap::ValueEnum)]
pub enum Lane {
    /// Metered inference receipts.
    #[default]
    Inference,
    /// Verifiable bounty awards.
    Bounty,
}

impl fmt::Display for Lane {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Lane::Inference => "inference",
            Lane::Bounty => "bounty",
        })
    }
}

impl Lane {
    /// The domain separator of this lane's contract at `contract` on `chain_id`.
    pub fn domain_separator(self, chain_id: u64, contract: Address) -> Bytes32 {
        match self {
            Lane::Inference => Eip712Domain {
                chain_id,
                verifying_contract: contract,
            }
            .domain_separator(),
            Lane::Bounty => {
                SettlementDomain::flotilla_bounty(chain_id, contract).domain_separator()
            }
        }
    }
}

/// A contract that is not the lane it was addressed as.
#[derive(Debug, thiserror::Error)]
pub enum LaneError {
    /// A chain read failed.
    #[error(transparent)]
    Chain(#[from] ChainError),
    /// The contract's domain separator is not the lane's.
    #[error("the contract domain separator is {}, but the {lane} lane requires {}", format_hex(.onchain), format_hex(.expected))]
    Domain {
        /// The lane the command was given.
        lane: Lane,
        /// The separator the contract reports.
        onchain: Bytes32,
        /// The lane's separator.
        expected: Bytes32,
    },
}

/// Fails unless the contract behind `chain` reports `lane`'s domain separator.
pub async fn ensure_lane<C: SettlementChain>(chain: &C, lane: Lane) -> Result<(), LaneError> {
    let expected = lane.domain_separator(chain.expected_chain_id(), chain.settlement_contract());
    let onchain = chain.domain_separator().await?;
    if onchain != expected {
        return Err(LaneError::Domain {
            lane,
            onchain,
            expected,
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::{MockChain, CHAIN_ID, CONTRACT};

    #[tokio::test]
    async fn each_lane_accepts_only_its_own_domain() {
        let chain = MockChain::new(CHAIN_ID, CONTRACT, 10);
        ensure_lane(&chain, Lane::Inference).await.unwrap();
        assert!(matches!(
            ensure_lane(&chain, Lane::Bounty).await,
            Err(LaneError::Domain {
                lane: Lane::Bounty,
                ..
            })
        ));
        chain.with(|s| s.domain_separator = Lane::Bounty.domain_separator(CHAIN_ID, CONTRACT));
        ensure_lane(&chain, Lane::Bounty).await.unwrap();
        assert!(ensure_lane(&chain, Lane::Inference).await.is_err());
        assert_ne!(
            Lane::Inference.domain_separator(CHAIN_ID, CONTRACT),
            Lane::Bounty.domain_separator(CHAIN_ID, CONTRACT)
        );
    }
}
