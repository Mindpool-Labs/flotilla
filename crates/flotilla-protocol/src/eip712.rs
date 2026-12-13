//! EIP-712 typed-data hashing for the records Flotilla signs.
//!
//! Every hash here is the one a Solidity contract computes with `abi.encode` and `keccak256`
//! over the same type strings, so a signature made here verifies on chain unchanged.
//!
//! ```text
//! signing digest = keccak256(0x19 0x01 || domainSeparator || structHash)
//! ```
//!
//! A `string` field enters a struct hash as `keccak256` of its UTF-8 bytes. That is why the
//! receipt's type string names `modelHash` and `consumerHash` as `bytes32`: the signed struct
//! holds the hash, and [`Receipt`] holds the text it is the hash of.

use serde::{Deserialize, Serialize};

use crate::types::{keccak256, Address, Bytes32, ModelId, PrivacyClass};

pub use flotilla_settlement_core::{
    type_hash, Eip712Domain as SettlementDomain, Encoder, DOMAIN_NAME, DOMAIN_TYPE, DOMAIN_VERSION,
};
/// The type string of a receipt.
pub const RECEIPT_TYPE: &str = "Receipt(uint64 epoch,bytes32 jobHash,bytes32 modelHash,uint8 privacyClass,uint64 inputTokens,uint64 outputTokens,address provider,bytes32 consumerHash,address coordinator,uint64 startedAt,uint64 completedAt)";

/// The type string of a coordinator's countersignature over a receipt.
pub const COUNTERSIGNATURE_TYPE: &str = "Countersignature(bytes32 receiptStructHash)";

/// The type string of a provider's session registration.
pub const SESSION_AUTH_TYPE: &str = "SessionAuth(bytes32 sessionId,bytes32 nonce,address provider,address coordinator,uint8 classClaim)";

/// The type string of a coordinator's answer to a session registration.
pub const SESSION_ACK_TYPE: &str = "SessionAck(bytes32 sessionId,bytes32 nonce,address provider,address coordinator,uint8 acceptedClass)";

/// The longest consumer identifier a receipt may hold, in bytes.
pub const MAX_CONSUMER_ID_BYTES: usize = 128;

/// The EIP-712 domain every Flotilla signature is made under.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Eip712Domain {
    /// The EVM chain the signatures are for.
    pub chain_id: u64,
    /// The contract that verifies the signatures.
    #[serde(with = "crate::types::serde_hex::fixed")]
    pub verifying_contract: Address,
}

impl Eip712Domain {
    /// The domain separator: the struct hash of the domain.
    pub fn domain_separator(&self) -> Bytes32 {
        self.settlement_domain().domain_separator()
    }
    /// The parameterized domain for this inference vault.
    pub fn settlement_domain(&self) -> SettlementDomain {
        SettlementDomain::flotilla_inference(self.chain_id, self.verifying_contract)
    }
    /// Compute the inference signing digest.
    pub fn signing_digest(&self, struct_hash: &Bytes32) -> Bytes32 {
        self.settlement_domain().signing_digest(struct_hash)
    }
}
/// A receipt field that breaks a rule every receipt must keep.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ReceiptError {
    /// The provider and the coordinator are one account.
    #[error("the provider and the coordinator must be different accounts")]
    SameParty,
    /// The job completed before it started.
    #[error("completed_at is earlier than started_at")]
    CompletedBeforeStarted,
    /// The consumer identifier is empty.
    #[error("the consumer identifier must not be empty")]
    EmptyConsumer,
    /// The consumer identifier is longer than [`MAX_CONSUMER_ID_BYTES`].
    #[error("the consumer identifier must be at most 128 bytes")]
    ConsumerTooLong,
}

/// The record of one completed job, signed by the provider and countersigned by the
/// coordinator.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Receipt {
    /// The accounting epoch the job belongs to.
    pub epoch: u64,
    /// The unique hash of the job.
    #[serde(with = "crate::types::serde_hex::fixed")]
    pub job_hash: Bytes32,
    /// The model that ran the job.
    pub model_id: ModelId,
    /// The privacy class the job ran at.
    pub privacy_class: PrivacyClass,
    /// The number of prompt tokens.
    pub input_tokens: u64,
    /// The number of generated tokens.
    pub output_tokens: u64,
    /// The provider that ran the job.
    #[serde(with = "crate::types::serde_hex::fixed")]
    pub provider: Address,
    /// The consumer's account identifier. The signed struct holds its `keccak256`.
    pub consumer_id: String,
    /// The coordinator that routed the job.
    #[serde(with = "crate::types::serde_hex::fixed")]
    pub coordinator: Address,
    /// When the job started, in seconds since the Unix epoch.
    pub started_at: u64,
    /// When the job completed, in seconds since the Unix epoch.
    pub completed_at: u64,
}

impl Receipt {
    /// Checks the rules every receipt must keep.
    pub fn validate(&self) -> Result<(), ReceiptError> {
        if self.provider == self.coordinator {
            return Err(ReceiptError::SameParty);
        }
        if self.completed_at < self.started_at {
            return Err(ReceiptError::CompletedBeforeStarted);
        }
        if self.consumer_id.is_empty() {
            return Err(ReceiptError::EmptyConsumer);
        }
        if self.consumer_id.len() > MAX_CONSUMER_ID_BYTES {
            return Err(ReceiptError::ConsumerTooLong);
        }
        Ok(())
    }

    /// The `keccak256` of the model identifier, as the signed struct holds it.
    pub fn model_hash(&self) -> Bytes32 {
        keccak256(self.model_id.as_str().as_bytes())
    }

    /// The `keccak256` of the consumer identifier, as the signed struct holds it.
    pub fn consumer_hash(&self) -> Bytes32 {
        keccak256(self.consumer_id.as_bytes())
    }

    /// The EIP-712 struct hash of the receipt.
    pub fn struct_hash(&self) -> Bytes32 {
        let mut enc = Encoder::new(RECEIPT_TYPE);
        enc.uint(self.epoch);
        enc.word(self.job_hash);
        enc.word(self.model_hash());
        enc.uint(u64::from(self.privacy_class.as_u8()));
        enc.uint(self.input_tokens);
        enc.uint(self.output_tokens);
        enc.address(&self.provider);
        enc.word(self.consumer_hash());
        enc.address(&self.coordinator);
        enc.uint(self.started_at);
        enc.uint(self.completed_at);
        enc.finish()
    }

    /// The digest the provider signs.
    pub fn signing_digest(&self, domain: &Eip712Domain) -> Bytes32 {
        domain.signing_digest(&self.struct_hash())
    }

    /// The struct hash of the countersignature over this receipt.
    pub fn countersignature_struct_hash(&self) -> Bytes32 {
        let mut enc = Encoder::new(COUNTERSIGNATURE_TYPE);
        enc.word(self.struct_hash());
        enc.finish()
    }

    /// The digest the coordinator signs to countersign this receipt.
    pub fn countersignature_digest(&self, domain: &Eip712Domain) -> Bytes32 {
        domain.signing_digest(&self.countersignature_struct_hash())
    }
}

/// A provider's signed claim to a session the coordinator opened.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionAuth {
    /// The session identifier the coordinator issued.
    #[serde(with = "crate::types::serde_hex::fixed")]
    pub session_id: Bytes32,
    /// The one-time nonce the coordinator issued.
    #[serde(with = "crate::types::serde_hex::fixed")]
    pub nonce: Bytes32,
    /// The provider account.
    #[serde(with = "crate::types::serde_hex::fixed")]
    pub provider: Address,
    /// The coordinator account.
    #[serde(with = "crate::types::serde_hex::fixed")]
    pub coordinator: Address,
    /// The highest class the provider claims to serve.
    pub class_claim: PrivacyClass,
}

impl SessionAuth {
    /// The EIP-712 struct hash.
    pub fn struct_hash(&self) -> Bytes32 {
        let mut enc = Encoder::new(SESSION_AUTH_TYPE);
        enc.word(self.session_id);
        enc.word(self.nonce);
        enc.address(&self.provider);
        enc.address(&self.coordinator);
        enc.uint(u64::from(self.class_claim.as_u8()));
        enc.finish()
    }

    /// The digest the provider signs.
    pub fn signing_digest(&self, domain: &Eip712Domain) -> Bytes32 {
        domain.signing_digest(&self.struct_hash())
    }
}

/// A coordinator's signed acceptance of a session, at the class it accepts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionAck {
    /// The session identifier.
    #[serde(with = "crate::types::serde_hex::fixed")]
    pub session_id: Bytes32,
    /// The nonce the provider signed.
    #[serde(with = "crate::types::serde_hex::fixed")]
    pub nonce: Bytes32,
    /// The provider account.
    #[serde(with = "crate::types::serde_hex::fixed")]
    pub provider: Address,
    /// The coordinator account.
    #[serde(with = "crate::types::serde_hex::fixed")]
    pub coordinator: Address,
    /// The highest class the coordinator lets the session serve.
    pub accepted_class: PrivacyClass,
}

impl SessionAck {
    /// The EIP-712 struct hash.
    pub fn struct_hash(&self) -> Bytes32 {
        let mut enc = Encoder::new(SESSION_ACK_TYPE);
        enc.word(self.session_id);
        enc.word(self.nonce);
        enc.address(&self.provider);
        enc.address(&self.coordinator);
        enc.uint(u64::from(self.accepted_class.as_u8()));
        enc.finish()
    }

    /// The digest the coordinator signs.
    pub fn signing_digest(&self, domain: &Eip712Domain) -> Bytes32 {
        domain.signing_digest(&self.struct_hash())
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::types::parse_hex_fixed;

    pub(crate) fn sample_receipt() -> Receipt {
        Receipt {
            epoch: 7,
            job_hash: [0x11; 32],
            model_id: ModelId::new("llama-3.1-8b-instruct").unwrap(),
            privacy_class: PrivacyClass::P0,
            input_tokens: 120,
            output_tokens: 345,
            provider: [0xaa; 20],
            consumer_id: "consumer-1".to_owned(),
            coordinator: [0xcc; 20],
            started_at: 1_700_000_000,
            completed_at: 1_700_000_009,
        }
    }

    /// The domain separator from the example in the EIP-712 specification ("Ether Mail").
    #[test]
    fn the_published_domain_separator_reproduces() {
        let mut enc = Encoder::new(DOMAIN_TYPE);
        enc.word(keccak256(b"Ether Mail"));
        enc.word(keccak256(b"1"));
        enc.uint(1);
        enc.address(&parse_hex_fixed("0xCcCCccccCCCCcCCCCCCcCcCccCcCCCcCcccccccC").unwrap());
        assert_eq!(
            hex::encode(enc.finish()),
            "f2cee375fa42b42143804025fc449deafd50cc031ca257e0b194a650a912090f"
        );
    }

    /// The struct hash and signing digest from the example in the EIP-712 specification.
    #[test]
    fn the_published_mail_digest_reproduces() {
        let person = "Person(string name,address wallet)";
        let mail = "Mail(Person from,Person to,string contents)Person(string name,address wallet)";
        let person_hash = |name: &str, wallet: &str| {
            let mut enc = Encoder::new(person);
            enc.word(keccak256(name.as_bytes()));
            enc.address(&parse_hex_fixed(wallet).unwrap());
            enc.finish()
        };
        let mut enc = Encoder::new(mail);
        enc.word(person_hash(
            "Cow",
            "0xCD2a3d9F938E13CD947Ec05AbC7FE734Df8DD826",
        ));
        enc.word(person_hash(
            "Bob",
            "0xbBbBBBBbbBBBbbbBbbBbbbbBBbBbbbbBbBbbBBbB",
        ));
        enc.word(keccak256(b"Hello, Bob!"));
        let struct_hash = enc.finish();
        assert_eq!(
            hex::encode(struct_hash),
            "c52c0ee5d84264471806290a3f2c4cecfc5490626bf912d01f240d7a274b371e"
        );

        let mut domain = Encoder::new(DOMAIN_TYPE);
        domain.word(keccak256(b"Ether Mail"));
        domain.word(keccak256(b"1"));
        domain.uint(1);
        domain.address(&parse_hex_fixed("0xCcCCccccCCCCcCCCCCCcCcCccCcCCCcCcccccccC").unwrap());
        let separator = domain.finish();
        let mut bytes = vec![0x19, 0x01];
        bytes.extend_from_slice(&separator);
        bytes.extend_from_slice(&struct_hash);
        assert_eq!(
            hex::encode(keccak256(&bytes)),
            "be609aee343fb3c4b28e1df9e632fca64fcfaede20f02e86244efddf30957bd2"
        );
    }

    #[test]
    fn the_flotilla_domain_uses_its_name_and_version() {
        let domain = Eip712Domain {
            chain_id: 137,
            verifying_contract: [0x42; 20],
        };
        let mut expected = Vec::new();
        expected.extend_from_slice(&keccak256(DOMAIN_TYPE.as_bytes()));
        expected.extend_from_slice(&keccak256(b"Flotilla"));
        expected.extend_from_slice(&keccak256(b"2"));
        let mut chain = [0u8; 32];
        chain[31] = 137;
        expected.extend_from_slice(&chain);
        let mut contract = [0u8; 32];
        contract[12..].copy_from_slice(&[0x42; 20]);
        expected.extend_from_slice(&contract);
        assert_eq!(domain.domain_separator(), keccak256(&expected));

        let other_chain = Eip712Domain {
            chain_id: 1,
            ..domain
        };
        assert_ne!(domain.domain_separator(), other_chain.domain_separator());
        let other_contract = Eip712Domain {
            verifying_contract: [0x43; 20],
            ..domain
        };
        assert_ne!(domain.domain_separator(), other_contract.domain_separator());
    }

    #[test]
    fn the_receipt_struct_hash_encodes_every_field_in_order() {
        let r = sample_receipt();
        let mut expected = Vec::new();
        let uint = |v: u64| {
            let mut w = [0u8; 32];
            w[24..].copy_from_slice(&v.to_be_bytes());
            w
        };
        let addr = |a: [u8; 20]| {
            let mut w = [0u8; 32];
            w[12..].copy_from_slice(&a);
            w
        };
        expected.extend_from_slice(&keccak256(RECEIPT_TYPE.as_bytes()));
        expected.extend_from_slice(&uint(7));
        expected.extend_from_slice(&[0x11; 32]);
        expected.extend_from_slice(&keccak256(b"llama-3.1-8b-instruct"));
        expected.extend_from_slice(&uint(0));
        expected.extend_from_slice(&uint(120));
        expected.extend_from_slice(&uint(345));
        expected.extend_from_slice(&addr([0xaa; 20]));
        expected.extend_from_slice(&keccak256(b"consumer-1"));
        expected.extend_from_slice(&addr([0xcc; 20]));
        expected.extend_from_slice(&uint(1_700_000_000));
        expected.extend_from_slice(&uint(1_700_000_009));
        assert_eq!(expected.len(), 32 * 12);
        assert_eq!(r.struct_hash(), keccak256(&expected));
    }

    #[test]
    fn every_receipt_field_changes_the_struct_hash() {
        let base = sample_receipt();
        let h = base.struct_hash();
        let variants: Vec<Receipt> = vec![
            Receipt {
                epoch: 8,
                ..base.clone()
            },
            Receipt {
                job_hash: [0x12; 32],
                ..base.clone()
            },
            Receipt {
                model_id: ModelId::new("other").unwrap(),
                ..base.clone()
            },
            Receipt {
                privacy_class: PrivacyClass::P1,
                ..base.clone()
            },
            Receipt {
                input_tokens: 121,
                ..base.clone()
            },
            Receipt {
                output_tokens: 346,
                ..base.clone()
            },
            Receipt {
                provider: [0xab; 20],
                ..base.clone()
            },
            Receipt {
                consumer_id: "consumer-2".into(),
                ..base.clone()
            },
            Receipt {
                coordinator: [0xcd; 20],
                ..base.clone()
            },
            Receipt {
                started_at: 1_699_999_999,
                ..base.clone()
            },
            Receipt {
                completed_at: 1_700_000_010,
                ..base.clone()
            },
        ];
        for v in variants {
            assert_ne!(v.struct_hash(), h, "{v:?}");
        }
    }

    #[test]
    fn the_countersignature_wraps_the_receipt_struct_hash() {
        let r = sample_receipt();
        assert_eq!(
            hex::encode(r.struct_hash()),
            "5299058bfec01cc26fea4decc45cd913e7a6256ea5edd302133aa1079d493027"
        );
        let mut expected = Vec::new();
        expected.extend_from_slice(&keccak256(COUNTERSIGNATURE_TYPE.as_bytes()));
        expected.extend_from_slice(&r.struct_hash());
        assert_eq!(r.countersignature_struct_hash(), keccak256(&expected));
        let domain = Eip712Domain {
            chain_id: 137,
            verifying_contract: [1; 20],
        };
        assert_ne!(
            r.signing_digest(&domain),
            r.countersignature_digest(&domain)
        );
    }

    #[test]
    fn session_structs_encode_their_fields() {
        let auth = SessionAuth {
            session_id: [1; 32],
            nonce: [2; 32],
            provider: [3; 20],
            coordinator: [4; 20],
            class_claim: PrivacyClass::P1,
        };
        let mut expected = Vec::new();
        expected.extend_from_slice(&keccak256(SESSION_AUTH_TYPE.as_bytes()));
        expected.extend_from_slice(&[1; 32]);
        expected.extend_from_slice(&[2; 32]);
        let mut w = [0u8; 32];
        w[12..].copy_from_slice(&[3; 20]);
        expected.extend_from_slice(&w);
        w[12..].copy_from_slice(&[4; 20]);
        expected.extend_from_slice(&w);
        let mut c = [0u8; 32];
        c[31] = 1;
        expected.extend_from_slice(&c);
        assert_eq!(auth.struct_hash(), keccak256(&expected));

        let ack = SessionAck {
            session_id: auth.session_id,
            nonce: auth.nonce,
            provider: auth.provider,
            coordinator: auth.coordinator,
            accepted_class: PrivacyClass::P1,
        };
        assert_ne!(
            ack.struct_hash(),
            auth.struct_hash(),
            "the type hash separates them"
        );
    }

    #[test]
    fn receipt_validation_refuses_each_broken_rule() {
        let ok = sample_receipt();
        assert_eq!(ok.validate(), Ok(()));
        let same = Receipt {
            coordinator: ok.provider,
            ..ok.clone()
        };
        assert_eq!(same.validate(), Err(ReceiptError::SameParty));
        let backwards = Receipt {
            completed_at: ok.started_at - 1,
            ..ok.clone()
        };
        assert_eq!(
            backwards.validate(),
            Err(ReceiptError::CompletedBeforeStarted)
        );
        let instant = Receipt {
            completed_at: ok.started_at,
            ..ok.clone()
        };
        assert_eq!(instant.validate(), Ok(()));
        let empty = Receipt {
            consumer_id: String::new(),
            ..ok.clone()
        };
        assert_eq!(empty.validate(), Err(ReceiptError::EmptyConsumer));
        let max = Receipt {
            consumer_id: "c".repeat(128),
            ..ok.clone()
        };
        assert_eq!(max.validate(), Ok(()));
        let long = Receipt {
            consumer_id: "c".repeat(129),
            ..ok
        };
        assert_eq!(long.validate(), Err(ReceiptError::ConsumerTooLong));
    }

    #[test]
    fn receipts_serialize_with_hex_words_and_refuse_unknown_fields() {
        let r = sample_receipt();
        let json = serde_json::to_value(&r).unwrap();
        assert_eq!(json["job_hash"], format!("0x{}", "11".repeat(32)));
        assert_eq!(json["provider"], format!("0x{}", "aa".repeat(20)));
        assert_eq!(json["privacy_class"], "p0");
        let back: Receipt = serde_json::from_value(json.clone()).unwrap();
        assert_eq!(back, r);
        let mut extra = json;
        extra["surprise"] = serde_json::json!(1);
        assert!(serde_json::from_value::<Receipt>(extra).is_err());
    }
}
