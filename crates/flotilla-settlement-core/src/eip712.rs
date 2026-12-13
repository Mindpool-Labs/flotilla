use crate::{keccak256, Address, Bytes32};
use serde::{Deserialize, Serialize};
use std::borrow::Cow;
/// The type string of the domain.
pub const DOMAIN_TYPE: &str =
    "EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)";

/// The `name` field of the domain.
pub const DOMAIN_NAME: &str = "Flotilla";

/// The `version` field of the domain.
pub const DOMAIN_VERSION: &str = "2";

/// The EIP-712 domain every Flotilla signature is made under.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Eip712Domain {
    /// Protocol name.
    pub name: Cow<'static, str>,
    /// Protocol version.
    pub version: Cow<'static, str>,
    /// The EVM chain the signatures are for.
    pub chain_id: u64,
    /// The contract that verifies the signatures.
    #[serde(with = "crate::types::serde_hex::fixed")]
    pub verifying_contract: Address,
}

impl Eip712Domain {
    /// The inference vault domain.
    pub fn flotilla_inference(chain_id: u64, verifying_contract: Address) -> Self {
        Self {
            name: DOMAIN_NAME.into(),
            version: DOMAIN_VERSION.into(),
            chain_id,
            verifying_contract,
        }
    }
    /// The bounty vault domain.
    pub fn flotilla_bounty(chain_id: u64, verifying_contract: Address) -> Self {
        Self {
            name: "FlotillaBounty".into(),
            version: "1".into(),
            chain_id,
            verifying_contract,
        }
    }

    /// The domain separator: the struct hash of the domain.
    pub fn domain_separator(&self) -> Bytes32 {
        let mut enc = Encoder::new(DOMAIN_TYPE);
        enc.word(keccak256(self.name.as_bytes()));
        enc.word(keccak256(self.version.as_bytes()));
        enc.uint(self.chain_id);
        enc.address(&self.verifying_contract);
        enc.finish()
    }

    /// The digest a signer signs for a struct with the hash `struct_hash` in this domain.
    pub fn signing_digest(&self, struct_hash: &Bytes32) -> Bytes32 {
        let mut bytes = [0u8; 66];
        bytes[0] = 0x19;
        bytes[1] = 0x01;
        bytes[2..34].copy_from_slice(&self.domain_separator());
        bytes[34..].copy_from_slice(struct_hash);
        keccak256(&bytes)
    }
}

/// The type hash of a type string: `keccak256` of the string.
pub fn type_hash(type_string: &str) -> Bytes32 {
    keccak256(type_string.as_bytes())
}

/// Builds `keccak256(typeHash || field words...)`, each field one 32-byte ABI word.
pub struct Encoder {
    bytes: Vec<u8>,
}

impl Encoder {
    /// Start with the type hash.
    pub fn new(type_string: &str) -> Self {
        let mut bytes = Vec::with_capacity(32 * 12);
        bytes.extend_from_slice(&type_hash(type_string));
        Self { bytes }
    }

    /// Append a fixed word.
    pub fn word(&mut self, word: Bytes32) {
        self.bytes.extend_from_slice(&word);
    }

    /// Append a zero-padded integer.
    pub fn uint(&mut self, value: u64) {
        let mut word = [0u8; 32];
        word[24..].copy_from_slice(&value.to_be_bytes());
        self.bytes.extend_from_slice(&word);
    }

    /// Append a zero-padded account.
    pub fn address(&mut self, address: &Address) {
        let mut word = [0u8; 32];
        word[12..].copy_from_slice(address);
        self.bytes.extend_from_slice(&word);
    }

    /// Hash the encoded words.
    pub fn finish(self) -> Bytes32 {
        keccak256(&self.bytes)
    }
}
