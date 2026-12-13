//! Shared value types: addresses, 32-byte words, privacy classes, model identifiers, hex text,
//! account names and the two hash functions the protocol uses.

use std::fmt;

pub use flotilla_settlement_core::{
    format_hex, format_hex_slice, keccak256, serde_hex, sha256, Address, Bytes32, HexError,
};
use serde::{Deserialize, Serialize};
/// The longest model identifier, in bytes.
pub const MAX_MODEL_ID_BYTES: usize = 128;

/// A text value that is not in the form the protocol requires.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum FormatError {
    /// Hex text does not start with `0x`.
    #[error("hex text must start with 0x")]
    MissingPrefix,
    /// Hex text holds a character that is not a hex digit.
    #[error("hex text holds a character that is not a hex digit")]
    NotHex,
    /// Hex text does not decode to the required number of bytes.
    #[error("hex text decodes to {actual} bytes, but {expected} bytes are required")]
    Length {
        /// The number of bytes required.
        expected: usize,
        /// The number of bytes the text holds (rounded down for an odd digit count).
        actual: usize,
    },
    /// A model identifier is empty.
    #[error("a model identifier must not be empty")]
    EmptyModelId,
    /// A model identifier is longer than [`MAX_MODEL_ID_BYTES`].
    #[error("a model identifier must be at most 128 bytes")]
    ModelIdTooLong,
    /// A model identifier holds whitespace, a control byte or a non-ASCII byte.
    #[error("a model identifier must be printable ASCII with no whitespace")]
    ModelIdCharacter,
}

/// The privacy class of a job, and the highest class a provider session may serve.
///
/// `P0` is plaintext inference on a provider's hardware. `P1` is a stricter class. A session
/// accepted at a class may serve jobs at that class or any lower class, so the order is
/// meaningful: `P0 < P1`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
#[repr(u8)]
pub enum PrivacyClass {
    /// Plaintext inference.
    P0 = 0,
    /// The stricter class.
    P1 = 1,
}

impl PrivacyClass {
    /// Every class, lowest first.
    pub const ALL: [PrivacyClass; 2] = [PrivacyClass::P0, PrivacyClass::P1];

    /// The `uint8` value this class has inside a signed EIP-712 struct.
    pub fn as_u8(self) -> u8 {
        self as u8
    }

    /// The lowercase name this class has on the wire (`"p0"` or `"p1"`).
    pub fn as_str(self) -> &'static str {
        match self {
            PrivacyClass::P0 => "p0",
            PrivacyClass::P1 => "p1",
        }
    }

    /// Parses the lowercase wire name. Any other spelling is refused.
    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "p0" => Some(PrivacyClass::P0),
            "p1" => Some(PrivacyClass::P1),
            _ => None,
        }
    }
}

impl fmt::Display for PrivacyClass {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A model identifier: 1 to 128 bytes of printable ASCII with no whitespace.
///
/// The value is checked when it is built and when it is deserialized, so a `ModelId` that
/// exists is always well formed.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct ModelId(String);

impl ModelId {
    /// Checks `text` and returns it as a model identifier.
    pub fn new(text: impl Into<String>) -> Result<Self, FormatError> {
        let text = text.into();
        if text.is_empty() {
            return Err(FormatError::EmptyModelId);
        }
        if text.len() > MAX_MODEL_ID_BYTES {
            return Err(FormatError::ModelIdTooLong);
        }
        if !text.bytes().all(|b| b.is_ascii_graphic()) {
            return Err(FormatError::ModelIdCharacter);
        }
        Ok(Self(text))
    }

    /// The identifier text.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for ModelId {
    type Error = FormatError;

    fn try_from(text: String) -> Result<Self, Self::Error> {
        Self::new(text)
    }
}

impl From<ModelId> for String {
    fn from(id: ModelId) -> Self {
        id.0
    }
}

impl fmt::Display for ModelId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl From<HexError> for FormatError {
    fn from(error: HexError) -> Self {
        match error {
            HexError::MissingPrefix => Self::MissingPrefix,
            HexError::NotHex => Self::NotHex,
            HexError::Length { expected, actual } => Self::Length { expected, actual },
        }
    }
}
/// Parses `0x`-prefixed hex text into exactly `N` bytes.
///
/// The prefix is required and must be lowercase `0x`. The digits may be upper or lower case.
/// The text must hold exactly `2 * N` digits.
pub fn parse_hex_fixed<const N: usize>(s: &str) -> Result<[u8; N], FormatError> {
    flotilla_settlement_core::parse_hex_fixed(s).map_err(Into::into)
}
/// Parses `0x`-prefixed hex text of any even length into bytes.
pub fn parse_hex_vec(s: &str) -> Result<Vec<u8>, FormatError> {
    flotilla_settlement_core::parse_hex_vec(s).map_err(Into::into)
}
/// The CAIP-10 account name of an EVM address: `eip155:<chain_id>:0x<lowercase hex>`.
pub fn caip10(chain_id: u64, addr: Address) -> String {
    format!("eip155:{chain_id}:{}", format_hex(&addr))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn privacy_classes_order_and_spell_lowercase() {
        assert!(PrivacyClass::P0 < PrivacyClass::P1);
        assert_eq!(PrivacyClass::P0.as_u8(), 0);
        assert_eq!(PrivacyClass::P1.as_u8(), 1);
        assert_eq!(serde_json::to_string(&PrivacyClass::P0).unwrap(), "\"p0\"");
        assert_eq!(serde_json::to_string(&PrivacyClass::P1).unwrap(), "\"p1\"");
        assert_eq!(
            serde_json::from_str::<PrivacyClass>("\"p1\"").unwrap(),
            PrivacyClass::P1
        );
        assert!(serde_json::from_str::<PrivacyClass>("\"P1\"").is_err());
        assert!(serde_json::from_str::<PrivacyClass>("\"p2\"").is_err());
        assert_eq!(PrivacyClass::parse("p0"), Some(PrivacyClass::P0));
        assert_eq!(PrivacyClass::parse("P0"), None);
    }

    #[test]
    fn model_ids_are_checked() {
        assert_eq!(
            ModelId::new("llama-3.1-8b:q4").unwrap().as_str(),
            "llama-3.1-8b:q4"
        );
        assert_eq!(ModelId::new(""), Err(FormatError::EmptyModelId));
        assert_eq!(ModelId::new("a b"), Err(FormatError::ModelIdCharacter));
        assert_eq!(ModelId::new("a\tb"), Err(FormatError::ModelIdCharacter));
        assert_eq!(ModelId::new("a\u{7f}"), Err(FormatError::ModelIdCharacter));
        assert_eq!(ModelId::new("modèle"), Err(FormatError::ModelIdCharacter));
        assert!(ModelId::new("x".repeat(128)).is_ok());
        assert_eq!(
            ModelId::new("x".repeat(129)),
            Err(FormatError::ModelIdTooLong)
        );
    }

    #[test]
    fn model_ids_are_checked_when_deserialized() {
        let id: ModelId = serde_json::from_str("\"m-1\"").unwrap();
        assert_eq!(id.as_str(), "m-1");
        assert_eq!(serde_json::to_string(&id).unwrap(), "\"m-1\"");
        assert!(serde_json::from_str::<ModelId>("\"\"").is_err());
        assert!(serde_json::from_str::<ModelId>("\"has space\"").is_err());
    }

    #[test]
    fn fixed_hex_is_strict() {
        assert_eq!(parse_hex_fixed::<2>("0x0aFf").unwrap(), [0x0a, 0xff]);
        assert_eq!(
            parse_hex_fixed::<2>("0aff"),
            Err(FormatError::MissingPrefix)
        );
        assert_eq!(
            parse_hex_fixed::<2>("0X0aff"),
            Err(FormatError::MissingPrefix)
        );
        assert_eq!(
            parse_hex_fixed::<2>("0x0a"),
            Err(FormatError::Length {
                expected: 2,
                actual: 1
            })
        );
        assert_eq!(
            parse_hex_fixed::<2>("0x0aff00"),
            Err(FormatError::Length {
                expected: 2,
                actual: 3
            })
        );
        assert!(parse_hex_fixed::<2>("0x0af").is_err());
        assert_eq!(parse_hex_fixed::<2>("0x0agf"), Err(FormatError::NotHex));
        assert_eq!(parse_hex_fixed::<2>("0x+aff"), Err(FormatError::NotHex));
        assert_eq!(format_hex(&[0x0a, 0xff]), "0x0aff");
        assert_eq!(format_hex(&[0u8; 0]), "0x");
    }

    #[test]
    fn caip10_names_an_eip155_account() {
        let mut addr = [0u8; 20];
        addr[19] = 0xab;
        assert_eq!(
            caip10(137, addr),
            "eip155:137:0x00000000000000000000000000000000000000ab"
        );
    }

    #[test]
    fn hashes_match_published_values() {
        assert_eq!(
            hex::encode(keccak256(b"")),
            "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"
        );
        assert_eq!(
            hex::encode(sha256(b"")),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            hex::encode(sha256(b"abc")),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn serde_hex_round_trips() {
        #[derive(Debug, PartialEq, Serialize, Deserialize)]
        struct Holder {
            #[serde(with = "serde_hex::fixed")]
            word: [u8; 4],
            #[serde(with = "serde_hex::vec")]
            bytes: Vec<u8>,
        }
        let holder = Holder {
            word: [1, 2, 3, 4],
            bytes: vec![0xde, 0xad],
        };
        let json = serde_json::to_string(&holder).unwrap();
        assert_eq!(json, r#"{"word":"0x01020304","bytes":"0xdead"}"#);
        assert_eq!(serde_json::from_str::<Holder>(&json).unwrap(), holder);
        assert!(serde_json::from_str::<Holder>(r#"{"word":"0x010203","bytes":"0x"}"#).is_err());
        assert!(serde_json::from_str::<Holder>(r#"{"word":"0x01020304","bytes":"dead"}"#).is_err());
    }
}
