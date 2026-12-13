use sha2::Digest as _;

/// A 20-byte EVM account address.
pub type Address = [u8; 20];

/// A 32-byte word: a hash, a session identifier or a nonce.
pub type Bytes32 = [u8; 32];

/// A text value that is not in the form the protocol requires.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum HexError {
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
}
/// Parses `0x`-prefixed hex text into exactly `N` bytes.
///
/// The prefix is required and must be lowercase `0x`. The digits may be upper or lower case.
/// The text must hold exactly `2 * N` digits.
pub fn parse_hex_fixed<const N: usize>(s: &str) -> Result<[u8; N], HexError> {
    let digits = s.strip_prefix("0x").ok_or(HexError::MissingPrefix)?;
    if !digits.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(HexError::NotHex);
    }
    if digits.len() != 2 * N {
        return Err(HexError::Length {
            expected: N,
            actual: digits.len() / 2,
        });
    }
    let mut out = [0u8; N];
    hex::decode_to_slice(digits, &mut out).map_err(|_| HexError::NotHex)?;
    Ok(out)
}

/// Parses `0x`-prefixed hex text of any even length into bytes.
pub fn parse_hex_vec(s: &str) -> Result<Vec<u8>, HexError> {
    let digits = s.strip_prefix("0x").ok_or(HexError::MissingPrefix)?;
    if !digits.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(HexError::NotHex);
    }
    hex::decode(digits).map_err(|_| HexError::NotHex)
}

/// Formats `N` bytes as `0x` followed by lowercase hex.
pub fn format_hex<const N: usize>(bytes: &[u8; N]) -> String {
    format_hex_slice(bytes)
}

/// Formats any byte slice as `0x` followed by lowercase hex.
pub fn format_hex_slice(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(2 + 2 * bytes.len());
    out.push_str("0x");
    out.push_str(&hex::encode(bytes));
    out
}

/// The Keccak-256 hash (the hash the EVM uses, not FIPS SHA3-256).
pub fn keccak256(bytes: &[u8]) -> Bytes32 {
    sha3::Keccak256::digest(bytes).into()
}

/// The SHA-256 hash.
pub fn sha256(bytes: &[u8]) -> Bytes32 {
    sha2::Sha256::digest(bytes).into()
}

/// Serde adapters that write bytes as `0x`-prefixed lowercase hex text.
///
/// Use them with `#[serde(with = "...")]` on fixed arrays and byte vectors, so wire JSON stays
/// readable.
pub mod serde_hex {
    /// For a fixed `[u8; N]` field.
    pub mod fixed {
        use serde::{Deserialize as _, Deserializer, Serializer};

        /// Writes the array as hex text.
        pub fn serialize<S: Serializer, const N: usize>(
            bytes: &[u8; N],
            serializer: S,
        ) -> Result<S::Ok, S::Error> {
            serializer.serialize_str(&crate::types::format_hex(bytes))
        }

        /// Reads hex text of exactly `N` bytes.
        pub fn deserialize<'de, D: Deserializer<'de>, const N: usize>(
            deserializer: D,
        ) -> Result<[u8; N], D::Error> {
            let text = std::borrow::Cow::<'de, str>::deserialize(deserializer)?;
            crate::types::parse_hex_fixed::<N>(&text).map_err(serde::de::Error::custom)
        }
    }

    /// For a `Vec<u8>` field.
    pub mod vec {
        use serde::{Deserialize as _, Deserializer, Serializer};

        /// Writes the bytes as hex text.
        pub fn serialize<S: Serializer>(bytes: &[u8], serializer: S) -> Result<S::Ok, S::Error> {
            serializer.serialize_str(&crate::types::format_hex_slice(bytes))
        }

        /// Reads hex text of any even length.
        pub fn deserialize<'de, D: Deserializer<'de>>(
            deserializer: D,
        ) -> Result<Vec<u8>, D::Error> {
            let text = std::borrow::Cow::<'de, str>::deserialize(deserializer)?;
            crate::types::parse_hex_vec(&text).map_err(serde::de::Error::custom)
        }
    }
}
