//! Serde adapters for the API and the bundle schema.

/// A `u128` as canonical decimal text: ASCII digits, no sign, no leading zero.
pub mod u128_dec {
    use serde::{Deserialize as _, Deserializer, Serializer};

    /// Writes the value as decimal text.
    pub fn serialize<S: Serializer>(value: &u128, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&value.to_string())
    }

    /// Reads canonical decimal text.
    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<u128, D::Error> {
        let text = std::borrow::Cow::<'de, str>::deserialize(deserializer)?;
        parse(&text).ok_or_else(|| {
            serde::de::Error::custom("an amount must be canonical decimal text of at most 128 bits")
        })
    }

    /// Parses canonical decimal text.
    pub fn parse(text: &str) -> Option<u128> {
        let canonical = !text.is_empty()
            && text.bytes().all(|b| b.is_ascii_digit())
            && (text == "0" || !text.starts_with('0'));
        if !canonical {
            return None;
        }
        text.parse().ok()
    }
}

/// An optional `u128` as canonical decimal text or `null`.
pub mod opt_u128_dec {
    use serde::{Deserialize as _, Deserializer, Serializer};

    /// Writes the value as decimal text or `null`.
    pub fn serialize<S: Serializer>(
        value: &Option<u128>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        match value {
            Some(v) => serializer.serialize_str(&v.to_string()),
            None => serializer.serialize_none(),
        }
    }

    /// Reads canonical decimal text or `null`.
    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Option<u128>, D::Error> {
        let text = Option::<std::borrow::Cow<'de, str>>::deserialize(deserializer)?;
        text.map(|t| {
            super::u128_dec::parse(&t).ok_or_else(|| {
                serde::de::Error::custom(
                    "an amount must be canonical decimal text of at most 128 bits",
                )
            })
        })
        .transpose()
    }
}

/// An optional 32-byte word as `0x` hex text or `null`.
pub mod opt_word {
    use flotilla_settlement_core::{format_hex, parse_hex_fixed, Bytes32};
    use serde::{Deserialize as _, Deserializer, Serializer};

    /// Writes the word as hex text or `null`.
    pub fn serialize<S: Serializer>(
        value: &Option<Bytes32>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        match value {
            Some(word) => serializer.serialize_str(&format_hex(word)),
            None => serializer.serialize_none(),
        }
    }

    /// Reads hex text or `null`.
    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Option<Bytes32>, D::Error> {
        let text = Option::<std::borrow::Cow<'de, str>>::deserialize(deserializer)?;
        text.map(|t| parse_hex_fixed::<32>(&t).map_err(serde::de::Error::custom))
            .transpose()
    }
}

/// Optional bytes as `0x` hex text or `null`.
pub mod opt_bytes {
    use flotilla_settlement_core::{format_hex_slice, parse_hex_vec};
    use serde::{Deserialize as _, Deserializer, Serializer};

    /// Writes the bytes as hex text or `null`.
    pub fn serialize<S: Serializer>(
        value: &Option<Vec<u8>>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        match value {
            Some(bytes) => serializer.serialize_str(&format_hex_slice(bytes)),
            None => serializer.serialize_none(),
        }
    }

    /// Reads hex text or `null`.
    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Option<Vec<u8>>, D::Error> {
        let text = Option::<std::borrow::Cow<'de, str>>::deserialize(deserializer)?;
        text.map(|t| parse_hex_vec(&t).map_err(serde::de::Error::custom))
            .transpose()
    }
}

/// A list of 32-byte words as `0x` hex text.
pub mod words {
    use flotilla_settlement_core::{format_hex, parse_hex_fixed, Bytes32};
    use serde::ser::SerializeSeq as _;
    use serde::{Deserialize as _, Deserializer, Serializer};

    /// Writes each word as hex text.
    pub fn serialize<S: Serializer>(value: &[Bytes32], serializer: S) -> Result<S::Ok, S::Error> {
        let mut seq = serializer.serialize_seq(Some(value.len()))?;
        for word in value {
            seq.serialize_element(&format_hex(word))?;
        }
        seq.end()
    }

    /// Reads a list of hex words.
    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Vec<Bytes32>, D::Error> {
        let texts = Vec::<std::borrow::Cow<'de, str>>::deserialize(deserializer)?;
        texts
            .iter()
            .map(|t| parse_hex_fixed::<32>(t).map_err(serde::de::Error::custom))
            .collect()
    }
}

/// Bytes as standard base64 text.
pub mod base64_bytes {
    use base64::Engine as _;
    use serde::{Deserialize as _, Deserializer, Serializer};

    /// Writes the bytes as base64 text.
    pub fn serialize<S: Serializer>(bytes: &[u8], serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&base64::engine::general_purpose::STANDARD.encode(bytes))
    }

    /// Reads base64 text.
    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Vec<u8>, D::Error> {
        let text = std::borrow::Cow::<'de, str>::deserialize(deserializer)?;
        base64::engine::general_purpose::STANDARD
            .decode(text.as_bytes())
            .map_err(serde::de::Error::custom)
    }
}
