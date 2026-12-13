//! Serde adapters shared by the reports, the bundle schemas and the checkpoint.

/// Writes a `U256` as decimal text.
pub(crate) mod u256_dec {
    use alloy::primitives::U256;
    use serde::Serializer;

    pub(crate) fn serialize<S: Serializer>(value: &U256, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&value.to_string())
    }
}

/// Reads and writes a `u128` as canonical decimal text: ASCII digits, no sign, and no leading
/// zero unless the value is zero.
pub(crate) mod u128_dec {
    use serde::{Deserialize as _, Deserializer, Serializer};

    pub(crate) fn serialize<S: Serializer>(value: &u128, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&value.to_string())
    }

    pub(crate) fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<u128, D::Error> {
        let text = std::borrow::Cow::<'de, str>::deserialize(deserializer)?;
        parse(&text).ok_or_else(|| {
            serde::de::Error::custom("an amount must be canonical decimal text of at most 128 bits")
        })
    }

    pub(crate) fn parse(text: &str) -> Option<u128> {
        let canonical = !text.is_empty()
            && text.bytes().all(|b| b.is_ascii_digit())
            && (text == "0" || !text.starts_with('0'));
        if !canonical {
            return None;
        }
        text.parse().ok()
    }
}

/// Reads and writes an optional 32-byte word as `0x` hex text or `null`.
pub(crate) mod opt_word {
    use flotilla_protocol::{format_hex, parse_hex_fixed, Bytes32};
    use serde::{Deserialize as _, Deserializer, Serializer};

    pub(crate) fn serialize<S: Serializer>(
        value: &Option<Bytes32>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        match value {
            Some(word) => serializer.serialize_str(&format_hex(word)),
            None => serializer.serialize_none(),
        }
    }

    pub(crate) fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Option<Bytes32>, D::Error> {
        let text = Option::<std::borrow::Cow<'de, str>>::deserialize(deserializer)?;
        text.map(|t| parse_hex_fixed::<32>(&t).map_err(serde::de::Error::custom))
            .transpose()
    }
}

/// Reads and writes an optional `u128` as canonical decimal text or `null`.
pub(crate) mod opt_u128_dec {
    use serde::{Deserialize as _, Deserializer, Serializer};

    pub(crate) fn serialize<S: Serializer>(
        value: &Option<u128>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        match value {
            Some(v) => serializer.serialize_str(&v.to_string()),
            None => serializer.serialize_none(),
        }
    }

    pub(crate) fn deserialize<'de, D: Deserializer<'de>>(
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

/// Reads and writes optional bytes as `0x` hex text or `null`.
pub(crate) mod opt_bytes {
    use flotilla_protocol::{format_hex_slice, parse_hex_vec};
    use serde::{Deserialize as _, Deserializer, Serializer};

    pub(crate) fn serialize<S: Serializer>(
        value: &Option<Vec<u8>>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        match value {
            Some(bytes) => serializer.serialize_str(&format_hex_slice(bytes)),
            None => serializer.serialize_none(),
        }
    }

    pub(crate) fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Option<Vec<u8>>, D::Error> {
        let text = Option::<std::borrow::Cow<'de, str>>::deserialize(deserializer)?;
        text.map(|t| parse_hex_vec(&t).map_err(serde::de::Error::custom))
            .transpose()
    }
}

/// Reads and writes a list of 32-byte words as `0x` hex text.
pub(crate) mod words {
    use flotilla_protocol::{format_hex, parse_hex_fixed, Bytes32};
    use serde::ser::SerializeSeq as _;
    use serde::{Deserialize as _, Deserializer, Serializer};

    pub(crate) fn serialize<S: Serializer>(
        value: &[Bytes32],
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        let mut seq = serializer.serialize_seq(Some(value.len()))?;
        for word in value {
            seq.serialize_element(&format_hex(word))?;
        }
        seq.end()
    }

    pub(crate) fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Vec<Bytes32>, D::Error> {
        let texts = Vec::<std::borrow::Cow<'de, str>>::deserialize(deserializer)?;
        texts
            .iter()
            .map(|t| parse_hex_fixed::<32>(t).map_err(serde::de::Error::custom))
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::u128_dec::parse;

    #[test]
    fn decimal_amounts_must_be_canonical() {
        assert_eq!(parse("0"), Some(0));
        assert_eq!(parse("36"), Some(36));
        assert_eq!(parse(&u128::MAX.to_string()), Some(u128::MAX));
        for bad in ["", "036", "00", "+1", "-1", "1.0", " 1", "1e3", "0x10"] {
            assert_eq!(parse(bad), None, "{bad:?}");
        }
        assert_eq!(parse("340282366920938463463374607431768211456"), None);
    }
}
