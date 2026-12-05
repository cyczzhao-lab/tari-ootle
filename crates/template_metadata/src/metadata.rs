//   Copyright 2026 The Tari Project
//   SPDX-License-Identifier: BSD-3-Clause

use std::collections::{BTreeMap, HashSet};

use minicbor::{CborLen, Decode, Encode};
use serde::{Deserialize, Serialize};
use tari_template_lib_types::TemplateAddress;
use url::Url;

use crate::{CommitHash, MetadataHash, MetadataHashWriter};

/// Current schema version for template metadata.
pub const SCHEMA_VERSION: u32 = 1;

/// Returns `true` when `url` uses an `http` or `https` scheme with a non-empty host.
pub fn is_supported_metadata_url(url: &Url) -> bool {
    matches!(url.scheme(), "http" | "https") && url.has_host()
}

/// Normalizes metadata tags by trimming, lowercasing, dropping empty entries, and deduplicating in first-seen order.
pub fn normalize_tags<I, S>(tags: I) -> Vec<String>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let mut seen = HashSet::new();
    tags.into_iter()
        .map(|t| t.as_ref().trim().to_lowercase())
        .filter(|t| !t.is_empty() && seen.insert(t.clone()))
        .collect()
}

/// Normalizes an optional metadata category by trimming, lowercasing, and mapping empty strings to `None`.
pub fn normalize_category(category: Option<&str>) -> Option<String> {
    category.map(str::trim).filter(|c| !c.is_empty()).map(str::to_lowercase)
}

/// Off-chain template metadata, serialized as CBOR for hashing and verification.
///
/// Template authors populate these fields via their `Cargo.toml` `[package]` and
/// `[package.metadata.tari-template]` sections. The CBOR encoding of this struct is
/// hashed to produce a [`MetadataHash`] that is stored on-chain alongside the template binary.
#[derive(Debug, Clone, Encode, Decode, CborLen, Serialize, Deserialize, PartialEq, Eq)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS), ts(export))]
pub struct TemplateMetadata {
    #[n(0)]
    #[cbor(with = "schema_version_codec")]
    #[serde(deserialize_with = "schema_version_codec::deserialize")]
    pub schema_version: u32,
    #[n(1)]
    pub name: String,
    #[n(2)]
    pub version: String,
    #[n(3)]
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub description: String,
    #[n(4)]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tags: Vec<String>,
    #[n(5)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub category: Option<String>,
    #[n(6)]
    #[cbor(with = "option_url")]
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "option_url::deserialize"
    )]
    #[cfg_attr(feature = "ts", ts(type = "string | null"))]
    pub repository: Option<Url>,
    /// The commit hash of the source code used to build this template, for reproducible build verification.
    #[n(7)]
    #[cbor(with = "option_commit_hash")]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "ts", ts(type = "{ Sha1: Array<number> } | null"))]
    pub commit_hash: Option<CommitHash>,
    #[n(8)]
    #[cbor(with = "option_url")]
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "option_url::deserialize"
    )]
    #[cfg_attr(feature = "ts", ts(type = "string | null"))]
    pub documentation: Option<Url>,
    #[n(9)]
    #[cbor(with = "option_url")]
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "option_url::deserialize"
    )]
    #[cfg_attr(feature = "ts", ts(type = "string | null"))]
    pub homepage: Option<Url>,
    #[n(10)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub license: Option<String>,
    #[n(11)]
    #[cbor(with = "option_url")]
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "option_url::deserialize"
    )]
    #[cfg_attr(feature = "ts", ts(type = "string | null"))]
    pub logo_url: Option<Url>,
    /// The template address of a previous version that this template supersedes.
    #[n(12)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "ts", ts(type = "string | null"))]
    pub supersedes: Option<TemplateAddress>,
    /// Rustdoc comments extracted from public functions of the template, keyed by source order.
    #[n(13)]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub functions: Vec<FunctionDoc>,
    #[n(14)]
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub extra: BTreeMap<String, String>,
}

/// Off-chain documentation for a single public template function.
#[derive(Debug, Clone, Encode, Decode, CborLen, Serialize, Deserialize, PartialEq, Eq)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS), ts(export))]
pub struct FunctionDoc {
    #[n(0)]
    pub name: String,
    #[n(1)]
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub doc: String,
}

#[allow(clippy::trivially_copy_pass_by_ref)]
mod schema_version_codec {
    use minicbor::{CborLen, Decoder, Encoder};
    use serde::{Deserialize, Deserializer};

    use super::SCHEMA_VERSION;

    pub fn encode<C, W: minicbor::encode::Write>(
        v: &u32,
        e: &mut Encoder<W>,
        _ctx: &mut C,
    ) -> Result<(), minicbor::encode::Error<W::Error>> {
        e.u32(*v)?;
        Ok(())
    }

    pub fn decode<C>(d: &mut Decoder<'_>, _ctx: &mut C) -> Result<u32, minicbor::decode::Error> {
        let v = d.u32()?;
        if v != SCHEMA_VERSION {
            return Err(minicbor::decode::Error::message(format!(
                "unsupported TemplateMetadata schema_version {v}, expected {SCHEMA_VERSION}"
            )));
        }
        Ok(v)
    }

    pub fn cbor_len<C>(v: &u32, ctx: &mut C) -> usize {
        <u32 as CborLen<C>>::cbor_len(v, ctx)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<u32, D::Error> {
        let v = u32::deserialize(deserializer)?;
        if v != SCHEMA_VERSION {
            return Err(serde::de::Error::custom(format!(
                "unsupported TemplateMetadata schema_version {v}, expected {SCHEMA_VERSION}"
            )));
        }
        Ok(v)
    }
}

/// minicbor and serde adapter for `Option<Url>`. Encodes `None` as CBOR null and `Some(url)` as a text string, and
/// rejects URL schemes other than `http` and `https`.
mod option_url {
    use minicbor::{CborLen, Decoder, Encoder};
    use serde::{Deserialize, Deserializer};
    use url::Url;

    use super::is_supported_metadata_url;

    pub fn encode<C, W: minicbor::encode::Write>(
        v: &Option<Url>,
        e: &mut Encoder<W>,
        _ctx: &mut C,
    ) -> Result<(), minicbor::encode::Error<W::Error>> {
        match v {
            None => {
                e.null()?;
            },
            Some(u) => {
                e.str(u.as_str())?;
            },
        }
        Ok(())
    }

    pub fn decode<C>(d: &mut Decoder<'_>, _ctx: &mut C) -> Result<Option<Url>, minicbor::decode::Error> {
        if matches!(d.datatype()?, minicbor::data::Type::Null) {
            d.skip()?;
            return Ok(None);
        }
        let s = d.str()?;
        let url = Url::parse(s).map_err(|e| minicbor::decode::Error::message(format!("invalid Url: {e}")))?;
        if !is_supported_metadata_url(&url) {
            return Err(minicbor::decode::Error::message(format!(
                "unsupported Url scheme '{}' (expected http or https)",
                url.scheme()
            )));
        }
        Ok(Some(url))
    }

    pub fn cbor_len<C>(v: &Option<Url>, ctx: &mut C) -> usize {
        match v {
            None => <() as CborLen<C>>::cbor_len(&(), ctx),
            Some(u) => <str as CborLen<C>>::cbor_len(u.as_str(), ctx),
        }
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Option<Url>, D::Error> {
        let opt = Option::<Url>::deserialize(deserializer)?;
        if let Some(ref url) = opt &&
            !is_supported_metadata_url(url)
        {
            return Err(serde::de::Error::custom(format!(
                "unsupported Url scheme '{}' (expected http or https)",
                url.scheme()
            )));
        }
        Ok(opt)
    }
}

/// minicbor adapter for `Option<CommitHash>`. Encodes as CBOR bytes (or null).
mod option_commit_hash {
    use minicbor::{CborLen, Decoder, Encoder};

    pub fn encode<C, W: minicbor::encode::Write>(
        v: &Option<super::CommitHash>,
        e: &mut Encoder<W>,
        _ctx: &mut C,
    ) -> Result<(), minicbor::encode::Error<W::Error>> {
        match v {
            None => {
                e.null()?;
            },
            Some(hash) => {
                e.bytes(hash.as_bytes())?;
            },
        }
        Ok(())
    }

    pub fn decode<'b, C>(
        d: &mut Decoder<'b>,
        _ctx: &mut C,
    ) -> Result<Option<super::CommitHash>, minicbor::decode::Error> {
        if matches!(d.datatype()?, minicbor::data::Type::Null) {
            d.skip()?;
            return Ok(None);
        }
        let bytes = d.bytes()?;
        super::CommitHash::try_from(bytes)
            .map(Some)
            .map_err(|e| minicbor::decode::Error::message(format!("invalid commit hash: {e}")))
    }

    pub fn cbor_len<C>(v: &Option<super::CommitHash>, ctx: &mut C) -> usize {
        match v {
            None => <() as CborLen<C>>::cbor_len(&(), ctx),
            Some(hash) => <minicbor::bytes::ByteSlice as CborLen<C>>::cbor_len(hash.as_bytes().into(), ctx),
        }
    }
}

impl TemplateMetadata {
    /// Create a new TemplateMetadata with only the required fields.
    pub fn new(name: String, version: String) -> Self {
        Self {
            schema_version: SCHEMA_VERSION,
            name,
            version,
            description: String::new(),
            tags: Vec::new(),
            category: None,
            repository: None,
            commit_hash: None,
            documentation: None,
            homepage: None,
            license: None,
            logo_url: None,
            supersedes: None,
            functions: Vec::new(),
            extra: BTreeMap::new(),
        }
    }

    /// Encode this metadata as canonical CBOR bytes.
    pub fn to_cbor(&self) -> Result<Vec<u8>, TemplateMetadataError> {
        tari_bor::encode(self).map_err(TemplateMetadataError::CborEncode)
    }

    /// Write CBOR-encoded metadata directly to a writer without intermediate allocation.
    pub fn write_cbor_to<W: std::io::Write>(&self, writer: &mut W) -> Result<(), TemplateMetadataError> {
        tari_bor::encode_into_writer(self, writer).map_err(TemplateMetadataError::CborEncode)
    }

    /// Decode metadata from CBOR bytes, enforcing exact consumption and bounded nesting depth.
    pub fn from_cbor(bytes: &[u8]) -> Result<Self, TemplateMetadataError> {
        tari_bor::decode_exact_with_max_depth(bytes, tari_bor::MAX_DECODE_DEPTH)
            .map_err(TemplateMetadataError::CborDecode)
    }

    /// Serialize this metadata as a JSON string.
    #[cfg(feature = "json")]
    pub fn to_json(&self) -> Result<String, TemplateMetadataError> {
        serde_json::to_string_pretty(self).map_err(TemplateMetadataError::JsonEncode)
    }

    /// Deserialize metadata from a JSON string.
    #[cfg(feature = "json")]
    pub fn from_json(json: &str) -> Result<Self, TemplateMetadataError> {
        serde_json::from_str(json).map_err(TemplateMetadataError::JsonDecode)
    }

    /// Compute the domain-separated SHA-256 multihash of the CBOR-encoded metadata.
    ///
    /// CBOR is written directly into the hasher — no intermediate buffer allocation.
    pub fn hash(&self) -> Result<MetadataHash, TemplateMetadataError> {
        let mut writer = MetadataHashWriter::new();
        self.write_cbor_to(&mut writer)?;
        Ok(writer.finalize())
    }
}

#[derive(Debug, thiserror::Error)]
pub enum TemplateMetadataError {
    #[error("CBOR encoding error: {0}")]
    CborEncode(tari_bor::BorError),
    #[error("CBOR decoding error: {0}")]
    CborDecode(tari_bor::BorError),
    #[cfg(feature = "json")]
    #[error("JSON encoding error: {0}")]
    JsonEncode(serde_json::Error),
    #[cfg(feature = "json")]
    #[error("JSON decoding error: {0}")]
    JsonDecode(serde_json::Error),
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cbor_roundtrip() {
        let metadata = TemplateMetadata {
            schema_version: 1,
            name: "test-template".to_string(),
            version: "1.0.0".to_string(),
            description: "A test template".to_string(),
            tags: vec!["test".to_string(), "example".to_string()],
            category: Some("utility".to_string()),
            repository: Some(Url::parse("https://github.com/example/test").unwrap()),
            commit_hash: Some(CommitHash::from_hex("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa").unwrap()),
            documentation: None,
            homepage: None,
            license: Some("BSD-3-Clause".to_string()),
            logo_url: None,
            supersedes: Some(
                TemplateAddress::from_hex("0000000000000000000000000000000000000000000000000000000000000001").unwrap(),
            ),
            functions: vec![FunctionDoc {
                name: "transfer".to_string(),
                doc: "Move funds between accounts.".to_string(),
            }],
            extra: BTreeMap::new(),
        };

        let cbor = metadata.to_cbor().unwrap();
        let decoded = TemplateMetadata::from_cbor(&cbor).unwrap();
        assert_eq!(metadata, decoded);
    }

    #[test]
    #[cfg(feature = "json")]
    fn json_roundtrip() {
        let metadata = TemplateMetadata::new("my-template".to_string(), "0.1.0".to_string());
        let json = metadata.to_json().unwrap();
        let decoded = TemplateMetadata::from_json(&json).unwrap();
        assert_eq!(metadata, decoded);
    }

    /// The commit hash is part of the hashed CBOR committed on-chain, so its encoding must not move
    /// with the version of the hash library behind it.
    #[test]
    fn commit_hash_encoding_is_stable() {
        let mut metadata = TemplateMetadata::new("pinned".to_string(), "1.0.0".to_string());
        metadata.commit_hash = Some(CommitHash::from_hex("0123456789abcdefFEDCBA9876543210deadBEEF").unwrap());

        assert_eq!(
            metadata.hash().unwrap().to_hex(),
            "1220eb5d1e71aab04f9f5ca0402324474f34e233f6e5bfb0a2d8dbef35e41d41ca27"
        );
        let decoded = TemplateMetadata::from_cbor(&metadata.to_cbor().unwrap()).unwrap();
        assert_eq!(decoded.commit_hash, metadata.commit_hash);
        assert_eq!(
            decoded.commit_hash.unwrap().to_string(),
            "0123456789abcdeffedcba9876543210deadbeef"
        );
    }

    #[test]
    #[cfg(feature = "json")]
    fn commit_hash_json_shape_is_stable() {
        let mut metadata = TemplateMetadata::new("pinned".to_string(), "1.0.0".to_string());
        metadata.commit_hash = Some(CommitHash::from_hex("0123456789abcdefFEDCBA9876543210deadBEEF").unwrap());

        let value = serde_json::to_value(&metadata).unwrap();
        assert_eq!(
            value["commit_hash"],
            serde_json::json!({
                "Sha1": [
                    0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32, 0x10, 0xde,
                    0xad, 0xbe, 0xef
                ]
            })
        );
        assert_eq!(
            TemplateMetadata::from_json(&metadata.to_json().unwrap()).unwrap(),
            metadata
        );
    }

    #[test]
    fn hash_deterministic() {
        let metadata = TemplateMetadata::new("test".to_string(), "1.0.0".to_string());
        let hash1 = metadata.hash().unwrap();
        let hash2 = metadata.hash().unwrap();
        assert_eq!(hash1, hash2);
    }

    #[test]
    fn hash_changes_with_content() {
        let m1 = TemplateMetadata::new("a".to_string(), "1.0.0".to_string());
        let m2 = TemplateMetadata::new("b".to_string(), "1.0.0".to_string());
        assert_ne!(m1.hash().unwrap(), m2.hash().unwrap());
    }

    #[test]
    fn cbor_backward_compat_missing_optional_fields() {
        // A CBOR blob with only required fields should deserialize fine
        let minimal = TemplateMetadata::new("test".to_string(), "1.0.0".to_string());
        let cbor = minimal.to_cbor().unwrap();
        let decoded = TemplateMetadata::from_cbor(&cbor).unwrap();
        assert_eq!(decoded.tags, Vec::<String>::new());
        assert_eq!(decoded.category, None);
    }

    #[test]
    fn write_cbor_to_and_from_cbor_roundtrip() {
        let metadata = TemplateMetadata::new("stream-test".to_string(), "2.0.0".to_string());
        let mut buf = Vec::new();
        metadata.write_cbor_to(&mut buf).unwrap();
        let decoded = TemplateMetadata::from_cbor(&buf).unwrap();
        assert_eq!(metadata, decoded);
    }

    #[test]
    fn write_cbor_to_matches_to_cbor() {
        let metadata = TemplateMetadata {
            schema_version: 1,
            name: "consistency-test".to_string(),
            version: "1.0.0".to_string(),
            description: "Check writer produces same bytes".to_string(),
            tags: vec!["a".to_string()],
            category: Some("test".to_string()),
            repository: None,
            commit_hash: None,
            documentation: None,
            homepage: None,
            license: None,
            logo_url: None,
            supersedes: None,
            functions: Vec::new(),
            extra: BTreeMap::new(),
        };

        let allocated = metadata.to_cbor().unwrap();
        let mut streamed = Vec::new();
        metadata.write_cbor_to(&mut streamed).unwrap();
        assert_eq!(allocated, streamed);
    }

    #[test]
    fn read_cbor_from_file() {
        let metadata = TemplateMetadata::new("file-test".to_string(), "0.1.0".to_string());
        let cbor = metadata.to_cbor().unwrap();

        let mut tmp = tempfile::NamedTempFile::new().unwrap();
        std::io::Write::write_all(&mut tmp, &cbor).unwrap();

        let bytes = std::fs::read(tmp.path()).unwrap();
        let decoded = TemplateMetadata::from_cbor(&bytes).unwrap();
        assert_eq!(metadata, decoded);
    }

    #[test]
    fn rejects_from_cbor_with_trailing_bytes() {
        let metadata = TemplateMetadata::new("trailing-test".to_string(), "0.1.0".to_string());
        let mut cbor = metadata.to_cbor().unwrap();
        cbor.extend_from_slice(b"malicious_trailing_payload");
        let err = TemplateMetadata::from_cbor(&cbor).unwrap_err();
        assert!(matches!(err, TemplateMetadataError::CborDecode(_)));
        assert!(err.to_string().contains("remaining on input"));
    }

    #[test]
    fn rejects_deeply_nested_unknown_fields_in_cbor() {
        let metadata = TemplateMetadata::new("nested-test".to_string(), "0.1.0".to_string());
        let base_cbor = metadata.to_cbor().unwrap();
        // TemplateMetadata encodes as a 15-element CBOR array (`0x8f` for indices 0..=14); bump to 16 (`0x90`) and
        // append a 16th trailing field nested deeper than `tari_bor::MAX_DECODE_DEPTH` (`256`).
        assert_eq!(base_cbor[0], 0x8f);

        for levels in [300usize, 50_000] {
            let mut cbor = base_cbor.clone();
            cbor[0] = 0x90;
            cbor.extend(std::iter::repeat_n(0x81u8, levels));
            cbor.push(0x00);

            std::thread::Builder::new()
                .stack_size(2 * 1024 * 1024)
                .spawn(move || {
                    assert!(TemplateMetadata::from_cbor(&cbor).is_err());
                })
                .unwrap()
                .join()
                .unwrap();
        }
    }

    #[test]
    fn rejects_unsupported_schema_version_in_cbor_and_serde() {
        for bad_version in [0u32, 2, u32::MAX] {
            let mut metadata = TemplateMetadata::new("schema-test".to_string(), "0.1.0".to_string());
            metadata.schema_version = bad_version;

            let cbor = metadata.to_cbor().unwrap();
            assert!(TemplateMetadata::from_cbor(&cbor).is_err(), "cbor v={bad_version}");

            let json = serde_json::to_string(&metadata).unwrap();
            assert!(
                serde_json::from_str::<TemplateMetadata>(&json).is_err(),
                "json v={bad_version}"
            );
            #[cfg(feature = "json")]
            assert!(TemplateMetadata::from_json(&json).is_err(), "from_json v={bad_version}");
        }
    }

    #[test]
    fn rejects_non_http_url_schemes_in_cbor_and_serde() {
        for raw_url in [
            "javascript:alert(1)",
            "data:text/html,<script>alert(1)</script>",
            "file:///etc/passwd",
            "ftp://example.com/resource",
        ] {
            let bad_url = Url::parse(raw_url).unwrap();
            let setters: [fn(&mut TemplateMetadata, Url); 4] = [
                |m, u| m.repository = Some(u),
                |m, u| m.documentation = Some(u),
                |m, u| m.homepage = Some(u),
                |m, u| m.logo_url = Some(u),
            ];
            for set_url in setters {
                let mut metadata = TemplateMetadata::new("url-test".to_string(), "0.1.0".to_string());
                set_url(&mut metadata, bad_url.clone());

                let cbor = metadata.to_cbor().unwrap();
                assert!(TemplateMetadata::from_cbor(&cbor).is_err(), "cbor {raw_url}");

                let json = serde_json::to_string(&metadata).unwrap();
                assert!(
                    serde_json::from_str::<TemplateMetadata>(&json).is_err(),
                    "json {raw_url}"
                );
            }
        }
    }
}
