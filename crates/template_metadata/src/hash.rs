//   Copyright 2026 The Tari Project
//   SPDX-License-Identifier: BSD-3-Clause

use std::{fmt, io};

use multihash::Multihash;
use serde::{Deserialize, Serialize, de};
use sha2::{Digest, Sha256, digest::Update};
use tari_template_lib_types::TemplateMetadataHash;

/// Multihash function code for SHA-256 (IPFS CIDv1 default).
const SHA2_256_CODE: u64 = 0x12;
/// Multihash function code for SHA-512.
const SHA2_512_CODE: u64 = 0x13;
const SHA2_256_DIGEST_SIZE: usize = 32;
const SHA2_512_DIGEST_SIZE: usize = 64;

/// Domain separation label for template metadata hashing.
const DOMAIN_LABEL: &str = "com.tari.ootle.TemplateMetadata";

/// Maximum size of a metadata multihash digest in bytes.
/// This allows SHA-512 (64 bytes) and is also the IPFS CID default size.
pub const MAX_DIGEST_SIZE: usize = 64;

fn check_multihash_digest_len(mh: &Multihash<MAX_DIGEST_SIZE>) -> Result<(), String> {
    let size = usize::from(mh.size());
    if size == 0 {
        return Err("Multihash digest must not be empty".to_string());
    }
    match mh.code() {
        SHA2_256_CODE if size != SHA2_256_DIGEST_SIZE => Err(format!(
            "SHA-256 multihash digest must be {SHA2_256_DIGEST_SIZE} bytes, got {size}"
        )),
        SHA2_512_CODE if size != SHA2_512_DIGEST_SIZE => Err(format!(
            "SHA-512 multihash digest must be {SHA2_512_DIGEST_SIZE} bytes, got {size}"
        )),
        _ => Ok(()),
    }
}

/// Multihash-encoded hash of template metadata CBOR.
///
/// Stack-allocated via [`multihash::Multihash`] — no heap allocation.
/// Maximum digest size is [`MAX_DIGEST_SIZE`] bytes.
///
/// Default hash function: SHA-256 (code 0x12), compatible with IPFS CIDv1.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct MetadataHash(Multihash<MAX_DIGEST_SIZE>);

impl MetadataHash {
    /// Create a MetadataHash from a raw multihash byte slice.
    /// Returns `None` if the bytes are not a valid multihash or exceed the digest size limit.
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        let mh = Multihash::from_bytes(bytes).ok()?;
        check_multihash_digest_len(&mh).ok()?;
        Some(Self(mh))
    }

    /// Verify that this hash matches the given data by re-hashing with domain-separated SHA-256.
    /// Returns an error if the hash function is unsupported.
    pub fn verify(&self, pre_image: &[u8]) -> Result<bool, MetadataHashError> {
        check_multihash_digest_len(&self.0).map_err(|details| MetadataHashError::InvalidMultihash { details })?;
        match self.0.code() {
            SHA2_256_CODE => {
                let mut writer = MetadataHashWriter::new();
                io::Write::write_all(&mut writer, pre_image).expect("MetadataHashWriter is infallible");
                let expected = writer.finalize();
                Ok(self == &expected)
            },
            code => Err(MetadataHashError::UnsupportedHashFunction(code)),
        }
    }

    /// Return the raw multihash-encoded bytes.
    pub fn to_bytes(&self) -> Vec<u8> {
        self.0.to_bytes()
    }

    /// Return the multihash bytes as a hex string.
    pub fn to_hex(&self) -> String {
        hex::encode(self.0.to_bytes())
    }

    /// Parse a MetadataHash from a hex string.
    pub fn from_hex(hex: &str) -> Result<Self, MetadataHashError> {
        let bytes = hex::decode(hex).map_err(|_| MetadataHashError::InvalidHex)?;
        let mh = Multihash::from_bytes(&bytes)
            .map_err(|e| MetadataHashError::InvalidMultihash { details: e.to_string() })?;
        check_multihash_digest_len(&mh).map_err(|details| MetadataHashError::InvalidMultihash { details })?;
        Ok(Self(mh))
    }

    /// Return the inner `Multihash`.
    pub fn into_inner(self) -> Multihash<MAX_DIGEST_SIZE> {
        self.0
    }

    /// Return a reference to the inner `Multihash`.
    pub fn as_multihash(&self) -> &Multihash<MAX_DIGEST_SIZE> {
        &self.0
    }
}

impl From<Multihash<MAX_DIGEST_SIZE>> for MetadataHash {
    fn from(mh: Multihash<MAX_DIGEST_SIZE>) -> Self {
        Self(mh)
    }
}

/// The longest multihash encoding: a varint code (at most 10 bytes for a `u64`), a one-byte varint digest length (at
/// most [`MAX_DIGEST_SIZE`]) and the digest.
const MAX_ENCODED_LEN: usize = 10 + 1 + MAX_DIGEST_SIZE;
const _: () = assert!(MAX_ENCODED_LEN <= TemplateMetadataHash::MAX_LEN);

impl From<MetadataHash> for TemplateMetadataHash {
    fn from(hash: MetadataHash) -> Self {
        TemplateMetadataHash::from_bytes(hash.to_bytes()).expect("a multihash encoding fits in TemplateMetadataHash")
    }
}

impl fmt::Debug for MetadataHash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "MetadataHash({})", self.to_hex())
    }
}

impl fmt::Display for MetadataHash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.to_hex())
    }
}

impl Serialize for MetadataHash {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_hex())
    }
}

impl<'de> Deserialize<'de> for MetadataHash {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let hex = String::deserialize(deserializer)?;
        MetadataHash::from_hex(&hex).map_err(de::Error::custom)
    }
}

#[cfg(feature = "borsh")]
impl borsh::BorshSerialize for MetadataHash {
    fn serialize<W: io::Write>(&self, writer: &mut W) -> io::Result<()> {
        // Multihash write already represents the hash canonically
        self.0.write(writer).map_err(io::Error::other)?;
        Ok(())
    }
}

#[cfg(feature = "borsh")]
impl borsh::BorshDeserialize for MetadataHash {
    fn deserialize_reader<R: io::Read>(reader: &mut R) -> io::Result<Self> {
        let mh =
            Multihash::<MAX_DIGEST_SIZE>::read(reader).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        check_multihash_digest_len(&mh).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        Ok(Self(mh))
    }
}

impl<C> minicbor::Encode<C> for MetadataHash {
    fn encode<W: minicbor::encode::Write>(
        &self,
        e: &mut minicbor::Encoder<W>,
        _ctx: &mut C,
    ) -> Result<(), minicbor::encode::Error<W::Error>> {
        let bytes = self.to_bytes();
        e.bytes(&bytes)?;
        Ok(())
    }
}

impl<'b, C> minicbor::Decode<'b, C> for MetadataHash {
    fn decode(d: &mut minicbor::Decoder<'b>, _ctx: &mut C) -> Result<Self, minicbor::decode::Error> {
        let bytes = d.bytes()?;
        MetadataHash::from_bytes(bytes)
            .ok_or_else(|| minicbor::decode::Error::message("invalid MetadataHash multihash bytes"))
    }
}

impl<C> minicbor::CborLen<C> for MetadataHash {
    fn cbor_len(&self, ctx: &mut C) -> usize {
        let bytes = self.to_bytes();
        minicbor::bytes::cbor_len(bytes.as_slice(), ctx)
    }
}

/// A domain-separated SHA-256 hasher that implements [`std::io::Write`].
///
/// CBOR (or any data) can be written directly into this without intermediate allocation.
/// Call [`finalize`](MetadataHashWriter::finalize) to produce the [`MetadataHash`].
///
/// The hash is computed as: `SHA-256("com.tari.ootle.TemplateMetadata" || data)`.
pub struct MetadataHashWriter {
    hasher: Sha256,
}

impl MetadataHashWriter {
    /// Create a new writer with the domain separation label already fed into the hasher.
    pub fn new() -> Self {
        Self {
            hasher: Sha256::new().chain(DOMAIN_LABEL),
        }
    }

    /// Finalize the hash and return the [`MetadataHash`].
    pub fn finalize(self) -> MetadataHash {
        let digest = self.hasher.finalize();
        MetadataHash(Multihash::wrap(SHA2_256_CODE, &digest).expect("SHA-256 digest fits in 64 bytes"))
    }
}

impl Default for MetadataHashWriter {
    fn default() -> Self {
        Self::new()
    }
}

impl io::Write for MetadataHashWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        Update::update(&mut self.hasher, buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[derive(Debug, thiserror::Error)]
pub enum MetadataHashError {
    #[error("Unsupported hash function code: 0x{0:02x}")]
    UnsupportedHashFunction(u64),
    #[error("Invalid hex string")]
    InvalidHex,
    #[error("Invalid multihash encoding: {details}")]
    InvalidMultihash { details: String },
}

#[cfg(test)]
mod tests {
    use std::io::Write;

    use super::*;

    fn hash_data(data: &[u8]) -> MetadataHash {
        let mut writer = MetadataHashWriter::new();
        writer.write_all(data).unwrap();
        writer.finalize()
    }

    #[test]
    fn writer_produces_valid_multihash() {
        let hash = hash_data(b"hello world");

        // SHA-256 multihash: code=0x12, size=0x20 (32 bytes), then 32 bytes digest
        let bytes = hash.to_bytes();
        assert_eq!(bytes[0], 0x12);
        assert_eq!(bytes[1], 32);
        assert_eq!(bytes.len(), 34);
    }

    #[test]
    fn writer_verify_roundtrip() {
        let data = b"hello world";
        let hash = hash_data(data);

        assert!(hash.verify(data).unwrap());
        assert!(!hash.verify(b"different data").unwrap());
    }

    #[test]
    fn incremental_write_matches_single_write() {
        let data = b"hello world, this is a longer message for testing";

        let hash_single = hash_data(data);

        let mut writer = MetadataHashWriter::new();
        writer.write_all(&data[..5]).unwrap();
        writer.write_all(&data[5..]).unwrap();
        let hash_incremental = writer.finalize();

        assert_eq!(hash_single, hash_incremental);
    }

    #[test]
    fn stack_allocated() {
        let hash = hash_data(b"test");
        assert!(std::mem::size_of_val(&hash) <= std::mem::size_of::<Multihash<MAX_DIGEST_SIZE>>());
    }

    #[test]
    fn from_bytes_rejects_invalid() {
        assert!(MetadataHash::from_bytes(&[0x12]).is_none());
        let hash = hash_data(b"test");
        let bytes = hash.to_bytes();
        assert!(MetadataHash::from_bytes(&bytes).is_some());
    }

    #[test]
    fn hex_roundtrip() {
        let hash = hash_data(b"test");
        let hex = hash.to_hex();
        let parsed = MetadataHash::from_hex(&hex).unwrap();
        assert_eq!(hash, parsed);
    }

    #[test]
    fn json_serde_roundtrip() {
        let hash = hash_data(b"test");
        let json = serde_json::to_string(&hash).unwrap();
        let parsed: MetadataHash = serde_json::from_str(&json).unwrap();
        assert_eq!(hash, parsed);
    }

    #[test]
    fn cbor_serde_roundtrip() {
        let hash = hash_data(b"test");
        let cbor = tari_bor::encode(&hash).unwrap();
        let parsed: MetadataHash = tari_bor::decode(&cbor).unwrap();
        assert_eq!(hash, parsed);
    }

    #[test]
    fn cbor_len_matches_the_encoding() {
        let hash = hash_data(b"test");
        assert_eq!(minicbor::len(&hash), tari_bor::encode(&hash).unwrap().len());
    }

    #[test]
    fn converts_to_the_same_template_metadata_hash_bytes() {
        let hash = hash_data(b"test");
        let protocol = TemplateMetadataHash::from(hash.clone());
        assert_eq!(protocol.as_bytes(), hash.to_bytes().as_slice());
        assert_eq!(protocol.to_string(), hash.to_hex());
    }

    #[test]
    fn to_bytes_roundtrip() {
        let hash = hash_data(b"test");
        let bytes = hash.to_bytes();
        let parsed = MetadataHash::from_bytes(&bytes).unwrap();
        assert_eq!(hash, parsed);
    }

    #[test]
    #[cfg(feature = "borsh")]
    fn borsh_roundtrip() {
        let hash = hash_data(b"test");
        let bytes = borsh::to_vec(&hash).unwrap();
        let parsed: MetadataHash = borsh::from_slice(&bytes).unwrap();
        assert_eq!(hash, parsed);
    }

    #[test]
    fn rejects_empty_or_malformed_digest_lengths() {
        let empty_sha256 = [0x12u8, 0x00];
        let empty_sha512 = [0x13u8, 0x00];
        let short_sha256 = [0x12u8, 0x04, 1, 2, 3, 4];
        let short_sha512 = [
            0x13u8, 0x20, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7,
            7,
        ];
        let mut long_sha256 = vec![0x12u8, 0x40];
        long_sha256.extend_from_slice(&[7u8; 64]);

        for bad in [
            empty_sha256.as_slice(),
            empty_sha512.as_slice(),
            short_sha256.as_slice(),
            short_sha512.as_slice(),
            long_sha256.as_slice(),
        ] {
            assert!(MetadataHash::from_bytes(bad).is_none(), "{bad:?}");
            assert!(MetadataHash::from_hex(&hex::encode(bad)).is_err(), "{bad:?}");
            let cbor = tari_bor::encode(&tari_bor::Value::Bytes(bad.to_vec())).unwrap();
            assert!(tari_bor::decode_exact::<MetadataHash>(&cbor).is_err(), "{bad:?}");
        }

        let bad_mh = Multihash::<MAX_DIGEST_SIZE>::wrap(SHA2_256_CODE, &[1, 2, 3, 4]).unwrap();
        let unverified = MetadataHash::from(bad_mh);
        assert!(unverified.verify(b"hello world").is_err());

        #[cfg(feature = "borsh")]
        assert!(borsh::from_slice::<MetadataHash>(&bad_mh.to_bytes()).is_err());
    }
}
