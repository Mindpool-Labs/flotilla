//! Verification of P1 hardware attestation.
//!
//! A P1 provider proves two things at registration: that its CPU runs the session inside an AMD
//! SEV-SNP confidential VM, and that its GPU runs in NVIDIA confidential-computing mode. The
//! provider sends an [`AttestationBundle`]; the verifier checks it against an
//! [`AttestationPolicy`] and the session the coordinator opened.
//!
//! ```text
//! pinned AMD root ──> intermediate ──> VCEK leaf ──signs──> SEV-SNP report (1,184 bytes)
//!                                        │                     report_data[0..32]  = session binding
//!                                        │                     report_data[32..64] = GPU evidence hash
//!                                        └─ TCB and hwID extensions = report reported_tcb and chip_id
//! pinned NVIDIA root ──> intermediate ──> device leaf ──signs──> SPDM 1.1 MEASUREMENTS transcript
//!                                                                (GET_MEASUREMENTS nonce = session nonce)
//! ```
//!
//! Every check is real cryptography: X.509 v3 DER chains are parsed with `der` and their
//! signatures checked with `ring`; the report and the SPDM transcript are ECDSA P-384
//! signatures checked under the verified leaf keys. Nothing here reads a clock: the caller
//! passes the time.
//!
//! ## The 64-byte `report_data` binding
//!
//! For v3 the first hash uses `flotilla/v3 p1-bind` and inserts SHA-256 of the
//! X-Wing public key immediately after the X25519 public key. The v2 layout follows.
//!
//! ```text
//! report_data[0..32]  = sha256("flotilla/v2 p1-bind" || provider (20) || hpke_pubkey (32)
//!                              || session_id (32) || session_nonce (32))
//! report_data[32..64] = sha256("flotilla/v2 gpu-bind" || gpu_evidence_hash (32))
//! gpu_evidence_hash   = sha256("flotilla/v2 spdm-gpu-evidence"
//!                              || len (4) || vca_transcript || len (4) || get_measurements_request
//!                              || len (4) || measurements_response_body || signature_raw (96))
//! ```
//!
//! Each `len` is the byte length of the field that follows, as a 4-byte big-endian value.
//!
//! ## The VCEK certificate
//!
//! The VCEK leaf must carry all five AMD extensions below. Its TCB must equal the report's
//! `reported_tcb`, and both its TCB and the report's `current_tcb` must meet the policy minimum
//! in every component. Its `hwID` must equal the report's `chip_id`.
//!
//! | extension | OID | value |
//! |---|---|---|
//! | `blSPL` | `1.3.6.1.4.1.3704.1.3.1` | DER `INTEGER`, 0 to 255 |
//! | `teeSPL` | `1.3.6.1.4.1.3704.1.3.2` | DER `INTEGER`, 0 to 255 |
//! | `snpSPL` | `1.3.6.1.4.1.3704.1.3.3` | DER `INTEGER`, 0 to 255 |
//! | `ucodeSPL` | `1.3.6.1.4.1.3704.1.3.8` | DER `INTEGER`, 0 to 255 |
//! | `hwID` | `1.3.6.1.4.1.3704.1.4` | the 64 bytes, raw or as a DER `OCTET STRING` |
//!
//! ## The GPU evidence
//!
//! The GPU evidence is the verbatim DMTF SPDM 1.1 exchange, not a re-encoding of it:
//!
//! ```text
//! signed = vca_transcript || get_measurements_request || measurements_response_body
//! GET_MEASUREMENTS  = 0x11 0xE0 param1 (bit 0 set) param2 || nonce (32) || slot (1)
//! MEASUREMENTS body = 0x11 0x60 param1 param2 || NumberOfBlocks (1) || RecordLength (3, LE)
//!                     || record || ResponderNonce (32) || OpaqueLength (2, LE) || OpaqueData
//! record block      = Index (1) || 0x01 || MeasurementSize (2, LE)
//!                     || ValueType (1) || ValueSize (2, LE) || value
//! ```
//!
//! `signature_raw` is the 96-byte P-384 `r || s` signature over `signed` under the device leaf
//! key. The request nonce must equal the session nonce. Every block must parse, and the record
//! must hold at least one SHA-384 digest block. `sha384(record)` must be one of the policy's
//! GPU measurements. The record must hold exactly one confidential-computing mode block, of
//! value type [`SPDM_CC_MODE_VALUE_TYPE`] and one value byte, and that byte must be
//! [`SPDM_CC_MODE_ON`].
//!
//! ## Certificate chains
//!
//! A chain is ordered root first and leaf last, and holds 2 to 4 certificates of at most 16 KiB
//! each. The root must equal, byte for byte, one of the policy's pinned roots. Every certificate
//! must be X.509 v3 and inside its validity period. Every certificate above the leaf must be a
//! CA (`BasicConstraints.cA`), must allow `keyCertSign` when it carries `KeyUsage`, and must
//! respect its `pathLenConstraint`; self-issued certificates below it do not count against
//! that limit (RFC 5280 §6.1.4). The leaf must not be a CA and must allow `digitalSignature`
//! when it carries `KeyUsage`. A `pathLenConstraint` without `cA` is refused. A `KeyUsage` bit
//! counts only when it is not one of the BIT STRING's unused bits. An `ExtendedKeyUsage` is
//! refused when it is critical, and when it names a TLS, e-mail, code-signing, time-stamping
//! or OCSP purpose without `anyExtendedKeyUsage`. Each issuer name must equal its parent's
//! subject name, and each signature must verify under the parent's key. A certificate with a
//! critical extension this module does not know is refused.
//!
//! | signature algorithm | OID | issuer key |
//! |---|---|---|
//! | RSASSA-PSS, SHA-384, MGF1-SHA-384, salt 48 | `1.2.840.113549.1.1.10` | RSA 2048 to 8192 bits |
//! | `sha384WithRSAEncryption` | `1.2.840.113549.1.1.12` | RSA 2048 to 8192 bits |
//! | `sha256WithRSAEncryption` | `1.2.840.113549.1.1.11` | RSA 2048 to 8192 bits |
//! | `ecdsa-with-SHA384` | `1.2.840.10045.4.3.3` | EC P-384 |
//! | `ecdsa-with-SHA256` | `1.2.840.10045.4.3.2` | EC P-256 |
#![forbid(unsafe_code)]
#![deny(missing_docs)]

use der::asn1::{GeneralizedTime, ObjectIdentifier, UtcTime};
use der::{Decode as _, Header, Reader as _, SliceReader, Tag, TagNumber};
use ring::signature::{self, UnparsedPublicKey, VerificationAlgorithm};
use serde::{Deserialize, Serialize};

use crate::types::{sha256, Address, Bytes32};

/// The exact size of an AMD SEV-SNP attestation report (ABI versions 2 and 3), in bytes.
pub const SEV_SNP_REPORT_BYTES: usize = 1184;

/// The size of the signed part of a SEV-SNP report: bytes `0x000..0x2a0`.
pub const SEV_SNP_SIGNED_BYTES: usize = 0x2a0;

/// The size of a SHA-384 measurement, in bytes.
pub const MEASUREMENT_BYTES: usize = 48;

/// The size of the `report_data` field of a SEV-SNP report, in bytes.
pub const REPORT_DATA_BYTES: usize = 64;

/// The size of the `chip_id` field of a SEV-SNP report, in bytes.
pub const CHIP_ID_BYTES: usize = 64;

/// The largest certificate the verifier parses, in bytes.
pub const MAX_CERT_DER_BYTES: usize = 16 * 1024;

/// The fewest certificates in a chain: a root and a leaf.
pub const MIN_CHAIN_CERTS: usize = 2;

/// The most certificates in a chain.
pub const MAX_CHAIN_CERTS: usize = 4;

/// The `DEBUG` bit of the SEV-SNP guest policy.
pub const SEV_POLICY_DEBUG: u64 = 1 << 19;

/// The `MIGRATE_MA` bit of the SEV-SNP guest policy.
pub const SEV_POLICY_MIGRATE_MA: u64 = 1 << 18;

/// The SEV-SNP `signature_algo` value for ECDSA P-384 with SHA-384.
pub const SEV_SIGNATURE_ALGO_ECDSA_P384_SHA384: u32 = 1;

/// The label of the first half of the `report_data` binding.
pub const P1_BIND_LABEL: &[u8] = b"flotilla/v2 p1-bind";

/// The label of the second half of the `report_data` binding.
pub const GPU_BIND_LABEL: &[u8] = b"flotilla/v2 gpu-bind";

/// The label that starts the GPU evidence hash the report binds.
pub const SPDM_GPU_EVIDENCE_LABEL: &[u8] = b"flotilla/v2 spdm-gpu-evidence";

/// The SPDM version byte of SPDM 1.1.
pub const SPDM_VERSION_1_1: u8 = 0x11;

/// The SPDM request code `GET_MEASUREMENTS`.
pub const SPDM_GET_MEASUREMENTS: u8 = 0xe0;

/// The SPDM response code `MEASUREMENTS`.
pub const SPDM_MEASUREMENTS: u8 = 0x60;

/// The `GET_MEASUREMENTS` param1 bit that asks for a signature.
pub const SPDM_SIGNATURE_REQUESTED: u8 = 0x01;

/// The `MeasurementSpecification` value of a DMTF measurement block.
pub const SPDM_MEASUREMENT_SPEC_DMTF: u8 = 0x01;

/// The DMTF value type bit that marks a raw bit stream instead of a digest.
pub const SPDM_VALUE_RAW_BIT_STREAM: u8 = 0x80;

/// The DMTF value type of the confidential-computing mode block: a raw bit stream (bit 7)
/// of the device-mode kind (5).
pub const SPDM_CC_MODE_VALUE_TYPE: u8 = SPDM_VALUE_RAW_BIT_STREAM | 0x05;

/// The value byte of a confidential-computing mode block that reports the mode on.
pub const SPDM_CC_MODE_ON: u8 = 0x01;

/// The value byte of a confidential-computing mode block that reports the mode off.
pub const SPDM_CC_MODE_OFF: u8 = 0x00;

/// The exact size of an SPDM 1.1 `GET_MEASUREMENTS` request that asks for a signature.
pub const SPDM_GET_MEASUREMENTS_BYTES: usize = 37;

/// The longest VCA transcript prefix, in bytes.
pub const MAX_SPDM_VCA_BYTES: usize = 4096;

/// The longest `MEASUREMENTS` response body, in bytes.
pub const MAX_SPDM_MEASUREMENTS_BYTES: usize = 16 * 1024;

/// The shortest `MEASUREMENTS` response body: the 8-byte header, the responder nonce and the
/// opaque length.
pub const MIN_SPDM_MEASUREMENTS_BYTES: usize = 8 + 32 + 2;

/// The size of a fixed-width P-384 signature, `r || s`.
pub const P384_FIXED_SIGNATURE_BYTES: usize = 96;

/// The size of the VCEK `hwID` extension value.
pub const VCEK_HW_ID_BYTES: usize = CHIP_ID_BYTES;

/// A SHA-384 measurement.
pub type Measurement = [u8; MEASUREMENT_BYTES];

const OFF_VERSION: usize = 0x000;
const OFF_GUEST_SVN: usize = 0x004;
const OFF_POLICY: usize = 0x008;
const OFF_VMPL: usize = 0x030;
const OFF_SIGNATURE_ALGO: usize = 0x034;
const OFF_CURRENT_TCB: usize = 0x038;
const OFF_REPORT_DATA: usize = 0x050;
const OFF_MEASUREMENT: usize = 0x090;
const OFF_HOST_DATA: usize = 0x0c0;
const OFF_REPORTED_TCB: usize = 0x180;
const OFF_CHIP_ID: usize = 0x1a0;
const OFF_SIGNATURE_R: usize = 0x2a0;
const OFF_SIGNATURE_S: usize = 0x2e8;
const SIGNATURE_COMPONENT_BYTES: usize = 72;
const P384_SCALAR_BYTES: usize = 48;

const OID_ECDSA_SHA384: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.3");
const OID_ECDSA_SHA256: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.2");
const OID_SHA384_RSA: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.12");
const OID_SHA256_RSA: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.11");
const OID_RSASSA_PSS: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.10");
const OID_MGF1: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.8");
const OID_SHA384: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.2");
const OID_RSA_ENCRYPTION: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.1");
const OID_EC_PUBLIC_KEY: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.2.1");
const OID_SECP384R1: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.132.0.34");
const OID_PRIME256V1: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.3.1.7");
const OID_BASIC_CONSTRAINTS: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.19");
const OID_KEY_USAGE: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.15");
const OID_EXT_KEY_USAGE: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.37");
const OID_SUBJECT_KEY_ID: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.14");
const OID_AUTHORITY_KEY_ID: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.35");
const OID_SUBJECT_ALT_NAME: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.17");
const OID_ANY_EXT_KEY_USAGE: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.37.0");
/// `ExtendedKeyUsage` purposes that restrict a key to a use unrelated to hardware attestation:
/// TLS server and client, code signing, e-mail, time stamping and OCSP signing.
const UNRELATED_EXT_KEY_USAGES: [ObjectIdentifier; 6] = [
    ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.3.1"),
    ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.3.2"),
    ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.3.3"),
    ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.3.4"),
    ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.3.8"),
    ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.3.9"),
];
const OID_VCEK_BL_SPL: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.4.1.3704.1.3.1");
const OID_VCEK_TEE_SPL: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.4.1.3704.1.3.2");
const OID_VCEK_SNP_SPL: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.4.1.3704.1.3.3");
const OID_VCEK_UCODE_SPL: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.4.1.3704.1.3.8");
const OID_VCEK_HW_ID: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.4.1.3704.1.4");

/// The `KeyUsage` bit `digitalSignature`, in the first content byte.
const KEY_USAGE_DIGITAL_SIGNATURE: u8 = 0x80;
/// The `KeyUsage` bit `keyCertSign`, in the first content byte.
const KEY_USAGE_KEY_CERT_SIGN: u8 = 0x04;

// ---------------------------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------------------------

/// Which certificate chain an error is about.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CertChain {
    /// The AMD chain that ends at the VCEK, which signs the SEV-SNP report.
    AmdSev,
    /// The NVIDIA chain that ends at the device key, which signs the GPU evidence.
    NvidiaGpu,
}

impl std::fmt::Display for CertChain {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            CertChain::AmdSev => "AMD SEV-SNP",
            CertChain::NvidiaGpu => "NVIDIA GPU",
        })
    }
}

/// Why one certificate in a chain is refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum CertFault {
    /// The certificate is not well-formed DER X.509 v3.
    #[error("the certificate is not well-formed: {0}")]
    Malformed(&'static str),
    /// The certificate is signed with an algorithm this verifier does not support.
    #[error("the signature algorithm is not supported")]
    UnsupportedSignatureAlgorithm,
    /// The certificate holds a public key this verifier does not support.
    #[error("the public key algorithm is not supported")]
    UnsupportedPublicKey,
    /// The certificate holds a critical extension this verifier does not know.
    #[error("the certificate holds an unknown critical extension")]
    UnknownCriticalExtension,
    /// The certificate holds one extension twice.
    #[error("the certificate holds an extension twice")]
    DuplicateExtension,
    /// The time is outside the certificate's validity period.
    #[error("the time is outside the certificate's validity period")]
    OutsideValidity,
    /// A certificate above the leaf is not a CA.
    #[error("the certificate signs another certificate but is not a CA")]
    NotACa,
    /// A CA certificate's `KeyUsage` does not allow `keyCertSign`.
    #[error("the CA certificate does not allow keyCertSign")]
    NoKeyCertSign,
    /// A CA certificate's `pathLenConstraint` is exceeded.
    #[error("the chain is longer than the pathLenConstraint allows")]
    PathLength,
    /// The leaf certificate is a CA.
    #[error("the leaf certificate is a CA")]
    LeafIsCa,
    /// The leaf certificate's `KeyUsage` does not allow `digitalSignature`.
    #[error("the leaf certificate does not allow digitalSignature")]
    LeafKeyUsage,
    /// The certificate's `BasicConstraints` sets `pathLenConstraint` but not `cA`.
    #[error("the certificate sets pathLenConstraint without cA")]
    PathLenWithoutCa,
    /// The certificate's `ExtendedKeyUsage` is critical or restricts it to an unrelated use.
    #[error("the certificate's extendedKeyUsage is critical or restricts it to an unrelated use")]
    ExtendedKeyUsage,
    /// The issuer name is not the parent certificate's subject name.
    #[error("the issuer name is not the parent's subject name")]
    IssuerMismatch,
    /// The signature algorithm does not suit the parent certificate's key.
    #[error("the signature algorithm does not suit the issuer key")]
    KeyAlgorithmMismatch,
    /// The signature does not verify under the parent certificate's key.
    #[error("the signature does not verify under the issuer key")]
    Signature,
}

/// A certificate chain that does not verify.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ChainError {
    /// The chain does not hold 2 to 4 certificates.
    #[error("the chain holds {0} certificates, but 2 to 4 are required")]
    Length(usize),
    /// A certificate is empty or larger than [`MAX_CERT_DER_BYTES`].
    #[error("certificate {index} is {len} bytes, outside 1 to 16384")]
    CertSize {
        /// The position in the chain, root first.
        index: usize,
        /// The certificate length.
        len: usize,
    },
    /// The root is not one of the pinned roots.
    #[error("the chain root is not a pinned root")]
    RootNotPinned,
    /// One certificate is refused.
    #[error("certificate {index}: {fault}")]
    Certificate {
        /// The position in the chain, root first.
        index: usize,
        /// Why it is refused.
        fault: CertFault,
    },
}

/// An attestation that does not verify.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum AttestationError {
    /// Combined pinned and stapled CRLs exceed the vendor budget.
    #[error("CRL limit exceeded")]
    CrlLimit,
    /// A parent CA revoked a certificate in this chain.
    #[error("certificate revoked")]
    CertificateRevoked,
    /// No fresh complete CRL for a required issuer.
    #[error("missing fresh CRL")]
    MissingCrl,
    /// A policy list that must not be empty is empty.
    #[error("the attestation policy has no {0}")]
    PolicyEmpty(&'static str),
    /// A certificate chain does not verify.
    #[error("the {chain} certificate chain does not verify: {error}")]
    Chain {
        /// Which chain.
        chain: CertChain,
        /// Why.
        error: ChainError,
    },
    /// A leaf key is not an EC P-384 key.
    #[error("the {0} leaf key is not an EC P-384 key")]
    LeafKeyNotP384(CertChain),
    /// The SEV-SNP report is not exactly 1,184 bytes.
    #[error("the SEV-SNP report is {0} bytes, not 1184")]
    ReportLength(usize),
    /// The SEV-SNP report version is not 2 or 3.
    #[error("the SEV-SNP report version {0} is not 2 or 3")]
    ReportVersion(u32),
    /// The SEV-SNP report is not signed with ECDSA P-384 and SHA-384.
    #[error("the SEV-SNP report signature algorithm {0} is not ECDSA P-384 with SHA-384")]
    ReportSignatureAlgorithm(u32),
    /// The SEV-SNP signature components have nonzero bytes above 48.
    #[error("the SEV-SNP report signature is not encoded correctly")]
    ReportSignatureEncoding,
    /// The SEV-SNP report signature does not verify under the VCEK.
    #[error("the SEV-SNP report signature does not verify")]
    ReportSignature,
    /// The guest policy allows debugging.
    #[error("the SEV-SNP guest policy allows debugging")]
    DebugAllowed,
    /// The guest policy allows a migration agent.
    #[error("the SEV-SNP guest policy allows a migration agent")]
    MigrationAgentAllowed,
    /// The report was not requested at VMPL 0.
    #[error("the SEV-SNP report is from VMPL {0}, not 0")]
    Vmpl(u32),
    /// The current TCB is below the policy minimum.
    #[error("the SEV-SNP current TCB is below the policy minimum")]
    TcbTooLow,
    /// The VCEK certificate lacks one of the AMD TCB and `hwID` extensions.
    #[error("the VCEK certificate has no {0} extension")]
    VcekExtensionMissing(&'static str),
    /// The VCEK certificate's TCB is not the report's `reported_tcb`.
    #[error("the VCEK TCB is not the SEV-SNP reported TCB")]
    VcekTcbMismatch,
    /// The VCEK certificate's TCB is below the policy minimum.
    #[error("the VCEK TCB is below the policy minimum")]
    VcekTcbTooLow,
    /// The VCEK certificate's `hwID` is not the report's `chip_id`.
    #[error("the VCEK hwID is not the SEV-SNP chip_id")]
    VcekHwIdMismatch,
    /// The launch measurement is not allowed by the policy.
    #[error("the SEV-SNP measurement is not allowed")]
    MeasurementNotAllowed,
    /// The report data does not bind this session and this GPU evidence.
    #[error("the SEV-SNP report data does not bind this session")]
    ReportDataMismatch,
    /// A GPU evidence field has the wrong size.
    #[error("the GPU evidence field {0} has the wrong size")]
    GpuEvidenceField(&'static str),
    /// The SPDM transcript signature does not verify under the device key.
    #[error("the GPU evidence signature does not verify")]
    GpuSignature,
    /// The SPDM `GET_MEASUREMENTS` request is not a well-formed SPDM 1.1 request.
    #[error("the SPDM GET_MEASUREMENTS request is not well-formed: {0}")]
    SpdmRequest(&'static str),
    /// The SPDM `MEASUREMENTS` response is not a well-formed SPDM 1.1 response.
    #[error("the SPDM MEASUREMENTS response is not well-formed: {0}")]
    SpdmResponse(&'static str),
    /// The `GET_MEASUREMENTS` nonce is not the session nonce.
    #[error("the GPU evidence nonce is not the session nonce")]
    GpuNonceMismatch,
    /// The signed measurements hold no confidential-computing mode block.
    #[error("the GPU evidence holds no confidential-computing mode claim")]
    GpuCcModeMissing,
    /// The GPU is not in confidential-computing mode.
    #[error("the GPU is not in confidential-computing mode")]
    GpuCcModeDisabled,
    /// The digest of the GPU measurement record is not allowed by the policy.
    #[error("the GPU measurement is not allowed")]
    GpuMeasurementNotAllowed,
}

// ---------------------------------------------------------------------------------------------
// Wire and policy types
// ---------------------------------------------------------------------------------------------

/// A SEV-SNP TCB version, in the AMD Milan and Genoa layout.
///
/// The 64-bit little-endian value holds `boot_loader` in byte 0, `tee` in byte 1, `snp` in
/// byte 6 and `microcode` in byte 7. Bytes 2 to 5 are reserved.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SevTcbVersion {
    /// The boot loader security version.
    pub boot_loader: u8,
    /// The PSP OS security version.
    pub tee: u8,
    /// The SNP firmware security version.
    pub snp: u8,
    /// The microcode patch level.
    pub microcode: u8,
}

impl SevTcbVersion {
    /// Reads the version from its 64-bit value.
    pub fn from_u64(raw: u64) -> Self {
        let bytes = raw.to_le_bytes();
        Self {
            boot_loader: bytes[0],
            tee: bytes[1],
            snp: bytes[6],
            microcode: bytes[7],
        }
    }

    /// The 64-bit value, with the reserved bytes zero.
    pub fn to_u64(self) -> u64 {
        u64::from_le_bytes([
            self.boot_loader,
            self.tee,
            0,
            0,
            0,
            0,
            self.snp,
            self.microcode,
        ])
    }

    /// Whether every component is at least the component of `min`.
    pub fn meets(self, min: SevTcbVersion) -> bool {
        self.boot_loader >= min.boot_loader
            && self.tee >= min.tee
            && self.snp >= min.snp
            && self.microcode >= min.microcode
    }
}

/// NVIDIA confidential-computing evidence for one GPU: the verbatim SPDM 1.1 measurement
/// exchange, signed by the GPU's device key.
///
/// Byte fields are standard base64 with padding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NvidiaCcEvidence {
    /// The SPDM VCA transcript prefix (`GET_VERSION` to `ALGORITHMS`) the signature covers.
    /// At most 4,096 bytes; empty when the responder signs `L1` without it, as SPDM 1.1 does.
    #[serde(with = "serde_b64::bytes")]
    pub vca_transcript: Vec<u8>,
    /// The exact 37-byte SPDM 1.1 `GET_MEASUREMENTS` request. Its nonce must equal the session
    /// nonce.
    #[serde(with = "serde_b64::bytes")]
    pub get_measurements_request: Vec<u8>,
    /// The exact SPDM 1.1 `MEASUREMENTS` response, without its trailing signature.
    #[serde(with = "serde_b64::bytes")]
    pub measurements_response_body: Vec<u8>,
    /// The 96-byte ECDSA P-384 SHA-384 signature, `r || s` big-endian, over
    /// [`Self::signed_transcript`].
    #[serde(with = "serde_b64::bytes")]
    pub signature_raw: Vec<u8>,
}

impl NvidiaCcEvidence {
    /// The bytes the device key signs:
    /// `vca_transcript || get_measurements_request || measurements_response_body`.
    pub fn signed_transcript(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(
            self.vca_transcript.len()
                + self.get_measurements_request.len()
                + self.measurements_response_body.len(),
        );
        out.extend_from_slice(&self.vca_transcript);
        out.extend_from_slice(&self.get_measurements_request);
        out.extend_from_slice(&self.measurements_response_body);
        out
    }

    /// The hash the SEV-SNP report binds, over every field with its length.
    ///
    /// ```text
    /// sha256("flotilla/v2 spdm-gpu-evidence" || len (4) || vca_transcript
    ///        || len (4) || get_measurements_request || len (4) || measurements_response_body
    ///        || signature_raw)
    /// ```
    ///
    /// Each `len` is a 4-byte big-endian byte length. The verifier checks the field bounds
    /// before it computes this hash.
    pub fn evidence_hash(&self) -> Bytes32 {
        let mut out = Vec::with_capacity(
            SPDM_GPU_EVIDENCE_LABEL.len()
                + 12
                + self.vca_transcript.len()
                + self.get_measurements_request.len()
                + self.measurements_response_body.len()
                + self.signature_raw.len(),
        );
        out.extend_from_slice(SPDM_GPU_EVIDENCE_LABEL);
        put_bytes(&mut out, &self.vca_transcript);
        put_bytes(&mut out, &self.get_measurements_request);
        put_bytes(&mut out, &self.measurements_response_body);
        out.extend_from_slice(&self.signature_raw);
        sha256(&out)
    }

    /// Checks the field size bounds.
    pub fn check_bounds(&self) -> Result<(), AttestationError> {
        if self.vca_transcript.len() > MAX_SPDM_VCA_BYTES {
            return Err(AttestationError::GpuEvidenceField("vca_transcript"));
        }
        if self.get_measurements_request.len() != SPDM_GET_MEASUREMENTS_BYTES {
            return Err(AttestationError::GpuEvidenceField(
                "get_measurements_request",
            ));
        }
        if !(MIN_SPDM_MEASUREMENTS_BYTES..=MAX_SPDM_MEASUREMENTS_BYTES)
            .contains(&self.measurements_response_body.len())
        {
            return Err(AttestationError::GpuEvidenceField(
                "measurements_response_body",
            ));
        }
        if self.signature_raw.len() != P384_FIXED_SIGNATURE_BYTES {
            return Err(AttestationError::GpuEvidenceField("signature_raw"));
        }
        Ok(())
    }
}

/// One DMTF measurement block of a verified SPDM `MEASUREMENTS` response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpdmMeasurementBlock {
    /// The block index, 1 to 254.
    pub index: u8,
    /// The `DMTFSpecMeasurementValueType`. Bit 7 set marks a raw bit stream.
    pub value_type: u8,
    /// The measurement value: a 48-byte SHA-384 digest unless bit 7 of the type is set.
    pub value: Vec<u8>,
}

/// What a verified SPDM `MEASUREMENTS` transcript proves.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedGpuEvidence {
    /// `sha384(measurement record)`, which the policy allows.
    pub measurement_record_digest: Measurement,
    /// Every measurement block of the record, in order.
    pub blocks: Vec<SpdmMeasurementBlock>,
    /// The responder nonce of the `MEASUREMENTS` response.
    pub responder_nonce: Bytes32,
    /// The opaque data of the `MEASUREMENTS` response.
    pub opaque_data: Vec<u8>,
    /// The hash the SEV-SNP report binds: [`NvidiaCcEvidence::evidence_hash`].
    pub evidence_hash: Bytes32,
}

fn put_bytes(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(&len_be_u32(bytes.len()));
    out.extend_from_slice(bytes);
}

/// A length as 4 big-endian bytes. Callers bound lengths far below 4 GiB first.
pub(crate) fn len_be_u32(len: usize) -> [u8; 4] {
    u32::try_from(len).unwrap_or(u32::MAX).to_be_bytes()
}

/// The evidence a P1 provider sends at registration.
///
/// Byte fields are standard base64 with padding. Chains are ordered root first, leaf last.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AttestationBundle {
    /// Stapled NVIDIA DER lists.
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        with = "serde_b64::list"
    )]
    pub nvidia_crls: Vec<Vec<u8>>,
    /// Stapled AMD DER lists.
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        with = "serde_b64::list"
    )]
    pub amd_crls: Vec<Vec<u8>>,
    /// The 1,184-byte AMD SEV-SNP attestation report.
    #[serde(with = "serde_b64::bytes")]
    pub sev_snp_report: Vec<u8>,
    /// The AMD chain: root (ARK), intermediates (ASK), leaf (VCEK). DER certificates.
    #[serde(with = "serde_b64::list")]
    pub sev_cert_chain: Vec<Vec<u8>>,
    /// The NVIDIA GPU evidence.
    pub gpu_evidence: NvidiaCcEvidence,
    /// The NVIDIA chain: root, intermediates, device leaf. DER certificates.
    #[serde(with = "serde_b64::list")]
    pub gpu_cert_chain: Vec<Vec<u8>>,
}

impl AttestationBundle {
    /// Checks every size bound without parsing a certificate or checking a signature.
    pub fn check_bounds(&self) -> Result<(), AttestationError> {
        check_crl_bounds(&self.amd_crls, &self.nvidia_crls)?;
        if self
            .amd_crls
            .iter()
            .chain(&self.nvidia_crls)
            .map(Vec::len)
            .sum::<usize>()
            > MAX_STAPLED_CRL_BYTES
        {
            return Err(AttestationError::CrlLimit);
        }
        if self.sev_snp_report.len() != SEV_SNP_REPORT_BYTES {
            return Err(AttestationError::ReportLength(self.sev_snp_report.len()));
        }
        check_chain_shape(&self.sev_cert_chain).map_err(|error| AttestationError::Chain {
            chain: CertChain::AmdSev,
            error,
        })?;
        check_chain_shape(&self.gpu_cert_chain).map_err(|error| AttestationError::Chain {
            chain: CertChain::NvidiaGpu,
            error,
        })?;
        self.gpu_evidence.check_bounds()
    }
}

/// Required fresh, complete issuer lists. Known revocations always apply.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CrlCoverage {
    /// No mandatory lists.
    #[default]
    BestEffort,
    /// Require coverage for intermediate CAs.
    IntermediatesOnly,
    /// Require coverage for each certificate below the root.
    AllNonRoot,
}

/// What a verifier accepts as P1 hardware.
///
/// Roots are DER certificates in standard base64. Measurements are `0x`-prefixed hex.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AttestationPolicy {
    /// Maximum age in seconds from thisUpdate for a CRL to provide coverage.
    #[serde(default)]
    pub max_crl_age_secs: Option<u64>,
    /// Pinned NVIDIA DER lists.
    #[serde(default, with = "serde_b64::list")]
    pub nvidia_crls: Vec<Vec<u8>>,
    /// Required NVIDIA issuer coverage.
    #[serde(default)]
    pub nvidia_crl_coverage: CrlCoverage,
    /// Pinned AMD DER lists.
    #[serde(default, with = "serde_b64::list")]
    pub amd_crls: Vec<Vec<u8>>,
    /// Required AMD issuer coverage.
    #[serde(default)]
    pub amd_crl_coverage: CrlCoverage,
    /// The pinned AMD root (ARK) certificates.
    #[serde(with = "serde_b64::list")]
    pub amd_ark_roots_der: Vec<Vec<u8>>,
    /// The pinned NVIDIA root certificates.
    #[serde(with = "serde_b64::list")]
    pub nvidia_roots_der: Vec<Vec<u8>>,
    /// The SEV-SNP launch measurements a guest may have.
    #[serde(with = "serde_hex_measurements")]
    pub allowed_sev_measurements: Vec<Measurement>,
    /// The GPU reference integrity measurements a GPU may have.
    #[serde(with = "serde_hex_measurements")]
    pub allowed_gpu_measurements: Vec<Measurement>,
    /// The lowest current TCB a SEV-SNP platform may report.
    pub min_sev_tcb: SevTcbVersion,
}

impl AttestationPolicy {
    /// Checks that no list the verifier needs is empty. An empty list would accept nothing.
    pub fn check(&self) -> Result<(), AttestationError> {
        check_crl_bounds(&self.nvidia_crls, &[])?;
        check_crl_bounds(&self.amd_crls, &[])?;
        if self.amd_ark_roots_der.is_empty() {
            return Err(AttestationError::PolicyEmpty("AMD roots"));
        }
        if self.nvidia_roots_der.is_empty() {
            return Err(AttestationError::PolicyEmpty("NVIDIA roots"));
        }
        if self.allowed_sev_measurements.is_empty() {
            return Err(AttestationError::PolicyEmpty("SEV-SNP measurements"));
        }
        if self.allowed_gpu_measurements.is_empty() {
            return Err(AttestationError::PolicyEmpty("GPU measurements"));
        }
        Ok(())
    }
}

/// The session values a P1 attestation must bind.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct P1Binding {
    /// SHA-256 of the v3 X-Wing public key. Absent for v2.
    pub xwing_pubkey_hash: Option<Bytes32>,
    /// The provider account.
    pub provider: Address,
    /// The provider's X25519 HPKE job public key.
    pub hpke_pubkey: Bytes32,
    /// The session identifier from `server_hello`.
    pub session_id: Bytes32,
    /// The one-time nonce from `server_hello`.
    pub session_nonce: Bytes32,
}

impl P1Binding {
    /// The 64-byte `report_data` a SEV-SNP report must hold for this session and this GPU
    /// evidence hash.
    pub fn report_data(&self, gpu_evidence_hash: &Bytes32) -> [u8; REPORT_DATA_BYTES] {
        let mut first = Vec::with_capacity(P1_BIND_LABEL.len() + 20 + 32 * 3);
        first.extend_from_slice(if self.xwing_pubkey_hash.is_some() {
            b"flotilla/v3 p1-bind"
        } else {
            P1_BIND_LABEL
        });
        first.extend_from_slice(&self.provider);
        first.extend_from_slice(&self.hpke_pubkey);
        if let Some(hash) = self.xwing_pubkey_hash {
            first.extend_from_slice(&hash);
        }
        first.extend_from_slice(&self.session_id);
        first.extend_from_slice(&self.session_nonce);
        let mut second = Vec::with_capacity(GPU_BIND_LABEL.len() + 32);
        second.extend_from_slice(GPU_BIND_LABEL);
        second.extend_from_slice(gpu_evidence_hash);
        let mut out = [0u8; REPORT_DATA_BYTES];
        out[..32].copy_from_slice(&sha256(&first));
        out[32..].copy_from_slice(&sha256(&second));
        out
    }
}

/// The fields of a SEV-SNP report this crate uses.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SevSnpReport {
    /// The report format version: 2 or 3.
    pub version: u32,
    /// The guest security version.
    pub guest_svn: u32,
    /// The guest policy.
    pub policy: u64,
    /// The VMPL the report was requested at.
    pub vmpl: u32,
    /// The current TCB of the platform.
    pub current_tcb: SevTcbVersion,
    /// The TCB the VCEK was derived for.
    pub reported_tcb: SevTcbVersion,
    /// The 64 bytes the guest supplied.
    pub report_data: [u8; REPORT_DATA_BYTES],
    /// The launch measurement.
    pub measurement: Measurement,
    /// The 32 bytes the host supplied at launch.
    pub host_data: Bytes32,
    /// The chip identifier.
    pub chip_id: [u8; CHIP_ID_BYTES],
    signature_fixed: [u8; 2 * P384_SCALAR_BYTES],
}

impl SevSnpReport {
    /// Parses a report and its signature encoding. This does not verify the signature.
    pub fn parse(report: &[u8]) -> Result<Self, AttestationError> {
        if report.len() != SEV_SNP_REPORT_BYTES {
            return Err(AttestationError::ReportLength(report.len()));
        }
        let version = le_u32(report, OFF_VERSION);
        if version != 2 && version != 3 {
            return Err(AttestationError::ReportVersion(version));
        }
        let signature_algo = le_u32(report, OFF_SIGNATURE_ALGO);
        if signature_algo != SEV_SIGNATURE_ALGO_ECDSA_P384_SHA384 {
            return Err(AttestationError::ReportSignatureAlgorithm(signature_algo));
        }
        let r = &report[OFF_SIGNATURE_R..OFF_SIGNATURE_R + SIGNATURE_COMPONENT_BYTES];
        let s = &report[OFF_SIGNATURE_S..OFF_SIGNATURE_S + SIGNATURE_COMPONENT_BYTES];
        if r[P384_SCALAR_BYTES..].iter().any(|b| *b != 0)
            || s[P384_SCALAR_BYTES..].iter().any(|b| *b != 0)
        {
            return Err(AttestationError::ReportSignatureEncoding);
        }
        let mut signature_fixed = [0u8; 2 * P384_SCALAR_BYTES];
        for i in 0..P384_SCALAR_BYTES {
            signature_fixed[i] = r[P384_SCALAR_BYTES - 1 - i];
            signature_fixed[P384_SCALAR_BYTES + i] = s[P384_SCALAR_BYTES - 1 - i];
        }
        Ok(Self {
            version,
            guest_svn: le_u32(report, OFF_GUEST_SVN),
            policy: le_u64(report, OFF_POLICY),
            vmpl: le_u32(report, OFF_VMPL),
            current_tcb: SevTcbVersion::from_u64(le_u64(report, OFF_CURRENT_TCB)),
            reported_tcb: SevTcbVersion::from_u64(le_u64(report, OFF_REPORTED_TCB)),
            report_data: fixed(report, OFF_REPORT_DATA),
            measurement: fixed(report, OFF_MEASUREMENT),
            host_data: fixed(report, OFF_HOST_DATA),
            chip_id: fixed(report, OFF_CHIP_ID),
            signature_fixed,
        })
    }
}

fn le_u32(bytes: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(fixed(bytes, at))
}

fn le_u64(bytes: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(fixed(bytes, at))
}

fn fixed<const N: usize>(bytes: &[u8], at: usize) -> [u8; N] {
    let mut out = [0u8; N];
    out.copy_from_slice(&bytes[at..at + N]);
    out
}

/// The AMD TCB and `hwID` extensions of a VCEK certificate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct VcekExtensions {
    /// The TCB the VCEK was derived for: `blSPL`, `teeSPL`, `snpSPL` and `ucodeSPL`.
    pub tcb: SevTcbVersion,
    /// The chip identifier the VCEK was derived for.
    pub hw_id: [u8; VCEK_HW_ID_BYTES],
}

/// What a verified P1 attestation proves.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedAttestation {
    /// The verified SEV-SNP report.
    pub report: SevSnpReport,
    /// The verified VCEK extensions, which match the report.
    pub vcek: VcekExtensions,
    /// The verified GPU evidence.
    pub gpu: VerifiedGpuEvidence,
    /// The hash of the GPU evidence the report binds.
    pub gpu_evidence_hash: Bytes32,
}

/// The kind of a verified public key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PublicKeyKind {
    /// An EC P-256 key.
    EcP256,
    /// An EC P-384 key.
    EcP384,
    /// An RSA key (`rsaEncryption`).
    Rsa,
    /// An RSA key restricted to RSASSA-PSS (`id-RSASSA-PSS`).
    RsaPss,
}

/// The public key of a verified leaf certificate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LeafPublicKey {
    /// The key kind.
    pub kind: PublicKeyKind,
    /// For EC keys, the uncompressed point. For RSA keys, the DER `RSAPublicKey`.
    pub bytes: Vec<u8>,
}

// ---------------------------------------------------------------------------------------------
// Verification
// ---------------------------------------------------------------------------------------------

/// Verifies a P1 attestation bundle against a policy, a session binding and the time.
///
/// The order is: the policy and the bundle bounds; the NVIDIA chain, then the SPDM transcript
/// signature, nonce, confidential-computing mode and measurement digest; the AMD chain, then
/// the report signature, guest policy, VMPL, TCB and measurement; then the VCEK TCB and `hwID`
/// against the report and the policy; last, the report data against `binding` and the GPU
/// evidence hash.
pub fn verify_p1_attestation(
    bundle: &AttestationBundle,
    policy: &AttestationPolicy,
    binding: &P1Binding,
    now_unix: u64,
) -> Result<VerifiedAttestation, AttestationError> {
    verify_with_diagnostics(bundle, policy, binding, now_unix, |_, _| {})
}

/// Verify evidence and report discarded staple indexes without exposing their contents.
pub fn verify_with_diagnostics(
    bundle: &AttestationBundle,
    policy: &AttestationPolicy,
    binding: &P1Binding,
    now_unix: u64,
    mut diagnostic: impl FnMut(CertChain, usize),
) -> Result<VerifiedAttestation, AttestationError> {
    policy.check()?;
    bundle.check_bounds()?;

    let gpu_certs = verify_chain(&bundle.gpu_cert_chain, &policy.nvidia_roots_der, now_unix)
        .map_err(|error| AttestationError::Chain {
            chain: CertChain::NvidiaGpu,
            error,
        })?;
    check_revocation(
        &gpu_certs,
        &policy.nvidia_crls,
        &bundle.nvidia_crls,
        policy.nvidia_crl_coverage,
        policy.max_crl_age_secs,
        now_unix,
        |i| diagnostic(CertChain::NvidiaGpu, i),
    )?;
    let gpu_key = require_p384(leaf_public_key(&gpu_certs), CertChain::NvidiaGpu)?;
    let gpu = verify_nvidia_evidence(
        &bundle.gpu_evidence,
        &gpu_key,
        &binding.session_nonce,
        &policy.allowed_gpu_measurements,
    )?;

    let sev_certs = verify_chain(&bundle.sev_cert_chain, &policy.amd_ark_roots_der, now_unix)
        .map_err(|error| AttestationError::Chain {
            chain: CertChain::AmdSev,
            error,
        })?;
    check_revocation(
        &sev_certs,
        &policy.amd_crls,
        &bundle.amd_crls,
        policy.amd_crl_coverage,
        policy.max_crl_age_secs,
        now_unix,
        |i| diagnostic(CertChain::AmdSev, i),
    )?;
    let vcek_key = require_p384(leaf_public_key(&sev_certs), CertChain::AmdSev)?;
    let report = verify_sev_snp_report(&bundle.sev_snp_report, &vcek_key, policy)?;
    let vcek = leaf(&sev_certs).vcek.complete()?;
    check_vcek_binding(&vcek, &report, policy)?;

    if report.report_data != binding.report_data(&gpu.evidence_hash) {
        return Err(AttestationError::ReportDataMismatch);
    }
    Ok(VerifiedAttestation {
        report,
        vcek,
        gpu_evidence_hash: gpu.evidence_hash,
        gpu,
    })
}

fn require_p384(key: LeafPublicKey, chain: CertChain) -> Result<Vec<u8>, AttestationError> {
    if key.kind == PublicKeyKind::EcP384 {
        Ok(key.bytes)
    } else {
        Err(AttestationError::LeafKeyNotP384(chain))
    }
}

/// Verifies a SEV-SNP report's signature under a VCEK P-384 public key (uncompressed point),
/// then checks the guest policy, the VMPL, the TCB and the measurement against `policy`.
///
/// This does not check `report_data`, nor the VCEK extensions; [`verify_p1_attestation`] does.
pub fn verify_sev_snp_report(
    report: &[u8],
    vcek_p384_public_key: &[u8],
    policy: &AttestationPolicy,
) -> Result<SevSnpReport, AttestationError> {
    let parsed = SevSnpReport::parse(report)?;
    UnparsedPublicKey::new(&signature::ECDSA_P384_SHA384_FIXED, vcek_p384_public_key)
        .verify(&report[..SEV_SNP_SIGNED_BYTES], &parsed.signature_fixed)
        .map_err(|_| AttestationError::ReportSignature)?;
    if parsed.policy & SEV_POLICY_DEBUG != 0 {
        return Err(AttestationError::DebugAllowed);
    }
    if parsed.policy & SEV_POLICY_MIGRATE_MA != 0 {
        return Err(AttestationError::MigrationAgentAllowed);
    }
    if parsed.vmpl != 0 {
        return Err(AttestationError::Vmpl(parsed.vmpl));
    }
    if !parsed.current_tcb.meets(policy.min_sev_tcb) {
        return Err(AttestationError::TcbTooLow);
    }
    if !policy
        .allowed_sev_measurements
        .contains(&parsed.measurement)
    {
        return Err(AttestationError::MeasurementNotAllowed);
    }
    Ok(parsed)
}

/// Checks a VCEK certificate's AMD extensions against a verified report and the policy.
///
/// The VCEK TCB must equal the report's `reported_tcb` and meet the policy minimum in every
/// component, the report's `current_tcb` must meet the policy minimum, and the VCEK `hwID`
/// must equal the report's `chip_id`.
pub fn check_vcek_binding(
    vcek: &VcekExtensions,
    report: &SevSnpReport,
    policy: &AttestationPolicy,
) -> Result<(), AttestationError> {
    if vcek.tcb != report.reported_tcb {
        return Err(AttestationError::VcekTcbMismatch);
    }
    if !vcek.tcb.meets(policy.min_sev_tcb) {
        return Err(AttestationError::VcekTcbTooLow);
    }
    if !report.current_tcb.meets(policy.min_sev_tcb) {
        return Err(AttestationError::TcbTooLow);
    }
    if vcek.hw_id != report.chip_id {
        return Err(AttestationError::VcekHwIdMismatch);
    }
    Ok(())
}

/// Verifies NVIDIA SPDM 1.1 evidence under a device P-384 public key (uncompressed point).
///
/// The signature is checked first, over the verbatim transcript. Then the request nonce must
/// be `session_nonce`, the response and every measurement block must parse, the record must
/// claim confidential-computing mode on, and `sha384(record)` must be in
/// `allowed_measurements`. Returns what the evidence proves, with the hash the SEV-SNP report
/// must bind.
pub fn verify_nvidia_evidence(
    evidence: &NvidiaCcEvidence,
    device_p384_public_key: &[u8],
    session_nonce: &Bytes32,
    allowed_measurements: &[Measurement],
) -> Result<VerifiedGpuEvidence, AttestationError> {
    evidence.check_bounds()?;
    UnparsedPublicKey::new(&signature::ECDSA_P384_SHA384_FIXED, device_p384_public_key)
        .verify(&evidence.signed_transcript(), &evidence.signature_raw)
        .map_err(|_| AttestationError::GpuSignature)?;
    let nonce = parse_get_measurements(&evidence.get_measurements_request)?;
    if nonce != *session_nonce {
        return Err(AttestationError::GpuNonceMismatch);
    }
    let response = parse_measurements(&evidence.measurements_response_body)?;
    check_cc_mode(&response.blocks)?;
    let digest = sha384(response.record);
    if !allowed_measurements.contains(&digest) {
        return Err(AttestationError::GpuMeasurementNotAllowed);
    }
    Ok(VerifiedGpuEvidence {
        measurement_record_digest: digest,
        blocks: response.blocks,
        responder_nonce: response.responder_nonce,
        opaque_data: response.opaque_data.to_vec(),
        evidence_hash: evidence.evidence_hash(),
    })
}

/// Read the signed measurement record for a session continuity check.
pub fn gpu_record_digest(evidence: &NvidiaCcEvidence) -> Result<Measurement, AttestationError> {
    let response = parse_measurements(&evidence.measurements_response_body)?;
    check_cc_mode(&response.blocks)?;
    Ok(sha384(response.record))
}

fn sha384(bytes: &[u8]) -> Measurement {
    use sha2::Digest as _;
    let mut out = [0u8; MEASUREMENT_BYTES];
    out.copy_from_slice(&sha2::Sha384::digest(bytes));
    out
}

/// Parses an SPDM 1.1 `GET_MEASUREMENTS` request that asks for a signature. Returns its nonce.
fn parse_get_measurements(request: &[u8]) -> Result<Bytes32, AttestationError> {
    let fail = AttestationError::SpdmRequest;
    if request.len() != SPDM_GET_MEASUREMENTS_BYTES {
        return Err(fail("the request is not 37 bytes"));
    }
    if request[0] != SPDM_VERSION_1_1 {
        return Err(fail("the version is not SPDM 1.1"));
    }
    if request[1] != SPDM_GET_MEASUREMENTS {
        return Err(fail("the request code is not GET_MEASUREMENTS"));
    }
    if request[2] & SPDM_SIGNATURE_REQUESTED == 0 {
        return Err(fail("the request does not ask for a signature"));
    }
    Ok(fixed(request, 4))
}

struct ParsedMeasurements<'a> {
    record: &'a [u8],
    blocks: Vec<SpdmMeasurementBlock>,
    responder_nonce: Bytes32,
    opaque_data: &'a [u8],
}

/// The longest SPDM 1.1 opaque data, in bytes.
const MAX_SPDM_OPAQUE_BYTES: usize = 1024;

/// Parses an SPDM 1.1 `MEASUREMENTS` response body and every DMTF block in its record.
fn parse_measurements(body: &[u8]) -> Result<ParsedMeasurements<'_>, AttestationError> {
    let fail = AttestationError::SpdmResponse;
    if body.len() < MIN_SPDM_MEASUREMENTS_BYTES {
        return Err(fail("the response is shorter than its fixed fields"));
    }
    if body[0] != SPDM_VERSION_1_1 {
        return Err(fail("the version is not SPDM 1.1"));
    }
    if body[1] != SPDM_MEASUREMENTS {
        return Err(fail("the response code is not MEASUREMENTS"));
    }
    let number_of_blocks = usize::from(body[4]);
    if number_of_blocks == 0 {
        return Err(fail("the response holds no measurement block"));
    }
    let record_len =
        usize::from(body[5]) | (usize::from(body[6]) << 8) | (usize::from(body[7]) << 16);
    let record_end = 8 + record_len;
    // The record, the responder nonce and the opaque length must fit.
    if record_end + 32 + 2 > body.len() {
        return Err(fail("the record length runs past the response"));
    }
    let record = &body[8..record_end];
    let responder_nonce: Bytes32 = fixed(body, record_end);
    let opaque_at = record_end + 32;
    let opaque_len = usize::from(u16::from_le_bytes([body[opaque_at], body[opaque_at + 1]]));
    if opaque_len > MAX_SPDM_OPAQUE_BYTES {
        return Err(fail("the opaque data is longer than 1024 bytes"));
    }
    if opaque_at + 2 + opaque_len != body.len() {
        return Err(fail("the opaque data length does not match the response"));
    }
    let opaque_data = &body[opaque_at + 2..];

    let blocks = parse_measurement_record(record)?;
    if blocks.len() != number_of_blocks {
        return Err(fail("NumberOfBlocks does not match the record"));
    }
    if !blocks
        .iter()
        .any(|b| b.value_type & SPDM_VALUE_RAW_BIT_STREAM == 0)
    {
        return Err(fail("the record holds no digest block"));
    }
    Ok(ParsedMeasurements {
        record,
        blocks,
        responder_nonce,
        opaque_data,
    })
}

fn parse_measurement_record(record: &[u8]) -> Result<Vec<SpdmMeasurementBlock>, AttestationError> {
    let fail = AttestationError::SpdmResponse;
    let mut blocks: Vec<SpdmMeasurementBlock> = Vec::new();
    let mut at = 0;
    while at < record.len() {
        if record.len() - at < 4 {
            return Err(fail("a block header runs past the record"));
        }
        let index = record[at];
        if index == 0 || index == 0xff {
            return Err(fail("a block index is 0 or 255"));
        }
        if blocks.iter().any(|b| b.index == index) {
            return Err(fail("a block index repeats"));
        }
        if record[at + 1] != SPDM_MEASUREMENT_SPEC_DMTF {
            return Err(fail("a block is not a DMTF measurement"));
        }
        let size = usize::from(u16::from_le_bytes([record[at + 2], record[at + 3]]));
        let start = at + 4;
        if record.len() - start < size {
            return Err(fail("a block runs past the record"));
        }
        let measurement = &record[start..start + size];
        if measurement.len() < 3 {
            return Err(fail("a DMTF measurement is shorter than its header"));
        }
        let value_type = measurement[0];
        let value_size = usize::from(u16::from_le_bytes([measurement[1], measurement[2]]));
        if 3 + value_size != size {
            return Err(fail("a DMTF value size does not match its block"));
        }
        let value = &measurement[3..];
        if value_type & SPDM_VALUE_RAW_BIT_STREAM == 0 && value.len() != MEASUREMENT_BYTES {
            return Err(fail("a digest block is not a SHA-384 digest"));
        }
        blocks.push(SpdmMeasurementBlock {
            index,
            value_type,
            value: value.to_vec(),
        });
        at = start + size;
    }
    Ok(blocks)
}

/// Requires exactly one confidential-computing mode block, and that it reports the mode on.
fn check_cc_mode(blocks: &[SpdmMeasurementBlock]) -> Result<(), AttestationError> {
    let mut claims = blocks
        .iter()
        .filter(|b| b.value_type == SPDM_CC_MODE_VALUE_TYPE);
    let Some(claim) = claims.next() else {
        return Err(AttestationError::GpuCcModeMissing);
    };
    if claims.next().is_some() {
        return Err(AttestationError::SpdmResponse(
            "the record holds two confidential-computing mode blocks",
        ));
    }
    match claim.value.as_slice() {
        [SPDM_CC_MODE_ON] => Ok(()),
        [_] => Err(AttestationError::GpuCcModeDisabled),
        _ => Err(AttestationError::SpdmResponse(
            "the confidential-computing mode block is not one byte",
        )),
    }
}

fn check_chain_shape(chain: &[Vec<u8>]) -> Result<(), ChainError> {
    if !(MIN_CHAIN_CERTS..=MAX_CHAIN_CERTS).contains(&chain.len()) {
        return Err(ChainError::Length(chain.len()));
    }
    for (index, cert) in chain.iter().enumerate() {
        if cert.is_empty() || cert.len() > MAX_CERT_DER_BYTES {
            return Err(ChainError::CertSize {
                index,
                len: cert.len(),
            });
        }
    }
    Ok(())
}

/// Verifies an X.509 v3 DER chain, ordered root first, against pinned roots and the time.
/// Returns the leaf's public key.
///
/// The root is trusted because it equals a pinned root byte for byte; its own signature is not
/// checked. Every other check in the module documentation applies to every certificate.
pub fn verify_cert_chain(
    chain: &[Vec<u8>],
    pinned_roots: &[Vec<u8>],
    now_unix: u64,
) -> Result<LeafPublicKey, ChainError> {
    Ok(leaf_public_key(&verify_chain(
        chain,
        pinned_roots,
        now_unix,
    )?))
}

fn leaf<'c, 'a>(certs: &'c [Cert<'a>]) -> &'c Cert<'a> {
    certs.last().expect("a verified chain has a leaf")
}

fn leaf_public_key(certs: &[Cert<'_>]) -> LeafPublicKey {
    let leaf = leaf(certs);
    LeafPublicKey {
        kind: leaf.key.kind,
        bytes: leaf.key.bytes.to_vec(),
    }
}

/// Verifies a chain and returns its parsed certificates, root first.
fn verify_chain<'a>(
    chain: &'a [Vec<u8>],
    pinned_roots: &[Vec<u8>],
    now_unix: u64,
) -> Result<Vec<Cert<'a>>, ChainError> {
    check_chain_shape(chain)?;
    if !pinned_roots.iter().any(|root| *root == chain[0]) {
        return Err(ChainError::RootNotPinned);
    }
    let certs = chain
        .iter()
        .enumerate()
        .map(|(index, der)| {
            parse_cert(der).map_err(|fault| ChainError::Certificate { index, fault })
        })
        .collect::<Result<Vec<_>, _>>()?;
    let leaf_index = certs.len() - 1;

    for (index, cert) in certs.iter().enumerate() {
        let fail = |fault| ChainError::Certificate { index, fault };
        if now_unix < cert.not_before || now_unix > cert.not_after {
            return Err(fail(CertFault::OutsideValidity));
        }
        if index < leaf_index {
            let Some(constraints) = cert.basic_constraints else {
                return Err(fail(CertFault::NotACa));
            };
            if !constraints.ca {
                return Err(fail(CertFault::NotACa));
            }
            if let Some(bits) = cert.key_usage {
                if bits & KEY_USAGE_KEY_CERT_SIGN == 0 {
                    return Err(fail(CertFault::NoKeyCertSign));
                }
            }
            // The CA certificates below this one, other than the leaf and other than
            // self-issued certificates (RFC 5280 §6.1.4 (l)).
            let below = certs[index + 1..leaf_index]
                .iter()
                .filter(|c| !c.is_self_issued())
                .count();
            if let Some(max) = constraints.path_len {
                if below > usize::try_from(max).unwrap_or(usize::MAX) {
                    return Err(fail(CertFault::PathLength));
                }
            }
        } else {
            if cert.basic_constraints.is_some_and(|c| c.ca) {
                return Err(fail(CertFault::LeafIsCa));
            }
            if let Some(bits) = cert.key_usage {
                if bits & KEY_USAGE_DIGITAL_SIGNATURE == 0 {
                    return Err(fail(CertFault::LeafKeyUsage));
                }
            }
        }
        if index > 0 {
            let parent = &certs[index - 1];
            if cert.issuer != parent.subject {
                return Err(fail(CertFault::IssuerMismatch));
            }
            verify_signed(
                &parent.key,
                cert.signature_algorithm,
                cert.tbs,
                cert.signature,
            )
            .map_err(fail)?;
        }
    }
    Ok(certs)
}

pub(crate) const MAX_STAPLED_CRL_BYTES: usize = 2 * 1024 * 1024;
const MAX_CRLS: usize = 16;

fn check_crl_bounds(pinned: &[Vec<u8>], stapled: &[Vec<u8>]) -> Result<(), AttestationError> {
    if pinned.len() + stapled.len() > MAX_CRLS
        || pinned.iter().chain(stapled).any(|v| v.len() > 1024 * 1024)
    {
        Err(AttestationError::CrlLimit)
    } else {
        Ok(())
    }
}

fn check_revocation(
    certs: &[Cert<'_>],
    pinned: &[Vec<u8>],
    stapled: &[Vec<u8>],
    coverage: CrlCoverage,
    max_age: Option<u64>,
    now: u64,
    mut diagnostic: impl FnMut(usize),
) -> Result<(), AttestationError> {
    check_crl_bounds(pinned, stapled)?;
    let mut missing = false;
    let mut verified = [false; MAX_CRLS];
    for (i, pair) in certs.windows(2).enumerate() {
        let mut fresh = false;
        for (index, der) in pinned.iter().chain(stapled).enumerate() {
            if let Ok((current, revoked)) =
                verify_crl_against_ca(der, &pair[0], pair[1].serial, now, max_age)
            {
                if revoked {
                    return Err(AttestationError::CertificateRevoked);
                }
                verified[index] = true;
                fresh |= current;
            }
        }
        missing |= !fresh
            && (coverage == CrlCoverage::AllNonRoot
                || coverage == CrlCoverage::IntermediatesOnly && i + 2 < certs.len());
    }
    for (index, valid) in verified
        .iter()
        .enumerate()
        .skip(pinned.len())
        .take(stapled.len())
    {
        if !valid {
            diagnostic(index - pinned.len());
        }
    }
    if missing {
        Err(AttestationError::MissingCrl)
    } else {
        Ok(())
    }
}

fn crl_extensions(list: &[u8], entry: bool) -> Parse<()> {
    let bad = CertFault::Malformed("unsupported CRL extension");
    let mut r = reader(list)?;
    let mut seen = std::collections::BTreeSet::new();
    if r.is_finished() {
        return Err(bad);
    }
    while !r.is_finished() {
        let mut ext = reader(expect(&mut r, Tag::Sequence, "extension")?.value)?;
        let id = oid(&next(&mut ext, "extension OID")?, "extension OID")?;
        // This profile has no supported critical extensions. Explicit FALSE is non-DER.
        if !seen.insert(id)
            || peek(&ext) == Some(Tag::Boolean)
            || matches!(
                id.to_string().as_str(),
                "2.5.29.27" | "2.5.29.28" | "2.5.29.46"
            )
            || entry && id == ObjectIdentifier::new_unwrap("2.5.29.29")
        {
            return Err(bad);
        }
        expect(&mut ext, Tag::OctetString, "extension value")?;
        finished(&ext, "extension")?;
    }
    Ok(())
}

// Match a single child without retaining an attacker-controlled list of serials.
fn verify_crl_against_ca(
    der: &[u8],
    ca: &Cert<'_>,
    serial: &[u8],
    now: u64,
    max_age: Option<u64>,
) -> Parse<(bool, bool)> {
    const WHAT: &str = "complete issuer CRL";
    let bad = CertFault::Malformed(WHAT);
    if der.len() > 1024 * 1024 || ca.key_usage.is_some_and(|bits| bits & 0x02 == 0) {
        return Err(bad);
    }
    let mut outer = reader(der)?;
    let mut list = reader(expect(&mut outer, Tag::Sequence, WHAT)?.value)?;
    finished(&outer, WHAT)?;
    let tbs = expect(&mut list, Tag::Sequence, WHAT)?;
    let alg = expect(&mut list, Tag::Sequence, WHAT)?;
    let sig = whole_bit_string(&next(&mut list, WHAT)?, WHAT)?;
    finished(&list, WHAT)?;
    let mut t = reader(tbs.value)?;
    let v2 = peek(&t) == Some(Tag::Integer);
    if v2 && next(&mut t, WHAT)?.value != [1] {
        return Err(bad);
    }
    if expect(&mut t, Tag::Sequence, WHAT)?.raw != alg.raw
        || expect(&mut t, Tag::Sequence, WHAT)?.raw != ca.subject
    {
        return Err(bad);
    }
    verify_signed(&ca.key, parse_signature_algorithm(&alg)?, tbs.raw, sig)?;
    let start = time(&next(&mut t, WHAT)?)?;
    let end = if matches!(peek(&t), Some(Tag::UtcTime | Tag::GeneralizedTime)) {
        Some(time(&next(&mut t, WHAT)?)?)
    } else {
        None
    };
    let mut supported = true;
    if peek(&t) == Some(Tag::Sequence) {
        let mut entries = reader(next(&mut t, WHAT)?.value)?;
        if entries.is_finished() {
            return Err(bad);
        }
        while !entries.is_finished() {
            let mut e = reader(expect(&mut entries, Tag::Sequence, WHAT)?.value)?;
            // A signed match is conclusive even if this list cannot supply coverage.
            let raw = expect(&mut e, Tag::Integer, WHAT)?.value;
            if raw == serial {
                return Ok((false, true));
            }
            supported &= !raw.is_empty();
            time(&next(&mut e, WHAT)?)?;
            if v2 && !e.is_finished() {
                supported &=
                    crl_extensions(expect(&mut e, Tag::Sequence, WHAT)?.value, true).is_ok();
            }
            finished(&e, WHAT)?;
        }
    }
    if v2 && !t.is_finished() {
        let mut wrap = reader(expect(&mut t, context(TagNumber::N0, true), WHAT)?.value)?;
        crl_extensions(expect(&mut wrap, Tag::Sequence, WHAT)?.value, false)?;
        finished(&wrap, WHAT)?;
    }
    finished(&t, WHAT)?;
    if !supported {
        return Err(bad);
    }
    let fresh = start <= now
        && end.is_some_and(|end| now < end)
        && max_age.is_none_or(|limit| now.saturating_sub(start) <= limit);
    Ok((fresh, false))
}

fn verify_signed(
    issuer: &PublicKey<'_>,
    algorithm: SignatureAlgorithm,
    message: &[u8],
    signature_bytes: &[u8],
) -> Result<(), CertFault> {
    use PublicKeyKind as K;
    use SignatureAlgorithm as S;
    let ring_algorithm: &'static dyn VerificationAlgorithm = match (algorithm, issuer.kind) {
        (S::EcdsaP384Sha384, K::EcP384) => &signature::ECDSA_P384_SHA384_ASN1,
        (S::EcdsaP256Sha256, K::EcP256) => &signature::ECDSA_P256_SHA256_ASN1,
        (S::RsaPkcs1Sha384, K::Rsa) => &signature::RSA_PKCS1_2048_8192_SHA384,
        (S::RsaPkcs1Sha256, K::Rsa) => &signature::RSA_PKCS1_2048_8192_SHA256,
        (S::RsaPssSha384, K::Rsa | K::RsaPss) => &signature::RSA_PSS_2048_8192_SHA384,
        _ => return Err(CertFault::KeyAlgorithmMismatch),
    };
    UnparsedPublicKey::new(ring_algorithm, issuer.bytes)
        .verify(message, signature_bytes)
        .map_err(|_| CertFault::Signature)
}

// ---------------------------------------------------------------------------------------------
// DER X.509 parsing
// ---------------------------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SignatureAlgorithm {
    EcdsaP384Sha384,
    EcdsaP256Sha256,
    RsaPkcs1Sha384,
    RsaPkcs1Sha256,
    RsaPssSha384,
}

#[derive(Debug, Clone, Copy)]
struct PublicKey<'a> {
    kind: PublicKeyKind,
    bytes: &'a [u8],
}

#[derive(Debug, Clone, Copy)]
struct BasicConstraints {
    ca: bool,
    path_len: Option<u32>,
}

/// The AMD VCEK extensions a certificate carries, each `None` when absent.
#[derive(Debug, Clone, Copy, Default)]
struct VcekFields {
    bl_spl: Option<u8>,
    tee_spl: Option<u8>,
    snp_spl: Option<u8>,
    ucode_spl: Option<u8>,
    hw_id: Option<[u8; VCEK_HW_ID_BYTES]>,
}

impl VcekFields {
    fn complete(&self) -> Result<VcekExtensions, AttestationError> {
        let need =
            |value: Option<u8>, name| value.ok_or(AttestationError::VcekExtensionMissing(name));
        Ok(VcekExtensions {
            tcb: SevTcbVersion {
                boot_loader: need(self.bl_spl, "blSPL")?,
                tee: need(self.tee_spl, "teeSPL")?,
                snp: need(self.snp_spl, "snpSPL")?,
                microcode: need(self.ucode_spl, "ucodeSPL")?,
            },
            hw_id: self
                .hw_id
                .ok_or(AttestationError::VcekExtensionMissing("hwID"))?,
        })
    }
}

/// The extensions of one certificate that verification reads.
#[derive(Debug, Default)]
struct Extensions {
    basic_constraints: Option<BasicConstraints>,
    key_usage: Option<u8>,
    vcek: VcekFields,
}

#[derive(Debug)]
struct Cert<'a> {
    serial: &'a [u8],
    tbs: &'a [u8],
    signature_algorithm: SignatureAlgorithm,
    signature: &'a [u8],
    issuer: &'a [u8],
    subject: &'a [u8],
    not_before: u64,
    not_after: u64,
    key: PublicKey<'a>,
    basic_constraints: Option<BasicConstraints>,
    key_usage: Option<u8>,
    vcek: VcekFields,
}

impl Cert<'_> {
    /// Whether the certificate's subject and issuer names are the same (RFC 5280 §6.1).
    fn is_self_issued(&self) -> bool {
        self.subject == self.issuer
    }
}

#[derive(Debug, Clone, Copy)]
struct Tlv<'a> {
    tag: Tag,
    value: &'a [u8],
    raw: &'a [u8],
}

type Parse<T> = Result<T, CertFault>;

const fn context(number: TagNumber, constructed: bool) -> Tag {
    Tag::ContextSpecific {
        constructed,
        number,
    }
}

fn reader(bytes: &[u8]) -> Parse<SliceReader<'_>> {
    SliceReader::new(bytes).map_err(|_| CertFault::Malformed("a length is out of range"))
}

fn next<'a>(r: &mut SliceReader<'a>, what: &'static str) -> Parse<Tlv<'a>> {
    let raw = r.tlv_bytes().map_err(|_| CertFault::Malformed(what))?;
    let mut inner = reader(raw)?;
    let header = Header::decode(&mut inner).map_err(|_| CertFault::Malformed(what))?;
    let value = inner
        .read_slice(header.length)
        .map_err(|_| CertFault::Malformed(what))?;
    Ok(Tlv {
        tag: header.tag,
        value,
        raw,
    })
}

fn expect<'a>(r: &mut SliceReader<'a>, tag: Tag, what: &'static str) -> Parse<Tlv<'a>> {
    let tlv = next(r, what)?;
    if tlv.tag != tag {
        return Err(CertFault::Malformed(what));
    }
    Ok(tlv)
}

fn peek(r: &SliceReader<'_>) -> Option<Tag> {
    if r.is_finished() {
        None
    } else {
        r.peek_tag().ok()
    }
}

fn finished(r: &SliceReader<'_>, what: &'static str) -> Parse<()> {
    if r.is_finished() {
        Ok(())
    } else {
        Err(CertFault::Malformed(what))
    }
}

fn oid(tlv: &Tlv<'_>, what: &'static str) -> Parse<ObjectIdentifier> {
    if tlv.tag != Tag::ObjectIdentifier {
        return Err(CertFault::Malformed(what));
    }
    ObjectIdentifier::from_bytes(tlv.value).map_err(|_| CertFault::Malformed(what))
}

fn algorithm_identifier<'a>(tlv: &Tlv<'a>) -> Parse<(ObjectIdentifier, Option<Tlv<'a>>)> {
    const WHAT: &str = "an algorithm identifier";
    if tlv.tag != Tag::Sequence {
        return Err(CertFault::Malformed(WHAT));
    }
    let mut r = reader(tlv.value)?;
    let id = oid(&next(&mut r, WHAT)?, WHAT)?;
    let params = if r.is_finished() {
        None
    } else {
        Some(next(&mut r, WHAT)?)
    };
    finished(&r, WHAT)?;
    Ok((id, params))
}

fn null_or_absent(params: Option<Tlv<'_>>) -> Parse<()> {
    match params {
        None => Ok(()),
        Some(p) if p.tag == Tag::Null && p.value.is_empty() => Ok(()),
        Some(_) => Err(CertFault::Malformed(
            "algorithm parameters must be NULL or absent",
        )),
    }
}

fn boolean(tlv: &Tlv<'_>, what: &'static str) -> Parse<bool> {
    match (tlv.tag, tlv.value) {
        (Tag::Boolean, [0xff]) => Ok(true),
        (Tag::Boolean, [0x00]) => Ok(false),
        _ => Err(CertFault::Malformed(what)),
    }
}

/// A non-negative DER INTEGER. Values above `u32::MAX` saturate.
fn small_uint(tlv: &Tlv<'_>, what: &'static str) -> Parse<u32> {
    let v = tlv.value;
    if tlv.tag != Tag::Integer || v.is_empty() || v[0] & 0x80 != 0 {
        return Err(CertFault::Malformed(what));
    }
    if v.len() > 1 && v[0] == 0 && v[1] & 0x80 == 0 {
        return Err(CertFault::Malformed(what));
    }
    let digits = if v[0] == 0 { &v[1..] } else { v };
    if digits.len() > 4 {
        return Ok(u32::MAX);
    }
    Ok(digits
        .iter()
        .fold(0u32, |acc, b| (acc << 8) | u32::from(*b)))
}

fn time(tlv: &Tlv<'_>) -> Parse<u64> {
    const WHAT: &str = "a validity time";
    let duration = match tlv.tag {
        Tag::UtcTime => UtcTime::from_der(tlv.raw)
            .map_err(|_| CertFault::Malformed(WHAT))?
            .to_unix_duration(),
        Tag::GeneralizedTime => GeneralizedTime::from_der(tlv.raw)
            .map_err(|_| CertFault::Malformed(WHAT))?
            .to_unix_duration(),
        _ => return Err(CertFault::Malformed(WHAT)),
    };
    Ok(duration.as_secs())
}

/// The content of a BIT STRING with no unused bits.
fn whole_bit_string<'a>(tlv: &Tlv<'a>, what: &'static str) -> Parse<&'a [u8]> {
    match (tlv.tag, tlv.value) {
        (Tag::BitString, [0, rest @ ..]) => Ok(rest),
        _ => Err(CertFault::Malformed(what)),
    }
}

fn parse_cert(der: &[u8]) -> Parse<Cert<'_>> {
    let mut outer = reader(der)?;
    let cert = expect(&mut outer, Tag::Sequence, "the certificate")?;
    finished(&outer, "bytes follow the certificate")?;

    let mut c = reader(cert.value)?;
    let tbs = expect(&mut c, Tag::Sequence, "the tbsCertificate")?;
    let outer_algorithm = expect(&mut c, Tag::Sequence, "the signatureAlgorithm")?;
    let signature_value = expect(&mut c, Tag::BitString, "the signatureValue")?;
    finished(&c, "bytes follow the signatureValue")?;
    let signature_algorithm = parse_signature_algorithm(&outer_algorithm)?;
    let signature = whole_bit_string(&signature_value, "the signatureValue")?;

    let mut t = reader(tbs.value)?;
    let version = expect(&mut t, context(TagNumber::N0, true), "the version")?;
    let mut v = reader(version.value)?;
    let version_number = expect(&mut v, Tag::Integer, "the version")?;
    finished(&v, "the version")?;
    if version_number.value != [2] {
        return Err(CertFault::Malformed("the certificate is not X.509 v3"));
    }
    let serial = expect(&mut t, Tag::Integer, "the serialNumber")?;
    if serial.value.is_empty() {
        return Err(CertFault::Malformed("the serialNumber"));
    }
    let inner_algorithm = expect(&mut t, Tag::Sequence, "the tbs signature")?;
    if inner_algorithm.raw != outer_algorithm.raw {
        return Err(CertFault::Malformed("the two signature algorithms differ"));
    }
    let issuer = expect(&mut t, Tag::Sequence, "the issuer")?;
    let validity = expect(&mut t, Tag::Sequence, "the validity")?;
    let mut vr = reader(validity.value)?;
    let not_before = time(&next(&mut vr, "the notBefore")?)?;
    let not_after = time(&next(&mut vr, "the notAfter")?)?;
    finished(&vr, "the validity")?;
    let subject = expect(&mut t, Tag::Sequence, "the subject")?;
    let spki = expect(&mut t, Tag::Sequence, "the subjectPublicKeyInfo")?;
    let key = parse_public_key(&spki)?;

    for number in [TagNumber::N1, TagNumber::N2] {
        if peek(&t) == Some(context(number, false)) {
            next(&mut t, "a unique identifier")?;
        }
    }
    let mut extensions = Extensions::default();
    if peek(&t) == Some(context(TagNumber::N3, true)) {
        let wrapper = next(&mut t, "the extensions")?;
        let mut w = reader(wrapper.value)?;
        let list = expect(&mut w, Tag::Sequence, "the extensions")?;
        finished(&w, "the extensions")?;
        extensions = parse_extensions(list.value)?;
    }
    finished(&t, "bytes follow the extensions")?;

    Ok(Cert {
        serial: serial.value,
        tbs: tbs.raw,
        signature_algorithm,
        signature,
        issuer: issuer.raw,
        subject: subject.raw,
        not_before,
        not_after,
        key,
        basic_constraints: extensions.basic_constraints,
        key_usage: extensions.key_usage,
        vcek: extensions.vcek,
    })
}

fn parse_signature_algorithm(tlv: &Tlv<'_>) -> Parse<SignatureAlgorithm> {
    let (id, params) = algorithm_identifier(tlv)?;
    if id == OID_ECDSA_SHA384 || id == OID_ECDSA_SHA256 {
        if params.is_some() {
            return Err(CertFault::Malformed("ECDSA parameters must be absent"));
        }
        return Ok(if id == OID_ECDSA_SHA384 {
            SignatureAlgorithm::EcdsaP384Sha384
        } else {
            SignatureAlgorithm::EcdsaP256Sha256
        });
    }
    if id == OID_SHA384_RSA {
        null_or_absent(params)?;
        return Ok(SignatureAlgorithm::RsaPkcs1Sha384);
    }
    if id == OID_SHA256_RSA {
        null_or_absent(params)?;
        return Ok(SignatureAlgorithm::RsaPkcs1Sha256);
    }
    if id == OID_RSASSA_PSS {
        let params = params.ok_or(CertFault::UnsupportedSignatureAlgorithm)?;
        check_pss_sha384(&params)?;
        return Ok(SignatureAlgorithm::RsaPssSha384);
    }
    Err(CertFault::UnsupportedSignatureAlgorithm)
}

fn is_sha384(tlv: &Tlv<'_>) -> Parse<bool> {
    let (id, params) = algorithm_identifier(tlv)?;
    null_or_absent(params)?;
    Ok(id == OID_SHA384)
}

/// Checks RSASSA-PSS parameters: SHA-384, MGF1 with SHA-384, a 48-byte salt, trailer 1.
fn check_pss_sha384(params: &Tlv<'_>) -> Parse<()> {
    const WHAT: &str = "the RSASSA-PSS parameters";
    if params.tag != Tag::Sequence {
        return Err(CertFault::Malformed(WHAT));
    }
    let mut r = reader(params.value)?;
    let explicit = |r: &mut SliceReader<'_>, number| -> Parse<Vec<u8>> {
        let wrapper = expect(r, context(number, true), WHAT)?;
        Ok(wrapper.value.to_vec())
    };
    let inner = |bytes: &[u8], tag| -> Parse<Vec<u8>> {
        let mut ir = reader(bytes)?;
        let tlv = expect(&mut ir, tag, WHAT)?;
        finished(&ir, WHAT)?;
        Ok(tlv.raw.to_vec())
    };

    if peek(&r) != Some(context(TagNumber::N0, true)) {
        return Err(CertFault::UnsupportedSignatureAlgorithm);
    }
    let hash = inner(&explicit(&mut r, TagNumber::N0)?, Tag::Sequence)?;
    if !is_sha384(&next(&mut reader(&hash)?, WHAT)?)? {
        return Err(CertFault::UnsupportedSignatureAlgorithm);
    }

    if peek(&r) != Some(context(TagNumber::N1, true)) {
        return Err(CertFault::UnsupportedSignatureAlgorithm);
    }
    let mgf = inner(&explicit(&mut r, TagNumber::N1)?, Tag::Sequence)?;
    let (mgf_id, mgf_params) = algorithm_identifier(&next(&mut reader(&mgf)?, WHAT)?)?;
    let mgf_hash = mgf_params.ok_or(CertFault::Malformed(WHAT))?;
    if mgf_id != OID_MGF1 || !is_sha384(&mgf_hash)? {
        return Err(CertFault::UnsupportedSignatureAlgorithm);
    }

    if peek(&r) != Some(context(TagNumber::N2, true)) {
        return Err(CertFault::UnsupportedSignatureAlgorithm);
    }
    let salt = inner(&explicit(&mut r, TagNumber::N2)?, Tag::Integer)?;
    if small_uint(&next(&mut reader(&salt)?, WHAT)?, WHAT)? != 48 {
        return Err(CertFault::UnsupportedSignatureAlgorithm);
    }

    if peek(&r) == Some(context(TagNumber::N3, true)) {
        let trailer = inner(&explicit(&mut r, TagNumber::N3)?, Tag::Integer)?;
        if small_uint(&next(&mut reader(&trailer)?, WHAT)?, WHAT)? != 1 {
            return Err(CertFault::UnsupportedSignatureAlgorithm);
        }
    }
    finished(&r, WHAT)
}

fn parse_public_key<'a>(spki: &Tlv<'a>) -> Parse<PublicKey<'a>> {
    const WHAT: &str = "the subjectPublicKeyInfo";
    let mut r = reader(spki.value)?;
    let algorithm = expect(&mut r, Tag::Sequence, WHAT)?;
    let bits = expect(&mut r, Tag::BitString, WHAT)?;
    finished(&r, WHAT)?;
    let bytes = whole_bit_string(&bits, WHAT)?;
    let (id, params) = algorithm_identifier(&algorithm)?;
    if id == OID_EC_PUBLIC_KEY {
        let curve = params.ok_or(CertFault::Malformed("an EC key names no curve"))?;
        let curve = oid(&curve, "an EC key curve")?;
        let (kind, len) = if curve == OID_SECP384R1 {
            (PublicKeyKind::EcP384, 97)
        } else if curve == OID_PRIME256V1 {
            (PublicKeyKind::EcP256, 65)
        } else {
            return Err(CertFault::UnsupportedPublicKey);
        };
        if bytes.len() != len || bytes[0] != 0x04 {
            return Err(CertFault::UnsupportedPublicKey);
        }
        return Ok(PublicKey { kind, bytes });
    }
    if id == OID_RSA_ENCRYPTION {
        null_or_absent(params)?;
        return Ok(PublicKey {
            kind: PublicKeyKind::Rsa,
            bytes,
        });
    }
    if id == OID_RSASSA_PSS {
        if let Some(params) = params {
            check_pss_sha384(&params)?;
        }
        return Ok(PublicKey {
            kind: PublicKeyKind::RsaPss,
            bytes,
        });
    }
    Err(CertFault::UnsupportedPublicKey)
}

fn parse_extensions(list: &[u8]) -> Parse<Extensions> {
    const WHAT: &str = "an extension";
    let mut r = reader(list)?;
    let mut seen: Vec<ObjectIdentifier> = Vec::new();
    let mut out = Extensions::default();
    if r.is_finished() {
        return Err(CertFault::Malformed("the extensions list is empty"));
    }
    while !r.is_finished() {
        let ext = expect(&mut r, Tag::Sequence, WHAT)?;
        let mut e = reader(ext.value)?;
        let id = oid(&next(&mut e, WHAT)?, WHAT)?;
        let mut critical = false;
        if peek(&e) == Some(Tag::Boolean) {
            critical = boolean(&next(&mut e, WHAT)?, WHAT)?;
        }
        let value = expect(&mut e, Tag::OctetString, WHAT)?;
        finished(&e, WHAT)?;
        if seen.contains(&id) {
            return Err(CertFault::DuplicateExtension);
        }
        seen.push(id);

        if id == OID_BASIC_CONSTRAINTS {
            out.basic_constraints = Some(parse_basic_constraints(value.value)?);
        } else if id == OID_KEY_USAGE {
            out.key_usage = Some(parse_key_usage(value.value)?);
        } else if id == OID_EXT_KEY_USAGE {
            check_ext_key_usage(value.value, critical)?;
        } else if id == OID_VCEK_BL_SPL {
            out.vcek.bl_spl = Some(parse_vcek_spl(value.value)?);
        } else if id == OID_VCEK_TEE_SPL {
            out.vcek.tee_spl = Some(parse_vcek_spl(value.value)?);
        } else if id == OID_VCEK_SNP_SPL {
            out.vcek.snp_spl = Some(parse_vcek_spl(value.value)?);
        } else if id == OID_VCEK_UCODE_SPL {
            out.vcek.ucode_spl = Some(parse_vcek_spl(value.value)?);
        } else if id == OID_VCEK_HW_ID {
            out.vcek.hw_id = Some(parse_vcek_hw_id(value.value)?);
        } else if id == OID_SUBJECT_KEY_ID
            || id == OID_AUTHORITY_KEY_ID
            || id == OID_SUBJECT_ALT_NAME
        {
            // Known, and not needed to verify a chain.
        } else if critical {
            return Err(CertFault::UnknownCriticalExtension);
        }
    }
    Ok(out)
}

fn parse_basic_constraints(bytes: &[u8]) -> Parse<BasicConstraints> {
    const WHAT: &str = "the basicConstraints";
    let mut outer = reader(bytes)?;
    let seq = expect(&mut outer, Tag::Sequence, WHAT)?;
    finished(&outer, WHAT)?;
    let mut r = reader(seq.value)?;
    let mut ca = false;
    if peek(&r) == Some(Tag::Boolean) {
        ca = boolean(&next(&mut r, WHAT)?, WHAT)?;
    }
    let mut path_len = None;
    if peek(&r) == Some(Tag::Integer) {
        path_len = Some(small_uint(&next(&mut r, WHAT)?, WHAT)?);
    }
    finished(&r, WHAT)?;
    if path_len.is_some() && !ca {
        return Err(CertFault::PathLenWithoutCa);
    }
    Ok(BasicConstraints { ca, path_len })
}

/// The first content byte of the `KeyUsage` bits (bits 0 to 7), with the BIT STRING's unused
/// bits cleared. Zero when no bit is set.
fn parse_key_usage(bytes: &[u8]) -> Parse<u8> {
    const WHAT: &str = "the keyUsage";
    let mut r = reader(bytes)?;
    let bits = expect(&mut r, Tag::BitString, WHAT)?;
    finished(&r, WHAT)?;
    let [unused, content @ ..] = bits.value else {
        return Err(CertFault::Malformed(WHAT));
    };
    if *unused > 7 || (content.is_empty() && *unused != 0) {
        return Err(CertFault::Malformed(WHAT));
    }
    let Some(&first) = content.first() else {
        return Ok(0);
    };
    // The unused bits are the low bits of the last content byte. When that byte is the first,
    // they must not count as set.
    if content.len() == 1 {
        Ok(first & (0xffu8 << *unused))
    } else {
        Ok(first)
    }
}

/// Refuses a critical `ExtendedKeyUsage`, and one that restricts the key to TLS, e-mail, code
/// signing, time stamping or OCSP without `anyExtendedKeyUsage`.
fn check_ext_key_usage(bytes: &[u8], critical: bool) -> Parse<()> {
    const WHAT: &str = "the extendedKeyUsage";
    if critical {
        return Err(CertFault::ExtendedKeyUsage);
    }
    let mut outer = reader(bytes)?;
    let seq = expect(&mut outer, Tag::Sequence, WHAT)?;
    finished(&outer, WHAT)?;
    let mut r = reader(seq.value)?;
    if r.is_finished() {
        return Err(CertFault::Malformed(WHAT));
    }
    let mut any = false;
    let mut unrelated = false;
    while !r.is_finished() {
        let id = oid(&next(&mut r, WHAT)?, WHAT)?;
        if id == OID_ANY_EXT_KEY_USAGE {
            any = true;
        } else if UNRELATED_EXT_KEY_USAGES.contains(&id) {
            unrelated = true;
        }
    }
    if unrelated && !any {
        return Err(CertFault::ExtendedKeyUsage);
    }
    Ok(())
}

/// An AMD VCEK security patch level: a DER INTEGER from 0 to 255.
fn parse_vcek_spl(bytes: &[u8]) -> Parse<u8> {
    const WHAT: &str = "a VCEK SPL extension";
    let mut r = reader(bytes)?;
    let value = small_uint(&expect(&mut r, Tag::Integer, WHAT)?, WHAT)?;
    finished(&r, WHAT)?;
    u8::try_from(value).map_err(|_| CertFault::Malformed(WHAT))
}

/// The AMD VCEK `hwID`: 64 bytes, raw or as a DER OCTET STRING.
fn parse_vcek_hw_id(bytes: &[u8]) -> Parse<[u8; VCEK_HW_ID_BYTES]> {
    const WHAT: &str = "the VCEK hwID extension";
    let raw = if bytes.len() == VCEK_HW_ID_BYTES {
        bytes
    } else {
        let mut r = reader(bytes)?;
        let inner = expect(&mut r, Tag::OctetString, WHAT)?;
        finished(&r, WHAT)?;
        inner.value
    };
    raw.try_into().map_err(|_| CertFault::Malformed(WHAT))
}

// ---------------------------------------------------------------------------------------------
// Serde adapters
// ---------------------------------------------------------------------------------------------

mod serde_b64 {
    use base64::engine::general_purpose::STANDARD;
    use base64::Engine as _;

    pub mod bytes {
        use super::*;
        use serde::{Deserialize as _, Deserializer, Serializer};

        pub fn serialize<S: Serializer>(bytes: &[u8], serializer: S) -> Result<S::Ok, S::Error> {
            serializer.serialize_str(&STANDARD.encode(bytes))
        }

        pub fn deserialize<'de, D: Deserializer<'de>>(
            deserializer: D,
        ) -> Result<Vec<u8>, D::Error> {
            let text = String::deserialize(deserializer)?;
            STANDARD.decode(text).map_err(serde::de::Error::custom)
        }
    }

    pub mod list {
        use super::*;
        use serde::{Deserialize as _, Deserializer, Serializer};

        pub fn serialize<S: Serializer>(
            list: &[Vec<u8>],
            serializer: S,
        ) -> Result<S::Ok, S::Error> {
            serializer.collect_seq(list.iter().map(|bytes| STANDARD.encode(bytes)))
        }

        pub fn deserialize<'de, D: Deserializer<'de>>(
            deserializer: D,
        ) -> Result<Vec<Vec<u8>>, D::Error> {
            Vec::<String>::deserialize(deserializer)?
                .into_iter()
                .map(|text| STANDARD.decode(text).map_err(serde::de::Error::custom))
                .collect()
        }
    }
}

mod serde_hex_measurements {
    use super::Measurement;
    use serde::{Deserialize as _, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(
        list: &[Measurement],
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        serializer.collect_seq(list.iter().map(crate::types::format_hex))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Vec<Measurement>, D::Error> {
        Vec::<String>::deserialize(deserializer)?
            .iter()
            .map(|text| crate::types::parse_hex_fixed(text).map_err(serde::de::Error::custom))
            .collect()
    }
}

// ---------------------------------------------------------------------------------------------
// Test PKI
// ---------------------------------------------------------------------------------------------

/// Real, ephemeral test hardware evidence: P-256 and P-384 X.509 v3 DER chains, signed
/// 1,184-byte SEV-SNP reports, VCEK certificates with AMD TCB and `hwID` extensions, and signed
/// SPDM 1.1 `MEASUREMENTS` transcripts.
///
/// Keys are fresh on every call and come from the operating system's random source. Nothing
/// here is mock cryptography: every certificate, report and transcript signature is a real
/// ECDSA signature that [`verify_p1_attestation`] checks in full. Only test builds and the
/// `test-pki` feature compile this module.
#[cfg(any(test, feature = "test-pki"))]
pub mod test_pki {
    use std::time::Duration;

    use der::asn1::{GeneralizedTime, ObjectIdentifier, UtcTime};
    use der::Encode as _;
    use ring::rand::SystemRandom;
    use ring::signature::{
        EcdsaKeyPair, EcdsaSigningAlgorithm, KeyPair as _, ECDSA_P256_SHA256_ASN1_SIGNING,
        ECDSA_P384_SHA384_ASN1_SIGNING, ECDSA_P384_SHA384_FIXED_SIGNING,
    };

    use super::*;

    /// The SEV-SNP launch measurement test reports carry and test policies allow.
    pub const TEST_SEV_MEASUREMENT: Measurement = [0x5e; MEASUREMENT_BYTES];

    /// The SHA-384 digest every digest block of the test measurement record carries.
    pub const TEST_GPU_DIGEST: Measurement = [0x6a; MEASUREMENT_BYTES];

    /// The current and reported TCB test reports carry, and the TCB test VCEKs carry. Test
    /// policies require exactly this minimum.
    pub const TEST_SEV_TCB: SevTcbVersion = SevTcbVersion {
        boot_loader: 4,
        tee: 0,
        snp: 22,
        microcode: 213,
    };

    /// The chip identifier test reports carry and test VCEKs name in `hwID`.
    pub const TEST_CHIP_ID: [u8; CHIP_ID_BYTES] = [0xc1; CHIP_ID_BYTES];

    /// The guest policy test reports carry: SMT allowed and the reserved bit 17 set.
    pub const TEST_SEV_GUEST_POLICY: u64 = 0x3_0000;

    /// The VCA transcript prefix test evidence carries.
    pub const TEST_SPDM_VCA: &[u8] = b"test SPDM 1.1 GET_VERSION..ALGORITHMS transcript";

    /// The responder nonce test `MEASUREMENTS` responses carry.
    pub const TEST_SPDM_RESPONDER_NONCE: Bytes32 = [0x7b; 32];

    /// The opaque data test `MEASUREMENTS` responses carry.
    pub const TEST_SPDM_OPAQUE: &[u8] = b"test opaque data";

    /// The `KeyUsage` bit `digitalSignature`.
    pub const KU_DIGITAL_SIGNATURE: u8 = super::KEY_USAGE_DIGITAL_SIGNATURE;
    /// The `KeyUsage` bit `keyCertSign`.
    pub const KU_KEY_CERT_SIGN: u8 = super::KEY_USAGE_KEY_CERT_SIGN;
    /// The `KeyUsage` bit `cRLSign`.
    pub const KU_CRL_SIGN: u8 = 0x02;

    /// The `anyExtendedKeyUsage` purpose.
    pub const EKU_ANY: ObjectIdentifier = OID_ANY_EXT_KEY_USAGE;
    /// The TLS server authentication purpose.
    pub const EKU_SERVER_AUTH: ObjectIdentifier = UNRELATED_EXT_KEY_USAGES[0];
    /// The code-signing purpose.
    pub const EKU_CODE_SIGNING: ObjectIdentifier = UNRELATED_EXT_KEY_USAGES[2];

    const OID_COMMON_NAME: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.4.3");
    const OID_TEST_EXTENSION: ObjectIdentifier =
        ObjectIdentifier::new_unwrap("1.3.6.1.4.1.32473.1.1");

    /// An EC curve for a test key.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum TestCurve {
        /// NIST P-256.
        P256,
        /// NIST P-384.
        P384,
    }

    /// A fresh ECDSA key pair.
    pub struct TestKey {
        curve: TestCurve,
        pkcs8: Vec<u8>,
        public: Vec<u8>,
    }

    impl std::fmt::Debug for TestKey {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            write!(f, "TestKey({:?})", self.curve)
        }
    }

    impl TestKey {
        /// Generates a key on `curve`.
        pub fn generate(curve: TestCurve) -> Self {
            let rng = SystemRandom::new();
            let alg = asn1_signing(curve);
            let pkcs8 = EcdsaKeyPair::generate_pkcs8(alg, &rng)
                .expect("the system random source works")
                .as_ref()
                .to_vec();
            let pair = EcdsaKeyPair::from_pkcs8(alg, &pkcs8, &rng).expect("a fresh key parses");
            let public = pair.public_key().as_ref().to_vec();
            Self {
                curve,
                pkcs8,
                public,
            }
        }

        /// The curve.
        pub fn curve(&self) -> TestCurve {
            self.curve
        }

        /// The uncompressed public point.
        pub fn public_key(&self) -> &[u8] {
            &self.public
        }

        /// An ASN.1 DER ECDSA signature: SHA-256 on P-256, SHA-384 on P-384.
        pub fn sign_der(&self, message: &[u8]) -> Vec<u8> {
            let rng = SystemRandom::new();
            EcdsaKeyPair::from_pkcs8(asn1_signing(self.curve), &self.pkcs8, &rng)
                .expect("the key parses")
                .sign(&rng, message)
                .expect("signing works")
                .as_ref()
                .to_vec()
        }

        /// A fixed-width P-384 SHA-384 signature, `r || s` big-endian. P-384 keys only.
        pub fn sign_p384_fixed(&self, message: &[u8]) -> [u8; 96] {
            assert_eq!(self.curve, TestCurve::P384, "a fixed signature needs P-384");
            let rng = SystemRandom::new();
            let signature =
                EcdsaKeyPair::from_pkcs8(&ECDSA_P384_SHA384_FIXED_SIGNING, &self.pkcs8, &rng)
                    .expect("the key parses")
                    .sign(&rng, message)
                    .expect("signing works");
            let mut out = [0u8; 96];
            out.copy_from_slice(signature.as_ref());
            out
        }

        fn spki(&self) -> Vec<u8> {
            let curve = match self.curve {
                TestCurve::P256 => OID_PRIME256V1,
                TestCurve::P384 => OID_SECP384R1,
            };
            seq(&[
                seq(&[oid_tlv(&OID_EC_PUBLIC_KEY), oid_tlv(&curve)]),
                bit_string(0, &self.public),
            ])
        }

        fn signature_algorithm(&self) -> Vec<u8> {
            seq(&[oid_tlv(match self.curve {
                TestCurve::P256 => &OID_ECDSA_SHA256,
                TestCurve::P384 => &OID_ECDSA_SHA384,
            })])
        }
    }

    fn asn1_signing(curve: TestCurve) -> &'static EcdsaSigningAlgorithm {
        match curve {
            TestCurve::P256 => &ECDSA_P256_SHA256_ASN1_SIGNING,
            TestCurve::P384 => &ECDSA_P384_SHA384_ASN1_SIGNING,
        }
    }

    /// One raw X.509 extension: its OID, its critical flag and its `extnValue` content.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct TestExtension {
        /// The extension OID.
        pub oid: ObjectIdentifier,
        /// Whether the extension is critical.
        pub critical: bool,
        /// The bytes inside the `extnValue` OCTET STRING.
        pub value: Vec<u8>,
    }

    /// The five AMD VCEK extensions for `tcb` and `hw_id`, in the encoding AMD uses: each SPL
    /// a DER INTEGER, the `hwID` the raw 64 bytes.
    pub fn vcek_extensions(tcb: SevTcbVersion, hw_id: &[u8; CHIP_ID_BYTES]) -> Vec<TestExtension> {
        let spl = |oid, value: u8| TestExtension {
            oid,
            critical: false,
            value: uint(u64::from(value)),
        };
        vec![
            spl(OID_VCEK_BL_SPL, tcb.boot_loader),
            spl(OID_VCEK_TEE_SPL, tcb.tee),
            spl(OID_VCEK_SNP_SPL, tcb.snp),
            spl(OID_VCEK_UCODE_SPL, tcb.microcode),
            TestExtension {
                oid: OID_VCEK_HW_ID,
                critical: false,
                value: hw_id.to_vec(),
            },
        ]
    }

    /// An `ExtendedKeyUsage` extension that names `purposes`.
    pub fn ext_key_usage(critical: bool, purposes: &[ObjectIdentifier]) -> TestExtension {
        TestExtension {
            oid: OID_EXT_KEY_USAGE,
            critical,
            value: seq(&purposes.iter().map(oid_tlv).collect::<Vec<_>>()),
        }
    }

    /// A critical `KeyUsage` extension with a raw BIT STRING: `unused` bits, then `content`.
    pub fn raw_key_usage(unused: u8, content: &[u8]) -> TestExtension {
        TestExtension {
            oid: OID_KEY_USAGE,
            critical: true,
            value: bit_string(unused, content),
        }
    }

    /// A DER OCTET STRING holding `content`.
    pub fn der_octet_string(content: &[u8]) -> Vec<u8> {
        tlv(0x04, content)
    }

    /// A DER INTEGER holding `value`.
    pub fn der_uint(value: u64) -> Vec<u8> {
        uint(value)
    }

    /// The contents of one test certificate.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct CertProfile {
        /// The subject common name.
        pub common_name: String,
        /// The serial number.
        pub serial: u64,
        /// The start of the validity period, in seconds since the Unix epoch.
        pub not_before: u64,
        /// The end of the validity period, in seconds since the Unix epoch.
        pub not_after: u64,
        /// `BasicConstraints` as `(cA, pathLenConstraint)`, critical, or `None` to leave it out.
        pub basic_constraints: Option<(bool, Option<u32>)>,
        /// The first `KeyUsage` byte, critical, or `None` to leave it out.
        pub key_usage: Option<u8>,
        /// Whether to add a critical extension no verifier knows.
        pub unknown_critical_extension: bool,
        /// The issuer name override, as a common name, or `None` to use the parent's subject.
        pub issuer_common_name: Option<String>,
        /// More extensions, added after the others in this order.
        pub extra_extensions: Vec<TestExtension>,
    }

    impl CertProfile {
        /// A CA certificate valid for one year around `now_unix`.
        pub fn ca(common_name: &str, now_unix: u64) -> Self {
            Self {
                common_name: common_name.to_owned(),
                serial: 1,
                not_before: now_unix.saturating_sub(180 * 86_400),
                not_after: now_unix + 180 * 86_400,
                basic_constraints: Some((true, None)),
                key_usage: Some(KU_KEY_CERT_SIGN | KU_CRL_SIGN),
                unknown_critical_extension: false,
                issuer_common_name: None,
                extra_extensions: Vec::new(),
            }
        }

        /// A leaf certificate valid for one year around `now_unix`.
        pub fn leaf(common_name: &str, now_unix: u64) -> Self {
            Self {
                basic_constraints: Some((false, None)),
                key_usage: Some(KU_DIGITAL_SIGNATURE),
                ..Self::ca(common_name, now_unix)
            }
        }
    }

    /// A test chain, root first, with the key of every certificate.
    #[derive(Debug)]
    pub struct TestChain {
        /// The DER certificates, root first.
        pub certs_der: Vec<Vec<u8>>,
        /// The key of each certificate, in the same order.
        pub keys: Vec<TestKey>,
    }

    impl TestChain {
        /// Signs a complete v2 list, optionally with a disallowed distribution point.
        pub fn crl(
            &self,
            index: usize,
            start: u64,
            end: Option<u64>,
            revoked: Option<u64>,
            idp: bool,
        ) -> Vec<u8> {
            let idp = idp.then(|| TestExtension {
                oid: ObjectIdentifier::new_unwrap("2.5.29.28"),
                critical: false,
                value: seq(&[]),
            });
            self.crl_with_extensions(index, start, end, revoked, idp.as_ref(), None)
        }

        /// Sign a v2 list with optional list and entry extensions for negative tests.
        pub fn crl_with_extensions(
            &self,
            index: usize,
            start: u64,
            end: Option<u64>,
            revoked: Option<u64>,
            list: Option<&TestExtension>,
            entry: Option<&TestExtension>,
        ) -> Vec<u8> {
            self.crl_with_serial_der(index, start, end, revoked.map(uint), list, entry)
        }

        pub(super) fn crl_with_serial_der(
            &self,
            index: usize,
            start: u64,
            end: Option<u64>,
            revoked: Option<Vec<u8>>,
            list: Option<&TestExtension>,
            entry: Option<&TestExtension>,
        ) -> Vec<u8> {
            let ca = super::parse_cert(&self.certs_der[index]).unwrap();
            let key = &self.keys[index];
            let mut parts = vec![
                uint(1),
                key.signature_algorithm(),
                ca.subject.to_vec(),
                time(start),
            ];
            if let Some(end) = end {
                parts.push(time(end))
            }
            let extensions =
                |ext: &TestExtension| seq(&[extension(&ext.oid, ext.critical, &ext.value)]);
            if let Some(serial) = revoked {
                let mut fields = vec![serial, time(start)];
                if let Some(ext) = entry {
                    fields.push(extensions(ext))
                }
                parts.push(seq(&[seq(&fields)]));
            }
            if let Some(ext) = list {
                parts.push(tlv(0xa0, &extensions(ext)))
            }
            let tbs = seq(&parts);
            let sig = key.sign_der(&tbs);
            seq(&[tbs, key.signature_algorithm(), bit_string(0, &sig)])
        }
        /// Issues one certificate per profile. The first is self-signed; each other is signed
        /// by the one before it.
        pub fn build(profiles: &[CertProfile], curves: &[TestCurve]) -> Self {
            assert_eq!(profiles.len(), curves.len());
            let keys: Vec<TestKey> = curves.iter().map(|c| TestKey::generate(*c)).collect();
            let mut certs_der = Vec::with_capacity(profiles.len());
            for (i, profile) in profiles.iter().enumerate() {
                let parent = if i == 0 { 0 } else { i - 1 };
                let issuer_cn = profile
                    .issuer_common_name
                    .clone()
                    .unwrap_or_else(|| profiles[parent].common_name.clone());
                certs_der.push(issue_cert(&keys[i], profile, &keys[parent], &issuer_cn));
            }
            Self { certs_der, keys }
        }

        /// A root, an intermediate and a leaf, all P-384, valid around `now_unix`.
        pub fn standard(prefix: &str, now_unix: u64) -> Self {
            Self::build(
                &standard_profiles(prefix, now_unix),
                &[TestCurve::P384, TestCurve::P384, TestCurve::P384],
            )
        }

        /// An AMD chain: [`Self::standard`] with a VCEK leaf for [`TEST_SEV_TCB`] and
        /// [`TEST_CHIP_ID`].
        pub fn amd_sev(now_unix: u64) -> Self {
            Self::build(
                &amd_sev_profiles(now_unix),
                &[TestCurve::P384, TestCurve::P384, TestCurve::P384],
            )
        }

        /// The root certificate.
        pub fn root_der(&self) -> &[u8] {
            &self.certs_der[0]
        }

        /// The leaf key.
        pub fn leaf_key(&self) -> &TestKey {
            self.keys.last().expect("a chain has a leaf")
        }
    }

    /// The profiles of [`TestChain::standard`]: root, intermediate (`pathLenConstraint` 0),
    /// leaf.
    pub fn standard_profiles(prefix: &str, now_unix: u64) -> Vec<CertProfile> {
        let mut root = CertProfile::ca(&format!("{prefix} Test Root"), now_unix);
        root.serial = 1;
        let mut intermediate = CertProfile::ca(&format!("{prefix} Test Intermediate"), now_unix);
        intermediate.serial = 2;
        intermediate.basic_constraints = Some((true, Some(0)));
        let mut leaf = CertProfile::leaf(&format!("{prefix} Test Leaf"), now_unix);
        leaf.serial = 3;
        vec![root, intermediate, leaf]
    }

    /// The profiles of [`TestChain::amd_sev`]: the standard profiles, with the VCEK
    /// extensions for [`TEST_SEV_TCB`] and [`TEST_CHIP_ID`] on the leaf.
    pub fn amd_sev_profiles(now_unix: u64) -> Vec<CertProfile> {
        let mut profiles = standard_profiles("AMD SEV", now_unix);
        profiles[2].extra_extensions = vcek_extensions(TEST_SEV_TCB, &TEST_CHIP_ID);
        profiles
    }

    /// Issues one DER certificate for `subject` under `issuer`, signed by `issuer`.
    pub fn issue_cert(
        subject: &TestKey,
        profile: &CertProfile,
        issuer: &TestKey,
        issuer_common_name: &str,
    ) -> Vec<u8> {
        let mut extensions = Vec::new();
        if let Some((ca, path_len)) = profile.basic_constraints {
            let mut body = Vec::new();
            if ca {
                body.push(tlv(0x01, &[0xff]));
            }
            if let Some(n) = path_len {
                body.push(uint(u64::from(n)));
            }
            extensions.push(extension(&OID_BASIC_CONSTRAINTS, true, &seq(&body)));
        }
        if let Some(bits) = profile.key_usage {
            let unused = if bits == 0 {
                0
            } else {
                bits.trailing_zeros() as u8
            };
            let content: &[u8] = if bits == 0 { &[] } else { &[bits] };
            extensions.push(extension(
                &OID_KEY_USAGE,
                true,
                &bit_string(unused, content),
            ));
        }
        if profile.unknown_critical_extension {
            extensions.push(extension(&OID_TEST_EXTENSION, true, &tlv(0x05, &[])));
        }
        for extra in &profile.extra_extensions {
            extensions.push(extension(&extra.oid, extra.critical, &extra.value));
        }
        let mut tbs_parts = vec![
            tlv(0xa0, &uint(2)),
            uint(profile.serial),
            issuer.signature_algorithm(),
            name(issuer_common_name),
            seq(&[time(profile.not_before), time(profile.not_after)]),
            name(&profile.common_name),
            subject.spki(),
        ];
        if !extensions.is_empty() {
            tbs_parts.push(tlv(0xa3, &seq(&extensions)));
        }
        let tbs = seq(&tbs_parts);
        let signature = issuer.sign_der(&tbs);
        seq(&[tbs, issuer.signature_algorithm(), bit_string(0, &signature)])
    }

    // -----------------------------------------------------------------------------------------
    // SPDM 1.1
    // -----------------------------------------------------------------------------------------

    /// An SPDM 1.1 `GET_MEASUREMENTS` request for all measurements, with a signature, from
    /// slot 0.
    pub fn spdm_get_measurements(nonce: &Bytes32) -> Vec<u8> {
        let mut out = vec![
            SPDM_VERSION_1_1,
            SPDM_GET_MEASUREMENTS,
            SPDM_SIGNATURE_REQUESTED,
            0xff,
        ];
        out.extend_from_slice(nonce);
        out.push(0);
        out
    }

    /// One DMTF measurement block.
    pub fn dmtf_block(index: u8, value_type: u8, value: &[u8]) -> Vec<u8> {
        let value_size = u16::try_from(value.len()).expect("a test value fits 64 KiB");
        let measurement_size = value_size + 3;
        let mut out = vec![index, SPDM_MEASUREMENT_SPEC_DMTF];
        out.extend_from_slice(&measurement_size.to_le_bytes());
        out.push(value_type);
        out.extend_from_slice(&value_size.to_le_bytes());
        out.extend_from_slice(value);
        out
    }

    /// A confidential-computing mode block at `index` with one value byte.
    pub fn cc_mode_block(index: u8, value: u8) -> Vec<u8> {
        dmtf_block(index, SPDM_CC_MODE_VALUE_TYPE, &[value])
    }

    /// The test measurement record: two SHA-384 digest blocks of [`TEST_GPU_DIGEST`]
    /// (immutable ROM and mutable firmware) and a confidential-computing mode block, on.
    pub fn test_measurement_record() -> Vec<u8> {
        [
            dmtf_block(1, 0x00, &TEST_GPU_DIGEST),
            dmtf_block(2, 0x01, &TEST_GPU_DIGEST),
            cc_mode_block(3, SPDM_CC_MODE_ON),
        ]
        .concat()
    }

    /// The digest of [`test_measurement_record`], which test policies allow.
    pub fn test_gpu_record_digest() -> Measurement {
        super::sha384(&test_measurement_record())
    }

    /// An SPDM 1.1 `MEASUREMENTS` response body, without a signature, for `record` holding
    /// `number_of_blocks` blocks.
    pub fn spdm_measurements_response(
        number_of_blocks: u8,
        record: &[u8],
        responder_nonce: &Bytes32,
        opaque: &[u8],
    ) -> Vec<u8> {
        let record_len = u32::try_from(record.len()).expect("a test record fits 16 MiB");
        let opaque_len = u16::try_from(opaque.len()).expect("test opaque data fits 64 KiB");
        let mut out = vec![SPDM_VERSION_1_1, SPDM_MEASUREMENTS, 0, 0, number_of_blocks];
        out.extend_from_slice(&record_len.to_le_bytes()[..3]);
        out.extend_from_slice(record);
        out.extend_from_slice(responder_nonce);
        out.extend_from_slice(&opaque_len.to_le_bytes());
        out.extend_from_slice(opaque);
        out
    }

    /// Unsigned evidence for `nonce` over `record`, which holds `number_of_blocks` blocks.
    pub fn gpu_evidence_with_record(
        nonce: Bytes32,
        number_of_blocks: u8,
        record: &[u8],
    ) -> NvidiaCcEvidence {
        NvidiaCcEvidence {
            vca_transcript: TEST_SPDM_VCA.to_vec(),
            get_measurements_request: spdm_get_measurements(&nonce),
            measurements_response_body: spdm_measurements_response(
                number_of_blocks,
                record,
                &TEST_SPDM_RESPONDER_NONCE,
                TEST_SPDM_OPAQUE,
            ),
            signature_raw: Vec::new(),
        }
    }

    /// Unsigned evidence for `nonce` over [`test_measurement_record`].
    pub fn sample_gpu_evidence(nonce: Bytes32) -> NvidiaCcEvidence {
        gpu_evidence_with_record(nonce, 3, &test_measurement_record())
    }

    /// Signs the transcript with a P-384 device key, as an SPDM 1.1 responder does.
    pub fn sign_gpu_evidence(evidence: &mut NvidiaCcEvidence, device: &TestKey) {
        assert_eq!(device.curve(), TestCurve::P384, "GPU evidence needs P-384");
        evidence.signature_raw = device
            .sign_p384_fixed(&evidence.signed_transcript())
            .to_vec();
    }

    // -----------------------------------------------------------------------------------------
    // Bundles
    // -----------------------------------------------------------------------------------------

    /// A fresh P1 attestation, verifiable at `now_unix` under `policy`.
    #[derive(Debug)]
    pub struct TestAttestation {
        /// The bundle a provider would send.
        pub bundle: AttestationBundle,
        /// A policy that pins both test roots and allows the test measurements.
        pub policy: AttestationPolicy,
        /// The session the bundle binds.
        pub binding: P1Binding,
        /// The time the chains are valid at.
        pub now_unix: u64,
        /// The AMD chain and its keys. The leaf key is the VCEK.
        pub sev_chain: TestChain,
        /// The NVIDIA chain and its keys. The leaf key is the device key.
        pub gpu_chain: TestChain,
    }

    impl TestAttestation {
        /// Builds a bundle with a fresh AMD chain and a fresh standard NVIDIA chain.
        pub fn new(binding: P1Binding, now_unix: u64) -> Self {
            Self::with_chains(
                binding,
                now_unix,
                TestChain::amd_sev(now_unix),
                TestChain::standard("NVIDIA GPU", now_unix),
            )
        }

        /// Builds a bundle with the given chains. Their leaf keys must be P-384, and the AMD
        /// leaf must carry the VCEK extensions the report needs.
        pub fn with_chains(
            binding: P1Binding,
            now_unix: u64,
            sev_chain: TestChain,
            gpu_chain: TestChain,
        ) -> Self {
            let gpu_evidence = sample_gpu_evidence(binding.session_nonce);
            let mut this = Self {
                bundle: AttestationBundle {
                    nvidia_crls: vec![],
                    amd_crls: vec![],
                    sev_snp_report: unsigned_sev_report(
                        &[0; REPORT_DATA_BYTES],
                        &TEST_SEV_MEASUREMENT,
                        TEST_SEV_TCB,
                        TEST_SEV_GUEST_POLICY,
                    ),
                    sev_cert_chain: sev_chain.certs_der.clone(),
                    gpu_evidence,
                    gpu_cert_chain: gpu_chain.certs_der.clone(),
                },
                policy: AttestationPolicy {
                    max_crl_age_secs: None,
                    nvidia_crls: vec![],
                    nvidia_crl_coverage: Default::default(),
                    amd_crls: vec![],
                    amd_crl_coverage: Default::default(),
                    amd_ark_roots_der: vec![sev_chain.root_der().to_vec()],
                    nvidia_roots_der: vec![gpu_chain.root_der().to_vec()],
                    allowed_sev_measurements: vec![TEST_SEV_MEASUREMENT],
                    allowed_gpu_measurements: vec![test_gpu_record_digest()],
                    min_sev_tcb: TEST_SEV_TCB,
                },
                binding,
                now_unix,
                sev_chain,
                gpu_chain,
            };
            this.reseal();
            this
        }

        /// Re-signs the GPU evidence, writes the `report_data` for `binding` into the report,
        /// and re-signs the report. Call it after changing an evidence or report field.
        pub fn reseal(&mut self) {
            sign_gpu_evidence(&mut self.bundle.gpu_evidence, self.gpu_chain.leaf_key());
            let report_data = self
                .binding
                .report_data(&self.bundle.gpu_evidence.evidence_hash());
            self.bundle.sev_snp_report[OFF_REPORT_DATA..OFF_REPORT_DATA + REPORT_DATA_BYTES]
                .copy_from_slice(&report_data);
            self.resign_report();
        }

        /// Re-signs the report as it stands, without touching `report_data`.
        pub fn resign_report(&mut self) {
            sign_sev_report(&mut self.bundle.sev_snp_report, self.sev_chain.leaf_key());
        }

        /// Replaces the AMD chain, and the pinned AMD root, with one built from `profiles`.
        /// Re-signs the report under the new VCEK.
        pub fn replace_sev_chain(&mut self, profiles: &[CertProfile]) {
            let chain = TestChain::build(profiles, &vec![TestCurve::P384; profiles.len()]);
            self.bundle.sev_cert_chain = chain.certs_der.clone();
            self.policy.amd_ark_roots_der = vec![chain.root_der().to_vec()];
            self.sev_chain = chain;
            self.resign_report();
        }
    }

    /// An unsigned 1,184-byte ABI version 3 report with the given fields, VMPL 0, the ECDSA
    /// P-384 signature algorithm, `reported_tcb` equal to `current_tcb`, and
    /// [`TEST_CHIP_ID`].
    pub fn unsigned_sev_report(
        report_data: &[u8; REPORT_DATA_BYTES],
        measurement: &Measurement,
        current_tcb: SevTcbVersion,
        guest_policy: u64,
    ) -> Vec<u8> {
        let mut report = vec![0u8; SEV_SNP_REPORT_BYTES];
        report[OFF_VERSION..OFF_VERSION + 4].copy_from_slice(&3u32.to_le_bytes());
        report[OFF_GUEST_SVN..OFF_GUEST_SVN + 4].copy_from_slice(&1u32.to_le_bytes());
        report[OFF_POLICY..OFF_POLICY + 8].copy_from_slice(&guest_policy.to_le_bytes());
        report[OFF_SIGNATURE_ALGO..OFF_SIGNATURE_ALGO + 4]
            .copy_from_slice(&SEV_SIGNATURE_ALGO_ECDSA_P384_SHA384.to_le_bytes());
        let tcb = current_tcb.to_u64().to_le_bytes();
        report[OFF_CURRENT_TCB..OFF_CURRENT_TCB + 8].copy_from_slice(&tcb);
        report[OFF_REPORTED_TCB..OFF_REPORTED_TCB + 8].copy_from_slice(&tcb);
        report[OFF_REPORT_DATA..OFF_REPORT_DATA + REPORT_DATA_BYTES].copy_from_slice(report_data);
        report[OFF_MEASUREMENT..OFF_MEASUREMENT + MEASUREMENT_BYTES].copy_from_slice(measurement);
        report[OFF_CHIP_ID..OFF_CHIP_ID + CHIP_ID_BYTES].copy_from_slice(&TEST_CHIP_ID);
        report
    }

    /// Signs a report with a P-384 VCEK key, writing `r` and `s` little-endian into the
    /// signature field.
    pub fn sign_sev_report(report: &mut [u8], vcek: &TestKey) {
        assert_eq!(report.len(), SEV_SNP_REPORT_BYTES);
        let signature = vcek.sign_p384_fixed(&report[..SEV_SNP_SIGNED_BYTES]);
        report[SEV_SNP_SIGNED_BYTES..].fill(0);
        for i in 0..P384_SCALAR_BYTES {
            report[OFF_SIGNATURE_R + i] = signature[P384_SCALAR_BYTES - 1 - i];
            report[OFF_SIGNATURE_S + i] = signature[2 * P384_SCALAR_BYTES - 1 - i];
        }
    }

    fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        let len = content.len();
        if len < 0x80 {
            out.push(len as u8);
        } else {
            let bytes = len.to_be_bytes();
            let skip = bytes.iter().take_while(|b| **b == 0).count();
            out.push(0x80 | (bytes.len() - skip) as u8);
            out.extend_from_slice(&bytes[skip..]);
        }
        out.extend_from_slice(content);
        out
    }

    fn seq(parts: &[Vec<u8>]) -> Vec<u8> {
        tlv(0x30, &parts.concat())
    }

    fn oid_tlv(id: &ObjectIdentifier) -> Vec<u8> {
        tlv(0x06, id.as_bytes())
    }

    fn uint(value: u64) -> Vec<u8> {
        let bytes = value.to_be_bytes();
        let skip = bytes.iter().take_while(|b| **b == 0).count().min(7);
        let mut content = bytes[skip..].to_vec();
        if content[0] & 0x80 != 0 {
            content.insert(0, 0);
        }
        tlv(0x02, &content)
    }

    fn bit_string(unused: u8, content: &[u8]) -> Vec<u8> {
        let mut body = vec![unused];
        body.extend_from_slice(content);
        tlv(0x03, &body)
    }

    fn name(common_name: &str) -> Vec<u8> {
        seq(&[tlv(
            0x31,
            &seq(&[oid_tlv(&OID_COMMON_NAME), tlv(0x0c, common_name.as_bytes())]),
        )])
    }

    fn extension(id: &ObjectIdentifier, critical: bool, value: &[u8]) -> Vec<u8> {
        let mut parts = vec![oid_tlv(id)];
        if critical {
            parts.push(tlv(0x01, &[0xff]));
        }
        parts.push(tlv(0x04, value));
        seq(&parts)
    }

    fn time(unix: u64) -> Vec<u8> {
        let duration = Duration::from_secs(unix);
        match UtcTime::from_unix_duration(duration) {
            Ok(utc) => utc.to_der().expect("a UTCTime encodes"),
            Err(_) => GeneralizedTime::from_unix_duration(duration)
                .expect("the time is representable")
                .to_der()
                .expect("a GeneralizedTime encodes"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::test_pki::*;
    use super::*;

    /// 2027-01-15T08:00:00Z.
    const NOW: u64 = 1_800_000_000;

    /// One change a negative test makes to a value.
    type Edit<T> = Box<dyn Fn(&mut T)>;

    fn binding() -> P1Binding {
        P1Binding {
            xwing_pubkey_hash: None,
            provider: [0x11; 20],
            hpke_pubkey: [0x22; 32],
            session_id: [0x33; 32],
            session_nonce: [0x44; 32],
        }
    }

    fn fresh() -> TestAttestation {
        TestAttestation::new(binding(), NOW)
    }

    fn verify(t: &TestAttestation) -> Result<VerifiedAttestation, AttestationError> {
        verify_p1_attestation(&t.bundle, &t.policy, &t.binding, t.now_unix)
    }

    fn chain_fault(chain: CertChain, index: usize, fault: CertFault) -> AttestationError {
        AttestationError::Chain {
            chain,
            error: ChainError::Certificate { index, fault },
        }
    }

    fn set_u32(report: &mut [u8], at: usize, value: u32) {
        report[at..at + 4].copy_from_slice(&value.to_le_bytes());
    }

    fn set_u64(report: &mut [u8], at: usize, value: u64) {
        report[at..at + 8].copy_from_slice(&value.to_le_bytes());
    }

    #[test]
    fn crl_matches_serial_octets_without_unsigned_conversion() {
        let t = fresh();
        let mut der = t.gpu_chain.certs_der[1].clone();
        let serial = parse_cert(&der).unwrap().serial;
        assert_eq!(serial, [2]);
        let offset = serial.as_ptr() as usize - der.as_ptr() as usize;
        let ca = parse_cert(&t.gpu_chain.certs_der[0]).unwrap();
        for byte in [0, 0xff] {
            der[offset] = byte;
            let parsed = parse_cert(&der).unwrap();
            assert_eq!(parsed.serial, [byte]);
            let signed = t.gpu_chain.crl_with_serial_der(
                0,
                NOW,
                Some(NOW + 1),
                Some(vec![0x02, 1, byte]),
                None,
                None,
            );
            assert!(
                verify_crl_against_ca(&signed, &ca, parsed.serial, NOW, None)
                    .unwrap()
                    .1
            );
            let crl = t
                .gpu_chain
                .crl(0, NOW, Some(NOW + 1), Some(u64::from(byte)), false);
            // Positive 255 has a leading zero and must not match negative one.
            assert_eq!(
                verify_crl_against_ca(&crl, &ca, parsed.serial, NOW, None)
                    .unwrap()
                    .1,
                byte == 0
            );
        }
    }

    #[test]
    fn crl_age_limits_coverage_but_never_revocation() {
        let mut t = fresh();
        t.policy.amd_crl_coverage = CrlCoverage::IntermediatesOnly;
        t.bundle.amd_crls = vec![t.sev_chain.crl(0, NOW - 100, Some(NOW + 1), None, false)];
        t.policy.max_crl_age_secs = Some(100);
        verify(&t).unwrap();
        t.policy.max_crl_age_secs = Some(99);
        assert_eq!(verify(&t), Err(AttestationError::MissingCrl));
        t.policy.amd_crls = vec![t.sev_chain.crl(0, NOW - 100, Some(NOW + 1), Some(2), false)];
        assert_eq!(verify(&t), Err(AttestationError::CertificateRevoked));
    }

    #[test]
    fn crl_staples_share_one_budget() {
        let mut t = fresh();
        t.bundle.amd_crls = vec![vec![0; 1024 * 1024]; 2];
        t.bundle.check_bounds().unwrap();
        t.bundle.nvidia_crls = vec![vec![1]];
        assert_eq!(t.bundle.check_bounds(), Err(AttestationError::CrlLimit));
        t.bundle.amd_crls = vec![vec![1]; 16];
        assert_eq!(t.bundle.check_bounds(), Err(AttestationError::CrlLimit));
    }

    #[test]
    fn crl_unsupported_extensions_cannot_hide_revocation() {
        let mut t = fresh();
        let ext = TestExtension {
            oid: ObjectIdentifier::new_unwrap("1.2.3.4"),
            critical: true,
            value: vec![5, 0],
        };
        for entry in [false, true] {
            t.bundle.nvidia_crls = vec![t.gpu_chain.crl_with_extensions(
                0,
                NOW,
                Some(NOW + 1),
                Some(2),
                (!entry).then_some(&ext),
                entry.then_some(&ext),
            )];
            assert_eq!(verify(&t), Err(AttestationError::CertificateRevoked));
        }
    }

    #[test]
    fn crl_freshness_is_independent_of_revocation() {
        let mut t = fresh();
        t.policy.amd_crl_coverage = CrlCoverage::IntermediatesOnly;
        let crl = |i, until, serial, idp| t.sev_chain.crl(i, NOW - 100, Some(until), serial, idp);
        t.policy.amd_crls = vec![crl(0, NOW, None, false)];
        t.bundle.amd_crls = vec![crl(0, NOW + 100, None, true)];
        assert_eq!(verify(&t), Err(AttestationError::MissingCrl));
        t.bundle.amd_crls.push(crl(0, NOW + 100, None, false));
        verify(&t).unwrap();
        t.policy.amd_crl_coverage = CrlCoverage::AllNonRoot;
        assert_eq!(verify(&t), Err(AttestationError::MissingCrl));
        t.bundle.amd_crls.push(crl(1, NOW + 100, None, false));
        verify(&t).unwrap();
        for (i, serial) in [(0, 2), (1, 3)] {
            t.policy.amd_crls = vec![crl(i, NOW, Some(serial), false)];
            assert_eq!(verify(&t), Err(AttestationError::CertificateRevoked));
        }
    }

    #[test]
    fn crl_scope_and_entry_extensions_are_enforced() {
        let mut t = fresh();
        t.policy.nvidia_crl_coverage = CrlCoverage::IntermediatesOnly;
        for (id, entry, critical) in [
            ("2.5.29.28", false, false),
            ("2.5.29.27", false, false),
            ("2.5.29.46", false, false),
            ("2.5.29.29", true, false),
            ("1.2.3.4", false, true),
            ("2.5.29.21", true, true),
        ] {
            let ext = TestExtension {
                oid: ObjectIdentifier::new_unwrap(id),
                critical,
                value: vec![5, 0],
            };
            t.bundle.nvidia_crls = vec![t.gpu_chain.crl_with_extensions(
                0,
                NOW,
                Some(NOW + 1),
                Some(127),
                (!entry).then_some(&ext),
                entry.then_some(&ext),
            )];
            assert_eq!(verify(&t), Err(AttestationError::MissingCrl), "{id}");
        }
    }

    #[test]
    fn crl_signature_issuer_time_and_limits() {
        let mut t = fresh();
        let mut tampered = t.gpu_chain.crl(0, NOW, Some(NOW + 5), Some(2), false);
        *tampered.last_mut().unwrap() ^= 1;
        t.bundle.nvidia_crls = vec![
            tampered,
            vec![0],
            t.sev_chain.crl(0, NOW, Some(NOW + 5), Some(2), false),
            t.gpu_chain.crl(0, NOW, None, None, false),
            t.gpu_chain.crl(0, NOW + 1, Some(NOW + 5), None, false),
        ];
        let mut ignored = vec![];
        verify_with_diagnostics(&t.bundle, &t.policy, &t.binding, NOW, |vendor, i| {
            ignored.push((vendor, i))
        })
        .unwrap();
        assert_eq!(
            ignored,
            vec![
                (CertChain::NvidiaGpu, 0),
                (CertChain::NvidiaGpu, 1),
                (CertChain::NvidiaGpu, 2)
            ]
        );
        t.policy.nvidia_crl_coverage = CrlCoverage::IntermediatesOnly;
        assert_eq!(verify(&t), Err(AttestationError::MissingCrl));
        t.policy.nvidia_crls = vec![t.gpu_chain.crl(0, NOW, Some(NOW + 1), None, false)];
        verify(&t).unwrap();
        t.bundle
            .nvidia_crls
            .push(t.gpu_chain.crl(1, NOW, None, Some(3), false));
        assert_eq!(verify(&t), Err(AttestationError::CertificateRevoked));
        t.bundle.nvidia_crls = vec![vec![0]; 16];
        assert_eq!(verify(&t), Err(AttestationError::CrlLimit));
        t.bundle.nvidia_crls = vec![vec![0; 1024 * 1024 + 1]];
        assert_eq!(verify(&t), Err(AttestationError::CrlLimit));
    }

    #[test]
    fn v2_json_and_v3_key_binding() {
        let mut t = fresh();
        let mut json = serde_json::to_value(&t.policy).unwrap();
        json.as_object_mut()
            .unwrap()
            .retain(|k, _| !k.contains("crl"));
        assert_eq!(
            serde_json::from_value::<AttestationPolicy>(json.clone()).unwrap(),
            t.policy
        );
        let defaults = crate::private::client_policy(json.clone()).unwrap();
        assert_eq!(defaults.amd_crl_coverage, CrlCoverage::IntermediatesOnly);
        assert_eq!(defaults.nvidia_crl_coverage, CrlCoverage::BestEffort);
        json["nvidia_crls"] = serde_json::json!(["AQ=="]);
        assert_eq!(
            crate::private::client_policy(json.clone())
                .unwrap()
                .nvidia_crl_coverage,
            CrlCoverage::AllNonRoot
        );
        json["nvidia_crl_coverage"] = serde_json::json!("best_effort");
        assert_eq!(
            crate::private::client_policy(json)
                .unwrap()
                .nvidia_crl_coverage,
            CrlCoverage::BestEffort
        );
        t.binding.xwing_pubkey_hash = Some([7; 32]);
        assert_eq!(verify(&t), Err(AttestationError::ReportDataMismatch));
        t.reseal();
        verify(&t).unwrap();
        t.binding.xwing_pubkey_hash = Some([8; 32]);
        assert_eq!(verify(&t), Err(AttestationError::ReportDataMismatch));
    }

    #[test]
    fn a_fresh_bundle_verifies() {
        let t = fresh();
        let verified = verify(&t).unwrap();
        assert_eq!(verified.report.version, 3);
        assert_eq!(verified.report.measurement, TEST_SEV_MEASUREMENT);
        assert_eq!(verified.report.current_tcb, TEST_SEV_TCB);
        assert_eq!(verified.report.vmpl, 0);
        assert_eq!(verified.vcek.tcb, TEST_SEV_TCB);
        assert_eq!(verified.vcek.hw_id, TEST_CHIP_ID);
        assert_eq!(
            verified.gpu.measurement_record_digest,
            test_gpu_record_digest()
        );
        assert_eq!(verified.gpu.blocks.len(), 3);
        assert_eq!(verified.gpu.blocks[0].index, 1);
        assert_eq!(verified.gpu.blocks[0].value, TEST_GPU_DIGEST);
        assert_eq!(verified.gpu.blocks[2].value_type, SPDM_CC_MODE_VALUE_TYPE);
        assert_eq!(verified.gpu.responder_nonce, TEST_SPDM_RESPONDER_NONCE);
        assert_eq!(verified.gpu.opaque_data, TEST_SPDM_OPAQUE);
        assert_eq!(
            verified.gpu_evidence_hash,
            t.bundle.gpu_evidence.evidence_hash()
        );
        assert_eq!(verified.gpu.evidence_hash, verified.gpu_evidence_hash);
        assert_eq!(
            verified.report.report_data,
            t.binding.report_data(&verified.gpu_evidence_hash)
        );
        assert_eq!(t.bundle.sev_snp_report.len(), SEV_SNP_REPORT_BYTES);
    }

    #[test]
    fn the_report_data_binding_follows_the_published_layout() {
        let b = binding();
        let gpu_hash = [0x55; 32];
        let mut first = b"flotilla/v2 p1-bind".to_vec();
        first.extend_from_slice(&[0x11; 20]);
        first.extend_from_slice(&[0x22; 32]);
        first.extend_from_slice(&[0x33; 32]);
        first.extend_from_slice(&[0x44; 32]);
        let mut second = b"flotilla/v2 gpu-bind".to_vec();
        second.extend_from_slice(&gpu_hash);
        let data = b.report_data(&gpu_hash);
        assert_eq!(data[..32], sha256(&first));
        assert_eq!(data[32..], sha256(&second));
    }

    #[test]
    fn the_gpu_evidence_hash_follows_the_published_layout() {
        let evidence = NvidiaCcEvidence {
            vca_transcript: b"ab".to_vec(),
            get_measurements_request: b"c".to_vec(),
            measurements_response_body: Vec::new(),
            signature_raw: b"de".to_vec(),
        };
        let mut want = b"flotilla/v2 spdm-gpu-evidence".to_vec();
        want.extend_from_slice(&[0, 0, 0, 2, b'a', b'b']);
        want.extend_from_slice(&[0, 0, 0, 1, b'c']);
        want.extend_from_slice(&[0, 0, 0, 0]);
        want.extend_from_slice(b"de");
        assert_eq!(evidence.evidence_hash(), sha256(&want));
        assert_eq!(evidence.signed_transcript(), b"abc");
    }

    #[test]
    fn the_spdm_messages_follow_dsp0274_1_1() {
        let request = spdm_get_measurements(&[0x44; 32]);
        assert_eq!(request.len(), 37);
        assert_eq!(&request[..4], &[0x11, 0xe0, 0x01, 0xff]);
        assert_eq!(&request[4..36], &[0x44; 32]);
        assert_eq!(request[36], 0);

        let record = test_measurement_record();
        // Index 1, DMTF, MeasurementSize 51, digest type 0, ValueSize 48, digest.
        assert_eq!(&record[..7], &[1, 0x01, 51, 0, 0x00, 48, 0]);
        assert_eq!(&record[7..55], &TEST_GPU_DIGEST);
        // The mode block: index 3, DMTF, MeasurementSize 4, raw device mode, ValueSize 1, on.
        assert_eq!(&record[110..], &[3, 0x01, 4, 0, 0x85, 1, 0, 0x01]);

        let body = spdm_measurements_response(3, &record, &[0x7b; 32], b"op");
        assert_eq!(&body[..5], &[0x11, 0x60, 0, 0, 3]);
        assert_eq!(&body[5..8], &[118, 0, 0]);
        assert_eq!(&body[8..126], record.as_slice());
        assert_eq!(&body[126..158], &[0x7b; 32]);
        assert_eq!(&body[158..], &[2, 0, b'o', b'p']);
    }

    #[test]
    fn the_tcb_layout_and_order_are_component_wise() {
        let tcb = SevTcbVersion::from_u64(0xd516_0000_0000_0004);
        assert_eq!(tcb, TEST_SEV_TCB);
        assert_eq!(tcb.to_u64(), 0xd516_0000_0000_0004);
        assert!(tcb.meets(tcb));
        assert!(tcb.meets(SevTcbVersion::default()));
        for higher in [
            SevTcbVersion {
                boot_loader: 5,
                ..tcb
            },
            SevTcbVersion { tee: 1, ..tcb },
            SevTcbVersion { snp: 23, ..tcb },
            SevTcbVersion {
                microcode: 214,
                ..tcb
            },
        ] {
            assert!(!tcb.meets(higher), "{higher:?}");
        }
    }

    #[test]
    fn report_version_two_is_accepted_and_others_are_refused() {
        let mut t = fresh();
        set_u32(&mut t.bundle.sev_snp_report, OFF_VERSION, 2);
        t.resign_report();
        assert_eq!(verify(&t).unwrap().report.version, 2);
        for version in [0, 1, 4, u32::MAX] {
            set_u32(&mut t.bundle.sev_snp_report, OFF_VERSION, version);
            t.resign_report();
            assert_eq!(verify(&t), Err(AttestationError::ReportVersion(version)));
        }
    }

    #[test]
    fn a_report_of_the_wrong_length_is_refused() {
        for len in [0, SEV_SNP_REPORT_BYTES - 1, SEV_SNP_REPORT_BYTES + 1] {
            let mut t = fresh();
            t.bundle.sev_snp_report.resize(len, 0);
            assert_eq!(verify(&t), Err(AttestationError::ReportLength(len)));
        }
    }

    #[test]
    fn a_report_with_another_signature_algorithm_is_refused() {
        let mut t = fresh();
        set_u32(&mut t.bundle.sev_snp_report, OFF_SIGNATURE_ALGO, 2);
        t.resign_report();
        assert_eq!(
            verify(&t),
            Err(AttestationError::ReportSignatureAlgorithm(2))
        );
    }

    #[test]
    fn a_tampered_report_does_not_verify() {
        for at in [
            0x004,
            OFF_MEASUREMENT,
            OFF_REPORT_DATA + 63,
            OFF_CHIP_ID,
            0x29f,
        ] {
            let mut t = fresh();
            t.bundle.sev_snp_report[at] ^= 1;
            assert_eq!(
                verify(&t),
                Err(AttestationError::ReportSignature),
                "byte {at:#x}"
            );
        }
        let mut t = fresh();
        t.bundle.sev_snp_report[OFF_SIGNATURE_S] ^= 1;
        assert_eq!(verify(&t), Err(AttestationError::ReportSignature));
    }

    #[test]
    fn a_report_signed_by_another_key_does_not_verify() {
        let mut t = fresh();
        sign_sev_report(
            &mut t.bundle.sev_snp_report,
            &TestKey::generate(TestCurve::P384),
        );
        assert_eq!(verify(&t), Err(AttestationError::ReportSignature));
    }

    #[test]
    fn nonzero_upper_signature_bytes_are_refused() {
        for at in [
            OFF_SIGNATURE_R + 48,
            OFF_SIGNATURE_R + 71,
            OFF_SIGNATURE_S + 48,
            OFF_SIGNATURE_S + 71,
        ] {
            let mut t = fresh();
            t.bundle.sev_snp_report[at] = 1;
            assert_eq!(verify(&t), Err(AttestationError::ReportSignatureEncoding));
        }
    }

    #[test]
    fn guest_policy_vmpl_tcb_and_measurement_are_enforced() {
        let cases: Vec<(Edit<Vec<u8>>, AttestationError)> = vec![
            (
                Box::new(|r| set_u64(r, OFF_POLICY, TEST_SEV_GUEST_POLICY | SEV_POLICY_DEBUG)),
                AttestationError::DebugAllowed,
            ),
            (
                Box::new(|r| set_u64(r, OFF_POLICY, TEST_SEV_GUEST_POLICY | SEV_POLICY_MIGRATE_MA)),
                AttestationError::MigrationAgentAllowed,
            ),
            (
                Box::new(|r| set_u32(r, OFF_VMPL, 1)),
                AttestationError::Vmpl(1),
            ),
            (
                Box::new(|r| set_u32(r, OFF_VMPL, 3)),
                AttestationError::Vmpl(3),
            ),
            (
                Box::new(|r| {
                    let low = SevTcbVersion {
                        snp: TEST_SEV_TCB.snp - 1,
                        ..TEST_SEV_TCB
                    };
                    set_u64(r, OFF_CURRENT_TCB, low.to_u64());
                }),
                AttestationError::TcbTooLow,
            ),
            (
                Box::new(|r| {
                    let low = SevTcbVersion {
                        microcode: 0,
                        ..TEST_SEV_TCB
                    };
                    set_u64(r, OFF_CURRENT_TCB, low.to_u64());
                }),
                AttestationError::TcbTooLow,
            ),
            (
                Box::new(|r| r[OFF_MEASUREMENT] ^= 0xff),
                AttestationError::MeasurementNotAllowed,
            ),
        ];
        for (mutate, want) in cases {
            let mut t = fresh();
            mutate(&mut t.bundle.sev_snp_report);
            t.resign_report();
            assert_eq!(verify(&t), Err(want));
        }
    }

    #[test]
    fn the_report_data_must_bind_this_session() {
        let t = fresh();
        let others = [
            P1Binding {
                provider: [0x12; 20],
                ..binding()
            },
            P1Binding {
                hpke_pubkey: [0x23; 32],
                ..binding()
            },
            P1Binding {
                session_id: [0x34; 32],
                ..binding()
            },
        ];
        for other in others {
            assert_eq!(
                verify_p1_attestation(&t.bundle, &t.policy, &other, NOW),
                Err(AttestationError::ReportDataMismatch)
            );
        }
        // A new nonce is caught first by the GPU evidence.
        let renonced = P1Binding {
            session_nonce: [0x45; 32],
            ..binding()
        };
        assert_eq!(
            verify_p1_attestation(&t.bundle, &t.policy, &renonced, NOW),
            Err(AttestationError::GpuNonceMismatch)
        );

        // A report that binds the session but not this GPU evidence.
        let mut t = fresh();
        let stale = t.binding.report_data(&[0; 32]);
        t.bundle.sev_snp_report[OFF_REPORT_DATA..OFF_REPORT_DATA + 64].copy_from_slice(&stale);
        t.resign_report();
        assert_eq!(verify(&t), Err(AttestationError::ReportDataMismatch));
    }

    /// A fresh attestation whose GPU evidence covers `record` with `blocks` blocks, resealed.
    fn with_record(blocks: u8, record: &[u8]) -> TestAttestation {
        let mut t = fresh();
        t.bundle.gpu_evidence = gpu_evidence_with_record(t.binding.session_nonce, blocks, record);
        t.reseal();
        t
    }

    #[test]
    fn a_wrong_nonce_in_get_measurements_is_refused() {
        let mut t = fresh();
        t.bundle.gpu_evidence.get_measurements_request = spdm_get_measurements(&[0; 32]);
        t.reseal();
        assert_eq!(verify(&t), Err(AttestationError::GpuNonceMismatch));
    }

    #[test]
    fn a_missing_or_disabled_cc_mode_claim_is_refused() {
        let digests = [
            dmtf_block(1, 0x00, &TEST_GPU_DIGEST),
            dmtf_block(2, 0x01, &TEST_GPU_DIGEST),
        ]
        .concat();
        let mut t = with_record(2, &digests);
        // Allow the record, so only the mode claim is missing.
        t.policy.allowed_gpu_measurements = vec![sha384(&digests)];
        assert_eq!(verify(&t), Err(AttestationError::GpuCcModeMissing));

        for off in [SPDM_CC_MODE_OFF, 0x02, 0xff] {
            let record = [digests.clone(), cc_mode_block(3, off)].concat();
            let mut t = with_record(3, &record);
            t.policy.allowed_gpu_measurements = vec![sha384(&record)];
            assert_eq!(
                verify(&t),
                Err(AttestationError::GpuCcModeDisabled),
                "{off}"
            );
        }

        // A claim of another size, or a second claim, is malformed.
        let wide = [
            digests.clone(),
            dmtf_block(3, SPDM_CC_MODE_VALUE_TYPE, &[1, 0]),
        ]
        .concat();
        assert!(matches!(
            verify(&with_record(3, &wide)),
            Err(AttestationError::SpdmResponse(_))
        ));
        let twice = [
            digests,
            cc_mode_block(3, SPDM_CC_MODE_ON),
            cc_mode_block(4, SPDM_CC_MODE_ON),
        ]
        .concat();
        assert!(matches!(
            verify(&with_record(4, &twice)),
            Err(AttestationError::SpdmResponse(_))
        ));
    }

    #[test]
    fn an_unallowlisted_measurement_record_is_refused() {
        let other = [
            dmtf_block(1, 0x00, &[0x6b; 48]),
            dmtf_block(2, 0x01, &TEST_GPU_DIGEST),
            cc_mode_block(3, SPDM_CC_MODE_ON),
        ]
        .concat();
        let t = with_record(3, &other);
        assert_eq!(verify(&t), Err(AttestationError::GpuMeasurementNotAllowed));
        // The digest covers the whole record, the mode block too.
        let mut t = fresh();
        t.policy.allowed_gpu_measurements = vec![TEST_GPU_DIGEST];
        assert_eq!(verify(&t), Err(AttestationError::GpuMeasurementNotAllowed));
    }

    #[test]
    fn tampered_transcript_bytes_do_not_verify() {
        let len = |t: &TestAttestation| {
            let e = &t.bundle.gpu_evidence;
            (
                e.vca_transcript.len(),
                e.get_measurements_request.len(),
                e.measurements_response_body.len(),
            )
        };
        let t = fresh();
        let (vca, req, resp) = len(&t);
        let cases: Vec<Edit<NvidiaCcEvidence>> = vec![
            Box::new(|e| e.vca_transcript[0] ^= 1),
            Box::new(move |e| e.vca_transcript[vca - 1] ^= 1),
            Box::new(|e| e.get_measurements_request[3] ^= 1),
            Box::new(move |e| e.get_measurements_request[req - 1] ^= 1),
            Box::new(|e| e.measurements_response_body[2] ^= 1),
            Box::new(|e| e.measurements_response_body[20] ^= 1),
            Box::new(move |e| e.measurements_response_body[resp - 1] ^= 1),
            Box::new(|e| e.signature_raw[0] ^= 1),
            Box::new(|e| e.signature_raw[95] ^= 1),
            Box::new(|e| e.vca_transcript.push(0)),
            Box::new(|e| e.vca_transcript.clear()),
        ];
        for (i, mutate) in cases.into_iter().enumerate() {
            let mut t = fresh();
            mutate(&mut t.bundle.gpu_evidence);
            let got = verify(&t);
            assert_eq!(got, Err(AttestationError::GpuSignature), "case {i}");
        }

        let mut t = fresh();
        let other = TestKey::generate(TestCurve::P384);
        sign_gpu_evidence(&mut t.bundle.gpu_evidence, &other);
        assert_eq!(verify(&t), Err(AttestationError::GpuSignature));

        // The report binds the evidence hash, so evidence re-signed by the device after the
        // report was signed fails the binding.
        let mut t = fresh();
        t.bundle.gpu_evidence.vca_transcript.push(0);
        sign_gpu_evidence(&mut t.bundle.gpu_evidence, t.gpu_chain.leaf_key());
        assert_eq!(verify(&t), Err(AttestationError::ReportDataMismatch));
    }

    #[test]
    fn an_empty_vca_prefix_verifies() {
        let mut t = fresh();
        t.bundle.gpu_evidence.vca_transcript.clear();
        t.reseal();
        assert!(verify(&t).is_ok());
    }

    #[test]
    fn gpu_evidence_field_bounds_are_enforced() {
        let cases: Vec<(Edit<NvidiaCcEvidence>, &str)> = vec![
            (
                Box::new(|e| e.vca_transcript = vec![0; MAX_SPDM_VCA_BYTES + 1]),
                "vca_transcript",
            ),
            (
                Box::new(|e| e.get_measurements_request.push(0)),
                "get_measurements_request",
            ),
            (
                Box::new(|e| {
                    e.get_measurements_request.pop();
                }),
                "get_measurements_request",
            ),
            (
                Box::new(|e| e.measurements_response_body.truncate(41)),
                "measurements_response_body",
            ),
            (
                Box::new(|e| e.measurements_response_body = vec![0; 16 * 1024 + 1]),
                "measurements_response_body",
            ),
            (Box::new(|e| e.signature_raw.clear()), "signature_raw"),
            (Box::new(|e| e.signature_raw.push(0)), "signature_raw"),
            (Box::new(|e| e.signature_raw.truncate(95)), "signature_raw"),
        ];
        for (mutate, field) in cases {
            let mut t = fresh();
            mutate(&mut t.bundle.gpu_evidence);
            assert_eq!(verify(&t), Err(AttestationError::GpuEvidenceField(field)));
        }
        let mut t = fresh();
        t.bundle.gpu_evidence.vca_transcript = vec![0x5a; MAX_SPDM_VCA_BYTES];
        t.reseal();
        assert!(verify(&t).is_ok());
    }

    #[test]
    fn a_malformed_get_measurements_request_is_refused() {
        let cases: Vec<(usize, u8, &str)> = vec![
            (0, 0x10, "the version is not SPDM 1.1"),
            (0, 0x12, "the version is not SPDM 1.1"),
            (1, 0x60, "the request code is not GET_MEASUREMENTS"),
            (2, 0x00, "the request does not ask for a signature"),
            (2, 0xfe, "the request does not ask for a signature"),
        ];
        for (at, value, want) in cases {
            let mut t = fresh();
            t.bundle.gpu_evidence.get_measurements_request[at] = value;
            t.reseal();
            assert_eq!(verify(&t), Err(AttestationError::SpdmRequest(want)));
        }
    }

    #[test]
    fn a_malformed_measurements_response_is_refused() {
        let record = test_measurement_record();
        let response = |blocks: u8, record: &[u8]| {
            spdm_measurements_response(blocks, record, &TEST_SPDM_RESPONDER_NONCE, b"")
        };
        let good = response(3, &record);
        let mut cases: Vec<(Vec<u8>, &str)> = vec![
            (
                {
                    let mut b = good.clone();
                    b[0] = 0x12;
                    b
                },
                "the version is not SPDM 1.1",
            ),
            (
                {
                    let mut b = good.clone();
                    b[1] = 0xe0;
                    b
                },
                "the response code is not MEASUREMENTS",
            ),
            (response(0, &[]), "the response holds no measurement block"),
            (
                response(2, &record),
                "NumberOfBlocks does not match the record",
            ),
            (
                response(4, &record),
                "NumberOfBlocks does not match the record",
            ),
            (
                {
                    let mut b = good.clone();
                    b[5] = b[5].wrapping_add(40);
                    b
                },
                "the record length runs past the response",
            ),
            (
                {
                    let mut b = good.clone();
                    b.push(0);
                    b
                },
                "the opaque data length does not match the response",
            ),
            (
                spdm_measurements_response(3, &record, &TEST_SPDM_RESPONDER_NONCE, &[0; 1025]),
                "the opaque data is longer than 1024 bytes",
            ),
            (
                response(1, &cc_mode_block(1, SPDM_CC_MODE_ON)),
                "the record holds no digest block",
            ),
            (
                response(1, &dmtf_block(0, 0x00, &TEST_GPU_DIGEST)),
                "a block index is 0 or 255",
            ),
            (
                response(1, &dmtf_block(0xff, 0x00, &TEST_GPU_DIGEST)),
                "a block index is 0 or 255",
            ),
            (
                response(
                    2,
                    &[
                        dmtf_block(1, 0x00, &TEST_GPU_DIGEST),
                        dmtf_block(1, 0x01, &TEST_GPU_DIGEST),
                    ]
                    .concat(),
                ),
                "a block index repeats",
            ),
            (
                response(1, &dmtf_block(1, 0x00, &[0x6a; 32])),
                "a digest block is not a SHA-384 digest",
            ),
            (
                response(1, &[1, 0x01, 0, 0][..3]),
                "a block header runs past the record",
            ),
            (
                response(1, &[1, 0x01, 2, 0, 0x00, 0]),
                "a DMTF measurement is shorter than its header",
            ),
        ];
        // A block whose MeasurementSpecification is not DMTF.
        let mut not_dmtf = dmtf_block(1, 0x00, &TEST_GPU_DIGEST);
        not_dmtf[1] = 0x02;
        cases.push((response(1, &not_dmtf), "a block is not a DMTF measurement"));
        // A block whose MeasurementSize runs past the record.
        let mut long = dmtf_block(1, 0x00, &TEST_GPU_DIGEST);
        long[2] += 1;
        cases.push((response(1, &long), "a block runs past the record"));
        // A block whose ValueSize disagrees with its MeasurementSize.
        let mut mismatch = dmtf_block(1, 0x80, &[1, 2, 3]);
        mismatch[5] = 2;
        cases.push((
            response(1, &mismatch),
            "a DMTF value size does not match its block",
        ));

        for (body, want) in cases {
            let mut t = fresh();
            t.bundle.gpu_evidence.measurements_response_body = body;
            t.reseal();
            assert_eq!(
                verify(&t),
                Err(AttestationError::SpdmResponse(want)),
                "{want}"
            );
        }
    }

    #[test]
    fn raw_bit_stream_blocks_of_any_size_are_kept() {
        let record = [
            dmtf_block(1, 0x00, &TEST_GPU_DIGEST),
            dmtf_block(7, 0x83, b"raw firmware configuration"),
            dmtf_block(9, 0x80, &[]),
            cc_mode_block(0xfe, SPDM_CC_MODE_ON),
        ]
        .concat();
        let mut t = with_record(4, &record);
        t.policy.allowed_gpu_measurements = vec![sha384(&record)];
        let verified = verify(&t).unwrap();
        assert_eq!(verified.gpu.blocks.len(), 4);
        assert_eq!(verified.gpu.blocks[1].value, b"raw firmware configuration");
        assert!(verified.gpu.blocks[2].value.is_empty());
    }

    #[test]
    fn an_empty_policy_list_accepts_nothing() {
        let t = fresh();
        let cases: Vec<(Edit<AttestationPolicy>, &str)> = vec![
            (Box::new(|p| p.amd_ark_roots_der.clear()), "AMD roots"),
            (Box::new(|p| p.nvidia_roots_der.clear()), "NVIDIA roots"),
            (
                Box::new(|p| p.allowed_sev_measurements.clear()),
                "SEV-SNP measurements",
            ),
            (
                Box::new(|p| p.allowed_gpu_measurements.clear()),
                "GPU measurements",
            ),
        ];
        for (mutate, what) in cases {
            let mut policy = t.policy.clone();
            mutate(&mut policy);
            assert_eq!(
                verify_p1_attestation(&t.bundle, &policy, &t.binding, NOW),
                Err(AttestationError::PolicyEmpty(what))
            );
        }
    }

    #[test]
    fn a_root_that_is_not_pinned_is_refused() {
        let t = fresh();
        let mut policy = t.policy.clone();
        policy.amd_ark_roots_der = vec![TestChain::standard("Other", NOW).root_der().to_vec()];
        assert_eq!(
            verify_p1_attestation(&t.bundle, &policy, &t.binding, NOW),
            Err(AttestationError::Chain {
                chain: CertChain::AmdSev,
                error: ChainError::RootNotPinned
            })
        );
        // The roots must not be swapped between vendors.
        let mut swapped = t.policy.clone();
        std::mem::swap(
            &mut swapped.amd_ark_roots_der,
            &mut swapped.nvidia_roots_der,
        );
        assert_eq!(
            verify_p1_attestation(&t.bundle, &swapped, &t.binding, NOW),
            Err(AttestationError::Chain {
                chain: CertChain::NvidiaGpu,
                error: ChainError::RootNotPinned
            })
        );
    }

    #[test]
    fn chain_length_and_certificate_size_are_bounded() {
        let chain = TestChain::standard("Len", NOW);
        let roots = vec![chain.root_der().to_vec()];
        assert_eq!(
            verify_cert_chain(&chain.certs_der[..1], &roots, NOW),
            Err(ChainError::Length(1))
        );
        assert_eq!(
            verify_cert_chain(&[], &roots, NOW),
            Err(ChainError::Length(0))
        );
        let mut five = chain.certs_der.clone();
        five.extend(chain.certs_der[1..].iter().cloned());
        assert_eq!(
            verify_cert_chain(&five, &roots, NOW),
            Err(ChainError::Length(5))
        );

        let mut big = chain.certs_der.clone();
        big[1] = vec![0x30; MAX_CERT_DER_BYTES + 1];
        assert_eq!(
            verify_cert_chain(&big, &roots, NOW),
            Err(ChainError::CertSize {
                index: 1,
                len: MAX_CERT_DER_BYTES + 1
            })
        );
        big[1] = Vec::new();
        assert_eq!(
            verify_cert_chain(&big, &roots, NOW),
            Err(ChainError::CertSize { index: 1, len: 0 })
        );
    }

    #[test]
    fn two_and_four_certificate_chains_verify() {
        let mut profiles = standard_profiles("Two", NOW);
        profiles.remove(1);
        let two = TestChain::build(&profiles, &[TestCurve::P384, TestCurve::P384]);
        let leaf = verify_cert_chain(&two.certs_der, &[two.root_der().to_vec()], NOW).unwrap();
        assert_eq!(leaf.kind, PublicKeyKind::EcP384);
        assert_eq!(leaf.bytes, two.leaf_key().public_key());

        let mut profiles = standard_profiles("Four", NOW);
        profiles[1].basic_constraints = Some((true, Some(1)));
        let mut second = CertProfile::ca("Four Test Intermediate 2", NOW);
        second.basic_constraints = Some((true, Some(0)));
        profiles.insert(2, second);
        let four = TestChain::build(&profiles, &[TestCurve::P384; 4]);
        assert!(verify_cert_chain(&four.certs_der, &[four.root_der().to_vec()], NOW).is_ok());
    }

    fn chain_with(edit: impl Fn(&mut Vec<CertProfile>)) -> TestChain {
        let mut profiles = standard_profiles("Edit", NOW);
        edit(&mut profiles);
        TestChain::build(&profiles, &[TestCurve::P384; 3])
    }

    fn check(chain: &TestChain) -> Result<LeafPublicKey, ChainError> {
        verify_cert_chain(&chain.certs_der, &[chain.root_der().to_vec()], NOW)
    }

    fn fault(index: usize, fault: CertFault) -> Result<LeafPublicKey, ChainError> {
        Err(ChainError::Certificate { index, fault })
    }

    #[test]
    fn validity_periods_are_enforced_on_every_certificate() {
        for index in 0..3 {
            let expired = chain_with(|p| p[index].not_after = NOW - 1);
            assert_eq!(check(&expired), fault(index, CertFault::OutsideValidity));
            let early = chain_with(|p| p[index].not_before = NOW + 1);
            assert_eq!(check(&early), fault(index, CertFault::OutsideValidity));
        }
        let edges = chain_with(|p| {
            p[0].not_before = NOW;
            p[2].not_after = NOW;
        });
        assert!(check(&edges).is_ok());
    }

    #[test]
    fn times_after_2049_use_generalized_time() {
        let late = chain_with(|p| {
            for profile in p.iter_mut() {
                profile.not_after = 4_102_444_800; // 2100-01-01
            }
        });
        assert!(check(&late).is_ok());
        assert_eq!(
            verify_cert_chain(&late.certs_der, &[late.root_der().to_vec()], 4_102_444_801),
            fault(0, CertFault::OutsideValidity)
        );
    }

    #[test]
    fn ca_constraints_are_enforced() {
        assert_eq!(
            check(&chain_with(|p| p[1].basic_constraints = Some((false, None)))),
            fault(1, CertFault::NotACa)
        );
        assert_eq!(
            check(&chain_with(|p| p[1].basic_constraints = None)),
            fault(1, CertFault::NotACa)
        );
        assert_eq!(
            check(&chain_with(|p| p[0].basic_constraints = None)),
            fault(0, CertFault::NotACa)
        );
        assert_eq!(
            check(&chain_with(|p| p[1].key_usage = Some(KU_CRL_SIGN))),
            fault(1, CertFault::NoKeyCertSign)
        );
        assert_eq!(
            check(&chain_with(|p| p[1].key_usage = Some(0))),
            fault(1, CertFault::NoKeyCertSign)
        );
        assert!(check(&chain_with(|p| p[1].key_usage = None)).is_ok());
        assert_eq!(
            check(&chain_with(
                |p| p[0].basic_constraints = Some((true, Some(0)))
            )),
            fault(0, CertFault::PathLength)
        );
        assert!(check(&chain_with(
            |p| p[0].basic_constraints = Some((true, Some(1)))
        ))
        .is_ok());
    }

    #[test]
    fn leaf_constraints_are_enforced() {
        assert_eq!(
            check(&chain_with(|p| p[2].basic_constraints = Some((true, None)))),
            fault(2, CertFault::LeafIsCa)
        );
        assert_eq!(
            check(&chain_with(|p| p[2].key_usage = Some(KU_KEY_CERT_SIGN))),
            fault(2, CertFault::LeafKeyUsage)
        );
        assert!(check(&chain_with(|p| {
            p[2].basic_constraints = None;
            p[2].key_usage = None;
        }))
        .is_ok());
    }

    #[test]
    fn an_unknown_critical_extension_is_refused() {
        assert_eq!(
            check(&chain_with(|p| p[2].unknown_critical_extension = true)),
            fault(2, CertFault::UnknownCriticalExtension)
        );
    }

    #[test]
    fn issuer_names_must_chain() {
        assert_eq!(
            check(&chain_with(
                |p| p[2].issuer_common_name = Some("Someone Else".into())
            )),
            fault(2, CertFault::IssuerMismatch)
        );
        // A leaf from another chain under this intermediate's name fails on its signature.
        let a = TestChain::standard("Same", NOW);
        let b = TestChain::standard("Same", NOW);
        let mixed = vec![
            a.certs_der[0].clone(),
            a.certs_der[1].clone(),
            b.certs_der[2].clone(),
        ];
        assert_eq!(
            verify_cert_chain(&mixed, &[a.root_der().to_vec()], NOW),
            fault(2, CertFault::Signature)
        );
    }

    #[test]
    fn a_tampered_certificate_does_not_verify() {
        let chain = TestChain::standard("Tamper", NOW);
        let roots = vec![chain.root_der().to_vec()];
        let leaf = &chain.certs_der[2];
        // The last byte of the subject public key is inside the tbsCertificate.
        let point = leaf
            .windows(97)
            .position(|w| w == chain.leaf_key().public_key())
            .unwrap();
        let mut certs = chain.certs_der.clone();
        certs[2][point + 96] ^= 1;
        assert_eq!(
            verify_cert_chain(&certs, &roots, NOW),
            fault(2, CertFault::Signature)
        );

        let mut certs = chain.certs_der.clone();
        let last = certs[2].len() - 1;
        certs[2][last] ^= 1;
        assert_eq!(
            verify_cert_chain(&certs, &roots, NOW),
            fault(2, CertFault::Signature)
        );
    }

    #[test]
    fn malformed_der_is_refused() {
        let chain = TestChain::standard("Der", NOW);
        let roots = vec![chain.root_der().to_vec()];
        let mut truncated = chain.certs_der.clone();
        truncated[1].pop();
        assert!(matches!(
            verify_cert_chain(&truncated, &roots, NOW),
            Err(ChainError::Certificate {
                index: 1,
                fault: CertFault::Malformed(_)
            })
        ));
        let mut trailing = chain.certs_der.clone();
        trailing[2].push(0);
        assert!(matches!(
            verify_cert_chain(&trailing, &roots, NOW),
            Err(ChainError::Certificate {
                index: 2,
                fault: CertFault::Malformed(_)
            })
        ));
        let mut garbage = chain.certs_der.clone();
        garbage[2] = vec![0xff; 40];
        assert!(matches!(
            verify_cert_chain(&garbage, &roots, NOW),
            Err(ChainError::Certificate {
                index: 2,
                fault: CertFault::Malformed(_)
            })
        ));
        // A non-minimal (BER) length on the outer SEQUENCE is not DER.
        let mut ber = chain.certs_der.clone();
        let cert = &chain.certs_der[2];
        assert_eq!(cert[1], 0x82);
        let mut long = vec![0x30, 0x83, 0x00];
        long.extend_from_slice(&cert[2..]);
        ber[2] = long;
        assert!(matches!(
            verify_cert_chain(&ber, &roots, NOW),
            Err(ChainError::Certificate {
                index: 2,
                fault: CertFault::Malformed(_)
            })
        ));
    }

    #[test]
    fn p256_chains_verify_but_cannot_sign_p1_evidence() {
        let mixed = TestChain::build(
            &amd_sev_profiles(NOW),
            &[TestCurve::P256, TestCurve::P256, TestCurve::P384],
        );
        let leaf = check(&mixed).unwrap();
        assert_eq!(leaf.kind, PublicKeyKind::EcP384);
        let t = TestAttestation::with_chains(
            binding(),
            NOW,
            mixed,
            TestChain::standard("NVIDIA GPU", NOW),
        );
        assert!(verify(&t).is_ok());

        let p256 = TestChain::build(&standard_profiles("P256", NOW), &[TestCurve::P256; 3]);
        assert_eq!(check(&p256).unwrap().kind, PublicKeyKind::EcP256);
        let mut t = fresh();
        t.bundle.sev_cert_chain = p256.certs_der.clone();
        t.policy.amd_ark_roots_der = vec![p256.root_der().to_vec()];
        assert_eq!(
            verify(&t),
            Err(AttestationError::LeafKeyNotP384(CertChain::AmdSev))
        );
    }

    #[test]
    fn chain_errors_name_the_chain() {
        let mut t = fresh();
        t.bundle.gpu_cert_chain[2][10] ^= 0xff;
        assert!(matches!(
            verify(&t),
            Err(AttestationError::Chain {
                chain: CertChain::NvidiaGpu,
                ..
            })
        ));
        let mut t = fresh();
        t.now_unix = NOW + 400 * 86_400;
        assert_eq!(
            verify(&t),
            Err(chain_fault(
                CertChain::NvidiaGpu,
                0,
                CertFault::OutsideValidity
            ))
        );
        let mut t = fresh();
        let late_sev = TestChain::build(
            &{
                let mut p = standard_profiles("AMD SEV", NOW);
                p[2].not_after = NOW - 1;
                p
            },
            &[TestCurve::P384; 3],
        );
        t.policy.amd_ark_roots_der = vec![late_sev.root_der().to_vec()];
        t.bundle.sev_cert_chain = late_sev.certs_der.clone();
        assert_eq!(
            verify(&t),
            Err(chain_fault(
                CertChain::AmdSev,
                2,
                CertFault::OutsideValidity
            ))
        );
    }

    mod rsa {
        use super::*;

        const ROOT: &[u8] = include_bytes!("../testdata/x509/rsa_root.der");
        const PSS_KEY_INTERMEDIATE: &[u8] =
            include_bytes!("../testdata/x509/rsa_pss_key_intermediate.der");
        const RSA_INTERMEDIATE: &[u8] = include_bytes!("../testdata/x509/rsa_intermediate.der");
        const LEAF_PSS: &[u8] = include_bytes!("../testdata/x509/leaf_rsa_pss_sha384.der");
        const LEAF_PKCS1_SHA384: &[u8] =
            include_bytes!("../testdata/x509/leaf_rsa_pkcs1_sha384.der");
        const LEAF_PKCS1_SHA256: &[u8] =
            include_bytes!("../testdata/x509/leaf_rsa_pkcs1_sha256.der");

        fn chain(parts: &[&[u8]]) -> Vec<Vec<u8>> {
            parts.iter().map(|p| p.to_vec()).collect()
        }

        fn roots() -> Vec<Vec<u8>> {
            vec![ROOT.to_vec()]
        }

        #[test]
        fn rsa_pss_sha384_chains_verify() {
            // root (rsaEncryption key) --PSS--> intermediate (id-RSASSA-PSS key) --PSS--> leaf
            let leaf = verify_cert_chain(
                &chain(&[ROOT, PSS_KEY_INTERMEDIATE, LEAF_PSS]),
                &roots(),
                NOW,
            )
            .unwrap();
            assert_eq!(leaf.kind, PublicKeyKind::EcP384);
        }

        #[test]
        fn rsa_pkcs1_sha384_and_sha256_chains_verify() {
            for leaf in [LEAF_PKCS1_SHA384, LEAF_PKCS1_SHA256] {
                let key = verify_cert_chain(&chain(&[ROOT, RSA_INTERMEDIATE, leaf]), &roots(), NOW)
                    .unwrap();
                assert_eq!(key.kind, PublicKeyKind::EcP384);
                assert_eq!(key.bytes.len(), 97);
            }
        }

        #[test]
        fn a_pss_only_key_cannot_verify_pkcs1() {
            // The PKCS #1 leaves name the RSA intermediate, so give them the PSS-key
            // intermediate's subject by checking the key restriction directly.
            let parent = parse_cert(PSS_KEY_INTERMEDIATE).unwrap();
            let child = parse_cert(LEAF_PKCS1_SHA384).unwrap();
            assert_eq!(parent.key.kind, PublicKeyKind::RsaPss);
            assert_eq!(
                verify_signed(
                    &parent.key,
                    child.signature_algorithm,
                    child.tbs,
                    child.signature
                ),
                Err(CertFault::KeyAlgorithmMismatch)
            );
        }

        #[test]
        fn a_leaf_under_the_wrong_rsa_intermediate_is_refused() {
            assert_eq!(
                verify_cert_chain(&chain(&[ROOT, RSA_INTERMEDIATE, LEAF_PSS]), &roots(), NOW),
                fault(2, CertFault::IssuerMismatch)
            );
        }

        #[test]
        fn a_tampered_rsa_signature_does_not_verify() {
            let mut certs = chain(&[ROOT, RSA_INTERMEDIATE, LEAF_PKCS1_SHA384]);
            let last = certs[1].len() - 1;
            certs[1][last] ^= 1;
            assert_eq!(
                verify_cert_chain(&certs, &roots(), NOW),
                fault(1, CertFault::Signature)
            );
        }

        #[test]
        fn mismatched_signature_algorithms_are_refused() {
            // Change the outer signatureAlgorithm of the SHA-256 leaf to SHA-384.
            let sha256 = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.11");
            let mut leaf = LEAF_PKCS1_SHA256.to_vec();
            let positions: Vec<usize> = leaf
                .windows(sha256.as_bytes().len())
                .enumerate()
                .filter(|(_, w)| *w == sha256.as_bytes())
                .map(|(i, _)| i)
                .collect();
            assert_eq!(positions.len(), 2);
            let outer = positions[1] + sha256.as_bytes().len() - 1;
            leaf[outer] = 12;
            assert_eq!(
                verify_cert_chain(&chain(&[ROOT, RSA_INTERMEDIATE, &leaf]), &roots(), NOW),
                fault(
                    2,
                    CertFault::Malformed("the two signature algorithms differ")
                )
            );
        }

        #[test]
        fn the_fixtures_expire() {
            let after = 4_922_899_200; // 2126-01-01T00:00:00Z
            assert!(verify_cert_chain(
                &chain(&[ROOT, RSA_INTERMEDIATE, LEAF_PKCS1_SHA256]),
                &roots(),
                after
            )
            .is_ok());
            assert_eq!(
                verify_cert_chain(
                    &chain(&[ROOT, RSA_INTERMEDIATE, LEAF_PKCS1_SHA256]),
                    &roots(),
                    after + 1
                ),
                fault(0, CertFault::OutsideValidity)
            );
        }
    }

    #[test]
    fn the_bundle_and_policy_round_trip_through_json() {
        let t = fresh();
        let json = serde_json::to_value(&t.bundle).unwrap();
        assert!(json["sev_snp_report"].as_str().unwrap().len() >= 1580);
        {
            use base64::Engine as _;
            let request = base64::engine::general_purpose::STANDARD
                .decode(
                    json["gpu_evidence"]["get_measurements_request"]
                        .as_str()
                        .unwrap(),
                )
                .unwrap();
            assert_eq!(&request[4..36], &[0x44; 32]);
        }
        let back: AttestationBundle = serde_json::from_value(json.clone()).unwrap();
        assert_eq!(back, t.bundle);
        let mut extra = json;
        extra["gpu_evidence"]["extra"] = serde_json::json!(1);
        assert!(serde_json::from_value::<AttestationBundle>(extra).is_err());

        let policy = serde_json::to_value(&t.policy).unwrap();
        assert_eq!(
            policy["allowed_sev_measurements"][0],
            format!("0x{}", "5e".repeat(48))
        );
        let back: AttestationPolicy = serde_json::from_value(policy.clone()).unwrap();
        assert_eq!(back, t.policy);
        let mut bad = policy;
        bad["allowed_gpu_measurements"][0] = serde_json::json!("0x00");
        assert!(serde_json::from_value::<AttestationPolicy>(bad).is_err());
        let mut bad_b64 = serde_json::to_value(&t.bundle).unwrap();
        bad_b64["sev_cert_chain"][0] = serde_json::json!("not base64!");
        assert!(serde_json::from_value::<AttestationBundle>(bad_b64).is_err());
        let mut bad_b64 = serde_json::to_value(&t.bundle).unwrap();
        bad_b64["gpu_evidence"]["signature_raw"] = serde_json::json!("not base64!");
        assert!(serde_json::from_value::<AttestationBundle>(bad_b64).is_err());
    }

    // -----------------------------------------------------------------------------------------
    // The VCEK extensions
    // -----------------------------------------------------------------------------------------

    /// A fresh attestation whose VCEK leaf carries `extensions` instead of the test ones.
    fn with_vcek_extensions(extensions: Vec<TestExtension>) -> TestAttestation {
        let mut t = fresh();
        let mut profiles = amd_sev_profiles(NOW);
        profiles[2].extra_extensions = extensions;
        t.replace_sev_chain(&profiles);
        t
    }

    #[test]
    fn a_vcek_tcb_that_is_not_the_reported_tcb_is_refused() {
        // The VCEK names a newer TCB than the report says it was derived for.
        let newer = SevTcbVersion {
            snp: TEST_SEV_TCB.snp + 1,
            ..TEST_SEV_TCB
        };
        let t = with_vcek_extensions(vcek_extensions(newer, &TEST_CHIP_ID));
        assert_eq!(verify(&t), Err(AttestationError::VcekTcbMismatch));

        // The report names another reported TCB than the VCEK.
        for component in 0..4 {
            let mut other = TEST_SEV_TCB;
            match component {
                0 => other.boot_loader += 1,
                1 => other.tee += 1,
                2 => other.snp += 1,
                _ => other.microcode += 1,
            }
            let mut t = fresh();
            set_u64(
                &mut t.bundle.sev_snp_report,
                OFF_REPORTED_TCB,
                other.to_u64(),
            );
            t.resign_report();
            assert_eq!(
                verify(&t),
                Err(AttestationError::VcekTcbMismatch),
                "{component}"
            );
        }
    }

    #[test]
    fn a_stale_vcek_tcb_below_the_policy_is_refused() {
        // The platform updated its current TCB, but the VCEK and the reported TCB are older
        // than the policy minimum.
        let minimum = SevTcbVersion {
            microcode: TEST_SEV_TCB.microcode + 1,
            ..TEST_SEV_TCB
        };
        let mut t = fresh();
        t.policy.min_sev_tcb = minimum;
        set_u64(
            &mut t.bundle.sev_snp_report,
            OFF_CURRENT_TCB,
            minimum.to_u64(),
        );
        t.resign_report();
        assert_eq!(verify(&t), Err(AttestationError::VcekTcbTooLow));

        // A VCEK and reported TCB at the minimum verify.
        let mut t = with_vcek_extensions(vcek_extensions(minimum, &TEST_CHIP_ID));
        t.policy.min_sev_tcb = minimum;
        set_u64(
            &mut t.bundle.sev_snp_report,
            OFF_CURRENT_TCB,
            minimum.to_u64(),
        );
        set_u64(
            &mut t.bundle.sev_snp_report,
            OFF_REPORTED_TCB,
            minimum.to_u64(),
        );
        t.resign_report();
        assert_eq!(verify(&t).unwrap().vcek.tcb, minimum);
    }

    #[test]
    fn a_vcek_hw_id_that_is_not_the_chip_id_is_refused() {
        let mut other = TEST_CHIP_ID;
        other[63] ^= 1;
        let t = with_vcek_extensions(vcek_extensions(TEST_SEV_TCB, &other));
        assert_eq!(verify(&t), Err(AttestationError::VcekHwIdMismatch));

        // A report from another chip under this VCEK.
        let mut t = fresh();
        t.bundle.sev_snp_report[OFF_CHIP_ID] ^= 1;
        t.resign_report();
        assert_eq!(verify(&t), Err(AttestationError::VcekHwIdMismatch));
    }

    #[test]
    fn every_vcek_extension_is_required() {
        let names = ["blSPL", "teeSPL", "snpSPL", "ucodeSPL", "hwID"];
        for (drop, name) in names.iter().enumerate() {
            let mut extensions = vcek_extensions(TEST_SEV_TCB, &TEST_CHIP_ID);
            extensions.remove(drop);
            let t = with_vcek_extensions(extensions);
            assert_eq!(
                verify(&t),
                Err(AttestationError::VcekExtensionMissing(name))
            );
        }
        // The standard leaf carries none.
        let mut t = fresh();
        t.replace_sev_chain(&standard_profiles("AMD SEV", NOW));
        assert_eq!(
            verify(&t),
            Err(AttestationError::VcekExtensionMissing("blSPL"))
        );
    }

    #[test]
    fn malformed_vcek_extensions_are_refused() {
        let malformed = |index: usize, value: Vec<u8>| {
            let mut extensions = vcek_extensions(TEST_SEV_TCB, &TEST_CHIP_ID);
            extensions[index].value = value;
            let t = with_vcek_extensions(extensions);
            assert!(
                matches!(
                    verify(&t),
                    Err(AttestationError::Chain {
                        chain: CertChain::AmdSev,
                        error: ChainError::Certificate {
                            index: 2,
                            fault: CertFault::Malformed(_)
                        }
                    })
                ),
                "{:?}",
                verify(&t)
            );
        };
        malformed(0, der_uint(256));
        malformed(1, der_octet_string(&[4]));
        malformed(2, vec![0x02, 0x01, 0x80]); // a negative INTEGER
        malformed(3, [der_uint(1), vec![0]].concat()); // a byte after the INTEGER
        malformed(4, TEST_CHIP_ID[..63].to_vec());
        malformed(4, der_octet_string(&TEST_CHIP_ID[..63]));
        malformed(4, [TEST_CHIP_ID.to_vec(), vec![0]].concat());

        // A repeated VCEK extension is refused.
        let mut extensions = vcek_extensions(TEST_SEV_TCB, &TEST_CHIP_ID);
        extensions.push(extensions[0].clone());
        assert_eq!(
            verify(&with_vcek_extensions(extensions)),
            Err(chain_fault(
                CertChain::AmdSev,
                2,
                CertFault::DuplicateExtension
            ))
        );
    }

    #[test]
    fn vcek_spl_and_hw_id_encodings_are_accepted() {
        // SPLs with the high bit set need a leading zero byte in DER; 255 is the top.
        let high = SevTcbVersion {
            boot_loader: 255,
            tee: 128,
            snp: 0,
            microcode: 213,
        };
        let mut t = with_vcek_extensions(vcek_extensions(high, &TEST_CHIP_ID));
        set_u64(
            &mut t.bundle.sev_snp_report,
            OFF_REPORTED_TCB,
            high.to_u64(),
        );
        t.policy.min_sev_tcb = SevTcbVersion::default();
        t.resign_report();
        assert_eq!(verify(&t).unwrap().vcek.tcb, high);

        // A hwID wrapped in an OCTET STRING verifies too.
        let mut extensions = vcek_extensions(TEST_SEV_TCB, &TEST_CHIP_ID);
        extensions[4].value = der_octet_string(&TEST_CHIP_ID);
        assert!(verify(&with_vcek_extensions(extensions)).is_ok());

        // The extensions are known, so a critical one is not refused as unknown.
        let mut extensions = vcek_extensions(TEST_SEV_TCB, &TEST_CHIP_ID);
        for extension in &mut extensions {
            extension.critical = true;
        }
        assert!(verify(&with_vcek_extensions(extensions)).is_ok());
    }

    // -----------------------------------------------------------------------------------------
    // X.509 hardening
    // -----------------------------------------------------------------------------------------

    #[test]
    fn a_critical_extended_key_usage_is_refused() {
        for index in 0..3 {
            let chain = chain_with(|p| {
                p[index]
                    .extra_extensions
                    .push(ext_key_usage(true, &[EKU_ANY]))
            });
            assert_eq!(check(&chain), fault(index, CertFault::ExtendedKeyUsage));
        }
    }

    #[test]
    fn an_extended_key_usage_for_an_unrelated_purpose_is_refused() {
        for purposes in [
            vec![EKU_SERVER_AUTH],
            vec![EKU_CODE_SIGNING],
            vec![EKU_SERVER_AUTH, EKU_CODE_SIGNING],
            vec![
                EKU_SERVER_AUTH,
                ObjectIdentifier::new_unwrap("1.3.6.1.4.1.32473.9"),
            ],
        ] {
            let chain = chain_with(|p| p[2].extra_extensions.push(ext_key_usage(false, &purposes)));
            assert_eq!(check(&chain), fault(2, CertFault::ExtendedKeyUsage));
        }
        // anyExtendedKeyUsage, alone or beside another purpose, and vendor purposes pass.
        for purposes in [
            vec![EKU_ANY],
            vec![EKU_SERVER_AUTH, EKU_ANY],
            vec![ObjectIdentifier::new_unwrap("1.3.6.1.4.1.32473.9")],
        ] {
            let chain = chain_with(|p| p[2].extra_extensions.push(ext_key_usage(false, &purposes)));
            assert!(check(&chain).is_ok(), "{purposes:?}");
        }
        // An empty list is malformed.
        let chain = chain_with(|p| p[2].extra_extensions.push(ext_key_usage(false, &[])));
        assert!(matches!(
            check(&chain),
            Err(ChainError::Certificate {
                index: 2,
                fault: CertFault::Malformed(_)
            })
        ));
    }

    #[test]
    fn unused_key_usage_bits_do_not_count() {
        // 0x84 with 7 unused bits: only digitalSignature is a real bit; the keyCertSign bit is
        // padding and must not let the intermediate sign certificates.
        let chain = chain_with(|p| {
            p[1].key_usage = None;
            p[1].extra_extensions.push(raw_key_usage(7, &[0x84]));
        });
        assert_eq!(check(&chain), fault(1, CertFault::NoKeyCertSign));
        // The same byte with 2 unused bits does carry keyCertSign.
        let chain = chain_with(|p| {
            p[1].key_usage = None;
            p[1].extra_extensions.push(raw_key_usage(2, &[0x84]));
        });
        assert!(check(&chain).is_ok());
        // digitalSignature is the first bit, so only 8 unused bits could hide it: malformed.
        let chain = chain_with(|p| {
            p[2].key_usage = None;
            p[2].extra_extensions.push(raw_key_usage(8, &[0x80]));
        });
        assert!(matches!(
            check(&chain),
            Err(ChainError::Certificate {
                index: 2,
                fault: CertFault::Malformed(_)
            })
        ));
        // A second content byte leaves the first byte whole.
        let chain = chain_with(|p| {
            p[1].key_usage = None;
            p[1].extra_extensions.push(raw_key_usage(7, &[0x04, 0x80]));
        });
        assert!(check(&chain).is_ok());
    }

    #[test]
    fn malformed_key_usage_bit_strings_are_refused() {
        for (unused, content) in [(8u8, vec![0x80]), (1, vec![]), (7, vec![])] {
            let chain = chain_with(|p| {
                p[2].key_usage = None;
                p[2].extra_extensions.push(raw_key_usage(unused, &content));
            });
            assert!(
                matches!(
                    check(&chain),
                    Err(ChainError::Certificate {
                        index: 2,
                        fault: CertFault::Malformed(_)
                    })
                ),
                "{unused} {content:?}"
            );
        }
        // An empty BIT STRING with no unused bits sets no bit.
        let chain = chain_with(|p| {
            p[1].key_usage = None;
            p[1].extra_extensions.push(raw_key_usage(0, &[]));
        });
        assert_eq!(check(&chain), fault(1, CertFault::NoKeyCertSign));
    }

    #[test]
    fn a_path_length_without_ca_is_refused() {
        assert_eq!(
            check(&chain_with(
                |p| p[2].basic_constraints = Some((false, Some(0)))
            )),
            fault(2, CertFault::PathLenWithoutCa)
        );
        assert_eq!(
            check(&chain_with(
                |p| p[1].basic_constraints = Some((false, Some(3)))
            )),
            fault(1, CertFault::PathLenWithoutCa)
        );
    }

    #[test]
    fn self_issued_intermediates_do_not_count_against_the_path_length() {
        // root (pathLen 0) -> self-issued intermediate (same name as the root) -> leaf.
        let self_issued = |root_path_len: u32| {
            let mut profiles = standard_profiles("Rollover", NOW);
            profiles[0].basic_constraints = Some((true, Some(root_path_len)));
            profiles[1].common_name = profiles[0].common_name.clone();
            profiles[1].basic_constraints = Some((true, None));
            TestChain::build(&profiles, &[TestCurve::P384; 3])
        };
        assert!(check(&self_issued(0)).is_ok());

        // root (pathLen 0) -> self-issued -> other intermediate -> leaf: the other one counts.
        let mut profiles = standard_profiles("Rollover", NOW);
        profiles[0].basic_constraints = Some((true, Some(0)));
        profiles[1].common_name = profiles[0].common_name.clone();
        profiles[1].basic_constraints = Some((true, None));
        let mut second = CertProfile::ca("Rollover Second Intermediate", NOW);
        second.basic_constraints = Some((true, None));
        profiles.insert(2, second);
        let four = TestChain::build(&profiles, &[TestCurve::P384; 4]);
        assert_eq!(check(&four), fault(0, CertFault::PathLength));
        profiles[0].basic_constraints = Some((true, Some(1)));
        let four = TestChain::build(&profiles, &[TestCurve::P384; 4]);
        assert!(check(&four).is_ok());

        // A distinct intermediate under a pathLen-0 root still counts.
        assert_eq!(
            check(&chain_with(
                |p| p[0].basic_constraints = Some((true, Some(0)))
            )),
            fault(0, CertFault::PathLength)
        );
    }

    #[test]
    fn a_bundle_fits_the_register_frame_bound() {
        let t = fresh();
        let len = serde_json::to_vec(&t.bundle).unwrap().len();
        assert!(len < 16 * 1024, "{len}");
    }
}
