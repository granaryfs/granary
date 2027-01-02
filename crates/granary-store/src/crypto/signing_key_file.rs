// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! Versioned text signing keys. The private file contains LF-terminated lines
//! in this order: `granaryfs-signing-key-v1`, `suite=<exact name>`,
//! `algorithm=<exact name>`, `seed=<64 lowercase hex digits>`, and (hybrid
//! only) `p384-scalar=<96 lowercase hex digits>` in big-endian order. The
//! last line is `checksum=<64 lowercase hex digits>` (SHA-256 of every byte
//! before that line, including the preceding LF). An accompanying public
//! file is exactly the canonical fingerprint text, without a newline.
//!
//! The checksum detects damage. The fingerprint binds both hybrid halves
//! to the public file. The files rely on local custody for authenticity.

use std::io::{self, Cursor, Read, Write};

use aws_lc_rs::digest::{SHA256, digest};
use granary_core::encoding::{hex, parse_hex_into};
use granary_core::secure_random::SecureRandom;
use granary_core::signature::{KeyFingerprint, SignatureAlgorithm, SignatureSuite};
use zeroize::Zeroizing;

use super::signer::{Signer, SigningBackend, SigningBackendError};
use super::{mldsa87, mldsa87_p384};

const VERSION: &str = "granaryfs-signing-key-v1";
const HYBRID: SignatureSuite = SignatureSuite::Mldsa87P384;
const CHECKSUM_LEN: usize = 32;

/// Maximum size of a supported private key file, in bytes.
pub const PRIVATE_MAX_BYTES: usize = VERSION.len()
    + "\nsuite=\nalgorithm=\nseed=\np384-scalar=\nchecksum=\n".len()
    + HYBRID.name().len()
    + HYBRID.algorithm().parameters().name.len()
    + 2 * (mldsa87::SEED_LEN + mldsa87_p384::PRIVATE_SCALAR_LEN + CHECKSUM_LEN);

/// Maximum size of a supported public fingerprint file, in bytes.
pub const PUBLIC_MAX_BYTES: usize = HYBRID.algorithm().parameters().name.len() + ":".len() + 64;

const LEGACY: &str =
    "this is an old Ed25519 key file, so use a new signing key pair at a separate path";

/// Refusal and recovery advice when only the private file exists.
pub const PRIVATE_ONLY: &str = "private signing key exists but its public fingerprint file is missing, so keep the files and create a new pair at another path";

/// Holds the file provider's private keys behind the signer interface.
enum FileKey {
    Standard(mldsa87::SigningKey),
    Hybrid(Box<mldsa87_p384::SigningKey>),
}

impl SigningBackend for FileKey {
    fn public_key(&self) -> &[u8] {
        match self {
            Self::Standard(key) => key.public_key(),
            Self::Hybrid(key) => key.public_key(),
        }
    }

    /// Signs the input after the wrapper validates the selector.
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, SigningBackendError> {
        match self {
            Self::Standard(key) => key.sign_raw(message).map(|signature| signature.to_vec()),
            Self::Hybrid(key) => key.sign_raw(message).map(|signature| signature.to_vec()),
        }
        .map_err(|_| SigningBackendError::Failed)
    }
}

/// Generates a key and writes the canonical private file to the supplied stream.
/// Returns the fingerprint to write beside it. The caller owns file custody,
/// atomic installation and durability.
/// The supplied random source fills the ML-DSA seed. AWS-LC generates
/// the independent P-384 key for the hybrid suite.
///
/// # Errors
/// Entropy, cryptographic key generation, or writing can fail.
pub fn write_new(
    suite: SignatureSuite,
    random: &mut dyn SecureRandom,
    mut output: impl Write,
) -> io::Result<KeyFingerprint> {
    let mut seed = Zeroizing::new([0; mldsa87::SEED_LEN]);
    random.fill(seed.as_mut()).map_err(io::Error::other)?;
    let (key, scalar) = match suite {
        SignatureSuite::Mldsa87 => (
            FileKey::Standard(mldsa87::SigningKey::from_seed(&seed).map_err(io::Error::other)?),
            None,
        ),
        SignatureSuite::Mldsa87P384 => {
            let (key, scalar) =
                mldsa87_p384::SigningKey::generate_from_seed(&seed).map_err(io::Error::other)?;
            (FileKey::Hybrid(Box::new(key)), Some(scalar))
        }
    };
    let signer = Signer::new(suite, key).map_err(io::Error::other)?;
    let mut text = Zeroizing::new([0; PRIVATE_MAX_BYTES]);
    let mut cursor = Cursor::new(text.as_mut());
    let seed_hex = Zeroizing::new(hex(seed.as_ref()));
    writeln!(
        cursor,
        "{VERSION}\nsuite={}\nalgorithm={}\nseed={}",
        suite.name(),
        suite.algorithm().parameters().name,
        seed_hex.as_str()
    )?;
    if let Some(scalar) = scalar {
        let scalar_hex = Zeroizing::new(hex(scalar.as_ref()));
        writeln!(cursor, "p384-scalar={}", scalar_hex.as_str())?;
    }
    let end = usize::try_from(cursor.position()).map_err(io::Error::other)?;
    let prefix = cursor
        .get_ref()
        .get(..end)
        .ok_or_else(|| invalid("invalid signing key length"))?;
    let checksum = digest(&SHA256, prefix);
    writeln!(cursor, "checksum={}", hex(checksum.as_ref()))?;
    let end = usize::try_from(cursor.position()).map_err(io::Error::other)?;
    let bytes = cursor
        .get_ref()
        .get(..end)
        .ok_or_else(|| invalid("invalid signing key length"))?;
    output.write_all(bytes).map_err(|e| e.kind())?;
    Ok(signer.fingerprint())
}

/// Loads a private file and its independently opened public fingerprint.
/// The caller opens both streams under its filesystem custody rules and
/// supplies diagnostics safe to report for public open failures.
///
/// # Errors
/// A read or open fails, the private file is invalid, or the sidecar is
/// absent, invalid, or identifies a different key.
pub fn load<R: Read, P: Read>(
    private: R,
    open_public: impl FnOnce() -> io::Result<P>,
) -> io::Result<Signer> {
    // End the private text buffer's scope before opening the sidecar.
    let signer = {
        let mut private_bytes = Zeroizing::new([0; PRIVATE_MAX_BYTES + 1]);
        let private_len = read_file(private, private_bytes.as_mut())?;
        let private = private_bytes
            .get(..private_len)
            .ok_or_else(|| invalid("invalid signing key length"))?;
        parse(private)?.into_signer()?
    };

    let public = open_public().map_err(|error| {
        if error.kind() == io::ErrorKind::NotFound {
            io::Error::new(error.kind(), PRIVATE_ONLY)
        } else {
            error
        }
    })?;
    let mut public_bytes = Zeroizing::new([0; PUBLIC_MAX_BYTES + 1]);
    let public_len = read_file(public, public_bytes.as_mut())?;
    let public = public_bytes
        .get(..public_len)
        .ok_or_else(|| invalid("invalid public fingerprint length"))?;
    if parse_public(public)? != signer.fingerprint() {
        return Err(invalid("public fingerprint does not match the private key"));
    }
    Ok(signer)
}

/// Reads until EOF or the one-byte overflow sentinel, without a temporary read buffer.
fn read_file(mut reader: impl Read, storage: &mut [u8]) -> io::Result<usize> {
    let capacity = storage.len();
    let mut remaining = storage;
    while !remaining.is_empty() {
        match reader.read(remaining) {
            Ok(0) => break,
            Ok(n) => {
                remaining = remaining
                    .get_mut(n..)
                    .ok_or_else(|| invalid("invalid read length"))?;
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e.kind().into()),
        }
    }
    Ok(capacity.saturating_sub(remaining.len()))
}

/// Reads exactly a canonical fingerprint, redacting even malformed input.
fn parse_public(bytes: &[u8]) -> io::Result<KeyFingerprint> {
    if bytes.len() == super::PUBLIC_KEY_LEN {
        return Err(invalid(LEGACY));
    }
    if bytes.len() > PUBLIC_MAX_BYTES {
        return Err(invalid("public fingerprint file exceeds its size limit"));
    }
    let malformed = || invalid("invalid public fingerprint");
    let text = std::str::from_utf8(bytes).map_err(|_| malformed())?;
    let (name, _) = text.split_once(':').ok_or_else(malformed)?;
    if name == SignatureAlgorithm::Ed25519.parameters().name {
        return Err(invalid(LEGACY));
    }
    // The general fingerprint parser can copy an unknown prefix into its
    // error. Only pass registered names so a misplaced secret is not copied.
    if !SignatureAlgorithm::ALL
        .iter()
        .any(|algorithm| algorithm.parameters().name == name)
    {
        return Err(malformed());
    }
    text.parse().map_err(|_| malformed())
}

/// Views the key material fields in the caller's wipeable text buffer.
struct Parsed<'a> {
    suite: SignatureSuite,
    seed: &'a str,
    scalar: Option<&'a str>,
}

impl Parsed<'_> {
    /// Imports the secrets from text into the backend, wiping intermediate byte arrays.
    fn into_signer(self) -> io::Result<Signer> {
        let mut seed = Zeroizing::new([0; mldsa87::SEED_LEN]);
        parse_hex_into(self.seed, seed.as_mut()).map_err(|_| invalid("invalid ML-DSA seed"))?;
        let key = if let Some(text) = self.scalar {
            let mut scalar = Zeroizing::new([0; mldsa87_p384::PRIVATE_SCALAR_LEN]);
            parse_hex_into(text, scalar.as_mut()).map_err(|_| invalid("invalid P-384 scalar"))?;
            FileKey::Hybrid(Box::new(
                mldsa87_p384::SigningKey::from_parts(&seed, &scalar)
                    .map_err(|_| invalid("invalid hybrid key material"))?,
            ))
        } else {
            FileKey::Standard(mldsa87::SigningKey::from_seed(&seed).map_err(io::Error::other)?)
        };
        Signer::new(self.suite, key).map_err(io::Error::other)
    }
}

/// Recognizes one private file grammar and checks its checksum over the original bytes.
fn parse(bytes: &[u8]) -> io::Result<Parsed<'_>> {
    if bytes.len() > PRIVATE_MAX_BYTES {
        return Err(invalid("private signing key file exceeds its size limit"));
    }
    if bytes.len() == super::SEED_LEN && !bytes.starts_with(VERSION.as_bytes()) {
        return Err(invalid(LEGACY));
    }
    let text = std::str::from_utf8(bytes).map_err(|_| invalid("invalid signing key text"))?;
    let mut rest = text
        .strip_prefix(VERSION)
        .and_then(|tail| tail.strip_prefix('\n'))
        .ok_or_else(|| invalid("invalid signing key version"))?;
    let suite = field(&mut rest, "suite=")
        .and_then(SignatureSuite::from_name)
        .ok_or_else(|| invalid("invalid signing key suite"))?;
    if field(&mut rest, "algorithm=") != Some(suite.algorithm().parameters().name) {
        return Err(invalid("signing key algorithm does not match its suite"));
    }
    let seed = field(&mut rest, "seed=").ok_or_else(|| invalid("missing ML-DSA seed"))?;
    let scalar = if suite == HYBRID {
        Some(field(&mut rest, "p384-scalar=").ok_or_else(|| invalid("missing P-384 scalar"))?)
    } else {
        None
    };
    let invalid_checksum = || invalid("invalid signing key checksum");
    let prefix = text
        .get(..text.len().saturating_sub(rest.len()))
        .ok_or_else(invalid_checksum)?;
    let encoded = field(&mut rest, "checksum=").ok_or_else(invalid_checksum)?;
    // A malformed file can place private material in the checksum field.
    let mut recorded = Zeroizing::new([0; CHECKSUM_LEN]);
    parse_hex_into(encoded, recorded.as_mut()).map_err(|_| invalid_checksum())?;
    if !rest.is_empty() {
        return Err(invalid("trailing bytes in private signing key file"));
    }
    if digest(&SHA256, prefix.as_bytes()).as_ref() != recorded.as_ref() {
        return Err(invalid("signing key checksum does not match"));
    }
    Ok(Parsed {
        suite,
        seed,
        scalar,
    })
}

/// Takes the next required LF-terminated field, leaving its remaining suffix.
fn field<'a>(rest: &mut &'a str, name: &str) -> Option<&'a str> {
    let (line, tail) = rest.split_once('\n')?;
    let value = line.strip_prefix(name)?;
    *rest = tail;
    Some(value)
}

/// Constructs a refusal from a fixed message without incorporating file contents.
fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

/// Exercises both parsers and reports whether either accepts the input.
#[doc(hidden)]
#[must_use]
pub fn decode_probe(bytes: &[u8]) -> bool {
    let private = parse(bytes).and_then(Parsed::into_signer);
    let public = parse_public(bytes);
    private.is_ok() || public.is_ok()
}

#[cfg(test)]
pub(super) mod tests;
