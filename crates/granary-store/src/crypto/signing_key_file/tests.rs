// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

use super::*;
use crate::crypto::tests::signed_bytes;
use granary_core::secure_random::EntropyUnavailable;

/// Builds a deterministic test signer for either suite using the file-key backend.
#[track_caller]
pub(in crate::crypto) fn test_signer(suite: SignatureSuite, seed: u8) -> Signer {
    let key = match suite {
        SignatureSuite::Mldsa87 => {
            FileKey::Standard(mldsa87::SigningKey::from_seed(&[seed; 32]).unwrap())
        }
        SignatureSuite::Mldsa87P384 => {
            FileKey::Hybrid(Box::new(mldsa87_p384::tests::imported_key(seed, seed)))
        }
    };
    Signer::new(suite, key).unwrap()
}

struct TestRandom(u8);

impl SecureRandom for TestRandom {
    fn fill(&mut self, dest: &mut [u8]) -> Result<(), EntropyUnavailable> {
        dest.fill(self.0);
        self.0 += 1;
        Ok(())
    }
}

#[test]
fn round_trip_both_suites_and_sign_twice() {
    for suite in [SignatureSuite::Mldsa87, SignatureSuite::Mldsa87P384] {
        let mut encoded = Vec::new();
        let pin = write_new(suite, &mut TestRandom(7), &mut encoded).unwrap();
        let public = pin.to_string();
        let key = load(encoded.as_slice(), || Ok(public.as_bytes())).unwrap();
        assert_eq!(key.suite(), suite);
        assert_eq!(key.algorithm(), suite.algorithm());
        assert_eq!(key.fingerprint(), pin);
        let input = signed_bytes(b"signed bytes", pin);
        let first = key.sign(&input).unwrap();
        let second = key.sign(&input).unwrap();
        assert_ne!(first, second);
        for signature in [&first, &second] {
            match suite {
                SignatureSuite::Mldsa87 => {
                    mldsa87::verify_pinned(pin, key.public_key(), &input, signature)
                }
                SignatureSuite::Mldsa87P384 => {
                    mldsa87_p384::verify_pinned(pin, key.public_key(), &input, signature)
                }
            }
            .unwrap();
        }
    }
}

#[test]
fn legacy_private_and_public_are_named_and_refused() {
    let mut encoded = Vec::new();
    write_new(SignatureSuite::Mldsa87, &mut TestRandom(11), &mut encoded).unwrap();
    let legacy_text = format!("ed25519:{}", "12".repeat(32));
    for error in [
        load(encoded.as_slice(), || Ok(legacy_text.as_bytes())).unwrap_err(),
        load(&[1; 32][..], || Ok(&[2; 32][..])).unwrap_err(),
        load(encoded.as_slice(), || Ok(&[2; 32][..])).unwrap_err(),
    ] {
        assert!(error.to_string().contains("Ed25519"));
    }
}

#[test]
fn wrong_and_missing_public_sidecars_refuse() {
    let mut encoded = Vec::new();
    let pin = write_new(SignatureSuite::Mldsa87, &mut TestRandom(11), &mut encoded).unwrap();
    let other = write_new(
        SignatureSuite::Mldsa87,
        &mut TestRandom(12),
        &mut std::io::sink(),
    )
    .unwrap()
    .to_string();
    let error = load(encoded.as_slice(), || Ok(other.as_bytes())).unwrap_err();
    assert_eq!(
        error.to_string(),
        "public fingerprint does not match the private key"
    );
    let malformed = format!("{pin}\n");
    let error = load(encoded.as_slice(), || Ok(malformed.as_bytes())).unwrap_err();
    assert_eq!(error.to_string(), "invalid public fingerprint");
    let error =
        load::<_, &[u8]>(encoded.as_slice(), || Err(io::ErrorKind::NotFound.into())).unwrap_err();
    assert_eq!(
        error.to_string(),
        "private signing key exists but its public fingerprint file is missing, so keep the files and create a new pair at another path"
    );
}

/// Builds a checksummed fixture from independently supplied text fields.
fn fixture(prefix: &str) -> String {
    format!(
        "{prefix}checksum={}\n",
        hex(digest(&SHA256, prefix.as_bytes()).as_ref())
    )
}

/// Creates files for a fixed standard-suite test seed and pins the import.
fn standard_fixture() -> (String, String) {
    let canonical = format!(
        "granaryfs-signing-key-v1\nsuite=mldsa87\nalgorithm=mldsa87\nseed={}\n",
        "ab".repeat(32)
    );
    let pin = write_new(
        SignatureSuite::Mldsa87,
        &mut TestRandom(0xab),
        &mut std::io::sink(),
    )
    .unwrap()
    .to_string();

    let control = fixture(&canonical);
    load(control.as_bytes(), || Ok(pin.as_bytes())).unwrap();
    (canonical, pin)
}

#[test]
fn strict_private_fields_and_secret_redaction() {
    let (canonical, pin) = standard_fixture();
    let cases = [
        (
            canonical.replacen("-v1", "-v2", 1),
            "invalid signing key version",
        ),
        (
            canonical.replacen("suite=mldsa87", "suite=standard", 1),
            "invalid signing key suite",
        ),
        (
            canonical.replacen("suite=mldsa87", "suite=MLDSA87", 1),
            "invalid signing key suite",
        ),
        (
            canonical.replacen("suite=mldsa87", "other=mldsa87", 1),
            "invalid signing key suite",
        ),
        (
            canonical.replacen("suite=mldsa87", "suite=mldsa87\nsuite=mldsa87", 1),
            "signing key algorithm does not match its suite",
        ),
        (
            canonical.replacen("algorithm=mldsa87", "algorithm=mldsa87-p384", 1),
            "signing key algorithm does not match its suite",
        ),
        (
            canonical.replacen("algorithm=mldsa87", "algorithm=ed25519", 1),
            "signing key algorithm does not match its suite",
        ),
        (
            canonical.replacen("seed=", "key=", 1),
            "missing ML-DSA seed",
        ),
        (
            canonical.replacen("seed=ab", "seed=AB", 1),
            "invalid ML-DSA seed",
        ),
        (
            canonical.replacen("seed=ab", "seed=a", 1),
            "invalid ML-DSA seed",
        ),
        (
            canonical.replacen("seed=ab", "seed=az", 1),
            "invalid ML-DSA seed",
        ),
        (
            format!("{canonical}unknown=0\n"),
            "invalid signing key checksum",
        ),
    ];
    for (prefix, expected) in cases {
        let bytes = fixture(&prefix);
        let error = load(bytes.as_bytes(), || Ok(pin.as_bytes())).unwrap_err();
        assert_eq!(error.to_string(), expected);
        assert!(!format!("{error:?}").contains("abababab"));
    }
}

#[test]
fn checksum_and_private_size_failures_have_distinct_diagnostics() {
    let (canonical, pin) = standard_fixture();
    let control = fixture(&canonical);
    for (file, expected) in [
        (
            control.replacen("seed=ab", "seed=ac", 1),
            "signing key checksum does not match",
        ),
        (
            control.replacen("checksum=", "checksum=x", 1),
            "invalid signing key checksum",
        ),
        (
            format!("{control}\n"),
            "trailing bytes in private signing key file",
        ),
    ] {
        assert_eq!(
            load(file.as_bytes(), || Ok(pin.as_bytes()))
                .unwrap_err()
                .to_string(),
            expected
        );
    }
    let invalid_utf8 = [255];
    assert_eq!(
        load(&invalid_utf8[..], || Ok(pin.as_bytes()))
            .unwrap_err()
            .to_string(),
        "invalid signing key text"
    );
    let oversized = [0; PRIVATE_MAX_BYTES + 1];
    assert_eq!(
        load(&oversized[..], || Ok(pin.as_bytes()))
            .unwrap_err()
            .to_string(),
        "private signing key file exceeds its size limit"
    );
}

#[test]
fn cut_and_extended_files_are_refused_at_every_line() {
    for suite in [SignatureSuite::Mldsa87, SignatureSuite::Mldsa87P384] {
        let mut file = Vec::new();
        let pin = write_new(suite, &mut TestRandom(7), &mut file)
            .unwrap()
            .to_string();
        for offset in 0..file.len() {
            assert!(
                load(&file[..offset], || Ok(pin.as_bytes())).is_err(),
                "cut at {offset}"
            );
        }
        for (offset, newline) in file.iter().enumerate() {
            if *newline != b'\n' {
                continue;
            }
            let mut extended = file.clone();
            extended.insert(offset, b'X');
            assert!(
                load(extended.as_slice(), || Ok(pin.as_bytes())).is_err(),
                "extension before LF at {offset}"
            );
        }
        let extended = [file.as_slice(), b"x"].concat();
        assert!(load(extended.as_slice(), || Ok(pin.as_bytes())).is_err());
    }
}

#[test]
fn hybrid_halves_are_bound_by_checksum_and_fingerprint() {
    let mut first = Vec::new();
    let pin = write_new(SignatureSuite::Mldsa87P384, &mut TestRandom(7), &mut first)
        .unwrap()
        .to_string();
    let mut second = Vec::new();
    let other = write_new(SignatureSuite::Mldsa87P384, &mut TestRandom(8), &mut second)
        .unwrap()
        .to_string();
    let first = std::str::from_utf8(&first).unwrap();
    let second = std::str::from_utf8(&second).unwrap();
    let (first_header, _) = first.split_once("p384-scalar=").unwrap();
    let (_, second_scalar_and_checksum) = second.split_once("p384-scalar=").unwrap();
    let (second_scalar, _) = second_scalar_and_checksum.split_once('\n').unwrap();
    let mixed = format!("{first_header}p384-scalar={second_scalar}\n");
    let (_, old_checksum) = first.split_once("checksum=").unwrap();
    let unrepaired = format!("{mixed}checksum={old_checksum}");
    assert_eq!(
        load(unrepaired.as_bytes(), || Ok(pin.as_bytes()))
            .unwrap_err()
            .to_string(),
        "signing key checksum does not match"
    );
    let repaired = fixture(&mixed);
    for original in [&pin, &other] {
        assert_eq!(
            load(repaired.as_bytes(), || Ok(original.as_bytes()))
                .unwrap_err()
                .to_string(),
            "public fingerprint does not match the private key"
        );
    }
    let import = parse(repaired.as_bytes()).unwrap().into_signer().unwrap();
    let replaced = import.fingerprint().to_string();
    assert!(load(repaired.as_bytes(), || Ok(replaced.as_bytes())).is_ok());
}

#[test]
fn hybrid_requires_one_canonical_in_range_scalar() {
    let header = format!(
        "granaryfs-signing-key-v1\nsuite=mldsa87-p384\nalgorithm=mldsa87-p384\nseed={}\n",
        "ab".repeat(32)
    );
    for (input, expected) in [
        (header.clone(), "missing P-384 scalar"),
        (format!("{header}p384-scalar=ab\n"), "invalid P-384 scalar"),
        (
            format!("{header}p384-scalar=Ab{}\n", "cd".repeat(47)),
            "invalid P-384 scalar",
        ),
        (
            format!(
                "{header}p384-scalar={}\n",
                mldsa87_p384::tests::p384_order_hex()
            ),
            "invalid hybrid key material",
        ),
        (
            format!("{header}p384-scalar={}\n", "00".repeat(48)),
            "invalid hybrid key material",
        ),
        (
            format!("{header}p384-scalar={}\n", "ff".repeat(48)),
            "invalid hybrid key material",
        ),
    ] {
        let input = fixture(&input);
        let result = load::<_, &[u8]>(input.as_bytes(), || panic!("private key must refuse first"));
        assert_eq!(result.unwrap_err().to_string(), expected);
    }
}

#[test]
fn public_fingerprint_has_one_spelling_and_a_size_limit() {
    let mut key = Vec::new();
    write_new(SignatureSuite::Mldsa87, &mut TestRandom(11), &mut key).unwrap();
    for invalid in [
        format!("mldsa87:{}", "0".repeat(64)),
        format!("mldsa87:{}", "A".repeat(64)),
        format!("unknown:{}", "1".repeat(64)),
    ] {
        assert_eq!(
            load(key.as_slice(), || Ok(invalid.as_bytes()))
                .unwrap_err()
                .to_string(),
            "invalid public fingerprint"
        );
    }
    let oversized = [0; PUBLIC_MAX_BYTES + 1];
    assert_eq!(
        load(key.as_slice(), || Ok(&oversized[..]))
            .unwrap_err()
            .to_string(),
        "public fingerprint file exceeds its size limit"
    );
}

#[test]
fn checksummed_standard_file_refuses_noncanonical_fields() {
    let (canonical, _) = standard_fixture();
    let (_, seed) = canonical.split_once("seed=").unwrap();
    let checksum = hex(digest(&SHA256, canonical.as_bytes()).as_ref());
    let swapped = format!(
        "{}checksum={seed}",
        canonical.replace(seed.trim_end(), &checksum),
    );
    for (input, expected) in [
        (
            fixture(&format!("{canonical}seed={seed}")),
            "invalid signing key checksum",
        ),
        (
            fixture(&format!("{canonical}p384-scalar={}\n", "12".repeat(48))),
            "invalid signing key checksum",
        ),
        (
            format!("{canonical}checksum={}\n", checksum.to_uppercase()),
            "invalid signing key checksum",
        ),
        (
            fixture(&canonical.replacen("-v1\n", "-v1\r\n", 1)),
            "invalid signing key version",
        ),
        (
            fixture(&canonical.replacen("seed=ab", "seed= a", 1)),
            "invalid ML-DSA seed",
        ),
        (swapped, "signing key checksum does not match"),
    ] {
        let error = load::<_, &[u8]>(input.as_bytes(), || {
            panic!("private file must refuse first")
        })
        .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert_eq!(error.to_string(), expected);
    }
}

#[test]
fn checksummed_hybrid_file_refuses_noncanonical_fields() {
    let mut file = Vec::new();
    let pin = write_new(HYBRID, &mut TestRandom(7), &mut file).unwrap();
    let public = pin.to_string();
    load(file.as_slice(), || Ok(public.as_bytes())).unwrap();
    let (canonical, _) = std::str::from_utf8(&file)
        .unwrap()
        .rsplit_once("checksum=")
        .unwrap();

    for (field, replacement, expected) in [
        ("suite=", "Suite=", "invalid signing key suite"),
        (
            "algorithm=",
            "Algorithm=",
            "signing key algorithm does not match its suite",
        ),
        (
            "algorithm=mldsa87-p384",
            "algorithm=Mldsa87-p384",
            "signing key algorithm does not match its suite",
        ),
        ("seed=", "Seed=", "missing ML-DSA seed"),
        ("p384-scalar=", "P384-scalar=", "missing P-384 scalar"),
        ("checksum=", "Checksum=", "invalid signing key checksum"),
    ] {
        // The checksum field name is outside the bytes covered by the checksum.
        let input = if field == "checksum=" {
            fixture(canonical).replacen(field, replacement, 1)
        } else {
            fixture(&canonical.replacen(field, replacement, 1))
        };
        assert_eq!(input.len(), file.len());
        assert_ne!(input.as_bytes(), file);
        let error = load(input.as_bytes(), || Ok(public.as_bytes())).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData, "{field}");
        assert_eq!(error.to_string(), expected, "{field}");
    }
}

#[test]
fn read_retries_an_interrupt() {
    let (canonical, pin) = standard_fixture();
    let fixture = fixture(&canonical);
    let reader = InterruptedOnce(true).chain(fixture.as_bytes());
    let key = load(reader, || Ok(pin.as_bytes())).unwrap();
    assert_eq!(key.fingerprint().to_string(), pin);
}

/// Interrupts the first read, then reports EOF to advance the chain.
struct InterruptedOnce(bool);

impl Read for InterruptedOnce {
    /// Interrupts once and reports EOF on subsequent calls.
    fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
        if std::mem::take(&mut self.0) {
            return Err(io::ErrorKind::Interrupted.into());
        }
        Ok(0)
    }
}

struct FailingReader;

const PARTIAL_FILE: &str = "partial test signing file";
const READ_DETAIL: &str = "injected permanent read failure";

impl Read for FailingReader {
    /// Returns a permanent error with a distinctive message and the partial input.
    fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
        Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("{READ_DETAIL}: {PARTIAL_FILE}"),
        ))
    }
}

#[test]
fn read_redacts_a_permanent_error_after_partial_input() {
    let reader = PARTIAL_FILE.as_bytes().chain(FailingReader);
    let mut storage = [0; PRIVATE_MAX_BYTES + 1];
    let error = read_file(reader, &mut storage).unwrap_err();
    assert!(storage.starts_with(PARTIAL_FILE.as_bytes()));
    assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
    assert!(!error.to_string().contains(READ_DETAIL));
    assert!(!error.to_string().contains(PARTIAL_FILE));
    assert!(error.get_ref().is_none());
}

struct UnavailableRandom;

impl SecureRandom for UnavailableRandom {
    /// Simulates an entropy failure after filling the destination.
    fn fill(&mut self, dest: &mut [u8]) -> Result<(), EntropyUnavailable> {
        dest.fill(7);
        Err(EntropyUnavailable)
    }
}

struct FailingWriter;

impl Write for FailingWriter {
    /// Supplies an error with details that the key writer must redact.
    fn write(&mut self, _: &[u8]) -> io::Result<usize> {
        Err(io::Error::other("contents must stay private"))
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[test]
fn write_new_reports_entropy_and_write_failures() {
    let mut output = Vec::new();
    let error =
        write_new(SignatureSuite::Mldsa87, &mut UnavailableRandom, &mut output).unwrap_err();
    assert!(error.into_inner().unwrap().is::<EntropyUnavailable>());
    assert!(output.is_empty());
    let error = write_new(SignatureSuite::Mldsa87, &mut TestRandom(7), FailingWriter).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::Other);
    assert!(error.get_ref().is_none());
}
