//! Cryptographic primitives backed by [`ring`](https://crates.io/crates/ring) or, when the
//! `aws-lc-rs` feature is enabled, [`aws-lc-rs`](https://crates.io/crates/aws-lc-rs).
//!
//! Both crates expose ring-compatible `signature`, `digest`, `hmac` and `rand` modules, so the
//! rest of the crate refers to the active backend through the [`backend`] alias defined here and
//! never depends on a specific implementation.

use crate::core::jwk::CoreJsonCurveType;
use crate::core::{CoreJsonWebKey, CoreJsonWebKeyType};
use crate::helpers::Base64UrlEncodedBytes;
use crate::{JsonWebKey, SignatureVerificationError};

use pkcs1::der::Decode;
use pkcs8::SecretDocument;

#[cfg(feature = "aws-lc-rs")]
pub(crate) use aws_lc_rs as backend;
#[cfg(all(feature = "ring", not(feature = "aws-lc-rs")))]
pub(crate) use ring as backend;
#[cfg(not(any(feature = "ring", feature = "aws-lc-rs")))]
compile_error!(
    "openidconnect requires a cryptographic backend: enable exactly one of the `ring` (default) \
     or `aws-lc-rs` features"
);

use backend::signature;

/// Computes the SHA-256 digest of `data`.
pub(crate) fn sha256(data: impl AsRef<[u8]>) -> Vec<u8> {
    backend::digest::digest(&backend::digest::SHA256, data.as_ref())
        .as_ref()
        .to_vec()
}

/// Generates `len` cryptographically-secure random bytes.
pub(crate) fn random_bytes(len: usize) -> Vec<u8> {
    use backend::rand::SecureRandom;

    let mut buf = vec![0u8; len];
    backend::rand::SystemRandom::new()
        .fill(&mut buf)
        .expect("system random number generator unavailable");
    buf
}

fn rsa_public_key(
    key: &CoreJsonWebKey,
) -> Result<(&Base64UrlEncodedBytes, &Base64UrlEncodedBytes), String> {
    if *key.key_type() != CoreJsonWebKeyType::RSA {
        Err("RSA key required".to_string())
    } else {
        let n = key
            .n
            .as_ref()
            .ok_or_else(|| "RSA modulus `n` is missing".to_string())?;
        let e = key
            .e
            .as_ref()
            .ok_or_else(|| "RSA exponent `e` is missing".to_string())?;
        Ok((n, e))
    }
}

fn ec_public_key(
    key: &CoreJsonWebKey,
) -> Result<
    (
        &Base64UrlEncodedBytes,
        &Base64UrlEncodedBytes,
        &CoreJsonCurveType,
    ),
    String,
> {
    if *key.key_type() != CoreJsonWebKeyType::EllipticCurve {
        Err("EC key required".to_string())
    } else {
        let x = key
            .x
            .as_ref()
            .ok_or_else(|| "EC `x` part is missing".to_string())?;
        let y = key
            .y
            .as_ref()
            .ok_or_else(|| "EC `y` part is missing".to_string())?;
        let crv = key
            .crv
            .as_ref()
            .ok_or_else(|| "EC `crv` part is missing".to_string())?;
        Ok((x, y, crv))
    }
}

fn ed_public_key(
    key: &CoreJsonWebKey,
) -> Result<(&Base64UrlEncodedBytes, &CoreJsonCurveType), String> {
    if *key.key_type() != CoreJsonWebKeyType::OctetKeyPair {
        Err("OKP key required".to_string())
    } else {
        let x = key
            .x
            .as_ref()
            .ok_or_else(|| "OKP `x` part is missing".to_string())?;
        let crv = key
            .crv
            .as_ref()
            .ok_or_else(|| "OKP `crv` part is missing".to_string())?;
        Ok((x, crv))
    }
}

/// Strips leading zero bytes so that values such as the RSA modulus are interpreted as unsigned
/// big-endian integers regardless of any sign padding (see
/// [RFC 7518 §6.3.1.1](https://datatracker.ietf.org/doc/html/rfc7518#section-6.3.1.1)).
fn strip_leading_zeros(bytes: &[u8]) -> &[u8] {
    let first_nonzero = bytes.iter().position(|&b| b != 0).unwrap_or(bytes.len());
    // Keep at least one byte for the all-zero case.
    let start = first_nonzero.min(bytes.len().saturating_sub(1));
    &bytes[start..]
}

/// Verifies an RSASSA (PKCS#1 v1.5 or PSS) signature over `msg`.
///
/// `params` selects the digest and padding scheme (e.g.
/// [`signature::RSA_PKCS1_2048_8192_SHA256`]). Unlike the previous RustCrypto-based
/// implementation, `msg` is the *unhashed* signing input; the backend hashes it internally.
pub fn verify_rsa_signature(
    key: &CoreJsonWebKey,
    params: &signature::RsaParameters,
    msg: &[u8],
    signature_bytes: &[u8],
) -> Result<(), SignatureVerificationError> {
    let (n, e) = rsa_public_key(key).map_err(SignatureVerificationError::InvalidKey)?;
    let public_key = signature::RsaPublicKeyComponents {
        n: strip_leading_zeros(n.as_slice()),
        e: strip_leading_zeros(e.as_slice()),
    };
    public_key
        .verify(params, msg, signature_bytes)
        .map_err(|_| SignatureVerificationError::CryptoError("bad signature".to_string()))
}
/// According to RFC5480, Section-2.2 implementations of Elliptic Curve Cryptography MUST support the uncompressed form.
/// The first octet of the octet string indicates whether the uncompressed or compressed form is used. For the uncompressed
/// form, the first octet has to be 0x04.
/// According to https://briansmith.org/rustdoc/ring/signature/index.html#ecdsa__fixed-details-fixed-length-pkcs11-style-ecdsa-signatures,
/// to recover the X and Y coordinates from an octet string, the Octet-String-To-Elliptic-Curve-Point Conversion
/// is used (Section 2.3.4 of https://www.secg.org/sec1-v2.pdf).
pub fn verify_ec_signature(
    key: &CoreJsonWebKey,
    msg: &[u8],
    signature_bytes: &[u8],
) -> Result<(), SignatureVerificationError> {
    let (x, y, crv) = ec_public_key(key).map_err(SignatureVerificationError::InvalidKey)?;

    let alg: &'static signature::EcdsaVerificationAlgorithm = match *crv {
        CoreJsonCurveType::P256 => &signature::ECDSA_P256_SHA256_FIXED,
        CoreJsonCurveType::P384 => &signature::ECDSA_P384_SHA384_FIXED,
        CoreJsonCurveType::P521 => {
            return Err(SignatureVerificationError::UnsupportedAlg(
                "P521".to_string(),
            ))
        }
        _ => {
            return Err(SignatureVerificationError::InvalidKey(format!(
                "unrecognized curve `{crv:?}`"
            )))
        }
    };

    let mut point = Vec::with_capacity(1 + x.as_slice().len() + y.as_slice().len());
    point.push(0x04);
    point.extend_from_slice(x.as_slice());
    point.extend_from_slice(y.as_slice());

    signature::UnparsedPublicKey::new(alg, point)
        .verify(msg, signature_bytes)
        .map_err(|_| SignatureVerificationError::CryptoError("EC Signature was wrong".to_string()))
}

pub fn verify_ed_signature(
    key: &CoreJsonWebKey,
    msg: &[u8],
    signature_bytes: &[u8],
) -> Result<(), SignatureVerificationError> {
    let (x, crv) = ed_public_key(key).map_err(SignatureVerificationError::InvalidKey)?;

    match *crv {
        CoreJsonCurveType::Ed25519 => {
            signature::UnparsedPublicKey::new(&signature::ED25519, x.as_slice())
                .verify(msg, signature_bytes)
                .map_err(|_| {
                    SignatureVerificationError::CryptoError("incorrect EdDSA signature".to_string())
                })
        }
        _ => Err(SignatureVerificationError::InvalidKey(format!(
            "unrecognized curve `{crv:?}`"
        ))),
    }
}

/// Decodes a PEM document into its label (e.g. `RSA PRIVATE KEY`) and DER contents.
///
/// ring/aws-lc-rs only accept DER, so we use the `pkcs8` crate (a format-only parser) to strip the
/// PEM armor; the actual key parsing is done by the backend.
fn pem_to_der(pem: &str) -> Result<(String, SecretDocument), String> {
    let (label, document) = SecretDocument::from_pem(pem).map_err(|e| e.to_string())?;
    Ok((label.to_string(), document))
}

/// The components of an RSA private signing key needed by the rest of the crate.
pub(crate) struct RsaPrivateKey {
    pub(crate) key_pair: signature::RsaKeyPair,
    /// Modulus (`n`), used both for the public JWK and to size signature buffers.
    pub(crate) n: Vec<u8>,
    /// Public exponent (`e`).
    pub(crate) e: Vec<u8>,
}

impl RsaPrivateKey {
    /// Parses an RSA private key from a PKCS#1 (`RSA PRIVATE KEY`) PEM document.
    pub(crate) fn from_pem(pem: &str) -> Result<Self, String> {
        use signature::KeyPair;

        let (label, document) = pem_to_der(pem)?;
        if label != "RSA PRIVATE KEY" {
            return Err(format!(
                "RSA private key must be in PKCS#1 format (`RSA PRIVATE KEY`); found `{label}`"
            ));
        }
        let key_pair =
            signature::RsaKeyPair::from_der(document.as_bytes()).map_err(|e| e.to_string())?;

        // ring always exposes the public key as a PKCS#1 `RSAPublicKey`; decode it to recover the
        // modulus and exponent for the JWK. `UintRef::as_bytes` already returns the canonical
        // big-endian magnitude with no leading zero byte.
        let (n, e) = {
            let public_key = pkcs1::RsaPublicKey::from_der(key_pair.public_key().as_ref())
                .map_err(|e| e.to_string())?;
            (
                public_key.modulus.as_bytes().to_vec(),
                public_key.public_exponent.as_bytes().to_vec(),
            )
        };
        Ok(Self { key_pair, n, e })
    }

    /// Signs `msg` with the given padding scheme. The backend hashes `msg` internally.
    pub(crate) fn sign(
        &self,
        padding: &'static dyn signature::RsaEncoding,
        msg: &[u8],
    ) -> Result<Vec<u8>, ()> {
        let mut signature_bytes = vec![0u8; self.n.len()];
        let rng = backend::rand::SystemRandom::new();
        self.key_pair
            .sign(padding, &rng, msg, &mut signature_bytes)
            .map_err(|_| ())?;
        Ok(signature_bytes)
    }
}

/// Parses an Ed25519 private key from a PKCS#8 (`PRIVATE KEY`) PEM document.
///
/// Both v1 and v2 PKCS#8 encodings are accepted. When the document is v2 (i.e. it carries the
/// public key) the checked constructor is used so the public key is verified to be consistent with
/// the private key; v1 documents have no public key to validate against.
pub(crate) fn ed25519_key_pair_from_pem(pem: &str) -> Result<signature::Ed25519KeyPair, String> {
    let (label, document) = pem_to_der(pem)?;
    if label != "PRIVATE KEY" {
        return Err(format!("unsupported Ed25519 PEM label `{label}`"));
    }
    let der = document.as_bytes();
    let private_key_info = pkcs8::PrivateKeyInfo::from_der(der).map_err(|e| e.to_string())?;
    if private_key_info.public_key.is_some() {
        signature::Ed25519KeyPair::from_pkcs8(der)
    } else {
        signature::Ed25519KeyPair::from_pkcs8_maybe_unchecked(der)
    }
    .map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use crate::core::crypto::{backend::signature, verify_rsa_signature};
    use crate::core::CoreJsonWebKey;

    use base64::Engine;

    #[test]
    fn test_leading_zeros_are_parsed_correctly() {
        // The message we signed
        let msg = "THIS IS A SIGNATURE TEST";
        let signature = base64::prelude::BASE64_URL_SAFE_NO_PAD.decode("bg0ohqKwYHAiODeG6qkJ-6IhodN7LGPxAh4hbWeIoBdSXrXMt8Ft8U0BV7vANPvF56h20XB9C0021x2kt7iAbMgPNcZ7LCuXMPPq04DrBpMHafH5BXBwnyDKJKrzDm5sfr6OgEkcxSLHaSJ6gTWQ3waPt6_SeH2-Fi74rg13MHyX-0iqz7bZveoBbGIs5yQCwvXgrDS9zW5LUwUHozHfE6FuSi_Z92ioXeu7FHHDg1KFfg3hs8ZLx4wAX15Vw2GCQOzvyNdbItxXRLnrN1NPqxFquVNo5RGlx6ihR1Jfe7y_n0NSR2q2TuU4cIwR0LRwEaANy5SDqtleQPrTEn8nGQ").unwrap();
        // RSA pub key with leading 0
        let key : CoreJsonWebKey = serde_json::from_value(serde_json::json!(
            {
            "kty": "RSA",
            "e": "AQAB",
            "use": "sig",
            "kid": "TEST_KEY_ID",
            "alg": "RS256",
            "n": "AN0M6Y760b9Ok2PxDOps1TgSmiOaR9mLIfUHtZ_o-6JypOckGcl1CxrteyokOb3WyDsfIAN9fFNrycv5YoLKO7sh0IcfzNEXFgzK84HTBcGuqhN8NV98Z6N9EryUrgJYsJeVoPYm0MzkDe4NyWHhnq-9OyNCQzVELH0NhhViQqRyM92OPrJcQlk8s3ZvcgRmkd-rEtRua8SbS3GEvfvgweVy5-qcJCGoziKfx-IteMOm6yKoHvqisKb91N-qw_kSS4YQUx-DZVDo2g24F7VIbcYzJGUOU674HUF1j-wJyXzG3VV8lAXD8hABs5Lh87gr8_hIZD5gbYBJRObJk9XZbfk"
            }
        )).unwrap();

        // `msg` here is the unhashed signing input; the backend computes the SHA-256 digest.
        assert! {
            verify_rsa_signature(
                &key,
                &signature::RSA_PKCS1_2048_8192_SHA256,
                msg.as_bytes(),
                &signature,
            ).is_ok()
        }
    }
}
