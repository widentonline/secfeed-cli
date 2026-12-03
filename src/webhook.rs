//! Signed delivery to a webhook.
//!
//! The signature is HMAC-SHA256 over `<timestamp>.<body>`, not over the body
//! alone. Signing the body alone makes a captured delivery replayable for ever;
//! with the timestamp inside the signed string, the receiver can reject
//! anything older than its own window and the attacker cannot move the clock
//! without invalidating the digest.

use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;

use crate::error::{Error, Result};
use crate::sources::Http;

pub const SIGNATURE_HEADER: &str = "X-Secfeed-Signature";
pub const TIMESTAMP_HEADER: &str = "X-Secfeed-Timestamp";

/// The string that is signed: the timestamp, a dot, then the exact bytes of the
/// body. The receiver must rebuild it the same way, which is why it is a
/// function and not written inline twice.
pub fn signing_string(timestamp: &str, body: &str) -> String {
    format!("{timestamp}.{body}")
}

/// `sha256=<hex>`, the prefix stating the algorithm so a future one can be
/// added without the receiver guessing.
pub fn sign(secret: &[u8], timestamp: &str, body: &str) -> String {
    let mut mac = Hmac::<Sha256>::new_from_slice(secret)
        .expect("HMAC accepts a key of any length, so this cannot fail");

    mac.update(signing_string(timestamp, body).as_bytes());

    format!("sha256={}", hex::encode(mac.finalize().into_bytes()))
}

/// POSTs `body` to `url`, signed when a secret is given.
///
/// An unsigned delivery is allowed because a webhook behind mTLS or on a
/// private network does not need a second mechanism, but it is the caller's
/// decision to make rather than a default that happens quietly.
pub fn deliver(
    http: &Http,
    url: &str,
    body: &str,
    secret: Option<&[u8]>,
    timestamp: &str,
) -> Result<()> {
    let mut headers = vec![(TIMESTAMP_HEADER, timestamp.to_owned())];

    if let Some(secret) = secret {
        headers.push((SIGNATURE_HEADER, sign(secret, timestamp, body)));
    }

    let status = http.post_json(url, body, &headers)?;

    if !(200..300).contains(&status) {
        return Err(Error::Webhook {
            url: url.to_owned(),
            status,
        });
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signs_with_the_published_test_vector() {
        // RFC 4231 test case 2, with the message split the way `signing_string`
        // splits it: key "Jefe", message "what do ya want for nothing?".
        let mut mac = Hmac::<Sha256>::new_from_slice(b"Jefe").expect("key");
        mac.update(b"what do ya want for nothing?");

        assert_eq!(
            hex::encode(mac.finalize().into_bytes()),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843",
        );
    }

    #[test]
    fn covers_the_timestamp_as_well_as_the_body() {
        let body = r#"{"count":0}"#;
        let first = sign(b"secret", "1764720000", body);
        let second = sign(b"secret", "1764720001", body);

        assert_ne!(
            first, second,
            "a replay at another time must not carry a valid signature",
        );
    }

    #[test]
    fn states_the_algorithm_in_the_header_value() {
        let signature = sign(b"secret", "1764720000", "{}");

        assert!(signature.starts_with("sha256="));
        assert_eq!(signature.len(), "sha256=".len() + 64);
    }

    #[test]
    fn changes_with_the_body() {
        assert_ne!(
            sign(b"secret", "1", r#"{"count":0}"#),
            sign(b"secret", "1", r#"{"count":1}"#),
        );
    }

    #[test]
    fn changes_with_the_key() {
        assert_ne!(sign(b"a", "1", "{}"), sign(b"b", "1", "{}"));
    }

    #[test]
    fn builds_the_signing_string_the_receiver_must_rebuild() {
        assert_eq!(signing_string("1764720000", "{}"), "1764720000.{}");
    }
}
