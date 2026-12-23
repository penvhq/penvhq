//! What a write makes fresh: an id for each attempt, and sealed values.

use crypto_box::aead::OsRng;
use crypto_box::{KEY_SIZE, PublicKey};
use penv_cloud::b64;

/// A random UUID.
pub fn request_id() -> Option<String> {
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes).ok()?;
    bytes[6] = bytes[6] & 0x0f | 0x40;
    bytes[8] = bytes[8] & 0x3f | 0x80;
    let hex: String = bytes.iter().map(|byte| format!("{byte:02x}")).collect();
    let cut = [0..8, 8..12, 12..16, 16..20, 20..32].map(|part| &hex[part]);
    Some(cut.join("-"))
}

/// libsodium's `crypto_box_seal`, both key and answer in base64. `None`: the
/// key is not one.
pub fn seal(public_key: &str, text: &str) -> Option<String> {
    let key = <[u8; KEY_SIZE]>::try_from(b64::decode(public_key)?).ok()?;
    let sealed = PublicKey::from(key).seal(&mut OsRng, text.as_bytes());
    Some(b64::encode(&sealed.ok()?))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crypto_box::SecretKey;

    #[test]
    fn only_the_key_s_owner_opens_a_sealed_value() {
        let secret = SecretKey::from([7u8; KEY_SIZE]);
        let public = b64::encode(secret.public_key().as_bytes());
        let (one, two) = (
            seal(&public, "fakeA").unwrap(),
            seal(&public, "fakeA").unwrap(),
        );
        assert_ne!(one, two);
        let bytes = b64::decode(&one).unwrap();
        assert_eq!(bytes.len(), "fakeA".len() + 48);
        assert_eq!(secret.unseal(&bytes).unwrap(), b"fakeA");
        assert!(SecretKey::from([8u8; KEY_SIZE]).unseal(&bytes).is_err());
        for bad in ["", "!", &b64::encode(&[1; 31])] {
            assert!(seal(bad, "fakeA").is_none());
        }
    }

    #[test]
    fn a_box_libsodium_sealed_opens() {
        let secret = SecretKey::from([7u8; KEY_SIZE]);
        let made = "1PlYT9NP8eKWtNhuDCBm/nMyrPW+IcXvZh+RtzFmKVa4SYEPjMZnbwaNXdMBqMkMGRfpgb4=";
        let opened = secret.unseal(&b64::decode(made).unwrap());
        assert_eq!(opened.unwrap(), b"fakeA");
    }

    #[test]
    fn a_request_id_is_a_version_4_uuid() {
        let (one, two) = (request_id().unwrap(), request_id().unwrap());
        assert_ne!(one, two);
        assert_eq!((one.len(), &one[14..15]), (36, "4"));
        assert!("89ab".contains(&one[19..20]));
    }
}
