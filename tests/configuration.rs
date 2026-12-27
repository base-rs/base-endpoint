// Released under the MIT License.
// Copyright, 2026, by Samuel Williams.

use base_endpoint::tls::{
    Certificate, Configuration, Identity, KeyFormat, PrivateKey, TrustStore, Verification,
};
use std::{
    collections::hash_map::DefaultHasher,
    hash::{Hash, Hasher},
    io::ErrorKind,
    path::PathBuf,
};

fn pem(label: &str, der: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut encoded = String::new();
    for chunk in der.chunks(3) {
        let bytes = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        let value = u32::from_be_bytes([0, bytes[0], bytes[1], bytes[2]]);
        for index in 0..4 {
            if index <= chunk.len() {
                encoded.push(ALPHABET[(value >> (18 - 6 * index) & 63) as usize] as char);
            } else {
                encoded.push('=');
            }
        }
    }
    format!("-----BEGIN {label}-----\n{encoded}\n-----END {label}-----\n")
}

fn hash(value: &impl Hash) -> u64 {
    let mut hasher = DefaultHasher::new();
    value.hash(&mut hasher);
    hasher.finish()
}

fn scratch(name: &str) -> PathBuf {
    let directory = std::env::temp_dir().join(format!(
        "base-endpoint-configuration-{}",
        std::process::id()
    ));
    std::fs::create_dir_all(&directory).unwrap();
    directory.join(name)
}

#[test]
fn certificates_are_parsed_from_every_certificate_section_in_order() {
    let bundle = format!(
        "leading text\n{}{}{}",
        pem("CERTIFICATE", b"first"),
        pem("PRIVATE KEY", b"skipped"),
        pem("CERTIFICATE", b"second")
    );
    let certificates = Certificate::parse_pem(bundle.as_bytes()).unwrap();
    assert_eq!(
        certificates,
        vec![
            Certificate::from_der(&b"first"[..]),
            Certificate::from_der(b"second".to_vec())
        ]
    );
    assert_eq!(certificates[1].as_der(), b"second");
    assert_eq!(
        format!("{:?}", certificates[0]),
        "Certificate { length: 5 }"
    );

    let error = Certificate::parse_pem(pem("PRIVATE KEY", b"key").as_bytes()).unwrap_err();
    assert_eq!(error.kind(), ErrorKind::InvalidData);
    assert!(error.to_string().contains("no CERTIFICATE section"));
    let error = Certificate::parse_pem(b"-----BEGIN CERTIFICATE-----\nAAAA\n").unwrap_err();
    assert_eq!(error.kind(), ErrorKind::InvalidData);
    assert!(error.to_string().starts_with("invalid PEM: "), "{error}");
    assert!(error.get_ref().unwrap().source().is_none());
}

#[test]
fn private_keys_record_their_format_and_skip_other_sections() {
    for (label, format) in [
        ("PRIVATE KEY", KeyFormat::Pkcs8),
        ("RSA PRIVATE KEY", KeyFormat::Pkcs1),
        ("EC PRIVATE KEY", KeyFormat::Sec1),
    ] {
        let text = format!(
            "{}{}{}",
            pem("CERTIFICATE", b"leaf"),
            pem(label, b"secret"),
            pem("PRIVATE KEY", b"later")
        );
        let key = PrivateKey::parse_pem(text.as_bytes()).unwrap();
        assert_eq!(key.format(), format);
        assert_eq!(key.as_der(), b"secret");
        assert_eq!(key, PrivateKey::from_der(format, b"secret".to_vec()));
        let debug = format!("{key:?}");
        assert_eq!(debug, format!("PrivateKey {{ format: {format:?}, .. }}"));
    }
    let error =
        PrivateKey::parse_pem(pem("ENCRYPTED PRIVATE KEY", b"sealed").as_bytes()).unwrap_err();
    assert_eq!(error.kind(), ErrorKind::InvalidData);
    assert!(
        error
            .to_string()
            .contains("encrypted keys are not supported")
    );
    let error =
        PrivateKey::parse_pem(b"-----BEGIN PRIVATE KEY-----\n!!!!\n-----END PRIVATE KEY-----\n")
            .unwrap_err();
    assert_eq!(error.kind(), ErrorKind::InvalidData);
    assert!(error.to_string().starts_with("invalid PEM: "), "{error}");
}

#[test]
fn private_keys_compare_their_contents_and_hash_only_length_and_format() {
    let key = PrivateKey::from_der(KeyFormat::Pkcs8, b"secret".to_vec());
    assert_eq!(key.clone(), key);
    assert_ne!(
        key,
        PrivateKey::from_der(KeyFormat::Pkcs8, b"secreT".to_vec())
    );
    assert_ne!(
        key,
        PrivateKey::from_der(KeyFormat::Pkcs8, b"secrets".to_vec())
    );
    assert_ne!(
        key,
        PrivateKey::from_der(KeyFormat::Sec1, b"secret".to_vec())
    );
    // Keys of one length and format hash alike, whatever their contents.
    assert_eq!(
        hash(&key),
        hash(&PrivateKey::from_der(KeyFormat::Pkcs8, b"SECRET".to_vec()))
    );
    assert_ne!(
        hash(&key),
        hash(&PrivateKey::from_der(KeyFormat::Sec1, b"secret".to_vec()))
    );
}

#[test]
fn identities_need_a_chain_and_hide_their_key() {
    let chain = pem("CERTIFICATE", b"leaf") + &pem("CERTIFICATE", b"intermediate");
    let key = pem("PRIVATE KEY", b"secret");
    let identity = Identity::parse_pem(chain.as_bytes(), key.as_bytes()).unwrap();
    assert_eq!(identity.chain().len(), 2);
    assert_eq!(identity.chain()[0].as_der(), b"leaf");
    assert_eq!(identity.key().as_der(), b"secret");
    assert_eq!(
        format!("{identity:?}"),
        "Identity { certificates: 2, key: PrivateKey { format: Pkcs8, .. } }"
    );
    let error = Identity::new(Vec::new(), identity.key().clone()).unwrap_err();
    assert_eq!(error.kind(), ErrorKind::InvalidInput);
    assert_eq!(
        Identity::parse_pem(key.as_bytes(), key.as_bytes())
            .unwrap_err()
            .kind(),
        ErrorKind::InvalidData
    );
    assert_eq!(
        Identity::parse_pem(chain.as_bytes(), chain.as_bytes())
            .unwrap_err()
            .kind(),
        ErrorKind::InvalidData
    );

    let chain_path = scratch("chain.pem");
    let key_path = scratch("key.pem");
    std::fs::write(&chain_path, &chain).unwrap();
    std::fs::write(&key_path, &key).unwrap();
    assert_eq!(Identity::load(&chain_path, &key_path).unwrap(), identity);
    let missing = scratch("missing.pem");
    assert_eq!(
        Identity::load(&missing, &key_path).unwrap_err().kind(),
        ErrorKind::NotFound
    );
    assert_eq!(
        Identity::load(&chain_path, &missing).unwrap_err().kind(),
        ErrorKind::NotFound
    );
    // A directory opens on Unix but cannot be read; elsewhere it cannot be opened. Either way the error comes from the file system.
    assert_ne!(
        Identity::load(&chain_path, std::env::temp_dir())
            .unwrap_err()
            .kind(),
        ErrorKind::InvalidData
    );
}

#[test]
fn trust_stores_always_have_a_source() {
    let bundle = pem("CERTIFICATE", b"root");
    let store = TrustStore::parse_pem(bundle.as_bytes()).unwrap();
    assert_eq!(store.certificates(), [Certificate::from_der(&b"root"[..])]);
    assert!(!store.includes_system());
    assert_eq!(
        format!("{store:?}"),
        "TrustStore { certificates: 1, system: false }"
    );

    let both = store.clone().with_system(true).unwrap();
    assert!(both.includes_system());
    assert_eq!(both.clone().with_system(false).unwrap(), store);
    assert_ne!(both, store);

    let system = TrustStore::system();
    assert!(system.includes_system());
    assert!(system.certificates().is_empty());
    assert_eq!(
        format!("{system:?}"),
        "TrustStore { certificates: 0, system: true }"
    );
    assert_eq!(
        system.with_system(false).unwrap_err().kind(),
        ErrorKind::InvalidInput
    );
    assert_eq!(
        TrustStore::new(Vec::new()).unwrap_err().kind(),
        ErrorKind::InvalidInput
    );
    assert_eq!(
        TrustStore::parse_pem(b"").unwrap_err().kind(),
        ErrorKind::InvalidData
    );

    let path = scratch("roots.pem");
    std::fs::write(&path, &bundle).unwrap();
    assert_eq!(TrustStore::load(&path).unwrap(), store);
    assert_eq!(
        TrustStore::load(scratch("absent.pem")).unwrap_err().kind(),
        ErrorKind::NotFound
    );
}

#[test]
fn configurations_compare_by_their_effective_verification_policy() {
    let store = TrustStore::parse_pem(pem("CERTIFICATE", b"root").as_bytes()).unwrap();
    let identity = Identity::parse_pem(
        pem("CERTIFICATE", b"leaf").as_bytes(),
        pem("EC PRIVATE KEY", b"k").as_bytes(),
    )
    .unwrap();

    let empty = Configuration::new();
    assert_eq!(empty, Configuration::default());
    assert_eq!(empty.verification(), None);
    assert!(empty.trust_store().is_none() && empty.identity().is_none());
    // An unset policy is distinct from disabling verification.
    assert_ne!(
        empty,
        Configuration::new().with_verification(Verification::None)
    );

    let trusted = Configuration::new().with_trust_store(store.clone());
    assert_eq!(trusted.verification(), Some(Verification::Peer));
    assert_eq!(trusted.trust_store(), Some(&store));
    let explicit = trusted.clone().with_verification(Verification::Peer);
    assert_eq!(trusted, explicit);
    assert_eq!(hash(&trusted), hash(&explicit));
    let required = trusted.clone().with_verification(Verification::Required);
    assert_eq!(required.verification(), Some(Verification::Required));
    assert_ne!(trusted, required);

    let server = Configuration::new().with_identity(identity.clone());
    assert_eq!(server.identity(), Some(&identity));
    assert_ne!(server, empty);
    assert_eq!(
        format!("{:?}", trusted.with_identity(identity)),
        "Configuration { trust_store: Some(TrustStore { certificates: 1, system: false }), identity: Some(Identity { certificates: 1, key: PrivateKey { format: Sec1, .. } }), verification: Some(Peer) }"
    );
}
