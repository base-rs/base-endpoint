// Released under the MIT License.
// Copyright, 2026, by Samuel Williams.

use super::*;
use rustls_native_certs::load_certs_from_paths;
use std::path::PathBuf;

fn generated() -> Certificate {
    Certificate::parse_pem(generated_pem().as_bytes())
        .unwrap()
        .remove(0)
}

fn generated_pem() -> String {
    let key = rcgen::KeyPair::generate().unwrap();
    rcgen::CertificateParams::new(vec!["localhost".into()])
        .unwrap()
        .self_signed(&key)
        .unwrap()
        .pem()
}

fn scratch(name: &str, contents: &[u8]) -> PathBuf {
    let directory =
        std::env::temp_dir().join(format!("base-endpoint-roots-{}", std::process::id()));
    std::fs::create_dir_all(&directory).unwrap();
    let path = directory.join(name);
    std::fs::write(&path, contents).unwrap();
    path
}

#[test]
fn explicit_roots_must_parse() {
    let store = TrustStore::new(vec![Certificate::from_der(&b"not a certificate"[..])]).unwrap();
    let error = root_store(&store, || unreachable!("no system roots were asked for")).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    assert!(error.get_ref().unwrap().is::<::rustls::Error>());
}

#[test]
fn system_roots_are_merged_and_unparsable_ones_skipped() {
    let explicit = generated();
    let mut bundle = generated_pem().into_bytes();
    // A certificate section that is not a certificate is skipped, not fatal.
    bundle.extend_from_slice(b"-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n");
    let path = scratch("bundle.pem", &bundle);
    let store = TrustStore::new(vec![explicit])
        .unwrap()
        .with_system(true)
        .unwrap();
    let roots = root_store(&store, || load_certs_from_paths(Some(&path), None)).unwrap();
    assert_eq!(roots.len(), 2);
}

#[test]
fn system_roots_that_fail_to_load_are_ignored_when_others_remain() {
    let missing = std::env::temp_dir().join("base-endpoint-missing-roots.pem");
    let store = TrustStore::new(vec![generated()])
        .unwrap()
        .with_system(true)
        .unwrap();
    let roots = root_store(&store, || load_certs_from_paths(Some(&missing), None)).unwrap();
    assert_eq!(roots.len(), 1);
}

#[test]
fn an_empty_system_store_fails_with_the_first_loading_error() {
    let missing = std::env::temp_dir().join("base-endpoint-missing-roots.pem");
    let error = root_store(&TrustStore::system(), || {
        load_certs_from_paths(Some(&missing), None)
    })
    .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::NotFound);
    assert!(error.get_ref().unwrap().is::<rustls_native_certs::Error>());

    let empty = scratch("empty.pem", b"");
    let error = root_store(&TrustStore::system(), || {
        load_certs_from_paths(Some(&empty), None)
    })
    .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::NotFound);
    assert_eq!(
        error.to_string(),
        "the system's store has no trusted certificates"
    );
}
