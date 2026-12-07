//! ECDSA P-384 in the libcrux provider: round-trip within libcrux and
//! cross-provider with RustCrypto.
#![cfg(feature = "rustcrypto-ecdsa-p384")]

use openmls_libcrux_crypto::CryptoProvider as Libcrux;
use openmls_rust_crypto::RustCrypto;
use openmls_traits::{crypto::OpenMlsCrypto, types::SignatureScheme};

const SCHEME: SignatureScheme = SignatureScheme::ECDSA_SECP384R1_SHA384;

#[test]
fn round_trip() {
    let libcrux = Libcrux::new().unwrap();
    let (sk, pk) = libcrux.signature_key_gen(SCHEME).unwrap();
    assert_eq!(sk.len(), 48);
    assert_eq!(pk.len(), 97);
    let sig = libcrux.sign(SCHEME, b"hello", &sk).unwrap();
    libcrux
        .verify_signature(SCHEME, b"hello", &pk, &sig)
        .unwrap();
    assert!(libcrux
        .verify_signature(SCHEME, b"hellp", &pk, &sig)
        .is_err());
}

#[test]
fn cross_provider() {
    let libcrux = Libcrux::new().unwrap();
    let rust_crypto = RustCrypto::default();
    let (sk_l, pk_l) = libcrux.signature_key_gen(SCHEME).unwrap();
    let (sk_r, pk_r) = rust_crypto.signature_key_gen(SCHEME).unwrap();

    for (sk, pk) in [(&sk_l, &pk_l), (&sk_r, &pk_r)] {
        let sig = libcrux.sign(SCHEME, b"msg", sk).unwrap();
        rust_crypto
            .verify_signature(SCHEME, b"msg", pk, &sig)
            .unwrap();

        let sig = rust_crypto.sign(SCHEME, b"msg", sk).unwrap();
        libcrux.verify_signature(SCHEME, b"msg", pk, &sig).unwrap();
    }
}
