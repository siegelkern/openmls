//! `aead_encrypt` and `aead_decrypt` of the libcrux provider, with and without
//! the `rustcrypto-aes-gcm` feature.

use openmls_libcrux_crypto::CryptoProvider as Libcrux;
use openmls_rust_crypto::RustCrypto;
use openmls_traits::{
    crypto::OpenMlsCrypto,
    types::{AeadType, CryptoError},
};

const ALGS: [AeadType; 3] = [
    AeadType::Aes128Gcm,
    AeadType::Aes256Gcm,
    AeadType::ChaCha20Poly1305,
];
const MSG_LENS: [usize; 9] = [0, 1, 15, 16, 17, 63, 64, 1000, 4099];
const AAD_LENS: [usize; 5] = [0, 1, 16, 17, 100];

fn bytes(len: usize, seed: u8) -> Vec<u8> {
    (0..len)
        .map(|i| (i as u8).wrapping_mul(31).wrapping_add(seed))
        .collect()
}

fn key(alg: AeadType) -> Vec<u8> {
    bytes(alg.key_size(), 1)
}

fn nonce(alg: AeadType) -> Vec<u8> {
    bytes(alg.nonce_size(), 2)
}

/// Each provider opens what the other sealed, and both give the same bytes.
#[test]
fn cross_provider() {
    let libcrux = Libcrux::new().unwrap();
    let rust_crypto = RustCrypto::default();
    for alg in ALGS {
        let (key, nonce) = (key(alg), nonce(alg));
        for msg_len in MSG_LENS {
            for aad_len in AAD_LENS {
                let msg = bytes(msg_len, 3);
                let aad = bytes(aad_len, 4);
                let ct = libcrux.aead_encrypt(alg, &key, &msg, &nonce, &aad).unwrap();
                let ct_rc = rust_crypto
                    .aead_encrypt(alg, &key, &msg, &nonce, &aad)
                    .unwrap();
                assert_eq!(
                    ct, ct_rc,
                    "{alg:?}, {msg_len} bytes, {aad_len} bytes of AAD"
                );
                assert_eq!(
                    libcrux.aead_decrypt(alg, &key, &ct_rc, &nonce, &aad),
                    Ok(msg.clone())
                );
                assert_eq!(
                    rust_crypto.aead_decrypt(alg, &key, &ct, &nonce, &aad),
                    Ok(msg)
                );
            }
        }
    }
}

/// A changed ciphertext, tag, AAD, key or nonce fails authentication.
#[test]
fn tampering_is_refused() {
    let libcrux = Libcrux::new().unwrap();
    for alg in ALGS {
        let (key, nonce) = (key(alg), nonce(alg));
        let (msg, aad) = (bytes(40, 3), bytes(10, 4));
        let ct = libcrux.aead_encrypt(alg, &key, &msg, &nonce, &aad).unwrap();
        for i in [0, msg.len() - 1, msg.len(), ct.len() - 1] {
            let mut changed = ct.clone();
            changed[i] ^= 1;
            assert_eq!(
                libcrux.aead_decrypt(alg, &key, &changed, &nonce, &aad),
                Err(CryptoError::AeadDecryptionError),
                "{alg:?}, byte {i}"
            );
        }
        let mut other = aad.clone();
        other[0] ^= 1;
        let mut other_key = key.clone();
        other_key[0] ^= 1;
        let mut other_nonce = nonce.clone();
        other_nonce[0] ^= 1;
        for (k, n, a) in [
            (&key, &nonce, &other),
            (&key, &nonce, &aad[..9].to_vec()),
            (&other_key, &nonce, &aad),
            (&key, &other_nonce, &aad),
        ] {
            assert_eq!(
                libcrux.aead_decrypt(alg, k, &ct, n, a),
                Err(CryptoError::AeadDecryptionError),
                "{alg:?}"
            );
        }
    }
}

/// Keys and nonces of the wrong width, and ciphertexts shorter than the tag,
/// are refused with `InvalidLength`.
#[test]
fn wrong_lengths_are_refused() {
    let libcrux = Libcrux::new().unwrap();
    for alg in ALGS {
        let (key, nonce) = (key(alg), nonce(alg));
        let ct = libcrux
            .aead_encrypt(alg, &key, b"msg", &nonce, b"")
            .unwrap();
        for len in [0, 1, alg.key_size() - 1, alg.key_size() + 1, 64] {
            let k = bytes(len, 1);
            assert_eq!(
                libcrux.aead_encrypt(alg, &k, b"msg", &nonce, b""),
                Err(CryptoError::InvalidLength),
                "{alg:?}, key of {len} bytes"
            );
            assert_eq!(
                libcrux.aead_decrypt(alg, &k, &ct, &nonce, b""),
                Err(CryptoError::InvalidLength),
                "{alg:?}, key of {len} bytes"
            );
        }
        for len in [0, 8, alg.nonce_size() - 1, alg.nonce_size() + 1, 16] {
            let n = bytes(len, 2);
            assert_eq!(
                libcrux.aead_encrypt(alg, &key, b"msg", &n, b""),
                Err(CryptoError::InvalidLength),
                "{alg:?}, nonce of {len} bytes"
            );
            assert_eq!(
                libcrux.aead_decrypt(alg, &key, &ct, &n, b""),
                Err(CryptoError::InvalidLength),
                "{alg:?}, nonce of {len} bytes"
            );
        }
        for len in 0..alg.tag_size() {
            assert_eq!(
                libcrux.aead_decrypt(alg, &key, &ct[..len], &nonce, b""),
                Err(CryptoError::InvalidLength),
                "{alg:?}, ciphertext of {len} bytes"
            );
        }
    }
}

/// With the feature, AES-GCM gives the same bytes as libcrux's own.
#[cfg(feature = "rustcrypto-aes-gcm")]
#[test]
fn rustcrypto_matches_libcrux() {
    use libcrux_traits::aead::typed_refs::Aead as _;

    let provider = Libcrux::new().unwrap();
    for (alg, lc) in [
        (AeadType::Aes128Gcm, libcrux_aead::Aead::AesGcm128),
        (AeadType::Aes256Gcm, libcrux_aead::Aead::AesGcm256),
    ] {
        let (key, nonce) = (key(alg), nonce(alg));
        for msg_len in MSG_LENS {
            for aad_len in AAD_LENS {
                let msg = bytes(msg_len, 3);
                let aad = bytes(aad_len, 4);
                let mut expected = vec![0; msg_len + 16];
                let (c, t) = expected.split_at_mut(msg_len);
                lc.new_key(&key)
                    .unwrap()
                    .encrypt(
                        c,
                        lc.new_tag_mut(t).unwrap(),
                        lc.new_nonce(&nonce).unwrap(),
                        &aad,
                        &msg,
                    )
                    .unwrap();
                assert_eq!(
                    provider.aead_encrypt(alg, &key, &msg, &nonce, &aad),
                    Ok(expected),
                    "{alg:?}, {msg_len} bytes, {aad_len} bytes of AAD"
                );
            }
        }
    }
}
