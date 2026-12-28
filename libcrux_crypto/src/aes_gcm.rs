//! AES-GCM on RustCrypto's `aes-gcm`, behind the `rustcrypto-aes-gcm` feature.
//! The errors are the ones of the libcrux path.

use aes_gcm::{
    aead::{Aead, Nonce, Payload},
    Aes128Gcm, Aes256Gcm, KeyInit,
};
use openmls_traits::types::{AeadType, CryptoError};

const TAG_LEN: usize = 16;

pub(crate) fn encrypt(
    alg: AeadType,
    key: &[u8],
    data: &[u8],
    nonce: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    match alg {
        AeadType::Aes128Gcm => seal::<Aes128Gcm>(key, data, nonce, aad),
        AeadType::Aes256Gcm => seal::<Aes256Gcm>(key, data, nonce, aad),
        AeadType::ChaCha20Poly1305 => Err(CryptoError::UnsupportedAeadAlgorithm),
    }
}

pub(crate) fn decrypt(
    alg: AeadType,
    key: &[u8],
    ct_tag: &[u8],
    nonce: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    match alg {
        AeadType::Aes128Gcm => open::<Aes128Gcm>(key, ct_tag, nonce, aad),
        AeadType::Aes256Gcm => open::<Aes256Gcm>(key, ct_tag, nonce, aad),
        AeadType::ChaCha20Poly1305 => Err(CryptoError::UnsupportedAeadAlgorithm),
    }
}

fn cipher<C: KeyInit + Aead>(key: &[u8], nonce: &[u8]) -> Result<(C, Nonce<C>), CryptoError> {
    let cipher = C::new_from_slice(key).map_err(|_| CryptoError::InvalidLength)?;
    let nonce = Nonce::<C>::try_from(nonce).map_err(|_| CryptoError::InvalidLength)?;
    Ok((cipher, nonce))
}

fn seal<C: KeyInit + Aead>(
    key: &[u8],
    msg: &[u8],
    nonce: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    let (cipher, nonce) = cipher::<C>(key, nonce)?;
    cipher
        .encrypt(&nonce, Payload { msg, aad })
        .map_err(|_| CryptoError::CryptoLibraryError)
}

fn open<C: KeyInit + Aead>(
    key: &[u8],
    ct_tag: &[u8],
    nonce: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    if ct_tag.len() < TAG_LEN {
        return Err(CryptoError::InvalidLength);
    }
    let (cipher, nonce) = cipher::<C>(key, nonce)?;
    cipher
        .decrypt(&nonce, Payload { msg: ct_tag, aad })
        .map_err(|_| CryptoError::AeadDecryptionError)
}
