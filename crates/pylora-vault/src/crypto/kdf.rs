//! Vault password mode: Argon2id wrapping of the vault master key.
//!
//! Argon2id derives a 256-bit wrapping key from the vault password and a fresh
//! 128-bit salt. The VMK is then sealed with `XChaCha20-Poly1305` under that
//! wrapping key, a fresh 192-bit nonce, and AAD binding the vault ID. The
//! memory floor is enforced in [`Argon2Params::validate`]: it is the main
//! defence against GPU/ASIC offline guessing once a vault repo is cloned.

use argon2::{Algorithm, Argon2, Params, Version};
use pylora_core::Uuid;
use pylora_core::{ExposeSecret, SecretString};
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, Zeroizing};

use crate::VaultError;
use crate::crypto::aead::{decode_nonce, open_bytes, seal_bytes};
use crate::crypto::types::VaultMasterKey;
use crate::crypto::{b64_decode, b64_encode, random_array};

/// Minimum Argon2id memory cost: 64 MiB.
pub const MIN_ARGON2_MEMORY_KIB: u32 = 65_536;
/// Default Argon2id pass count.
pub const DEFAULT_ARGON2_TIME_COST: u32 = 3;
/// Default Argon2id parallelism (lanes).
pub const DEFAULT_ARGON2_PARALLELISM: u32 = 4;
/// Maximum Argon2id memory cost accepted when unwrapping: 256 MiB. Anything
/// larger in a (possibly attacker-supplied) keyring is rejected before
/// Argon2id gets a chance to allocate it.
pub const MAX_ARGON2_MEMORY_KIB: u32 = 262_144;
/// Maximum Argon2id pass count accepted when unwrapping.
pub const MAX_ARGON2_TIME_COST: u32 = 10;
/// Maximum Argon2id parallelism (lanes) accepted when unwrapping.
pub const MAX_ARGON2_PARALLELISM: u32 = 8;

const ARGON2_SALT_LEN: usize = 16;
const VMK_PASSWORD_AAD_PREFIX: &str = "pylora-vmk-pw-v1";

/// Argon2id parameters persisted alongside a password-wrapped VMK.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Argon2Params {
    /// Memory cost in KiB.
    pub memory_kib: u32,
    /// Number of passes.
    pub time_cost: u32,
    /// Degree of parallelism (lanes).
    pub parallelism: u32,
}

impl Default for Argon2Params {
    fn default() -> Self {
        Self {
            memory_kib: MIN_ARGON2_MEMORY_KIB,
            time_cost: DEFAULT_ARGON2_TIME_COST,
            parallelism: DEFAULT_ARGON2_PARALLELISM,
        }
    }
}

impl Argon2Params {
    /// Reject parameters weaker than the vault policy, and parameters so
    /// large that merely honouring them would exhaust memory or CPU.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError::InsecureParameters`] when memory is below the
    /// 64 MiB floor or above [`MAX_ARGON2_MEMORY_KIB`], the pass count is zero
    /// or above [`MAX_ARGON2_TIME_COST`], or parallelism is zero or above
    /// [`MAX_ARGON2_PARALLELISM`].
    pub fn validate(&self) -> Result<(), VaultError> {
        if self.memory_kib < MIN_ARGON2_MEMORY_KIB {
            return Err(VaultError::InsecureParameters(
                "Argon2id memory cost must be at least 64 MiB",
            ));
        }
        if self.memory_kib > MAX_ARGON2_MEMORY_KIB {
            return Err(VaultError::InsecureParameters(
                "Argon2id memory cost exceeds the maximum accepted value",
            ));
        }
        if self.time_cost < 1 {
            return Err(VaultError::InsecureParameters(
                "Argon2id time cost must be at least 1",
            ));
        }
        if self.time_cost > MAX_ARGON2_TIME_COST {
            return Err(VaultError::InsecureParameters(
                "Argon2id time cost exceeds the maximum accepted value",
            ));
        }
        if self.parallelism < 1 {
            return Err(VaultError::InsecureParameters(
                "Argon2id parallelism must be at least 1",
            ));
        }
        if self.parallelism > MAX_ARGON2_PARALLELISM {
            return Err(VaultError::InsecureParameters(
                "Argon2id parallelism exceeds the maximum accepted value",
            ));
        }
        Ok(())
    }
}

/// Public form of a VMK wrapped by a vault password.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PasswordWrappedVmk {
    /// Argon2id parameters used to derive the wrapping key.
    pub params: Argon2Params,
    /// Base64 of the 128-bit Argon2id salt.
    pub salt_b64: String,
    /// Base64 of the 192-bit XChaCha20-Poly1305 nonce.
    pub nonce_b64: String,
    /// Base64 of the wrapped VMK ciphertext and tag.
    pub ciphertext_b64: String,
}

/// Wrap `vmk` under a vault password using Argon2id.
///
/// # Errors
///
/// Returns a [`VaultError`] when the parameters are insecure, the CSPRNG fails,
/// or key derivation/encryption fails.
pub fn wrap_vmk_with_password(
    vmk: &VaultMasterKey,
    password: &SecretString,
    vault_id: Uuid,
    params: Argon2Params,
) -> Result<PasswordWrappedVmk, VaultError> {
    if password.expose_secret().is_empty() {
        return Err(VaultError::EmptyPassword);
    }
    params.validate()?;

    let salt = random_array::<ARGON2_SALT_LEN>()?;
    let wrapping_key = derive_wrapping_key(&params, &salt, password)?;
    let nonce = random_array::<24>()?;
    let aad = password_aad(vault_id);
    let ciphertext = seal_bytes(&wrapping_key, &nonce, aad.as_bytes(), vmk.as_bytes())?;

    Ok(PasswordWrappedVmk {
        params,
        salt_b64: b64_encode(&salt),
        nonce_b64: b64_encode(&nonce),
        ciphertext_b64: b64_encode(&ciphertext),
    })
}

/// Unwrap the VMK using a vault password.
///
/// A wrong password, a wrong vault ID, or any tampering with the wrapped VMK
/// fails as [`VaultError::AuthenticationFailed`].
///
/// # Errors
///
/// Returns a [`VaultError`] when parameters are insecure, the envelope is
/// malformed, key derivation fails, or AEAD authentication fails.
pub fn unwrap_vmk_with_password(
    wrapped: &PasswordWrappedVmk,
    password: &SecretString,
    vault_id: Uuid,
) -> Result<VaultMasterKey, VaultError> {
    wrapped.params.validate()?;

    let salt = b64_decode(&wrapped.salt_b64)?;
    if salt.len() != ARGON2_SALT_LEN {
        return Err(VaultError::InvalidKeyMaterial(
            "invalid Argon2id salt length",
        ));
    }
    let nonce = decode_nonce(&wrapped.nonce_b64)?;
    let ciphertext = b64_decode(&wrapped.ciphertext_b64)?;
    let wrapping_key = derive_wrapping_key(&wrapped.params, &salt, password)?;
    let aad = password_aad(vault_id);
    let plaintext = Zeroizing::new(open_bytes(
        &wrapping_key,
        &nonce,
        aad.as_bytes(),
        &ciphertext,
    )?);
    let mut vmk_bytes: [u8; 32] = plaintext
        .as_slice()
        .try_into()
        .map_err(|_| VaultError::InvalidKeyMaterial("vault master key must be 32 bytes"))?;
    let vmk = VaultMasterKey::from_bytes(vmk_bytes);
    vmk_bytes.zeroize();

    Ok(vmk)
}

fn derive_wrapping_key(
    params: &Argon2Params,
    salt: &[u8],
    password: &SecretString,
) -> Result<Zeroizing<[u8; 32]>, VaultError> {
    let argon_params = Params::new(
        params.memory_kib,
        params.time_cost,
        params.parallelism,
        Some(32),
    )
    .map_err(|_| VaultError::InsecureParameters("invalid Argon2id parameters"))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, argon_params);

    let mut key = Zeroizing::new([0u8; 32]);
    argon2
        .hash_password_into(password.expose_secret().as_bytes(), salt, &mut *key)
        .map_err(|_| VaultError::KeyDerivation)?;
    Ok(key)
}

fn password_aad(vault_id: Uuid) -> String {
    format!("{VMK_PASSWORD_AAD_PREFIX}\0{vault_id}")
}

#[cfg(test)]
mod tests {
    use super::*;

    const VAULT_ID: Uuid = Uuid::from_u128(0x1234_5678_9abc_def0_1234_5678_9abc_def0);

    fn password(value: &str) -> SecretString {
        SecretString::from(value.to_owned())
    }

    #[test]
    fn round_trips_default_argon2id_params() {
        let vmk = VaultMasterKey::from_bytes([0x11; 32]);
        let password = password("correct horse battery staple");
        let wrapped = wrap_vmk_with_password(&vmk, &password, VAULT_ID, Argon2Params::default())
            .expect("wrap");
        let unwrapped = unwrap_vmk_with_password(&wrapped, &password, VAULT_ID).expect("unwrap");
        assert_eq!(unwrapped.as_bytes(), vmk.as_bytes());
    }

    #[test]
    fn rejects_wrong_password() {
        let vmk = VaultMasterKey::from_bytes([0x22; 32]);
        let wrapped = wrap_vmk_with_password(
            &vmk,
            &password("right password"),
            VAULT_ID,
            Argon2Params::default(),
        )
        .expect("wrap");
        assert!(matches!(
            unwrap_vmk_with_password(&wrapped, &password("wrong password"), VAULT_ID),
            Err(VaultError::AuthenticationFailed)
        ));
    }

    #[test]
    fn rejects_wrong_vault_id() {
        let vmk = VaultMasterKey::from_bytes([0x33; 32]);
        let password = password("vault password");
        let wrapped = wrap_vmk_with_password(&vmk, &password, VAULT_ID, Argon2Params::default())
            .expect("wrap");
        assert!(matches!(
            unwrap_vmk_with_password(&wrapped, &password, Uuid::from_u128(1)),
            Err(VaultError::AuthenticationFailed)
        ));
    }

    #[test]
    fn rejects_memory_below_the_64_mib_floor() {
        let weak = Argon2Params {
            memory_kib: MIN_ARGON2_MEMORY_KIB - 1,
            ..Argon2Params::default()
        };
        assert!(matches!(
            weak.validate(),
            Err(VaultError::InsecureParameters(_))
        ));

        let vmk = VaultMasterKey::from_bytes([0x44; 32]);
        assert!(matches!(
            wrap_vmk_with_password(&vmk, &password("pw"), VAULT_ID, weak),
            Err(VaultError::InsecureParameters(_))
        ));
    }

    #[test]
    fn rejects_excessive_argon2_parameters_before_allocating() {
        for params in [
            Argon2Params {
                memory_kib: MAX_ARGON2_MEMORY_KIB + 1,
                ..Argon2Params::default()
            },
            Argon2Params {
                memory_kib: 512 * 1024,
                ..Argon2Params::default()
            },
            Argon2Params {
                memory_kib: u32::MAX,
                ..Argon2Params::default()
            },
            Argon2Params {
                time_cost: MAX_ARGON2_TIME_COST + 1,
                ..Argon2Params::default()
            },
            Argon2Params {
                time_cost: 11,
                ..Argon2Params::default()
            },
            Argon2Params {
                parallelism: MAX_ARGON2_PARALLELISM + 1,
                ..Argon2Params::default()
            },
            Argon2Params {
                parallelism: 9,
                ..Argon2Params::default()
            },
        ] {
            assert!(
                matches!(params.validate(), Err(VaultError::InsecureParameters(_))),
                "params {params:?} must be rejected"
            );
            let vmk = VaultMasterKey::from_bytes([0x55; 32]);
            assert!(matches!(
                wrap_vmk_with_password(&vmk, &password("pw"), VAULT_ID, params),
                Err(VaultError::InsecureParameters(_))
            ));
            // Unwrapping must reject before Argon2id allocates for these.
            let wrapped = PasswordWrappedVmk {
                params,
                salt_b64: b64_encode(&[0u8; ARGON2_SALT_LEN]),
                nonce_b64: b64_encode(&[0u8; 24]),
                ciphertext_b64: b64_encode(&[0u8; 48]),
            };
            assert!(matches!(
                unwrap_vmk_with_password(&wrapped, &password("pw"), VAULT_ID),
                Err(VaultError::InsecureParameters(_))
            ));
        }
        // The maxima themselves (and the defaults) stay accepted by validate;
        // only values beyond them are rejected.
        assert!(
            Argon2Params {
                memory_kib: MAX_ARGON2_MEMORY_KIB,
                time_cost: MAX_ARGON2_TIME_COST,
                parallelism: MAX_ARGON2_PARALLELISM,
            }
            .validate()
            .is_ok()
        );
    }

    #[test]
    fn rejects_wrong_salt_length_before_derive() {
        // Valid parameters, so only the salt-length check can reject these;
        // it must fire before any Argon2id derivation happens.
        for salt in [
            &[0u8; 0][..],
            &[0u8; 8][..],
            &[0u8; 15][..],
            &[0u8; 17][..],
            &[0u8; 32][..],
        ] {
            let wrapped = PasswordWrappedVmk {
                params: Argon2Params::default(),
                salt_b64: b64_encode(salt),
                nonce_b64: b64_encode(&[0u8; 24]),
                ciphertext_b64: b64_encode(&[0u8; 48]),
            };
            assert!(
                matches!(
                    unwrap_vmk_with_password(&wrapped, &password("pw"), VAULT_ID),
                    Err(VaultError::InvalidKeyMaterial(_))
                ),
                "salt of {} bytes must be rejected",
                salt.len()
            );
        }
    }

    #[test]
    fn rejects_empty_password() {
        let vmk = VaultMasterKey::from_bytes([0x66; 32]);
        assert!(matches!(
            wrap_vmk_with_password(&vmk, &password(""), VAULT_ID, Argon2Params::default()),
            Err(VaultError::EmptyPassword)
        ));
    }

    #[test]
    fn rejects_zero_time_cost_and_parallelism() {
        let zero_time = Argon2Params {
            time_cost: 0,
            ..Argon2Params::default()
        };
        assert!(zero_time.validate().is_err());

        let zero_parallelism = Argon2Params {
            parallelism: 0,
            ..Argon2Params::default()
        };
        assert!(zero_parallelism.validate().is_err());
    }
}
