//! VaultOS core: the v4 vault format, its cryptography and the store.
//!
//! Format v4 derives an Account Unlock Key from the master password with Argon2id (and, when
//! the vault uses one, a 128-bit Secret Key mixed in with HKDF). That key unwraps a random
//! Vault Key, which unwraps one key per project. Item metadata and item secrets are sealed
//! separately with XChaCha20-Poly1305, so listing and searching never decrypt a value. The
//! whole file carries an HMAC, and activity goes to a signed, hash-chained audit log whose
//! newest entry the vault records at every save. See `docs/ARCHITECTURE.md` and `SECURITY.md`.
//!
//! Format v3 (the JavaScript app's scrypt + AES-256-GCM vault) can be read for the explicit
//! [`upgrade`](upgrade::upgrade); a v3 vault is never written.

#![forbid(unsafe_op_in_unsafe_fn)]

pub mod activity;
pub mod admin;
pub mod agents;
pub mod approvals;
pub mod audit;
pub mod canon;
pub mod crypto;
pub mod emergency_kit;
pub mod env;
pub mod environments;
pub mod error;
pub mod format;
pub mod fs_safe;
pub mod generator;
pub mod hardening;
pub mod history;
pub mod import;
pub mod leak;
pub mod mask;
pub mod model;
pub mod native_host;
pub mod paths;
pub mod providers;
pub mod refs;
pub mod scratch;
pub mod secret;
pub mod secret_key;
pub mod session;
pub mod sites;
pub mod ssh;
pub mod store;
pub mod totp;
pub mod upgrade;
pub mod v3;
pub mod validate;
pub mod webauthn;

pub use crypto::KdfParams;
pub use error::{Error, Result};
pub use secret::SecretString;
pub use secret_key::SecretKey;
pub use store::Store;
pub use validate::Fields;
