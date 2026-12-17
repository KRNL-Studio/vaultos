//! The X25519 keys of sync format 4. Newer `age` versions mark creating and encrypting to them
//! as deprecated in favour of post-quantum keys, and keep them for compatibility. Every paired
//! device's identity and every file in the repository use them, so another key type needs a new
//! sync format. This module is the only place that names the deprecated items.
#![allow(deprecated)]

pub(crate) type Identity = age::x25519::Identity;
pub(crate) type Recipient = age::x25519::Recipient;

pub(crate) fn generate() -> Identity {
    Identity::generate()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Written by `age` 0.11.5, as in VaultOS 0.3.0-preview.1 to preview.6, with a throwaway key.
    #[test]
    fn opens_a_file_written_by_an_earlier_release() {
        let key = concat!(
            "AGE-SECRET-KEY-",
            "1XWHMGZ5C8RZXT7URNDWL5YQ9WF76K8JWQQHG7H6DTTUSQD3QJT9QC00V6N"
        );
        let file = vaultos_core::crypto::unb64(
            "YWdlLWVuY3J5cHRpb24ub3JnL3YxCi0+IFgyNTUxOSBVNElpRUZSMzJqZE9zT21zV2hJK0syeWN6T3dHRG1EV2JiRUVmcFNwRjJjCnVCc2xlR3RyU0hOeEdmWDZ2eW56MjN6NVhYcE5wR1RnVDh4LzdtazFxdDAKLT4gPD5TNj1qLWdyZWFzZSBvIDVtKF9IIHhNCjVGRnFmRHVjdEEKLS0tIGZjNkR1WmJNM21TbnpidGRCT0R0Nk1xR2E0RDdrTDkxTnNZbXdiSGtzZFUKOkVONSywpDinVpIJ4940xQjQmVeO1MDorELWvEpduFJfyvPZI7rJzKHmUpwh2RBc1yb01P00k9GcMye4Nz4g3Wjfq97N",
            "file",
        )
        .expect("base64");
        let identity: Identity = key.parse().expect("key");
        assert_eq!(
            age::decrypt(&identity, &file).expect("file"),
            b"{\"synthetic\":\"written by age 0.11.5\"}"
        );
        assert!(matches!(
            age::decrypt(&generate(), &file),
            Err(age::DecryptError::NoMatchingKeys)
        ));
    }
}
