//! First-party redacted secret string wrapper.

use std::fmt;

use zeroize::Zeroizing;

/// Read-only access to the plaintext inside a secret wrapper.
pub trait ExposeSecret<S: ?Sized> {
    /// Borrow the underlying secret value.
    fn expose_secret(&self) -> &S;
}

/// A string whose contents are zeroized on drop and redacted from `Debug`.
#[derive(Clone)]
pub struct SecretString(Zeroizing<String>);

impl SecretString {
    /// Wrap an owned string as a secret.
    #[must_use]
    pub fn new(value: String) -> Self {
        Self(Zeroizing::new(value))
    }
}

impl ExposeSecret<str> for SecretString {
    fn expose_secret(&self) -> &str {
        self.0.as_str()
    }
}

impl From<String> for SecretString {
    fn from(value: String) -> Self {
        Self::new(value)
    }
}

impl From<&str> for SecretString {
    fn from(value: &str) -> Self {
        Self::new(value.to_owned())
    }
}

impl From<Box<str>> for SecretString {
    fn from(value: Box<str>) -> Self {
        Self::new(value.into_string())
    }
}

impl fmt::Debug for SecretString {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("SecretString([REDACTED])")
    }
}

#[cfg(test)]
mod tests {
    use super::{ExposeSecret, SecretString};

    #[test]
    fn debug_output_never_leaks_plaintext() {
        let secret = SecretString::from("hunter2".to_owned());
        let debug = format!("{secret:?}");
        assert_eq!(debug, "SecretString([REDACTED])");
        assert!(!debug.contains("hunter2"));
    }

    #[test]
    fn from_conversions_preserve_plaintext() {
        assert_eq!(SecretString::new("a".to_owned()).expose_secret(), "a");
        assert_eq!(SecretString::from("b".to_owned()).expose_secret(), "b");
        assert_eq!(SecretString::from("c").expose_secret(), "c");
        assert_eq!(
            SecretString::from(String::from("d").into_boxed_str()).expose_secret(),
            "d"
        );
    }

    #[test]
    fn clone_preserves_plaintext_independently() {
        let original = SecretString::from("clone-me");
        let cloned = original.clone();
        assert_eq!(cloned.expose_secret(), "clone-me");
        drop(original);
        assert_eq!(cloned.expose_secret(), "clone-me");
    }
}
