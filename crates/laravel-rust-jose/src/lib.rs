//! Rust port of web-token/jwt-library: sign and encrypt messages, manage JSON Web Keys and check JWT claims.
//!
//! Upstream: <https://github.com/web-token/jwt-library>
//!
//! ```
//! assert_eq!(laravel_rust_jose::version(), env!("CARGO_PKG_VERSION"));
//! ```
#![forbid(unsafe_code)]
#![deny(missing_docs)]

/// The version of this crate.
///
/// ```
/// assert!(!laravel_rust_jose::version().is_empty());
/// ```
pub fn version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

#[cfg(test)]
mod tests {
    #[test]
    fn version_is_set() {
        assert_eq!(super::version(), env!("CARGO_PKG_VERSION"));
    }
}
