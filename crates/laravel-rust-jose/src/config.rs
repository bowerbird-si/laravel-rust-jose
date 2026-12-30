//! Typed application configuration for named sets.
use super::{Claims, Limits, Set};
use std::collections::BTreeMap;
/// Each name has a separate algorithm policy and key set.
pub type Config = BTreeMap<String, Profile>;
/// Named application policy for the JOSE service.
#[derive(Clone, Default)]
pub struct Profile {
    /// Permit tokens without exp. Present dates are always checked.
    pub allow_missing_expiration: bool,
    /// Trusted keys only.
    pub keys: Set,
    /// JWS algorithm.
    pub signature: String,
    /// JWE key management algorithm.
    pub management: String,
    /// JWE content encryption.
    pub content: String,
    /// Required JWT claims.
    pub claims: Claims,
    /// Token and work limits.
    pub limits: Limits,
}
