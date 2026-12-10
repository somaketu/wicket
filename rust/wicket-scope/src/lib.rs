//! WICKET security core: scope enforcement, canonical task hashing, audit chain.
//!
//! Pure Rust on purpose (see docs/ARCHITECTURE.md, tech stack):
//! - runs on the hot path of every validation, before anything executes;
//! - deterministic, dependency-light, memory-safe, fuzzable;
//! - failure posture: *refuse*, never panic, on any malformed input. A target
//!   that cannot be parsed is a target that does not run.

use std::net::IpAddr;

use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};

#[cfg(feature = "python")]
pub mod python;

/// Outcome of a scope check. `allowed=false` plus a human-readable reason is
/// the only failure mode: this module never throws on bad input.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScopeDecision {
    pub allowed: bool,
    pub reason: String,
}

impl ScopeDecision {
    fn allow(reason: impl Into<String>) -> Self {
        Self { allowed: true, reason: reason.into() }
    }
    fn refuse(reason: impl Into<String>) -> Self {
        Self { allowed: false, reason: reason.into() }
    }
}

/// Raised only for configuration errors (malformed scope definitions).
/// Runtime target checks use `ScopeDecision::refuse` instead.
#[derive(Debug, thiserror::Error)]
#[error("{0}")]
pub struct ScopeError(pub String);

fn parse_cidrs(raw: &[String], label: &str) -> Result<Vec<IpNet>, ScopeError> {
    raw.iter()
        .map(|s| {
            s.parse::<IpNet>()
                .map_err(|e| ScopeError(format!("{label}: invalid CIDR {s:?}: {e}")))
        })
        .collect()
}

/// Builder-style input for [`ScopeEngine::new`].
#[derive(Debug, Clone, Default)]
pub struct ScopeSpec {
    pub include_cidrs: Vec<String>,
    pub include_domains: Vec<String>,
    pub exclude_cidrs: Vec<String>,
    pub exclude_domains: Vec<String>,
    pub allow_wildcard: bool,
}

/// Engagement scope: explicit include lists, explicit exclusions, wildcard policy.
#[derive(Debug, Clone, Default)]
pub struct ScopeEngine {
    include_cidrs: Vec<IpNet>,
    include_domains: Vec<String>,
    exclude_cidrs: Vec<IpNet>,
    exclude_domains: Vec<String>,
    allow_wildcard: bool,
}

fn normalize_domain(domain: &str) -> Result<String, ScopeError> {
    let d = domain.trim().trim_end_matches('.').to_ascii_lowercase();
    if d.is_empty() {
        return Err(ScopeError("empty domain".into()));
    }
    if d.len() > 253 || d.split('.').any(|label| label.is_empty() || label.len() > 63) {
        return Err(ScopeError(format!("malformed domain {domain:?}")));
    }
    if !d.split('.').all(|label| {
        label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '*')
    }) {
        return Err(ScopeError(format!("illegal characters in domain {domain:?}")));
    }
    Ok(d)
}

impl ScopeEngine {
    /// Build from a spec. Fails loudly on malformed scope configuration:
    /// a typo in scope YAML must stop the world, not silently shrink scope.
    pub fn new(spec: ScopeSpec) -> Result<Self, ScopeError> {
        let include_domains = spec
            .include_domains
            .iter()
            .map(|d| normalize_domain(d))
            .collect::<Result<Vec<_>, _>>()?;
        let exclude_domains = spec
            .exclude_domains
            .iter()
            .map(|d| normalize_domain(d))
            .collect::<Result<Vec<_>, _>>()?;
        Ok(Self {
            include_cidrs: parse_cidrs(&spec.include_cidrs, "include_cidrs")?,
            include_domains,
            exclude_cidrs: parse_cidrs(&spec.exclude_cidrs, "exclude_cidrs")?,
            exclude_domains,
            allow_wildcard: spec.allow_wildcard,
        })
    }

    /// Full check for a target string that may be an IP or a hostname.
    pub fn check_host(&self, host: &str) -> ScopeDecision {
        let h = host.trim();
        if h.is_empty() {
            return ScopeDecision::refuse("empty target");
        }
        if let Ok(ip) = h.parse::<IpAddr>() {
            self.check_ip_addr(ip, h)
        } else {
            match normalize_domain(h) {
                Ok(d) => self.check_domain(&d),
                Err(e) => ScopeDecision::refuse(format!("unparseable target: {e}")),
            }
        }
    }

    fn check_ip_addr(&self, ip: IpAddr, raw: &str) -> ScopeDecision {
        if self.exclude_cidrs.iter().any(|c| c.contains(&ip)) {
            return ScopeDecision::refuse(format!("{raw} is in an explicitly excluded CIDR"));
        }
        if let Some(c) = self.include_cidrs.iter().find(|c| c.contains(&ip)) {
            return ScopeDecision::allow(format!("{raw} is inside in-scope CIDR {c}"));
        }
        ScopeDecision::refuse(format!("{raw} is not inside any in-scope CIDR"))
    }

    fn check_domain(&self, domain: &str) -> ScopeDecision {
        // Wildcard targets ("*.example.local") are only meaningful with the
        // explicit operator opt-in; otherwise refuse.
        if domain.split('.').next() == Some("*") {
            if !self.allow_wildcard {
                return ScopeDecision::refuse(
                    "wildcard target rejected: allow_wildcard is not enabled for this engagement",
                );
            }
            let base = domain.strip_prefix("*.").unwrap_or(domain);
            return if self.matches_include(base) {
                ScopeDecision::allow(format!("wildcard target within in-scope domain {base}"))
            } else {
                ScopeDecision::refuse(format!("{base} is not an in-scope domain"))
            };
        }
        if self.exclude_domains.iter().any(|x| self.domain_eq_or_sub(domain, x)) {
            return ScopeDecision::refuse(format!("{domain} is an explicitly excluded domain"));
        }
        if self.matches_include(domain) {
            return ScopeDecision::allow(format!("{domain} is within an in-scope domain"));
        }
        ScopeDecision::refuse(format!("{domain} is not within any in-scope domain"))
    }

    fn domain_eq_or_sub(&self, domain: &str, entry: &str) -> bool {
        domain == entry || domain.ends_with(&format!(".{entry}"))
    }

    fn matches_include(&self, domain: &str) -> bool {
        self.include_domains.iter().any(|e| self.domain_eq_or_sub(domain, e))
    }
}

/// Canonical, collision-safe hash binding an approval to EXACT execution
/// parameters (spec section 3: "any modification invalidates previous
/// approval").
///
/// Canonicalization: serde_json's default object representation is a sorted
/// BTreeMap, so key order in `args` never changes the hash; whitespace is
/// removed by compact serialization. The hash covers a version field so the
/// binding format itself can evolve without silent collisions.
pub fn canonical_task_hash(
    adapter: &str,
    target: &str,
    args: &Value,
    risk: &str,
) -> Result<String, ScopeError> {
    if !matches!(risk, "low" | "medium" | "high") {
        return Err(ScopeError(format!("invalid risk level {risk:?} (want low|medium|high)")));
    }
    if !args.is_object() {
        return Err(ScopeError("args must be a JSON object".into()));
    }
    let binding = serde_json::json!({
        "version": 1,
        "adapter": adapter,
        "target": target,
        "risk": risk,
        "args": args,
    });
    Ok(hex(&Sha256::digest(binding.to_string().as_bytes())))
}

/// Append-only audit chain: each entry commits to the previous hash, so
/// deleting or editing a historical entry breaks every later link.
/// `prev_hex` is 64 hex chars; genesis uses 64 zeros.
pub fn chain_hash(prev_hex: &str, entry_json: &str) -> Result<String, ScopeError> {
    if prev_hex.len() != 64 || !prev_hex.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(ScopeError("prev_hex must be 64 hex characters".into()));
    }
    let mut hasher = Sha256::new();
    hasher.update(prev_hex.as_bytes());
    hasher.update(b"\n");
    hasher.update(entry_json.as_bytes());
    Ok(hex(&hasher.finalize()))
}

pub const GENESIS_HASH: &str =
    "0000000000000000000000000000000000000000000000000000000000000000";

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn engine() -> ScopeEngine {
        ScopeEngine::new(ScopeSpec {
            include_cidrs: vec!["192.168.56.0/24".into(), "10.10.0.0/16".into()],
            include_domains: vec!["lab01.example.local".into()],
            exclude_cidrs: vec!["192.168.56.200/32".into()],
            exclude_domains: vec!["secrets.example.local".into()],
            allow_wildcard: false,
        })
        .unwrap()
    }

    #[test]
    fn ip_inside_scope_allowed() {
        let d = engine().check_host("192.168.56.14");
        assert!(d.allowed, "{:?}", d);
    }

    #[test]
    fn ip_outside_scope_refused() {
        assert!(!engine().check_host("192.168.57.14").allowed);
        assert!(!engine().check_host("8.8.8.8").allowed);
    }

    #[test]
    fn exclusion_beats_inclusion() {
        let d = engine().check_host("192.168.56.200");
        assert!(!d.allowed);
        assert!(d.reason.contains("excluded"), "{:?}", d);
    }

    #[test]
    fn subdomain_allowed_but_sibling_refused() {
        assert!(engine().check_host("api.lab01.example.local").allowed);
        let d = engine().check_host("notexample.local");
        assert!(!d.allowed);
    }

    #[test]
    fn suffix_trick_refused() {
        // attacker-owned "evillab01.example.local" must NOT match
        // "lab01.example.local" suffix logic
        assert!(!engine().check_host("evillab01.example.local").allowed);
    }

    #[test]
    fn excluded_domain_wins() {
        assert!(!engine().check_host("secrets.example.local").allowed);
    }

    #[test]
    fn wildcard_refused_by_default() {
        assert!(!engine().check_host("*.lab01.example.local").allowed);
    }

    #[test]
    fn unparseable_target_refused_never_panics() {
        assert!(!engine().check_host("!!").allowed);
        assert!(!engine().check_host("").allowed);
        assert!(!engine().check_host("300.300.300.300").allowed);
    }

    #[test]
    fn task_hash_is_key_order_independent() {
        let a = canonical_task_hash("dnsx", "lab01.example.local",
            &json!({"type": "A", "retries": 2}), "low").unwrap();
        let b = canonical_task_hash("dnsx", "lab01.example.local",
            &json!({"retries": 2, "type": "A"}), "low").unwrap();
        assert_eq!(a, b);
        // any change to a bound parameter changes the hash
        let c = canonical_task_hash("dnsx", "lab01.example.local",
            &json!({"retries": 2, "type": "A"}), "medium").unwrap();
        assert_ne!(a, c);
    }

    #[test]
    fn task_hash_rejects_bad_risk_and_args() {
        assert!(canonical_task_hash("dnsx", "t", &json!({}), "panic").is_err());
        assert!(canonical_task_hash("dnsx", "t", &json!([1]), "low").is_err());
    }

    #[test]
    fn audit_chain_detects_tampering() {
        let g = chain_hash(GENESIS_HASH, r#"{"seq":1,"event":"approved"}"#).unwrap();
        let e2 = chain_hash(&g, r#"{"seq":2,"event":"executed"}"#).unwrap();
        // entry 1 edited after the fact -> link from 1->2 no longer verifies
        let g_tampered = chain_hash(GENESIS_HASH, r#"{"seq":1,"event":"rejected"}"#).unwrap();
        let rederived = chain_hash(&g_tampered, r#"{"seq":2,"event":"executed"}"#).unwrap();
        assert_ne!(e2, rederived);
        assert!(chain_hash("zz", "x").is_err());
    }
}
