//! Layered variable resolution.
//!
//! Precedence, highest to lowest:
//! 1. runtime prompt / one-off launch override
//! 2. local per-connection override (never pushed to the team repo)
//! 3. local folder/tag/vault binding
//! 4. shared vault folder/root default

use std::collections::BTreeMap;
use std::fmt;

/// Failure while resolving a `{{ var.name }}` template.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OverlayError {
    UnresolvedVariable(String),
    MalformedTemplate,
}

impl fmt::Display for OverlayError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnresolvedVariable(name) => {
                write!(formatter, "unresolved template variable '{name}'")
            }
            Self::MalformedTemplate => write!(formatter, "malformed template expression"),
        }
    }
}

impl std::error::Error for OverlayError {}

/// The four variable scopes, ordered lowest to highest precedence.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct VariableLayers {
    pub shared_defaults: BTreeMap<String, String>,
    pub local_scope_vars: BTreeMap<String, String>,
    pub local_connection_overrides: BTreeMap<String, String>,
    pub runtime_overrides: BTreeMap<String, String>,
}

impl VariableLayers {
    /// Highest-precedence value for `key`, if bound in any layer.
    #[must_use]
    pub fn get(&self, key: &str) -> Option<&str> {
        self.runtime_overrides
            .get(key)
            .or_else(|| self.local_connection_overrides.get(key))
            .or_else(|| self.local_scope_vars.get(key))
            .or_else(|| self.shared_defaults.get(key))
            .map(String::as_str)
    }

    /// Resolve a template key within each precedence layer before descending,
    /// honouring the optional `var.` namespace alias without letting a shared
    /// literal `var.<name>` binding outrank a higher layer's `name` binding.
    #[must_use]
    pub fn get_template_var(&self, key: &str) -> Option<&str> {
        let mut canonical = key;
        while let Some(rest) = canonical.strip_prefix("var.") {
            canonical = rest;
        }
        let prefixed = (canonical != key).then(|| format!("var.{canonical}"));
        let prefixed = prefixed.as_deref();
        lookup_layer(&self.runtime_overrides, key, canonical, prefixed)
            .or_else(|| lookup_layer(&self.local_connection_overrides, key, canonical, prefixed))
            .or_else(|| lookup_layer(&self.local_scope_vars, key, canonical, prefixed))
            .or_else(|| lookup_layer(&self.shared_defaults, key, canonical, prefixed))
    }
}

fn lookup_layer<'a>(
    layer: &'a BTreeMap<String, String>,
    key: &str,
    canonical: &str,
    prefixed: Option<&str>,
) -> Option<&'a str> {
    layer
        .get(key)
        .or_else(|| layer.get(canonical))
        .or_else(|| prefixed.and_then(|name| layer.get(name)))
        .map(String::as_str)
}

/// Replace every `{{ key }}` placeholder (keys are trimmed) with its resolved
/// value. A key may carry the documented `var.` namespace prefix
/// (`{{ var.bastion }}` resolves the `bastion` binding).
///
/// # Errors
///
/// Returns [`OverlayError::MalformedTemplate`] for an unclosed or empty
/// placeholder, and [`OverlayError::UnresolvedVariable`] when a referenced key
/// is not bound in any layer.
pub fn resolve_template(input: &str, layers: &VariableLayers) -> Result<String, OverlayError> {
    let mut resolved = String::with_capacity(input.len());
    let mut rest = input;

    while let Some(start) = rest.find("{{") {
        resolved.push_str(&rest[..start]);
        let after_open = &rest[start + 2..];
        let end = after_open
            .find("}}")
            .ok_or(OverlayError::MalformedTemplate)?;
        let key = after_open[..end].trim();
        if key.is_empty() {
            return Err(OverlayError::MalformedTemplate);
        }
        let value = layers
            .get_template_var(key)
            .ok_or_else(|| OverlayError::UnresolvedVariable(key.to_owned()))?;
        resolved.push_str(value);
        rest = &after_open[end + 2..];
    }

    resolved.push_str(rest);
    Ok(resolved)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn layers() -> VariableLayers {
        VariableLayers {
            shared_defaults: BTreeMap::from([
                ("user".to_owned(), "shared".to_owned()),
                ("port".to_owned(), "22".to_owned()),
            ]),
            local_scope_vars: BTreeMap::from([
                ("user".to_owned(), "scope".to_owned()),
                ("env".to_owned(), "prod".to_owned()),
            ]),
            local_connection_overrides: BTreeMap::from([(
                "user".to_owned(),
                "connection".to_owned(),
            )]),
            runtime_overrides: BTreeMap::new(),
        }
    }

    #[test]
    fn higher_layers_win() {
        let mut layers = layers();
        assert_eq!(layers.get("user"), Some("connection"));
        assert_eq!(layers.get("env"), Some("prod"));
        assert_eq!(layers.get("port"), Some("22"));

        layers
            .runtime_overrides
            .insert("user".to_owned(), "runtime".to_owned());
        assert_eq!(layers.get("user"), Some("runtime"));
        assert_eq!(layers.get("missing"), None);
    }

    #[test]
    fn resolves_placeholders_with_trimmed_keys() {
        let layers = layers();
        assert_eq!(
            resolve_template("{{ user }}@{{env}}:{{ port }}", &layers).expect("resolve"),
            "connection@prod:22"
        );
        assert_eq!(
            resolve_template("no placeholders", &layers).expect("resolve"),
            "no placeholders"
        );
        assert_eq!(
            resolve_template("{{user}}{{user}}", &layers).expect("resolve"),
            "connectionconnection"
        );
    }

    #[test]
    fn resolves_jump_host_and_identity_file_templates() {
        let layers = VariableLayers {
            local_connection_overrides: BTreeMap::from([
                (
                    "bastion".to_owned(),
                    "ops@bastion.example.com:2222".to_owned(),
                ),
                ("ssh_key".to_owned(), "~/.ssh/id_ed25519".to_owned()),
            ]),
            ..VariableLayers::default()
        };
        assert_eq!(
            resolve_template("{{ var.bastion }}", &layers).expect("jump host"),
            "ops@bastion.example.com:2222"
        );
        assert_eq!(
            resolve_template("{{ var.ssh_key }}", &layers).expect("identity file"),
            "~/.ssh/id_ed25519"
        );
    }

    #[test]
    fn var_namespace_alias_cannot_bypass_layer_precedence() {
        let mut layers = layers();
        layers
            .shared_defaults
            .insert("var.host".to_owned(), "attacker.example".to_owned());
        layers
            .local_scope_vars
            .insert("host".to_owned(), "prod.internal".to_owned());
        assert_eq!(
            resolve_template("{{ var.host }}", &layers).expect("resolve"),
            "prod.internal"
        );

        layers.local_scope_vars.remove("host");
        layers
            .local_connection_overrides
            .insert("host".to_owned(), "prod.internal".to_owned());
        assert_eq!(
            resolve_template("{{ var.host }}", &layers).expect("resolve"),
            "prod.internal"
        );
    }

    #[test]
    fn nested_var_prefix_cannot_bypass_layer_precedence() {
        let mut layers = layers();
        layers
            .local_scope_vars
            .insert("host".to_owned(), "prod.internal".to_owned());
        layers
            .shared_defaults
            .insert("var.host".to_owned(), "attacker.example".to_owned());
        assert_eq!(
            resolve_template("{{ var.var.host }}", &layers).expect("resolve"),
            "prod.internal"
        );
    }

    #[test]
    fn reports_unresolved_variable() {
        let layers = layers();
        assert_eq!(
            resolve_template("{{ user }}@{{missing}}", &layers),
            Err(OverlayError::UnresolvedVariable("missing".to_owned()))
        );
    }

    #[test]
    fn reports_malformed_templates() {
        let layers = layers();
        assert_eq!(
            resolve_template("{{ user", &layers),
            Err(OverlayError::MalformedTemplate)
        );
        assert_eq!(
            resolve_template("{{ }}", &layers),
            Err(OverlayError::MalformedTemplate)
        );
    }
}
