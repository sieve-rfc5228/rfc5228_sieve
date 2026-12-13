// SPDX-License-Identifier: Apache-2.0 OR MIT

//! RFC 5463 `ihave` extension helpers (compile-time capability guarding and `error` action).

use crate::error::{CompileErrorKind, RuntimeErrorKind};
use crate::policy::Capabilities;

/// Capability string for RFC 5463 `ihave`.
pub(crate) const CAPABILITY_IHAVE: &str = "ihave";

/// Validates a capability name passed to `ihave` per RFC 5463 §3.1.
///
/// Allows `"comparator-*"` capabilities and rejects syntax/grammar-altering capabilities
/// (`"encoded-character"`, `"variables"`) with [`CompileErrorKind::InvalidIhaveCapability`].
pub(crate) fn validate_ihave_capability(cap: &str) -> Result<(), CompileErrorKind> {
    if matches!(cap, "encoded-character" | "variables") {
        return Err(CompileErrorKind::InvalidIhaveCapability);
    }
    Ok(())
}

/// Evaluates an `ihave` capability list at compile time against `capabilities` and
/// optional custom extension predicate `custom_supported`.
///
/// Validates every capability in `caps` per RFC 5463 §3.1 before returning whether all
/// requested capabilities are supported.
pub(crate) fn eval_ihave<F>(
    caps: &[String],
    capabilities: &Capabilities,
    mut custom_supported: F,
) -> Result<bool, CompileErrorKind>
where
    F: FnMut(&str) -> bool,
{
    for cap in caps {
        validate_ihave_capability(cap)?;
    }
    Ok(caps
        .iter()
        .all(|cap| capabilities.contains_name(cap) || custom_supported(cap)))
}

/// Returns the redacted runtime error kind raised by the RFC 5463 `error` action.
#[must_use]
pub(crate) const fn error_action_runtime_kind() -> RuntimeErrorKind {
    RuntimeErrorKind::ScriptError
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ihave_allows_comparators_and_rejects_syntax_extensions() {
        let caps = Capabilities::rfc5228_core();
        assert_eq!(
            eval_ihave(&[String::from("comparator-i;octet")], &caps, |_| false),
            Ok(true)
        );
        assert_eq!(
            eval_ihave(&[String::from("comparator-i;ascii-numeric")], &caps, |_| {
                false
            }),
            Ok(true)
        );
        assert_eq!(
            eval_ihave(&[String::from("nonexistent-ext")], &caps, |_| false),
            Ok(false)
        );
        assert_eq!(
            eval_ihave(&[String::from("x-custom")], &caps, |c| c == "x-custom"),
            Ok(true)
        );

        assert_eq!(
            eval_ihave(&[String::from("encoded-character")], &caps, |_| false),
            Err(CompileErrorKind::InvalidIhaveCapability)
        );
        assert_eq!(
            eval_ihave(
                &[String::from("fileinto"), String::from("variables")],
                &caps,
                |_| false
            ),
            Err(CompileErrorKind::InvalidIhaveCapability)
        );
        assert_eq!(error_action_runtime_kind(), RuntimeErrorKind::ScriptError);
    }

    #[test]
    fn ihave_validates_all_elements_and_empty_list() {
        let caps = Capabilities::minimal();
        assert_eq!(eval_ihave(&[], &caps, |_| false), Ok(true));
        assert_eq!(
            eval_ihave(
                &[String::from("missing-ext"), String::from("variables")],
                &caps,
                |_| false
            ),
            Err(CompileErrorKind::InvalidIhaveCapability)
        );
        assert_eq!(
            eval_ihave(
                &[String::from("keep"), String::from("comparator-i;octet")],
                &caps,
                |_| false
            ),
            Ok(false)
        );
    }
}
