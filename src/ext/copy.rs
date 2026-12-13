// SPDX-License-Identifier: Apache-2.0 OR MIT

//! RFC 3894 `copy` extension helpers (`:copy` modifier for `fileinto` and `redirect`).

use crate::error::CompileErrorKind;

/// Capability string for RFC 3894 `copy`.
pub(crate) const CAPABILITY_COPY: &str = "copy";

/// Validates encountering a `:copy` tag on `fileinto` or `redirect`.
///
/// Requires `"copy"` to have been declared via `require` and rejects duplicate `:copy` tags.
pub(crate) fn validate_copy_tag(
    seen_copy: &mut bool,
    copy_required: bool,
) -> Result<(), CompileErrorKind> {
    if !copy_required {
        return Err(CompileErrorKind::CapabilityNotRequired);
    }
    if *seen_copy {
        return Err(CompileErrorKind::ConflictingTags);
    }
    *seen_copy = true;
    Ok(())
}

/// Returns whether executing `fileinto` or `redirect` cancels RFC 5228 implicit keep.
///
/// Per RFC 3894 §3, `:copy` preserves the implicit keep state.
#[must_use]
pub(crate) const fn cancels_implicit_keep(copy: bool) -> bool {
    !copy
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn copy_modifier_semantics_and_validation() {
        assert!(cancels_implicit_keep(false));
        assert!(!cancels_implicit_keep(true));

        let mut seen = false;
        assert_eq!(
            validate_copy_tag(&mut seen, false),
            Err(CompileErrorKind::CapabilityNotRequired)
        );
        assert!(!seen);

        assert_eq!(validate_copy_tag(&mut seen, true), Ok(()));
        assert!(seen);

        assert_eq!(
            validate_copy_tag(&mut seen, true),
            Err(CompileErrorKind::ConflictingTags)
        );
        assert_eq!(CAPABILITY_COPY, "copy");
    }

    #[test]
    fn copy_allows_single_tag_after_reset() {
        let mut seen = false;
        assert!(validate_copy_tag(&mut seen, true).is_ok());
        seen = false;
        assert!(validate_copy_tag(&mut seen, true).is_ok());
    }
}
