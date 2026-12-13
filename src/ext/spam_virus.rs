// SPDX-License-Identifier: Apache-2.0 OR MIT

//! RFC 5235 `spamtest`, `spamtestplus`, and `virustest` numeric string helpers.

use crate::traits::{SpamScore, VirusStatus};

/// Capability string for RFC 5235 `spamtest`.
pub(crate) const CAPABILITY_SPAMTEST: &str = "spamtest";

/// Capability string for RFC 5235 `spamtestplus`.
pub(crate) const CAPABILITY_SPAMTESTPLUS: &str = "spamtestplus";

/// Capability string for RFC 5235 `virustest`.
pub(crate) const CAPABILITY_VIRUSTEST: &str = "virustest";

/// Formats a host [`SpamScore`] as the canonical RFC 5235 decimal string (`"0"`..=`"10"`,
/// or `"0"`..=`"100"` when `percent == true`).
///
/// Missing scores (`None`) yield `"0"` (not tested) per RFC 5235 §3.1–§3.2.
#[must_use]
pub(crate) fn spam_score_to_string(score: Option<SpamScore>, percent: bool) -> String {
    let Some(score) = score else {
        return String::from("0");
    };
    if !percent {
        return score.value.min(10).to_string();
    }
    if score.value == 0 {
        return String::from("0");
    }
    if let Some(pct) = score.percent {
        return pct.min(100).to_string();
    }
    // Map RFC 5235 1..=10 coarse scale to 0..=100% when no finer percent was provided.
    let v = u16::from(score.value.clamp(1, 10).saturating_sub(1));
    let pct = v.saturating_mul(100) / 9;
    pct.to_string()
}

/// Formats a host [`VirusStatus`] as the canonical RFC 5235 decimal string (`"0"`..=`"5"`).
///
/// Missing status (`None`) yields `"0"` (not tested) per RFC 5235 §3.3.
#[must_use]
pub(crate) fn virus_status_to_string(status: Option<VirusStatus>) -> String {
    let Some(status) = status else {
        return String::from("0");
    };
    status.value.min(5).to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spamtest_and_spamtestplus_formatting() {
        assert_eq!(spam_score_to_string(None, false), "0");
        assert_eq!(spam_score_to_string(None, true), "0");

        let untested = Some(SpamScore {
            value: 0,
            percent: Some(99),
        });
        assert_eq!(spam_score_to_string(untested, false), "0");
        assert_eq!(spam_score_to_string(untested, true), "0");

        let scored = Some(SpamScore {
            value: 7,
            percent: Some(68),
        });
        assert_eq!(spam_score_to_string(scored, false), "7");
        assert_eq!(spam_score_to_string(scored, true), "68");

        let coarse = Some(SpamScore {
            value: 10,
            percent: None,
        });
        assert_eq!(spam_score_to_string(coarse, true), "100");
        assert_eq!(
            spam_score_to_string(
                Some(SpamScore {
                    value: 1,
                    percent: None
                }),
                true
            ),
            "0"
        );
    }

    #[test]
    fn virustest_formatting() {
        assert_eq!(virus_status_to_string(None), "0");
        assert_eq!(virus_status_to_string(Some(VirusStatus { value: 1 })), "1");
        assert_eq!(virus_status_to_string(Some(VirusStatus { value: 5 })), "5");
        assert_eq!(virus_status_to_string(Some(VirusStatus { value: 99 })), "5");
    }
}
