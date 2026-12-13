// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Host compilation and execution policy, capabilities, and resource limits.

use core::fmt;
use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use crate::traits::{CustomAction, CustomTest};

/// Host-enabled Sieve capability allowlist enforced at compile time and for `ihave`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Capabilities {
    fileinto: bool,
    encoded_character: bool,
    envelope: bool,
    ascii_numeric: bool,
    copy: bool,
    subaddress: bool,
    relational: bool,
    variables: bool,
    ihave: bool,
    body: bool,
    spam_virus: bool,
    regex: bool,
    date_index: bool,
}

impl Capabilities {
    /// Only mandatory built-in core (`i;octet`, `i;ascii-casemap`). Denies `fileinto`, `envelope`, `encoded-character`, etc.
    #[must_use]
    pub fn minimal() -> Self {
        Self {
            fileinto: false,
            encoded_character: false,
            envelope: false,
            ascii_numeric: false,
            copy: false,
            subaddress: false,
            relational: false,
            variables: false,
            ihave: false,
            body: false,
            spam_virus: false,
            regex: false,
            date_index: false,
        }
    }

    /// Full RFC 5228 + RFC 4790 core (`fileinto`, `encoded-character`, `envelope`, `comparator-i;ascii-numeric`).
    #[must_use]
    pub fn rfc5228_core() -> Self {
        Self {
            fileinto: true,
            encoded_character: true,
            envelope: true,
            ascii_numeric: true,
            ..Self::minimal()
        }
    }

    /// All capabilities compiled into this build via enabled Cargo features.
    #[must_use]
    pub fn all_compiled() -> Self {
        Self {
            fileinto: true,
            encoded_character: true,
            envelope: true,
            ascii_numeric: true,
            copy: cfg!(feature = "ext-copy"),
            subaddress: cfg!(feature = "ext-subaddress"),
            relational: cfg!(feature = "ext-relational"),
            variables: cfg!(feature = "ext-variables"),
            ihave: cfg!(feature = "ext-ihave"),
            body: cfg!(feature = "ext-body"),
            spam_virus: cfg!(feature = "ext-spam-virus"),
            regex: cfg!(feature = "ext-regex"),
            date_index: cfg!(feature = "ext-date"),
        }
    }

    /// Enables or disables `"fileinto"` (RFC 5228 §4.1).
    #[must_use]
    pub fn with_fileinto(mut self, enabled: bool) -> Self {
        self.fileinto = enabled;
        self
    }

    /// Enables or disables `"encoded-character"` (RFC 5228 §2.4.2.4).
    #[must_use]
    pub fn with_encoded_character(mut self, enabled: bool) -> Self {
        self.encoded_character = enabled;
        self
    }

    /// Enables or disables `"envelope"` (RFC 5228 §5.4).
    #[must_use]
    pub fn with_envelope(mut self, enabled: bool) -> Self {
        self.envelope = enabled;
        self
    }

    /// Enables or disables `"comparator-i;ascii-numeric"` (RFC 4790).
    #[must_use]
    pub fn with_ascii_numeric(mut self, enabled: bool) -> Self {
        self.ascii_numeric = enabled;
        self
    }

    /// Enables or disables `"copy"` (RFC 3894); remains disabled if `ext-copy` is not compiled.
    #[must_use]
    pub fn with_copy(mut self, enabled: bool) -> Self {
        self.copy = cfg!(feature = "ext-copy") && enabled;
        self
    }

    /// Enables or disables `"subaddress"` (RFC 5233); remains disabled if `ext-subaddress` is not compiled.
    #[must_use]
    pub fn with_subaddress(mut self, enabled: bool) -> Self {
        self.subaddress = cfg!(feature = "ext-subaddress") && enabled;
        self
    }

    /// Enables or disables `"relational"` (RFC 5231); remains disabled if `ext-relational` is not compiled.
    #[must_use]
    pub fn with_relational(mut self, enabled: bool) -> Self {
        self.relational = cfg!(feature = "ext-relational") && enabled;
        self
    }

    /// Enables or disables `"variables"` (RFC 5229); remains disabled if `ext-variables` is not compiled.
    #[must_use]
    pub fn with_variables(mut self, enabled: bool) -> Self {
        self.variables = cfg!(feature = "ext-variables") && enabled;
        self
    }

    /// Enables or disables `"ihave"` (RFC 5463); remains disabled if `ext-ihave` is not compiled.
    #[must_use]
    pub fn with_ihave(mut self, enabled: bool) -> Self {
        self.ihave = cfg!(feature = "ext-ihave") && enabled;
        self
    }

    /// Enables or disables `"body"` (RFC 5173); remains disabled if `ext-body` is not compiled.
    #[must_use]
    pub fn with_body(mut self, enabled: bool) -> Self {
        self.body = cfg!(feature = "ext-body") && enabled;
        self
    }

    /// Enables or disables `"spamtest"`, `"spamtestplus"`, and `"virustest"` (RFC 5235);
    /// remains disabled if `ext-spam-virus` is not compiled.
    #[must_use]
    pub fn with_spam_virus(mut self, enabled: bool) -> Self {
        self.spam_virus = cfg!(feature = "ext-spam-virus") && enabled;
        self
    }

    /// Enables or disables `"regex"` (`draft-ietf-sieve-regex`); remains disabled if `ext-regex` is not compiled.
    #[must_use]
    pub fn with_regex(mut self, enabled: bool) -> Self {
        self.regex = cfg!(feature = "ext-regex") && enabled;
        self
    }

    /// Enables or disables `"date"` and `"index"` (RFC 5260); remains disabled if `ext-date` is not compiled.
    #[must_use]
    pub fn with_date_index(mut self, enabled: bool) -> Self {
        self.date_index = cfg!(feature = "ext-date") && enabled;
        self
    }

    /// Returns `true` if `cap` (case-sensitive per RFC 5228 §3.2) is both compiled and enabled.
    #[must_use]
    pub fn contains_name(&self, cap: &str) -> bool {
        match cap {
            "comparator-i;octet" | "comparator-i;ascii-casemap" => true,
            "comparator-i;ascii-numeric" => self.ascii_numeric,
            "fileinto" => self.fileinto,
            "encoded-character" => self.encoded_character,
            "envelope" => self.envelope,
            "copy" => cfg!(feature = "ext-copy") && self.copy,
            "subaddress" => cfg!(feature = "ext-subaddress") && self.subaddress,
            "relational" => cfg!(feature = "ext-relational") && self.relational,
            "variables" => cfg!(feature = "ext-variables") && self.variables,
            "ihave" => cfg!(feature = "ext-ihave") && self.ihave,
            "body" => cfg!(feature = "ext-body") && self.body,
            "spamtest" | "spamtestplus" | "virustest" => {
                cfg!(feature = "ext-spam-virus") && self.spam_virus
            }
            "regex" => cfg!(feature = "ext-regex") && self.regex,
            "date" | "index" => cfg!(feature = "ext-date") && self.date_index,
            _ => false,
        }
    }
}

impl Default for Capabilities {
    fn default() -> Self {
        Self::all_compiled()
    }
}

/// Resource bounds enforced during lexical analysis and parsing.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ParseLimits {
    /// Maximum script source length in bytes.
    pub max_script_bytes: usize,
    /// Maximum lexical tokens accepted per script.
    pub max_tokens: usize,
    /// Maximum combined nesting depth of `{ ... }` blocks and `not`/`allof`/`anyof` tests.
    pub max_nesting_depth: usize,
    /// Maximum total commands across the entire script.
    pub max_commands: usize,
    /// Maximum byte length of a single string literal.
    pub max_string_bytes: usize,
    /// Maximum number of items in a string-list or test-list.
    pub max_list_items: usize,
}

impl Default for ParseLimits {
    fn default() -> Self {
        Self {
            max_script_bytes: 64 * 1024,
            max_tokens: 16_384,
            max_nesting_depth: 32,
            max_commands: 512,
            max_string_bytes: 16 * 1024,
            max_list_items: 256,
        }
    }
}

impl ParseLimits {
    /// Sets [`ParseLimits::max_script_bytes`].
    #[must_use]
    pub fn with_max_script_bytes(mut self, v: usize) -> Self {
        self.max_script_bytes = v;
        self
    }

    /// Sets [`ParseLimits::max_tokens`].
    #[must_use]
    pub fn with_max_tokens(mut self, v: usize) -> Self {
        self.max_tokens = v;
        self
    }

    /// Sets [`ParseLimits::max_nesting_depth`].
    #[must_use]
    pub fn with_max_nesting_depth(mut self, v: usize) -> Self {
        self.max_nesting_depth = v;
        self
    }

    /// Sets [`ParseLimits::max_commands`].
    #[must_use]
    pub fn with_max_commands(mut self, v: usize) -> Self {
        self.max_commands = v;
        self
    }

    /// Sets [`ParseLimits::max_string_bytes`].
    #[must_use]
    pub fn with_max_string_bytes(mut self, v: usize) -> Self {
        self.max_string_bytes = v;
        self
    }

    /// Sets [`ParseLimits::max_list_items`].
    #[must_use]
    pub fn with_max_list_items(mut self, v: usize) -> Self {
        self.max_list_items = v;
        self
    }
}

/// Combined parse, compile, and execution resource budgets.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// Parse-stage budgets.
    pub parse: ParseLimits,
    /// Maximum distinct runtime variables (RFC 5229).
    pub max_variables: usize,
    /// Maximum byte length of any single variable value (RFC 5229).
    pub max_variable_bytes: usize,
    /// Maximum combined byte length across all stored variables per run.
    pub max_total_variable_bytes: usize,
    /// Maximum byte length of any single Stage-3 variable-expanded string literal.
    pub max_expanded_string_bytes: usize,
    /// Maximum cumulative expanded bytes allocated across all Stage-3 expansions per run.
    pub max_total_expansion_bytes: usize,
    /// Maximum static compiled regular expressions per script (`ext-regex`).
    pub max_regexes: usize,
    /// Maximum runtime-interpolated regex compilations per `run()` (`ext-regex`).
    pub max_runtime_regexes: usize,
    /// Maximum UTF-8 byte length of a single regex pattern string.
    pub max_regex_pattern_bytes: usize,
    /// Maximum compiled NFA/PikeVM size passed to `regex::RegexBuilder::size_limit`.
    pub max_regex_compiled_bytes: usize,
    /// Maximum lazy DFA size passed to `regex::RegexBuilder::dfa_size_limit`.
    pub max_regex_dfa_bytes: usize,
    /// Maximum `:matches` glob pattern byte length.
    pub max_match_pattern_bytes: usize,
    /// Maximum header/envelope/address subject byte length evaluated by `:matches` or `:regex`.
    pub max_header_match_bytes: usize,
    /// Maximum body/part subject byte length evaluated by `body :matches` or `body :regex`.
    pub max_body_match_bytes: usize,
    /// Maximum 1-based `:index N` value permitted at compile time (RFC 5260).
    pub max_header_index: usize,
    /// Maximum evaluation steps per `run()` (commands, test evaluations, comparisons, and 4 KiB scan chunks).
    pub max_steps: usize,
    /// Maximum explicit script actions emitted to `ActionSink` per `run()` (terminal implicit keep is exempt).
    pub max_actions: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            parse: ParseLimits::default(),
            max_variables: 64,
            max_variable_bytes: 4 * 1024,
            max_total_variable_bytes: 64 * 1024,
            max_expanded_string_bytes: 16 * 1024,
            max_total_expansion_bytes: 256 * 1024,
            max_regexes: 64,
            max_runtime_regexes: 8,
            max_regex_pattern_bytes: 1024,
            max_regex_compiled_bytes: 256 * 1024,
            max_regex_dfa_bytes: 256 * 1024,
            max_match_pattern_bytes: 1024,
            max_header_match_bytes: 128 * 1024,
            max_body_match_bytes: 512 * 1024,
            max_header_index: 1_024,
            max_steps: 10_000,
            max_actions: 64,
        }
    }
}

impl Limits {
    /// Sets [`Limits::parse`].
    #[must_use]
    pub fn with_parse(mut self, v: ParseLimits) -> Self {
        self.parse = v;
        self
    }

    /// Sets [`Limits::max_variables`].
    #[must_use]
    pub fn with_max_variables(mut self, v: usize) -> Self {
        self.max_variables = v;
        self
    }

    /// Sets [`Limits::max_variable_bytes`].
    #[must_use]
    pub fn with_max_variable_bytes(mut self, v: usize) -> Self {
        self.max_variable_bytes = v;
        self
    }

    /// Sets [`Limits::max_total_variable_bytes`].
    #[must_use]
    pub fn with_max_total_variable_bytes(mut self, v: usize) -> Self {
        self.max_total_variable_bytes = v;
        self
    }

    /// Sets [`Limits::max_expanded_string_bytes`].
    #[must_use]
    pub fn with_max_expanded_string_bytes(mut self, v: usize) -> Self {
        self.max_expanded_string_bytes = v;
        self
    }

    /// Sets [`Limits::max_total_expansion_bytes`].
    #[must_use]
    pub fn with_max_total_expansion_bytes(mut self, v: usize) -> Self {
        self.max_total_expansion_bytes = v;
        self
    }

    /// Sets [`Limits::max_regexes`].
    #[must_use]
    pub fn with_max_regexes(mut self, v: usize) -> Self {
        self.max_regexes = v;
        self
    }

    /// Sets [`Limits::max_runtime_regexes`].
    #[must_use]
    pub fn with_max_runtime_regexes(mut self, v: usize) -> Self {
        self.max_runtime_regexes = v;
        self
    }

    /// Sets [`Limits::max_regex_pattern_bytes`].
    #[must_use]
    pub fn with_max_regex_pattern_bytes(mut self, v: usize) -> Self {
        self.max_regex_pattern_bytes = v;
        self
    }

    /// Sets [`Limits::max_regex_compiled_bytes`].
    #[must_use]
    pub fn with_max_regex_compiled_bytes(mut self, v: usize) -> Self {
        self.max_regex_compiled_bytes = v;
        self
    }

    /// Sets [`Limits::max_regex_dfa_bytes`].
    #[must_use]
    pub fn with_max_regex_dfa_bytes(mut self, v: usize) -> Self {
        self.max_regex_dfa_bytes = v;
        self
    }

    /// Sets [`Limits::max_match_pattern_bytes`].
    #[must_use]
    pub fn with_max_match_pattern_bytes(mut self, v: usize) -> Self {
        self.max_match_pattern_bytes = v;
        self
    }

    /// Sets [`Limits::max_header_match_bytes`].
    #[must_use]
    pub fn with_max_header_match_bytes(mut self, v: usize) -> Self {
        self.max_header_match_bytes = v;
        self
    }

    /// Sets [`Limits::max_body_match_bytes`].
    #[must_use]
    pub fn with_max_body_match_bytes(mut self, v: usize) -> Self {
        self.max_body_match_bytes = v;
        self
    }

    /// Sets [`Limits::max_header_index`].
    #[must_use]
    pub fn with_max_header_index(mut self, v: usize) -> Self {
        self.max_header_index = v;
        self
    }

    /// Sets [`Limits::max_steps`].
    #[must_use]
    pub fn with_max_steps(mut self, v: usize) -> Self {
        self.max_steps = v;
        self
    }

    /// Sets [`Limits::max_actions`].
    #[must_use]
    pub fn with_max_actions(mut self, v: usize) -> Self {
        self.max_actions = v;
        self
    }
}

#[derive(Clone)]
pub(crate) struct CustomTestEntry {
    pub(crate) capability: Option<String>,
    pub(crate) handler: Arc<dyn CustomTest>,
}

#[derive(Clone)]
pub(crate) struct CustomActionEntry {
    pub(crate) capability: Option<String>,
    pub(crate) handler: Arc<dyn CustomAction>,
}

/// Host compilation and execution policy.
#[derive(Clone)]
pub struct Policy {
    capabilities: Capabilities,
    limits: Limits,
    forbidden_commands: HashSet<String>,
    forbidden_tests: HashSet<String>,
    subaddress_separator: char,
    custom_tests: HashMap<String, CustomTestEntry>,
    custom_actions: HashMap<String, CustomActionEntry>,
    custom_capabilities: HashSet<String>,
}

impl fmt::Debug for Policy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut forbidden_commands: Vec<&str> =
            self.forbidden_commands.iter().map(String::as_str).collect();
        forbidden_commands.sort_unstable();

        let mut forbidden_tests: Vec<&str> =
            self.forbidden_tests.iter().map(String::as_str).collect();
        forbidden_tests.sort_unstable();

        let mut custom_tests: Vec<&str> = self.custom_tests.keys().map(String::as_str).collect();
        custom_tests.sort_unstable();

        let mut custom_actions: Vec<&str> =
            self.custom_actions.keys().map(String::as_str).collect();
        custom_actions.sort_unstable();

        f.debug_struct("Policy")
            .field("capabilities", &self.capabilities)
            .field("limits", &self.limits)
            .field("forbidden_commands", &forbidden_commands)
            .field("forbidden_tests", &forbidden_tests)
            .field("subaddress_separator", &self.subaddress_separator)
            .field("custom_tests", &custom_tests)
            .field("custom_actions", &custom_actions)
            .finish()
    }
}

impl Default for Policy {
    /// Defaults to `Capabilities::all_compiled()`, `Limits::default()`, and subaddress separator `'+'`.
    fn default() -> Self {
        Self {
            capabilities: Capabilities::all_compiled(),
            limits: Limits::default(),
            forbidden_commands: HashSet::new(),
            forbidden_tests: HashSet::new(),
            subaddress_separator: '+',
            custom_tests: HashMap::new(),
            custom_actions: HashMap::new(),
            custom_capabilities: HashSet::new(),
        }
    }
}

impl Policy {
    /// Minimal policy (`Capabilities::minimal()`, `Limits::default()`).
    #[must_use]
    pub fn restricted() -> Self {
        Self::default().with_capabilities(Capabilities::minimal())
    }

    /// Replaces the enabled capability set.
    #[must_use]
    pub fn with_capabilities(mut self, capabilities: Capabilities) -> Self {
        self.capabilities = capabilities;
        self
    }

    /// Replaces the resource limits.
    #[must_use]
    pub fn with_limits(mut self, limits: Limits) -> Self {
        self.limits = limits;
        self
    }

    /// Blocks a command (e.g., `"redirect"`) at compile time with `CompileErrorKind::ForbiddenCommand`.
    #[must_use]
    pub fn forbid_command(mut self, name: impl Into<String>) -> Self {
        self.forbidden_commands
            .insert(name.into().to_ascii_lowercase());
        self
    }

    /// Blocks a test (e.g., `"body"`) at compile time with `CompileErrorKind::ForbiddenTest`.
    #[must_use]
    pub fn forbid_test(mut self, name: impl Into<String>) -> Self {
        self.forbidden_tests
            .insert(name.into().to_ascii_lowercase());
        self
    }

    /// Configures the subaddress detail separator character (default `'+'`; no-op if `ext-subaddress` is disabled).
    #[must_use]
    pub fn with_subaddress_separator(mut self, sep: char) -> Self {
        self.subaddress_separator = sep;
        self
    }

    /// Registers a custom host test and its capability name (`require`-gated if `capability` is `Some`).
    #[must_use]
    pub fn register_custom_test(
        mut self,
        capability: Option<&str>,
        test: impl CustomTest + 'static,
    ) -> Self {
        let key = test.name().to_ascii_lowercase();
        let cap = capability.map(str::to_owned);
        if let Some(ref cap_name) = cap {
            if !is_builtin_capability_name(cap_name) {
                self.custom_capabilities.insert(cap_name.clone());
            }
        }
        self.custom_tests.insert(
            key,
            CustomTestEntry {
                capability: cap,
                handler: Arc::new(test),
            },
        );
        self
    }

    /// Registers a custom host action and its capability name (`require`-gated if `capability` is `Some`).
    #[must_use]
    pub fn register_custom_action(
        mut self,
        capability: Option<&str>,
        action: impl CustomAction + 'static,
    ) -> Self {
        let key = action.name().to_ascii_lowercase();
        let cap = capability.map(str::to_owned);
        if let Some(ref cap_name) = cap {
            if !is_builtin_capability_name(cap_name) {
                self.custom_capabilities.insert(cap_name.clone());
            }
        }
        self.custom_actions.insert(
            key,
            CustomActionEntry {
                capability: cap,
                handler: Arc::new(action),
            },
        );
        self
    }

    #[allow(dead_code)]
    pub(crate) fn capabilities(&self) -> &Capabilities {
        &self.capabilities
    }

    /// Returns the parse, compile, and execution resource limits configured on this policy.
    #[must_use]
    pub fn limits(&self) -> &Limits {
        &self.limits
    }

    pub(crate) fn is_command_forbidden(&self, name_lower: &str) -> bool {
        self.forbidden_commands.contains(name_lower)
    }

    pub(crate) fn is_test_forbidden(&self, name_lower: &str) -> bool {
        self.forbidden_tests.contains(name_lower)
    }

    #[allow(dead_code)]
    pub(crate) fn subaddress_separator(&self) -> char {
        self.subaddress_separator
    }

    pub(crate) fn has_builtin_capability(&self, cap: &str) -> bool {
        self.capabilities.contains_name(cap)
            && match cap {
                "fileinto" => !self.is_command_forbidden("fileinto"),
                "body" => !self.is_test_forbidden("body"),
                "envelope" => !self.is_test_forbidden("envelope"),
                "date" => {
                    !(self.is_test_forbidden("date") && self.is_test_forbidden("currentdate"))
                }
                "spamtest" | "spamtestplus" => !self.is_test_forbidden("spamtest"),
                "virustest" => !self.is_test_forbidden("virustest"),
                "variables" => !self.is_command_forbidden("set"),
                "ihave" => !(self.is_test_forbidden("ihave") && self.is_command_forbidden("error")),
                _ => true,
            }
    }

    pub(crate) fn has_capability(&self, cap: &str) -> bool {
        if self.has_builtin_capability(cap) {
            return true;
        }
        if is_builtin_capability_name(cap) || !self.custom_capabilities.contains(cap) {
            return false;
        }
        let has_active_test = self.custom_tests.iter().any(|(name, entry)| {
            entry.capability.as_deref() == Some(cap) && !self.is_test_forbidden(name)
        });
        let has_active_action = self.custom_actions.iter().any(|(name, entry)| {
            entry.capability.as_deref() == Some(cap) && !self.is_command_forbidden(name)
        });
        has_active_test || has_active_action
    }

    pub(crate) fn custom_test(&self, name_lower: &str) -> Option<&CustomTestEntry> {
        self.custom_tests.get(name_lower)
    }

    pub(crate) fn custom_action(&self, name_lower: &str) -> Option<&CustomActionEntry> {
        self.custom_actions.get(name_lower)
    }
}

fn is_builtin_capability_name(cap: &str) -> bool {
    matches!(
        cap,
        "fileinto"
            | "encoded-character"
            | "envelope"
            | "copy"
            | "subaddress"
            | "relational"
            | "variables"
            | "ihave"
            | "body"
            | "spamtest"
            | "spamtestplus"
            | "virustest"
            | "regex"
            | "date"
            | "index"
    ) || cap.starts_with("comparator-")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn policy_limits_is_public_and_has_capability_respects_forbidden_commands_and_tests() {
        let lim = Limits::default().with_max_actions(12);
        let base = Policy::default().with_limits(lim);
        assert_eq!(base.limits().max_actions, 12);

        assert!(
            !Policy::default()
                .forbid_command("fileinto")
                .has_capability("fileinto")
        );
        assert!(!Policy::default().forbid_test("body").has_capability("body"));
        assert!(
            !Policy::default()
                .forbid_test("envelope")
                .has_capability("envelope")
        );
        assert!(
            !Policy::default()
                .forbid_test("spamtest")
                .has_capability("spamtest")
        );
        assert!(
            !Policy::default()
                .forbid_test("spamtest")
                .has_capability("spamtestplus")
        );
        assert!(
            !Policy::default()
                .forbid_test("virustest")
                .has_capability("virustest")
        );
        assert!(
            !Policy::default()
                .forbid_command("set")
                .has_capability("variables")
        );

        // "date" remains enabled if only one of `date` or `currentdate` is forbidden.
        if cfg!(feature = "ext-date") {
            assert!(Policy::default().forbid_test("date").has_capability("date"));
            assert!(
                Policy::default()
                    .forbid_test("currentdate")
                    .has_capability("date")
            );
            assert!(
                !Policy::default()
                    .forbid_test("date")
                    .forbid_test("currentdate")
                    .has_capability("date")
            );
        }

        // "ihave" remains enabled if only one of `ihave` test or `error` command is forbidden.
        if cfg!(feature = "ext-ihave") {
            assert!(
                Policy::default()
                    .forbid_test("ihave")
                    .has_capability("ihave")
            );
            assert!(
                Policy::default()
                    .forbid_command("error")
                    .has_capability("ihave")
            );
            assert!(
                !Policy::default()
                    .forbid_test("ihave")
                    .forbid_command("error")
                    .has_capability("ihave")
            );
        }
    }
}
