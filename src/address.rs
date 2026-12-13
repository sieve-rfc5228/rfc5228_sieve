// SPDX-License-Identifier: Apache-2.0 OR MIT

//! RFC 5322 / RFC 5228 email `address-list` parser and RFC 5233 subaddress helper.

#[cfg(test)]
use std::borrow::Cow;
use std::string::String;
use std::vec::Vec;

/// Maximum nested CFWS comment depth (`(...)`) permitted before aborting a malformed header.
pub(crate) const MAX_COMMENT_DEPTH: usize = 32;

/// RFC 5228 §2.7.4 / RFC 5233 address-part selector for `address` and `envelope` tests.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub(crate) enum AddressPart {
    /// Full `localpart@domain` address (`:all`, default).
    #[default]
    All,
    /// Local-part preceding `@` (`:localpart`).
    Localpart,
    /// Domain following `@` (`:domain`).
    Domain,
    /// Subaddress user portion before the separator (`:user`, RFC 5233).
    #[cfg_attr(not(feature = "ext-subaddress"), allow(dead_code))]
    User,
    /// Subaddress detail portion after the separator (`:detail`, RFC 5233).
    #[cfg_attr(not(feature = "ext-subaddress"), allow(dead_code))]
    Detail,
}

/// Parsed RFC 5322 `addr-spec` mailbox (`localpart@domain`).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) struct Mailbox {
    /// Canonicalized local-part (CFWS removed).
    pub(crate) localpart: String,
    /// Canonicalized domain (CFWS removed).
    pub(crate) domain: String,
}

#[cfg(feature = "zeroize")]
impl Drop for Mailbox {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.localpart.zeroize();
        self.domain.zeroize();
    }
}

impl Mailbox {
    /// Returns the full `localpart@domain` representation (`:all`), re-quoting `localpart`
    /// as an RFC 5322 `quoted-string` when it is not a valid `dot-atom`.
    #[must_use]
    pub(crate) fn all(&self) -> String {
        if is_dot_atom(&self.localpart) {
            let mut out = String::with_capacity(
                self.localpart
                    .len()
                    .saturating_add(1)
                    .saturating_add(self.domain.len()),
            );
            out.push_str(&self.localpart);
            out.push('@');
            out.push_str(&self.domain);
            out
        } else {
            let extra_escapes = self
                .localpart
                .bytes()
                .filter(|&b| b == b'"' || b == b'\\')
                .count();
            let mut out = String::with_capacity(
                self.localpart
                    .len()
                    .saturating_add(extra_escapes)
                    .saturating_add(3)
                    .saturating_add(self.domain.len()),
            );
            out.push('"');
            for ch in self.localpart.chars() {
                if ch == '"' || ch == '\\' {
                    out.push('\\');
                }
                out.push(ch);
            }
            out.push('"');
            out.push('@');
            out.push_str(&self.domain);
            out
        }
    }

    /// Returns the local-part (`:localpart`).
    #[cfg(test)]
    #[must_use]
    pub(crate) fn localpart(&self) -> &str {
        &self.localpart
    }

    /// Returns the domain (`:domain`).
    #[cfg(test)]
    #[must_use]
    pub(crate) fn domain(&self) -> &str {
        &self.domain
    }

    /// Extracts the requested [`AddressPart`], applying `subaddress_sep` for `:user` / `:detail`.
    ///
    /// Returns `None` when `part == AddressPart::Detail` and `subaddress_sep` does not appear
    /// in the local-part (per RFC 5233 §4, `:detail` produces no match when absent).
    #[cfg(test)]
    #[must_use]
    pub(crate) fn extract_part(
        &self,
        part: AddressPart,
        subaddress_sep: char,
    ) -> Option<Cow<'_, str>> {
        match part {
            AddressPart::All => Some(Cow::Owned(self.all())),
            AddressPart::Localpart => Some(Cow::Borrowed(self.localpart.as_str())),
            AddressPart::Domain => Some(Cow::Borrowed(self.domain.as_str())),
            AddressPart::User => Some(Cow::Borrowed(
                split_subaddress(&self.localpart, subaddress_sep).0,
            )),
            AddressPart::Detail => split_subaddress(&self.localpart, subaddress_sep)
                .1
                .map(Cow::Borrowed),
        }
    }

    /// Extracts the requested [`AddressPart`], returning a borrowed slice or a zeroize-scrubbed
    /// owned string for [`AddressPart::All`].
    ///
    /// Returns `None` when `part == AddressPart::Detail` and `subaddress_sep` does not appear
    /// in the local-part (per RFC 5233 §4, `:detail` produces no match when absent).
    #[must_use]
    pub(crate) fn extract_part_scrubbed(
        &self,
        part: AddressPart,
        subaddress_sep: char,
    ) -> Option<ScrubbedAddressPart<'_>> {
        match part {
            AddressPart::All => Some(ScrubbedAddressPart::owned(self.all())),
            AddressPart::Localpart => Some(ScrubbedAddressPart::Borrowed(self.localpart.as_str())),
            AddressPart::Domain => Some(ScrubbedAddressPart::Borrowed(self.domain.as_str())),
            AddressPart::User => Some(ScrubbedAddressPart::Borrowed(
                split_subaddress(&self.localpart, subaddress_sep).0,
            )),
            AddressPart::Detail => split_subaddress(&self.localpart, subaddress_sep)
                .1
                .map(ScrubbedAddressPart::Borrowed),
        }
    }
}

/// Borrowed or zeroize-scrubbed address-part value returned by
/// [`Mailbox::extract_part_scrubbed`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ScrubbedAddressPart<'a> {
    /// Borrowed slice pointing into the [`Mailbox`].
    Borrowed(&'a str),
    /// Owned string (scrubbed on drop when `feature = "zeroize"` is enabled).
    #[cfg(feature = "zeroize")]
    Owned(zeroize::Zeroizing<String>),
    /// Owned string when `feature = "zeroize"` is disabled.
    #[cfg(not(feature = "zeroize"))]
    Owned(String),
}

impl<'a> ScrubbedAddressPart<'a> {
    fn owned(value: String) -> Self {
        #[cfg(feature = "zeroize")]
        {
            Self::Owned(zeroize::Zeroizing::new(value))
        }
        #[cfg(not(feature = "zeroize"))]
        {
            Self::Owned(value)
        }
    }

    /// Returns the extracted part as a string slice.
    #[must_use]
    pub(crate) fn as_str(&self) -> &str {
        match self {
            Self::Borrowed(s) => s,
            Self::Owned(s) => s.as_str(),
        }
    }

    /// Returns the extracted part as UTF-8 bytes.
    #[must_use]
    pub(crate) fn as_bytes(&self) -> &[u8] {
        self.as_str().as_bytes()
    }
}

impl core::ops::Deref for ScrubbedAddressPart<'_> {
    type Target = str;

    fn deref(&self) -> &Self::Target {
        self.as_str()
    }
}

/// Splits an address `localpart` at the first occurrence of `separator` per RFC 5233.
///
/// When `separator` is absent, returns `(localpart, None)`.
#[must_use]
pub(crate) fn split_subaddress(localpart: &str, separator: char) -> (&str, Option<&str>) {
    match localpart.find(separator) {
        Some(idx) => {
            let user = localpart.get(..idx).unwrap_or("");
            let detail_start = idx.saturating_add(separator.len_utf8());
            let detail = localpart.get(detail_start..).unwrap_or("");
            (user, Some(detail))
        }
        None => (localpart, None),
    }
}

/// Streams every valid `addr-spec` mailbox in an RFC 5322 `address-list` header value.
///
/// Recovers malformed items to the next `,`/`;` delimiter using a bounded iteration cap,
/// supporting early termination via `ControlFlow::Break(())` or error propagation.
pub(crate) fn for_each_mailbox<E>(
    input: &str,
    mut f: impl FnMut(Mailbox) -> Result<core::ops::ControlFlow<()>, E>,
) -> Result<(), E> {
    let mut scanner = AddressScanner::new(input);
    let max_iters = input.len().saturating_add(1);
    let mut iters = 0_usize;

    loop {
        if iters >= max_iters {
            break;
        }
        iters = iters.saturating_add(1);
        let before = scanner.pos;

        if scanner.skip_cfws().is_err() {
            scanner.recover_plain_to_item_delimiter();
            if scanner.pos == before && scanner.advance_char().is_none() {
                break;
            }
            continue;
        }
        match scanner.peek_byte() {
            None => break,
            Some(b',' | b';') => {
                scanner.advance_byte();
            }
            Some(_) => {
                if let Some(mailbox) = scanner.parse_address_item() {
                    if let core::ops::ControlFlow::Break(()) = f(mailbox)? {
                        return Ok(());
                    }
                }
                if scanner.pos == before && scanner.advance_char().is_none() {
                    break;
                }
            }
        }
    }

    Ok(())
}

/// Parses an RFC 5322 `address-list` header value, extracting every valid `addr-spec` mailbox.
///
/// Handles display-names, quoted local-parts, bounded-depth CFWS comments, `<angle-addr>`
/// (including obsolete source routes), comma-separated lists, and `Group: a@b, c@d;` groups.
/// Never panics on malformed or adversarially nested input.
#[cfg(test)]
#[must_use]
pub(crate) fn parse_address_list(input: &str) -> Vec<Mailbox> {
    let mut out = Vec::new();
    let _ = for_each_mailbox(input, |mb| {
        out.push(mb);
        Ok::<_, core::convert::Infallible>(core::ops::ControlFlow::Continue(()))
    });
    out
}

/// Parses a strict single bare `addr-spec` or `< [obs-route] addr-spec >` (e.g. an SMTP
/// envelope address), rejecting display-name phrases, `,`/`;` delimiters, group `:`, and
/// trailing non-CFWS tokens.
#[must_use]
pub(crate) fn parse_single_addr_spec(input: &str) -> Option<Mailbox> {
    let mut scanner = AddressScanner::new(input);
    if scanner.skip_cfws().is_err() {
        return None;
    }
    if scanner.peek_byte() == Some(b'<') {
        let AngleOutcome::Valid(mb) = scanner.parse_angle_addr() else {
            return None;
        };
        if scanner.skip_cfws().is_err() {
            return None;
        }
        if scanner.peek_byte().is_none() && scanner.pos == input.len() {
            return Some(mb);
        }
        return None;
    }

    let mut tokens = Vec::new();
    loop {
        if scanner.skip_cfws().is_err() {
            return None;
        }
        match scanner.peek_byte() {
            None => return tokens_to_mailbox(&tokens),
            Some(b'"') => {
                let q = scanner.scan_quoted_string()?;
                tokens.push(AddrToken::Quoted(q));
            }
            Some(b'[') => {
                let dl = scanner.scan_domain_literal()?;
                tokens.push(AddrToken::DomainLit(dl));
            }
            Some(b'.') => {
                scanner.advance_byte();
                tokens.push(AddrToken::Dot);
            }
            Some(b'@') => {
                scanner.advance_byte();
                tokens.push(AddrToken::At);
            }
            Some(_) => {
                let atom = scanner.scan_atom()?;
                tokens.push(AddrToken::Atom(atom));
            }
        }
    }
}

/// Returns `true` if `input` is a strict single RFC 5321 `addr-spec` suitable for `redirect`
/// (total `<= 254` bytes, local-part `<= 64` bytes, domain `<= 255` bytes, DNS label `1..=63`
/// bytes; no CR/LF/NUL/CTL, whitespace, bidi/zero-width `Cf` controls, leading `-`, `< > , ; ( )`,
/// or `obs-local-part`).
#[must_use]
pub(crate) fn is_valid_redirect_addr_spec(input: &str) -> bool {
    const MAX_REDIRECT_ADDR_BYTES: usize = 254;
    const MAX_LOCALPART_BYTES: usize = 64;
    const MAX_DOMAIN_BYTES: usize = 255;
    const MAX_DNS_LABEL_BYTES: usize = 63;

    if input.is_empty() || input.len() > MAX_REDIRECT_ADDR_BYTES || input.starts_with('-') {
        return false;
    }
    if input.chars().any(|ch| {
        ch.is_control()
            || ch.is_whitespace()
            || is_unicode_format_or_bidi(ch)
            || matches!(ch, '<' | '>' | ',' | ';' | '(' | ')')
    }) {
        return false;
    }

    let Some((local, domain)) = input.rsplit_once('@') else {
        return false;
    };
    if local.is_empty() || local.len() > MAX_LOCALPART_BYTES {
        return false;
    }
    if domain.is_empty() || domain.len() > MAX_DOMAIN_BYTES {
        return false;
    }

    let local_ok = is_dot_atom(local) || is_single_quoted_localpart(local);
    if !local_ok {
        return false;
    }

    if let Some(inner) = domain.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        if let Some(prefix) = inner.get(..5) {
            if prefix.eq_ignore_ascii_case("IPv6:") {
                let Some(addr) = inner.get(5..) else {
                    return false;
                };
                return addr.parse::<core::net::Ipv6Addr>().is_ok();
            }
        }
        return inner.parse::<core::net::Ipv4Addr>().is_ok();
    }

    if domain.starts_with('.') || domain.ends_with('.') {
        return false;
    }
    domain.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= MAX_DNS_LABEL_BYTES
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label.chars().all(|ch| {
                if ch.is_ascii() {
                    ch.is_ascii_alphanumeric() || ch == '-'
                } else {
                    !ch.is_control() && !ch.is_whitespace() && !is_unicode_format_or_bidi(ch)
                }
            })
    })
}

/// Returns `true` if `input` is a valid non-empty `fileinto` mailbox name without NUL, CR,
/// LF, other control characters, or Unicode bidi/zero-width `Cf` format controls.
#[must_use]
pub(crate) fn is_valid_fileinto_mailbox(input: &str) -> bool {
    !input.is_empty()
        && !input
            .chars()
            .any(|ch| ch.is_control() || is_unicode_format_or_bidi(ch))
}

fn is_unicode_format_or_bidi(ch: char) -> bool {
    matches!(
        ch,
        '\u{00AD}'
            | '\u{0600}'..='\u{0605}'
            | '\u{061C}'
            | '\u{06DD}'
            | '\u{070F}'
            | '\u{0890}'..='\u{0891}'
            | '\u{08E2}'
            | '\u{180E}'
            | '\u{200B}'..='\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2060}'..='\u{206F}'
            | '\u{FEFF}'
            | '\u{FFF9}'..='\u{FFFB}'
            | '\u{110BD}'
            | '\u{110CD}'
            | '\u{13430}'..='\u{1343F}'
            | '\u{1BCA0}'..='\u{1BCA3}'
            | '\u{1D173}'..='\u{1D17A}'
            | '\u{E0000}'..='\u{E007F}'
    )
}

fn is_single_quoted_localpart(s: &str) -> bool {
    let Some(inner) = s.strip_prefix('"').and_then(|rest| rest.strip_suffix('"')) else {
        return false;
    };
    if inner.is_empty() {
        return false;
    }
    let mut escaped = false;
    for ch in inner.chars() {
        if escaped {
            if ch.is_control() || ch.is_whitespace() || is_unicode_format_or_bidi(ch) {
                return false;
            }
            escaped = false;
        } else if ch == '\\' {
            escaped = true;
        } else if ch == '"'
            || ch.is_control()
            || ch.is_whitespace()
            || is_unicode_format_or_bidi(ch)
        {
            return false;
        }
    }
    !escaped
}

#[derive(Debug, Clone, Copy)]
enum AddrToken<'a> {
    Atom(&'a str),
    Quoted(&'a str),
    DomainLit(&'a str),
    Dot,
    At,
}

struct AddressScanner<'a> {
    input: &'a str,
    pos: usize,
}

impl<'a> AddressScanner<'a> {
    fn new(input: &'a str) -> Self {
        Self { input, pos: 0 }
    }

    fn rest(&self) -> &'a str {
        self.input.get(self.pos..).unwrap_or("")
    }

    fn peek_byte(&self) -> Option<u8> {
        self.rest().as_bytes().first().copied()
    }

    fn advance_byte(&mut self) {
        self.pos = self.pos.saturating_add(1);
    }

    fn advance_char(&mut self) -> Option<char> {
        let ch = self.rest().chars().next()?;
        self.pos = self.pos.saturating_add(ch.len_utf8());
        Some(ch)
    }

    fn skip_fws(&mut self) {
        while let Some(b) = self.peek_byte() {
            if matches!(b, b' ' | b'\t' | b'\r' | b'\n') {
                self.advance_byte();
            } else {
                break;
            }
        }
    }

    fn skip_cfws(&mut self) -> Result<(), ()> {
        loop {
            self.skip_fws();
            if self.peek_byte() != Some(b'(') {
                return Ok(());
            }
            self.skip_comment()?;
        }
    }

    fn skip_comment(&mut self) -> Result<(), ()> {
        if self.peek_byte() != Some(b'(') {
            return Ok(());
        }
        self.advance_byte();
        let mut depth: usize = 1;

        while depth > 0 {
            let Some(ch) = self.advance_char() else {
                return Err(());
            };
            match ch {
                '\\' => {
                    if self.advance_char().is_none() {
                        return Err(());
                    }
                }
                '(' => {
                    depth = depth.saturating_add(1);
                    if depth > MAX_COMMENT_DEPTH {
                        return Err(());
                    }
                }
                ')' => {
                    depth = depth.saturating_sub(1);
                }
                _ => {}
            }
        }

        Ok(())
    }

    fn scan_quoted_string(&mut self) -> Option<&'a str> {
        if self.peek_byte() != Some(b'"') {
            return None;
        }
        let start = self.pos;
        self.advance_byte();

        loop {
            let ch = self.advance_char()?;
            match ch {
                '\\' => {
                    let escaped = self.advance_char()?;
                    if is_disallowed_ctl(escaped) {
                        return None;
                    }
                }
                '"' => {
                    return self.input.get(start..self.pos);
                }
                _ if is_disallowed_ctl(ch) => {
                    return None;
                }
                _ => {}
            }
        }
    }

    fn scan_domain_literal(&mut self) -> Option<&'a str> {
        if self.peek_byte() != Some(b'[') {
            return None;
        }
        let start = self.pos;
        self.advance_byte();
        let mut has_dtext = false;

        loop {
            let b = self.peek_byte()?;
            match b {
                b']' => {
                    self.advance_byte();
                    if !has_dtext {
                        return None;
                    }
                    return self.input.get(start..self.pos);
                }
                // RFC 5322 §3.4.1 dtext: %d33-90 / %d94-126 (printable US-ASCII except '[', '\', ']').
                33..=90 | 94..=126 => {
                    has_dtext = true;
                    self.advance_byte();
                }
                _ => return None,
            }
        }
    }

    fn scan_atom(&mut self) -> Option<&'a str> {
        let start = self.pos;
        while let Some(ch) = self.rest().chars().next() {
            if is_atext_or_utf8(ch) {
                self.pos = self.pos.saturating_add(ch.len_utf8());
            } else {
                break;
            }
        }
        if self.pos > start {
            self.input.get(start..self.pos)
        } else {
            None
        }
    }

    fn recover_plain_to_item_delimiter(&mut self) {
        let max_iters = self.rest().len().saturating_add(1);
        for _ in 0..max_iters {
            match self.peek_byte() {
                None | Some(b',' | b';') => return,
                Some(_) => {
                    if self.advance_char().is_none() {
                        return;
                    }
                }
            }
        }
    }

    fn skip_to_item_delimiter(&mut self) {
        let max_iters = self.rest().len().saturating_add(1);
        for _ in 0..max_iters {
            if self.skip_cfws().is_err() {
                self.recover_plain_to_item_delimiter();
                return;
            }
            match self.peek_byte() {
                None | Some(b',' | b';') => return,
                Some(b'"') => {
                    if self.scan_quoted_string().is_none() {
                        self.recover_plain_to_item_delimiter();
                        return;
                    }
                }
                Some(b'[') => {
                    if self.scan_domain_literal().is_none() {
                        self.recover_plain_to_item_delimiter();
                        return;
                    }
                }
                Some(_) => {
                    if self.advance_char().is_none() {
                        return;
                    }
                }
            }
        }
    }

    fn parse_address_item(&mut self) -> Option<Mailbox> {
        let mut tokens = Vec::new();
        let mut bare_invalid = false;

        loop {
            if self.skip_cfws().is_err() {
                self.recover_plain_to_item_delimiter();
                return None;
            }
            match self.peek_byte() {
                None | Some(b',' | b';') => {
                    if bare_invalid {
                        return None;
                    }
                    return tokens_to_mailbox(&tokens);
                }
                Some(b':') => {
                    // RFC 5322 group prefix (`display-name ":"`), where `display-name = phrase`.
                    self.advance_byte();
                    if bare_invalid || !is_valid_phrase(&tokens, false) {
                        self.skip_to_item_delimiter();
                    }
                    return None;
                }
                Some(b'<') => {
                    let phrase_ok = !bare_invalid && is_valid_phrase(&tokens, true);
                    match self.parse_angle_addr() {
                        AngleOutcome::Valid(mailbox) => {
                            if phrase_ok
                                && self.skip_cfws().is_ok()
                                && matches!(self.peek_byte(), None | Some(b',' | b';'))
                            {
                                return Some(mailbox);
                            }
                            self.skip_to_item_delimiter();
                            return None;
                        }
                        AngleOutcome::Invalid => {
                            self.skip_to_item_delimiter();
                            return None;
                        }
                        AngleOutcome::InvalidMidLiteral => {
                            self.recover_plain_to_item_delimiter();
                            return None;
                        }
                    }
                }
                Some(b'"') => {
                    if let Some(q) = self.scan_quoted_string() {
                        if !bare_invalid {
                            tokens.push(AddrToken::Quoted(q));
                        }
                    } else {
                        self.recover_plain_to_item_delimiter();
                        return None;
                    }
                }
                Some(b'[') => {
                    if let Some(dl) = self.scan_domain_literal() {
                        if !bare_invalid {
                            tokens.push(AddrToken::DomainLit(dl));
                        }
                    } else {
                        self.recover_plain_to_item_delimiter();
                        return None;
                    }
                }
                Some(b'.') => {
                    self.advance_byte();
                    if !bare_invalid {
                        tokens.push(AddrToken::Dot);
                    }
                }
                Some(b'@') => {
                    self.advance_byte();
                    if !bare_invalid {
                        tokens.push(AddrToken::At);
                    }
                }
                Some(_) => {
                    if let Some(atom) = self.scan_atom() {
                        if !bare_invalid {
                            tokens.push(AddrToken::Atom(atom));
                        }
                    } else {
                        bare_invalid = true;
                        tokens.clear();
                        self.advance_char()?;
                    }
                }
            }
        }
    }

    fn parse_angle_addr(&mut self) -> AngleOutcome {
        if self.peek_byte() != Some(b'<') {
            return AngleOutcome::Invalid;
        }
        self.advance_byte();

        if self.skip_cfws().is_err() {
            return AngleOutcome::InvalidMidLiteral;
        }

        // Skip RFC 5322 obs-route (`@domain1,@domain2:`), if present.
        if matches!(self.peek_byte(), Some(b'@' | b',')) && !self.skip_obs_route() {
            return AngleOutcome::InvalidMidLiteral;
        }

        let mut tokens = Vec::new();
        let mut invalid = false;

        loop {
            if self.skip_cfws().is_err() {
                return AngleOutcome::InvalidMidLiteral;
            }
            match self.peek_byte() {
                None | Some(b',' | b';') => return AngleOutcome::Invalid,
                Some(b'>') => {
                    self.advance_byte();
                    if invalid {
                        return AngleOutcome::Invalid;
                    }
                    return match tokens_to_mailbox(&tokens) {
                        Some(mb) => AngleOutcome::Valid(mb),
                        None => AngleOutcome::Invalid,
                    };
                }
                Some(b'"') => {
                    let Some(q) = self.scan_quoted_string() else {
                        return AngleOutcome::InvalidMidLiteral;
                    };
                    if !invalid {
                        tokens.push(AddrToken::Quoted(q));
                    }
                }
                Some(b'[') => {
                    if let Some(dl) = self.scan_domain_literal() {
                        if !invalid {
                            tokens.push(AddrToken::DomainLit(dl));
                        }
                    } else {
                        return AngleOutcome::InvalidMidLiteral;
                    }
                }
                Some(b'.') => {
                    self.advance_byte();
                    if !invalid {
                        tokens.push(AddrToken::Dot);
                    }
                }
                Some(b'@') => {
                    self.advance_byte();
                    if !invalid {
                        tokens.push(AddrToken::At);
                    }
                }
                Some(_) => {
                    if let Some(atom) = self.scan_atom() {
                        if !invalid {
                            tokens.push(AddrToken::Atom(atom));
                        }
                    } else {
                        invalid = true;
                        if self.advance_char().is_none() {
                            return AngleOutcome::Invalid;
                        }
                    }
                }
            }
        }
    }

    fn skip_obs_route(&mut self) -> bool {
        // RFC 5322 §4.4: obs-domain-list = *(CFWS / ",") "@" domain *("," [CFWS] ["@" domain])
        loop {
            if self.skip_cfws().is_err() {
                return false;
            }
            if self.peek_byte() == Some(b',') {
                self.advance_byte();
            } else {
                break;
            }
        }

        if self.peek_byte() != Some(b'@') {
            return false;
        }
        self.advance_byte();
        if !self.skip_obs_domain() {
            return false;
        }

        loop {
            if self.skip_cfws().is_err() {
                return false;
            }
            match self.peek_byte() {
                Some(b':') => {
                    self.advance_byte();
                    return true;
                }
                Some(b',') => {
                    self.advance_byte();
                    if self.skip_cfws().is_err() {
                        return false;
                    }
                    if self.peek_byte() == Some(b'@') {
                        self.advance_byte();
                        if !self.skip_obs_domain() {
                            return false;
                        }
                    }
                }
                _ => return false,
            }
        }
    }

    fn skip_obs_domain(&mut self) -> bool {
        if self.skip_cfws().is_err() {
            return false;
        }
        if self.peek_byte() == Some(b'[') {
            return self.scan_domain_literal().is_some();
        }
        if self.scan_atom().is_none() {
            return false;
        }
        loop {
            if self.skip_cfws().is_err() {
                return false;
            }
            if self.peek_byte() != Some(b'.') {
                return true;
            }
            self.advance_byte();
            if self.skip_cfws().is_err() {
                return false;
            }
            if self.scan_atom().is_none() {
                return false;
            }
        }
    }
}

enum AngleOutcome {
    Valid(Mailbox),
    Invalid,
    InvalidMidLiteral,
}

fn is_disallowed_ctl(ch: char) -> bool {
    ch != '\t' && ch.is_control()
}

fn is_valid_phrase(tokens: &[AddrToken<'_>], allow_empty: bool) -> bool {
    if tokens.is_empty() {
        return allow_empty;
    }
    let Some(first) = tokens.first() else {
        return false;
    };
    if !matches!(first, AddrToken::Atom(_) | AddrToken::Quoted(_)) {
        return false;
    }
    tokens.iter().all(|t| {
        matches!(
            t,
            AddrToken::Atom(_) | AddrToken::Quoted(_) | AddrToken::Dot
        )
    })
}

fn is_dot_atom(s: &str) -> bool {
    if s.is_empty() || s.starts_with('.') || s.ends_with('.') || s.contains("..") {
        return false;
    }
    s.chars().all(|ch| ch == '.' || is_atext_or_utf8(ch))
}

fn is_atext_or_utf8(ch: char) -> bool {
    if ch.is_ascii() {
        ch.is_ascii_alphanumeric()
            || matches!(
                ch,
                '!' | '#'
                    | '$'
                    | '%'
                    | '&'
                    | '\''
                    | '*'
                    | '+'
                    | '-'
                    | '/'
                    | '='
                    | '?'
                    | '^'
                    | '_'
                    | '`'
                    | '{'
                    | '|'
                    | '}'
                    | '~'
            )
    } else {
        !ch.is_control() && !ch.is_whitespace()
    }
}

fn tokens_to_mailbox(tokens: &[AddrToken<'_>]) -> Option<Mailbox> {
    let mut at_index = None;
    for (idx, token) in tokens.iter().enumerate() {
        if matches!(token, AddrToken::At) {
            if at_index.is_some() {
                return None;
            }
            at_index = Some(idx);
        }
    }
    let at_idx = at_index?;
    let local_tokens = tokens.get(..at_idx)?;
    let domain_tokens = tokens.get(at_idx.saturating_add(1)..)?;

    #[cfg(feature = "zeroize")]
    let localpart_guard = zeroize::Zeroizing::new(assemble_localpart(local_tokens)?);
    #[cfg(not(feature = "zeroize"))]
    let localpart = assemble_localpart(local_tokens)?;

    let domain = assemble_domain(domain_tokens)?;

    #[cfg(feature = "zeroize")]
    let localpart = {
        let mut g = localpart_guard;
        core::mem::take(&mut *g)
    };

    Some(Mailbox { localpart, domain })
}

fn unquote_word(quoted: &str, out: &mut String) {
    let inner = quoted
        .strip_prefix('"')
        .and_then(|s| s.strip_suffix('"'))
        .unwrap_or(quoted);
    let mut escaped = false;
    for ch in inner.chars() {
        if escaped {
            out.push(ch);
            escaped = false;
        } else if ch == '\\' {
            escaped = true;
        } else {
            out.push(ch);
        }
    }
    if escaped {
        out.push('\\');
    }
}

fn assemble_localpart(tokens: &[AddrToken<'_>]) -> Option<String> {
    if tokens.is_empty() || tokens.len() % 2 == 0 {
        return None;
    }
    #[cfg(feature = "zeroize")]
    let mut out = zeroize::Zeroizing::new(String::new());
    #[cfg(not(feature = "zeroize"))]
    let mut out = String::new();

    for (idx, token) in tokens.iter().enumerate() {
        if idx % 2 == 0 {
            match token {
                AddrToken::Atom(s) => out.push_str(s),
                AddrToken::Quoted(s) => unquote_word(s, &mut out),
                _ => return None,
            }
        } else if matches!(token, AddrToken::Dot) {
            out.push('.');
        } else {
            return None;
        }
    }
    if out.is_empty() {
        None
    } else {
        #[cfg(feature = "zeroize")]
        {
            Some(core::mem::take(&mut *out))
        }
        #[cfg(not(feature = "zeroize"))]
        {
            Some(out)
        }
    }
}

fn assemble_domain(tokens: &[AddrToken<'_>]) -> Option<String> {
    if tokens.is_empty() {
        return None;
    }
    if let [AddrToken::DomainLit(lit)] = tokens {
        return Some(String::from(*lit));
    }
    if tokens.len() % 2 == 0 {
        return None;
    }
    #[cfg(feature = "zeroize")]
    let mut out = zeroize::Zeroizing::new(String::new());
    #[cfg(not(feature = "zeroize"))]
    let mut out = String::new();

    for (idx, token) in tokens.iter().enumerate() {
        if idx % 2 == 0 {
            match token {
                AddrToken::Atom(s) => out.push_str(s),
                _ => return None,
            }
        } else if matches!(token, AddrToken::Dot) {
            out.push('.');
        } else {
            return None;
        }
    }
    if out.is_empty() {
        None
    } else {
        #[cfg(feature = "zeroize")]
        {
            Some(core::mem::take(&mut *out))
        }
        #[cfg(not(feature = "zeroize"))]
        {
            Some(out)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_simple_and_display_name_addresses() {
        let parsed = parse_address_list(
            r#"alice@example.com, "Bob Smith" <bob@example.org>, Dr. Carol <carol@sub.example.net>"#,
        );
        assert_eq!(
            parsed,
            vec![
                Mailbox {
                    localpart: String::from("alice"),
                    domain: String::from("example.com"),
                },
                Mailbox {
                    localpart: String::from("bob"),
                    domain: String::from("example.org"),
                },
                Mailbox {
                    localpart: String::from("carol"),
                    domain: String::from("sub.example.net"),
                },
            ]
        );
        assert_eq!(parsed[0].all(), "alice@example.com");
        assert_eq!(parsed[0].localpart(), "alice");
        assert_eq!(parsed[0].domain(), "example.com");
    }

    #[test]
    fn parses_quoted_localparts_and_delimiters_in_display_names() {
        let parsed = parse_address_list(
            r#""Smith, Alice <fake@bad.com>" <"john.doe"@example.com>, "a\"b@c"@example.org"#,
        );
        assert_eq!(
            parsed,
            vec![
                Mailbox {
                    localpart: String::from("john.doe"),
                    domain: String::from("example.com"),
                },
                Mailbox {
                    localpart: String::from(r#"a"b@c"#),
                    domain: String::from("example.org"),
                },
            ]
        );
    }

    #[test]
    fn parses_groups_and_undisclosed_recipients() {
        let empty_group = parse_address_list("Undisclosed recipients:;");
        assert!(empty_group.is_empty());

        let mixed = parse_address_list(
            r#"Engineering: alice@a.com, "Team: Core" <bob@b.com>;, carol@c.com, Empty: (none) ;"#,
        );
        assert_eq!(
            mixed,
            vec![
                Mailbox {
                    localpart: String::from("alice"),
                    domain: String::from("a.com"),
                },
                Mailbox {
                    localpart: String::from("bob"),
                    domain: String::from("b.com"),
                },
                Mailbox {
                    localpart: String::from("carol"),
                    domain: String::from("c.com"),
                },
            ]
        );
    }

    #[test]
    fn parses_cfws_comments_obs_route_and_domain_literals() {
        let header = concat!(
            "(ignored <fake@bad.com>) ",
            "alice (first \\(comment\\) (nested)) . smith @ (domain comment) example . com, ",
            "<@relay1.net,@relay2.org:postmaster@[192.0.2.1]>"
        );
        let parsed = parse_address_list(header);
        assert_eq!(
            parsed,
            vec![
                Mailbox {
                    localpart: String::from("alice.smith"),
                    domain: String::from("example.com"),
                },
                Mailbox {
                    localpart: String::from("postmaster"),
                    domain: String::from("[192.0.2.1]"),
                },
            ]
        );
    }

    #[test]
    fn subaddress_extraction_parts() {
        let mbox = Mailbox {
            localpart: String::from("alice+lists+sieve"),
            domain: String::from("example.com"),
        };
        assert_eq!(
            mbox.extract_part(AddressPart::All, '+').as_deref(),
            Some("alice+lists+sieve@example.com")
        );
        assert_eq!(
            mbox.extract_part(AddressPart::Localpart, '+').as_deref(),
            Some("alice+lists+sieve")
        );
        assert_eq!(
            mbox.extract_part(AddressPart::Domain, '+').as_deref(),
            Some("example.com")
        );
        assert_eq!(
            mbox.extract_part(AddressPart::User, '+').as_deref(),
            Some("alice")
        );
        assert_eq!(
            mbox.extract_part(AddressPart::Detail, '+').as_deref(),
            Some("lists+sieve")
        );
        assert_eq!(
            mbox.extract_part(AddressPart::User, '-').as_deref(),
            Some("alice+lists+sieve")
        );
        assert_eq!(mbox.extract_part(AddressPart::Detail, '-'), None);
    }

    #[test]
    fn handles_malformed_and_deeply_nested_inputs_without_panicking() {
        // Deeply nested CFWS comments beyond MAX_COMMENT_DEPTH.
        let deep = format!("{}{} <a@b.com>", "(".repeat(100), ")".repeat(100));
        assert!(parse_address_list(&deep).is_empty());

        // Various malformed inputs must not panic or hang.
        let malformed = [
            "",
            "   , , ; ",
            "just a display name",
            "@example.com",
            "alice@",
            "alice@@example.com",
            ".alice@example.com",
            "alice..bob@example.com",
            "alice.@example.com",
            "Alice Smith alice@example.com",
            "<unclosed@example.com",
            "Alice <>",
            "\"unclosed quote <a@b.com>",
            "(unclosed comment alice@example.com",
            "Group: alice@example.com",
            "José <josé@example.com> trailing (unterminated",
            "bad [192.0.2.1",
            "<@only-route.example.com>",
        ];
        for input in malformed {
            let _ = parse_address_list(input);
        }

        // Valid UTF-8 address before malformed tail still does not panic.
        let utf8 = parse_address_list("José <josé@example.com>");
        assert_eq!(
            utf8,
            vec![Mailbox {
                localpart: String::from("josé"),
                domain: String::from("example.com"),
            }]
        );
    }

    #[test]
    fn rejects_spoofed_trailing_angle_obs_route_ctl_dtext_and_invalid_phrases() {
        // Non-CFWS tokens after '>' must reject the entire item.
        assert!(parse_address_list("<trusted@bank.com> <attacker@evil.com>").is_empty());
        assert!(parse_address_list("<trusted@bank.com> trailing").is_empty());
        assert_eq!(
            parse_address_list("<trusted@bank.com> (ok comment)"),
            vec![Mailbox {
                localpart: String::from("trusted"),
                domain: String::from("bank.com"),
            }]
        );

        // obs-route must reject quoted strings and non-obs-domain-list tokens.
        assert!(parse_address_list(r#"<@"quoted":a@b.com>"#).is_empty());
        assert!(parse_address_list(r#"<@relay1 "bad":a@b.com>"#).is_empty());
        assert!(parse_address_list("<@:a@b.com>").is_empty());
        assert!(parse_address_list("<@relay1..net:a@b.com>").is_empty());

        // Quoted strings reject CR/LF/NUL/CTL; domain literals enforce RFC 5322 dtext.
        assert!(parse_address_list("\"a\nb\"@example.com").is_empty());
        assert!(parse_address_list("\"a\rb\"@example.com").is_empty());
        assert!(parse_address_list("\"a\0b\"@example.com").is_empty());
        assert!(parse_address_list("\"a\\\nb\"@example.com").is_empty());
        assert!(parse_address_list("\"a\x07b\"@example.com").is_empty());
        assert!(parse_address_list("a@[]").is_empty());
        assert!(parse_address_list("a@[192.0.2.1 extra]").is_empty());
        assert!(parse_address_list("a@[192.0.2.1\0]").is_empty());
        assert!(parse_address_list("a@[192.0.2.1\\]").is_empty());
        assert!(parse_address_list("a@[é]").is_empty());
        assert_eq!(
            parse_address_list("a@[IPv6:2001:db8::1]"),
            vec![Mailbox {
                localpart: String::from("a"),
                domain: String::from("[IPv6:2001:db8::1]"),
            }]
        );

        // Pre-'<' and pre-':' tokens must form a valid phrase (no bare '@' or domain-lit).
        assert!(parse_address_list("attacker@evil.com <trusted@bank.com>").is_empty());
        assert!(parse_address_list("[192.0.2.1] <trusted@bank.com>").is_empty());
        assert!(parse_address_list("attacker@evil.com: secret@bank.com;").is_empty());
        assert!(parse_address_list(": secret@bank.com;").is_empty());
    }

    #[test]
    fn requotes_non_dot_atom_localpart_recovers_items_and_validates_actions() {
        let parsed =
            parse_address_list(r#""a@b"@evil.com, "a b"@example.com, "a\"b\\c"@example.org"#);
        let [p0, p1, p2] = parsed.as_slice() else {
            assert_eq!(parsed.len(), 3);
            return;
        };
        assert_eq!(p0.all(), r#""a@b"@evil.com"#);
        assert_eq!(p1.all(), r#""a b"@example.com"#);
        assert_eq!(p2.all(), r#""a\"b\\c"@example.org"#);
        assert_eq!(
            p0.extract_part_scrubbed(AddressPart::All, '+').as_deref(),
            Some(r#""a@b"@evil.com"#)
        );
        // Round-trip re-quoted Mailbox::all() back through parse_address_list.
        for mb in &parsed {
            assert_eq!(parse_address_list(&mb.all()), vec![mb.clone()]);
        }

        // Malformed items recover cleanly to the next ',' or ';' delimiter.
        let deep = format!(
            "{}{} <a@b.com>, ok@example.com",
            "(".repeat(40),
            ")".repeat(40)
        );
        assert_eq!(
            parse_address_list(&deep),
            vec![Mailbox {
                localpart: String::from("ok"),
                domain: String::from("example.com"),
            }]
        );
        let recovered = parse_address_list(
            "<trusted@bank.com> <evil@x>, \"bad\nquote\" <x@y>, Alice <unclosed@a, bob@example.com; GroupBad@x: c@d;, carol@example.org",
        );
        assert_eq!(
            recovered,
            vec![
                Mailbox {
                    localpart: String::from("bob"),
                    domain: String::from("example.com"),
                },
                Mailbox {
                    localpart: String::from("carol"),
                    domain: String::from("example.org"),
                },
            ]
        );

        // Streaming for_each_mailbox stops early on ControlFlow::Break.
        let mut seen = Vec::new();
        let res = for_each_mailbox::<()>("a@x.com, b@y.com, c@z.com", |mb| {
            seen.push(mb.localpart.clone());
            if seen.len() == 2 {
                Ok(core::ops::ControlFlow::Break(()))
            } else {
                Ok(core::ops::ControlFlow::Continue(()))
            }
        });
        assert_eq!(res, Ok(()));
        assert_eq!(seen, vec![String::from("a"), String::from("b")]);

        // Redirect and fileinto validation helpers.
        assert!(is_valid_redirect_addr_spec("alice@example.com"));
        assert!(is_valid_redirect_addr_spec("postmaster@[192.0.2.1]"));
        assert!(is_valid_redirect_addr_spec("postmaster@[IPv6:2001:db8::1]"));
        assert!(is_valid_redirect_addr_spec("a@xn--bcher-kva.example"));
        assert!(is_valid_redirect_addr_spec("a@bücher.example"));
        assert!(is_valid_redirect_addr_spec(r#""a.b"@example.com"#));
        assert!(is_valid_redirect_addr_spec(r#""a\"b"@example.com"#));
        assert!(!is_valid_redirect_addr_spec(""));
        assert!(!is_valid_redirect_addr_spec("-bad@example.com"));
        assert!(!is_valid_redirect_addr_spec("<alice@example.com>"));
        assert!(!is_valid_redirect_addr_spec("Alice <alice@example.com>"));
        assert!(!is_valid_redirect_addr_spec(
            "alice@example.com, bob@example.org"
        ));
        assert!(!is_valid_redirect_addr_spec(
            "alice@example.com\r\nBcc: evil@x"
        ));
        assert!(!is_valid_redirect_addr_spec("alice@example.com\0"));
        assert!(!is_valid_redirect_addr_spec("alice @example.com"));
        assert!(!is_valid_redirect_addr_spec("alice\u{00A0}@example.com"));
        assert!(!is_valid_redirect_addr_spec(r#"""@example.com"#));
        assert!(!is_valid_redirect_addr_spec(r#""""@example.com"#));
        assert!(!is_valid_redirect_addr_spec(r#""".""@example.com"#));
        assert!(!is_valid_redirect_addr_spec(r#""a"."b"@example.com"#));
        assert!(!is_valid_redirect_addr_spec("alice@-example.com"));
        assert!(!is_valid_redirect_addr_spec("alice@example-.com"));
        assert!(!is_valid_redirect_addr_spec("alice@sub_dom.example.com"));
        assert!(!is_valid_redirect_addr_spec("alice@[999.0.0.1]"));
        assert!(!is_valid_redirect_addr_spec("alice@[192.0.2.1 extra]"));
        assert!(!is_valid_redirect_addr_spec("alice@[IPv6:not-an-ip]"));

        // Unicode bidi / zero-width Cf controls rejected in redirect and fileinto.
        for cf in [
            '\u{00AD}', '\u{061C}', '\u{180E}', '\u{200B}', '\u{200F}', '\u{202E}', '\u{2066}',
            '\u{2069}', '\u{FEFF}',
        ] {
            let bad_addr = format!("ali{cf}ce@example.com");
            assert!(
                !is_valid_redirect_addr_spec(&bad_addr),
                "expected reject for bidi/Cf {cf:?}"
            );
            let bad_mbox = format!("INBOX{cf}Trap");
            assert!(
                !is_valid_fileinto_mailbox(&bad_mbox),
                "expected reject for mailbox bidi/Cf {cf:?}"
            );
        }

        // Strict RFC 5321 lengths: local <= 64, DNS label <= 63, total <= 254.
        let local_64 = format!("{}@example.com", "a".repeat(64));
        assert!(is_valid_redirect_addr_spec(&local_64));
        let local_65 = format!("{}@example.com", "a".repeat(65));
        assert!(!is_valid_redirect_addr_spec(&local_65));

        let label_63 = format!("a@{}.com", "b".repeat(63));
        assert!(is_valid_redirect_addr_spec(&label_63));
        let label_64 = format!("a@{}.com", "b".repeat(64));
        assert!(!is_valid_redirect_addr_spec(&label_64));

        // 64 + '@' + 63 + '.' + 63 + '.' + 61 = 254 vs 255
        let dom_189 = format!("{}.{}.{}", "b".repeat(63), "c".repeat(63), "d".repeat(61));
        assert_eq!(dom_189.len(), 189);
        let total_254 = format!("{}@{dom_189}", "a".repeat(64));
        assert_eq!(total_254.len(), 254);
        assert!(is_valid_redirect_addr_spec(&total_254));
        let dom_190 = format!("{}.{}.{}", "b".repeat(63), "c".repeat(63), "d".repeat(62));
        let total_255 = format!("{}@{dom_190}", "a".repeat(64));
        assert_eq!(total_255.len(), 255);
        assert!(!is_valid_redirect_addr_spec(&total_255));

        assert!(is_valid_fileinto_mailbox("INBOX"));
        assert!(is_valid_fileinto_mailbox("Ops/Verified"));
        assert!(!is_valid_fileinto_mailbox(""));
        assert!(!is_valid_fileinto_mailbox("INBOX\0"));
        assert!(!is_valid_fileinto_mailbox("INBOX\r\n"));
        assert!(!is_valid_fileinto_mailbox("INBOX\n"));

        // Strict parse_single_addr_spec accepts ONLY bare addr-spec or < [obs-route] addr-spec >.
        assert_eq!(
            parse_single_addr_spec("a@b.com"),
            Some(Mailbox {
                localpart: String::from("a"),
                domain: String::from("b.com"),
            })
        );
        assert_eq!(
            parse_single_addr_spec("<@relay.net:a@b.com>"),
            Some(Mailbox {
                localpart: String::from("a"),
                domain: String::from("b.com"),
            })
        );
        assert_eq!(parse_single_addr_spec("Alice <a@b>"), None);
        assert_eq!(parse_single_addr_spec("bad, a@b.com"), None);
        assert_eq!(parse_single_addr_spec("a@b.com, bad"), None);
        assert_eq!(parse_single_addr_spec("Group: a@b.com;"), None);
        assert_eq!(parse_single_addr_spec("<a@b.com> trailing"), None);
    }
}
