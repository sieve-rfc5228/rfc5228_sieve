// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Integration tests exercising raw RFC 5322 + multipart MIME messages (folded headers,
//! multi-hop `Received:` headers, RFC 2047 encoded words, S/MIME, PGP/MIME, PQC-CMS opacity)
//! and original RFC conformance vectors.

use rfc5228_sieve::{
    Compiler, MessageView, OwnedAction, ParseLimits, Policy, VecActionSink, parse,
};

#[cfg(feature = "ext-body")]
use rfc5228_sieve::BodyPart;

/// Minimal RFC 5322 + MIME message adapter for integration tests.
struct RawMimeMessage {
    size: u64,
    env_from: Option<String>,
    env_to: Option<String>,
    headers: Vec<(String, String)>,
    body_raw_bytes: Vec<u8>,
    #[cfg(feature = "ext-body")]
    parts: Vec<OwnedMimePart>,
}

#[cfg(feature = "ext-body")]
struct OwnedMimePart {
    content_type: String,
    raw: Vec<u8>,
    text: Option<String>,
    is_encrypted: bool,
}

impl RawMimeMessage {
    fn parse_rfc5322(raw: &[u8], env_from: Option<&str>, env_to: Option<&str>) -> Self {
        let text = String::from_utf8_lossy(raw);
        let (hdr_block, body_str) = match text.split_once("\r\n\r\n") {
            Some((h, b)) => (h, b),
            None => (text.as_ref(), ""),
        };

        // Parse header lines preserving folded lines (unfolding happens in MessageView consumer/engine),
        // and decode RFC 2047 encoded words in header values as a mail server host does.
        let mut raw_headers: Vec<(String, String)> = Vec::new();
        for line in hdr_block.split("\r\n") {
            if line.starts_with(' ') || line.starts_with('\t') {
                if let Some((_, val)) = raw_headers.last_mut() {
                    val.push_str("\r\n");
                    val.push_str(line);
                }
            } else if let Some((name, val)) = line.split_once(':') {
                raw_headers.push((name.trim().to_owned(), val.to_owned()));
            }
        }

        let headers = raw_headers
            .into_iter()
            .map(|(k, v)| (k, decode_rfc2047_words(&v)))
            .collect::<Vec<_>>();

        #[cfg(feature = "ext-body")]
        let parts = extract_mime_parts(&headers, body_str);

        Self {
            size: u64::try_from(raw.len()).unwrap_or(u64::MAX),
            env_from: env_from.map(str::to_owned),
            env_to: env_to.map(str::to_owned),
            headers,
            body_raw_bytes: body_str.as_bytes().to_vec(),
            #[cfg(feature = "ext-body")]
            parts,
        }
    }
}

impl MessageView for RawMimeMessage {
    fn size_bytes(&self) -> u64 {
        self.size
    }

    fn envelope_from(&self) -> Option<&str> {
        self.env_from.as_deref()
    }

    fn envelope_to(&self) -> Option<&str> {
        self.env_to.as_deref()
    }

    fn header_values(&self, name: &str, f: &mut dyn FnMut(&str) -> bool) {
        for (k, v) in &self.headers {
            if k.eq_ignore_ascii_case(name) && !f(v) {
                break;
            }
        }
    }

    fn body_raw(&self) -> &[u8] {
        &self.body_raw_bytes
    }

    #[cfg(feature = "ext-body")]
    fn body_parts(&self, f: &mut dyn FnMut(BodyPart<'_>) -> bool) {
        for p in &self.parts {
            let part = BodyPart::new(&p.content_type, &p.raw)
                .with_text(p.text.as_deref())
                .with_encrypted(p.is_encrypted);
            if !f(part) {
                break;
            }
        }
    }
}

fn decode_rfc2047_words(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(start) = rest.find("=?") {
        out.push_str(&rest[..start]);
        let after_prefix = &rest[start + 2..];
        let Some(q1) = after_prefix.find('?') else {
            out.push_str("=?");
            rest = after_prefix;
            continue;
        };
        let charset = &after_prefix[..q1];
        let after_cs = &after_prefix[q1 + 1..];
        let Some(q2) = after_cs.find('?') else {
            out.push_str("=?");
            rest = after_prefix;
            continue;
        };
        let enc = &after_cs[..q2];
        let after_enc = &after_cs[q2 + 1..];
        let Some(end) = after_enc.find("?=") else {
            out.push_str("=?");
            rest = after_prefix;
            continue;
        };
        let payload = &after_enc[..end];
        if let Some(decoded) = decode_word_payload(charset, enc, payload) {
            out.push_str(&decoded);
        } else {
            out.push_str(&rest[start..start + 2 + q1 + 1 + q2 + 1 + end + 2]);
        }
        rest = &after_enc[end + 2..];
        // Collapse whitespace strictly between adjacent encoded words per RFC 2047 §6.2.
        let trimmed = rest.trim_start_matches([' ', '\t', '\r', '\n']);
        if trimmed.starts_with("=?") {
            rest = trimmed;
        }
    }
    out.push_str(rest);
    out
}

fn decode_word_payload(charset: &str, enc: &str, payload: &str) -> Option<String> {
    let bytes = if enc.eq_ignore_ascii_case("B") {
        decode_base64(payload)?
    } else if enc.eq_ignore_ascii_case("Q") {
        decode_q_encoding(payload)
    } else {
        return None;
    };

    if charset.eq_ignore_ascii_case("UTF-8") || charset.eq_ignore_ascii_case("US-ASCII") {
        Some(String::from_utf8_lossy(&bytes).into_owned())
    } else if charset.eq_ignore_ascii_case("ISO-8859-1") {
        Some(bytes.into_iter().map(char::from).collect())
    } else {
        None
    }
}

fn decode_q_encoding(input: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(input.len());
    let bytes = input.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'_' {
            out.push(b' ');
            i += 1;
        } else if bytes[i] == b'=' && i + 2 < bytes.len() {
            if let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                out.push((hi << 4) | lo);
                i += 3;
                continue;
            }
            out.push(bytes[i]);
            i += 1;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    out
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'A'..=b'F' => Some(b - b'A' + 10),
        b'a'..=b'f' => Some(b - b'a' + 10),
        _ => None,
    }
}

fn decode_base64(input: &str) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let mut buf = 0u32;
    let mut bits = 0u8;
    for &b in input.as_bytes() {
        if b == b'=' {
            break;
        }
        let val = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            b' ' | b'\r' | b'\n' | b'\t' => continue,
            _ => return None,
        };
        buf = (buf << 6) | u32::from(val);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(u8::try_from((buf >> bits) & 0xFF).ok()?);
        }
    }
    Some(out)
}

#[cfg(feature = "ext-body")]
fn extract_mime_parts(headers: &[(String, String)], body: &str) -> Vec<OwnedMimePart> {
    let ct_header = headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("Content-Type"))
        .map(|(_, v)| v.as_str())
        .unwrap_or("text/plain");

    if let Some(boundary) = extract_boundary(ct_header) {
        let mut out = Vec::new();
        let delim = format!("--{boundary}");
        for chunk in body.split(&delim).skip(1) {
            if chunk.starts_with("--") {
                break;
            }
            let chunk = chunk.strip_prefix("\r\n").unwrap_or(chunk);
            let (p_hdrs, p_body) = match chunk.split_once("\r\n\r\n") {
                Some((h, b)) => (h, b.trim_end_matches("\r\n")),
                None => continue,
            };
            let mut p_ct = "text/plain";
            for line in p_hdrs.split("\r\n") {
                if let Some((n, v)) = line.split_once(':') {
                    if n.trim().eq_ignore_ascii_case("Content-Type") {
                        p_ct = v.split(';').next().unwrap_or("text/plain").trim();
                    }
                }
            }
            let is_encrypted = p_ct.eq_ignore_ascii_case("application/pkcs7-mime")
                || p_ct.eq_ignore_ascii_case("application/pgp-encrypted")
                || p_ct.eq_ignore_ascii_case("application/cms")
                || p_ct.eq_ignore_ascii_case("multipart/encrypted");
            let text = if !is_encrypted && p_ct.to_ascii_lowercase().starts_with("text/") {
                Some(p_body.to_owned())
            } else {
                None
            };
            out.push(OwnedMimePart {
                content_type: p_ct.to_owned(),
                raw: p_body.as_bytes().to_vec(),
                text,
                is_encrypted,
            });
        }
        return out;
    }

    let base_ct = ct_header.split(';').next().unwrap_or("text/plain").trim();
    let is_encrypted = base_ct.eq_ignore_ascii_case("application/pkcs7-mime")
        || base_ct.eq_ignore_ascii_case("application/pgp-encrypted")
        || base_ct.eq_ignore_ascii_case("application/cms")
        || base_ct.eq_ignore_ascii_case("multipart/encrypted");
    let text = if !is_encrypted && base_ct.to_ascii_lowercase().starts_with("text/") {
        Some(body.to_owned())
    } else {
        None
    };
    vec![OwnedMimePart {
        content_type: base_ct.to_owned(),
        raw: body.as_bytes().to_vec(),
        text,
        is_encrypted,
    }]
}

#[cfg(feature = "ext-body")]
fn extract_boundary(ct: &str) -> Option<&str> {
    for param in ct.split(';').skip(1) {
        let trimmed = param.trim();
        if let Some((k, v)) = trimmed.split_once('=') {
            if k.trim().eq_ignore_ascii_case("boundary") {
                return Some(v.trim().trim_matches('"'));
            }
        }
    }
    None
}

fn eval_script(script_src: &str, msg: &RawMimeMessage) -> Vec<OwnedAction> {
    let ast = parse(script_src, &ParseLimits::default()).expect("parse script");
    let compiled = Compiler::new(Policy::default())
        .compile(&ast)
        .expect("compile script");
    let mut sink = VecActionSink::default();
    compiled.run(msg, &mut sink).expect("run script");
    sink.actions
}

#[test]
fn real_rfc5322_folded_headers_rfc2047_and_address_groups() {
    let raw_email = concat!(
        "Received: from mx1.example.net ([192.0.2.10])\r\n",
        " by mail.example.org with ESMTPS;\r\n",
        " Sat, 12 Dec 2026 12:00:00 +0000\r\n",
        "Received: from msa.example.com ([192.0.2.20]);\r\n",
        " Fri, 11 Dec 2026 08:30:00 -0500\r\n",
        "From: \"Alerts, Team\" (on-call) <alerts+infra@example.com>\r\n",
        "To: Team: dev-a@example.org, dev-b@example.org;\r\n",
        "Subject: =?UTF-8?B?UmVwb3J0OiBTZXJ2aWNl?= =?ISO-8859-1?Q?_Caf=E9?=\r\n",
        "X-Multiline: first\r\n",
        " second\r\n",
        "X-Tabfold: alpha\r\n",
        "\tbeta\r\n",
        "\r\n",
        "Plain body line.\r\n"
    );
    let msg = RawMimeMessage::parse_rfc5322(
        raw_email.as_bytes(),
        Some("bounce+tag@example.net"),
        Some("ops@example.org"),
    );

    let actions = eval_script(
        r#"
        require ["fileinto", "envelope"];
        if allof (
            header :is "X-Multiline" "first second",
            header :is "X-Tabfold" "alpha	beta",
            header :is "Subject" "Report: Service Café",
            address :domain :is "From" "example.com",
            address :localpart :contains "To" "dev-b",
            envelope :is "from" "bounce+tag@example.net",
            size :over 100
        ) {
            fileinto "Ops/Verified";
        }
        "#,
        &msg,
    );
    assert_eq!(
        actions,
        vec![OwnedAction::FileInto {
            mailbox: "Ops/Verified".to_owned(),
            copy: false,
        }]
    );
}

#[cfg(all(feature = "ext-body", feature = "ext-date", feature = "ext-subaddress"))]
#[test]
fn real_multipart_mime_received_index_and_encrypted_opacity() {
    let raw_email = concat!(
        "Received: from edge.example.net; Sat, 12 Dec 2026 14:00:00 +0000\r\n",
        "Received: from internal.example.net; Fri, 11 Dec 2026 09:00:00 +0000\r\n",
        "From: sender+ci@example.com\r\n",
        "Content-Type: multipart/mixed; boundary=\"B123\"\r\n",
        "\r\n",
        "--B123\r\n",
        "Content-Type: text/plain; charset=utf-8\r\n",
        "\r\n",
        "Build finished cleanly.\r\n",
        "--B123\r\n",
        "Content-Type: application/cms\r\n",
        "\r\n",
        "OPAQUE-PQC-CIPHERTEXT-SECRET\r\n",
        "--B123--\r\n"
    );
    let msg =
        RawMimeMessage::parse_rfc5322(raw_email.as_bytes(), Some(""), Some("rcpt@example.org"));

    let actions = eval_script(
        r#"
        require ["fileinto", "body", "date", "index", "subaddress", "envelope"];
        if allof (
            envelope :is "from" "",
            address :detail :is "From" "ci",
            date :index 1 :last :zone "+0000" :is "Received" "day" "11",
            body :text :contains "Build finished",
            not body :text :contains "OPAQUE-PQC-CIPHERTEXT-SECRET",
            body :content "application/cms" :contains "OPAQUE-PQC-CIPHERTEXT-SECRET",
            body :raw :contains "OPAQUE-PQC-CIPHERTEXT-SECRET"
        ) {
            fileinto "Mime/Verified";
        }
        "#,
        &msg,
    );
    assert_eq!(
        actions,
        vec![OwnedAction::FileInto {
            mailbox: "Mime/Verified".to_owned(),
            copy: false,
        }]
    );
}

#[test]
fn core_conformance_vector_table() {
    struct Vector<'a> {
        name: &'a str,
        script: &'a str,
        raw_msg: &'a str,
        env_from: Option<&'a str>,
        expected: Vec<OwnedAction>,
    }

    let vectors = [
        Vector {
            name: "dot-unstuffing-multiline-text",
            script: "require \"fileinto\";\r\nif header :is \"Subject\" \"a\r\n.b\" { fileinto \"Dots\"; }\r\n",
            raw_msg: "Subject: a\r\n .b\r\n\r\n",
            env_from: Some("a@example.com"),
            expected: vec![OwnedAction::Keep { implicit: true }],
        },
        Vector {
            name: "text-colon-dot-unstuffing-and-elsif",
            script: concat!(
                "require \"fileinto\";\r\n",
                "if false {\r\n",
                "  discard;\r\n",
                "} elsif header :contains \"X-Note\" text:\r\n",
                "..Notes\r\n",
                ".\r\n",
                "{\r\n",
                "  fileinto \"DotNotes\";\r\n",
                "} else {\r\n",
                "  keep;\r\n",
                "}\r\n"
            ),
            raw_msg: "X-Note: =?UTF-8?Q?.Notes=0D=0AX?=\r\n\r\n",
            env_from: Some("a@example.com"),
            expected: vec![OwnedAction::FileInto {
                mailbox: "DotNotes".to_owned(),
                copy: false,
            }],
        },
        Vector {
            name: "encoded-character-ignored-without-require",
            script: "require \"fileinto\";\nif header :is \"Subject\" \"${unicode:40}\" { fileinto \"Literal\"; }\n",
            raw_msg: "Subject: ${unicode:40}\r\n\r\n",
            env_from: Some("a@example.com"),
            expected: vec![OwnedAction::FileInto {
                mailbox: "Literal".to_owned(),
                copy: false,
            }],
        },
        Vector {
            name: "encoded-character-decoded-with-require",
            script: "require [\"encoded-character\", \"fileinto\"];\nif header :is \"Subject\" \"${unicode:000040}\" { fileinto \"At\"; }\n",
            raw_msg: "Subject: @\r\n\r\n",
            env_from: Some("a@example.com"),
            expected: vec![OwnedAction::FileInto {
                mailbox: "At".to_owned(),
                copy: false,
            }],
        },
        Vector {
            name: "ascii-numeric-leading-zeros-and-non-digit",
            script: concat!(
                "require [\"comparator-i;ascii-numeric\", \"fileinto\"];\n",
                "if allof (\n",
                "  header :comparator \"i;ascii-numeric\" :is \"X-Num\" \"0042\",\n",
                "  header :comparator \"i;ascii-numeric\" :is \"X-None\" \"also-non-numeric\"\n",
                ") { fileinto \"Numeric\"; }\n"
            ),
            raw_msg: "X-Num: 42\r\nX-None: abc\r\n\r\n",
            env_from: Some("a@example.com"),
            expected: vec![OwnedAction::FileInto {
                mailbox: "Numeric".to_owned(),
                copy: false,
            }],
        },
    ];

    for v in vectors {
        let msg =
            RawMimeMessage::parse_rfc5322(v.raw_msg.as_bytes(), v.env_from, Some("u@example.com"));
        let actual = eval_script(v.script, &msg);
        assert_eq!(actual, v.expected, "vector `{}` failed", v.name);
    }
}

#[cfg(all(
    feature = "ext-copy",
    feature = "ext-relational",
    feature = "ext-variables",
    feature = "ext-ihave",
    feature = "ext-regex"
))]
#[test]
fn companion_rfc_conformance_vector_table() {
    let msg = RawMimeMessage::parse_rfc5322(
        b"Subject: [tag-99] Update\r\nCc: a@example.com, b@example.org\r\n\r\nbody",
        Some("sender@example.com"),
        Some("u@example.com"),
    );

    let actions = eval_script(
        r#"
        require [
            "copy",
            "relational",
            "comparator-i;ascii-numeric",
            "variables",
            "ihave",
            "regex",
            "fileinto"
        ];
        if allof (
            header :count "eq" :comparator "i;ascii-numeric" "Cc" "1",
            address :count "ge" :comparator "i;ascii-numeric" "Cc" "2"
        ) {
            fileinto :copy "GroupMail";
        }
        if header :regex "Subject" "^\\[([a-z]+)-([0-9]+)\\]" {
            set :upperfirst "kind" "${1}";
            if ihave "comparator-i;octet" {
                fileinto "${kind}-${2}";
            }
        }
        "#,
        &msg,
    );
    assert_eq!(
        actions,
        vec![
            OwnedAction::FileInto {
                mailbox: "GroupMail".to_owned(),
                copy: true,
            },
            OwnedAction::FileInto {
                mailbox: "Tag-99".to_owned(),
                copy: false,
            },
        ]
    );
}
