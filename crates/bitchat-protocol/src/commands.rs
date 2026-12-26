//! IRC-style slash command parsing, context-aware command suggestions,
//! and `@mention` autocomplete helpers (`CommandProcessor.kt`).

use std::collections::HashSet;

/// Structured representation of a parsed IRC-style slash command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParsedSlashCommand {
    Join {
        channel: Option<String>,
        password: Option<String>,
    },
    Message {
        target: Option<String>,
        message: Option<String>,
    },
    Pay {
        raw_token: Option<String>,
        public_confirmed: bool,
    },
    Who,
    Clear,
    Pass {
        password: Option<String>,
    },
    Block {
        target: Option<String>,
    },
    Unblock {
        target: Option<String>,
    },
    Hug {
        target: Option<String>,
    },
    Slap {
        target: Option<String>,
    },
    Channels,
    Group {
        arguments: Vec<String>,
    },
    Unknown {
        command: String,
    },
}

/// Command autocomplete entry matching Android/iOS command popups.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandSuggestion {
    pub command: String,
    pub aliases: Vec<String>,
    pub syntax: Option<String>,
    pub description: String,
}

fn split_whitespace_limit(input: &str, limit: usize) -> Vec<&str> {
    if limit == 0 {
        return Vec::new();
    }
    let mut result = Vec::new();
    let mut rest = input;
    while !rest.is_empty() {
        rest = rest.trim_start();
        if rest.is_empty() {
            break;
        }
        if result.len() + 1 == limit {
            result.push(rest);
            break;
        }
        match rest.find(char::is_whitespace) {
            Some(idx) => {
                result.push(&rest[..idx]);
                rest = &rest[idx..];
            }
            None => {
                result.push(rest);
                break;
            }
        }
    }
    result
}

/// Everything after the command word as one nickname, which may contain spaces.
fn nickname_argument(trimmed: &str) -> Option<String> {
    let joined = trimmed
        .split_whitespace()
        .skip(1)
        .collect::<Vec<_>>()
        .join(" ");
    let name = joined.strip_prefix('@').unwrap_or(&joined).trim();
    (!name.is_empty()).then(|| name.to_owned())
}

/// Parses a composer input string as an IRC-style slash command.
/// Returns `None` if `raw` does not start with `'/'`.
pub fn parse_slash_command(raw: &str) -> Option<ParsedSlashCommand> {
    if !raw.starts_with('/') {
        return None;
    }
    let trimmed = raw.trim();
    let first = split_whitespace_limit(trimmed, 2)
        .first()
        .copied()
        .unwrap_or(trimmed);
    let cmd = first.to_lowercase();

    match cmd.as_str() {
        "/j" | "/join" => {
            let parts: Vec<&str> = trimmed.split_whitespace().collect();
            let channel = parts.get(1).map(|c| {
                if c.starts_with('#') {
                    (*c).to_owned()
                } else {
                    format!("#{c}")
                }
            });
            let password = parts.get(2).map(|p| (*p).to_owned());
            Some(ParsedSlashCommand::Join { channel, password })
        }
        "/m" | "/msg" => {
            let parts = split_whitespace_limit(trimmed, 3);
            let target = parts
                .get(1)
                .map(|t| t.strip_prefix('@').unwrap_or(t).to_owned());
            let message = parts.get(2).map(|m| (*m).to_owned());
            Some(ParsedSlashCommand::Message { target, message })
        }
        "/pay" => {
            let parts: Vec<&str> = trimmed.split_whitespace().collect();
            let args = &parts[1..];
            if args.is_empty() {
                return Some(ParsedSlashCommand::Pay {
                    raw_token: None,
                    public_confirmed: false,
                });
            }
            let public_confirmed = args
                .last()
                .is_some_and(|arg| arg.eq_ignore_ascii_case("public"));
            let token_slice = if public_confirmed {
                &args[..args.len() - 1]
            } else {
                args
            };
            Some(ParsedSlashCommand::Pay {
                raw_token: Some(token_slice.join(" ")),
                public_confirmed,
            })
        }
        "/w" | "/who" => Some(ParsedSlashCommand::Who),
        "/clear" => Some(ParsedSlashCommand::Clear),
        "/pass" => {
            let parts: Vec<&str> = trimmed.split_whitespace().collect();
            let password = if parts.len() == 2 {
                Some(parts[1].to_owned())
            } else {
                None
            };
            Some(ParsedSlashCommand::Pass { password })
        }
        "/block" | "/ban" => Some(ParsedSlashCommand::Block {
            target: nickname_argument(trimmed),
        }),
        "/unblock" => Some(ParsedSlashCommand::Unblock {
            target: nickname_argument(trimmed),
        }),
        "/hug" => Some(ParsedSlashCommand::Hug {
            target: nickname_argument(trimmed),
        }),
        "/slap" => Some(ParsedSlashCommand::Slap {
            target: nickname_argument(trimmed),
        }),
        "/channels" => Some(ParsedSlashCommand::Channels),
        "/group" => {
            let arguments = trimmed
                .split_whitespace()
                .skip(1)
                .map(str::to_owned)
                .collect();
            Some(ParsedSlashCommand::Group { arguments })
        }
        _ => Some(ParsedSlashCommand::Unknown { command: cmd }),
    }
}

/// Parsed `/pay` invocation distinguishing Pocket Wallet mode (`/pay <amount_sats> [memo] [public]`)
/// from raw Cashu ecash token mode (`/pay <cashuA/B...> [public]`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PayCommandMode {
    Empty,
    PocketWallet {
        amount_sats: u64,
        memo: Option<String>,
        public_confirmed: bool,
    },
    CashuToken {
        raw_token: String,
        public_confirmed: bool,
    },
}

/// Parses the arguments following `/pay` into Pocket Wallet mode or raw Cashu token mode.
pub fn parse_pay_command_args(raw_args: &str) -> PayCommandMode {
    let parts: Vec<&str> = raw_args.split_whitespace().collect();
    if parts.is_empty() {
        return PayCommandMode::Empty;
    }
    let public_confirmed = parts
        .last()
        .is_some_and(|arg| arg.eq_ignore_ascii_case("public"));
    let body = if public_confirmed {
        &parts[..parts.len() - 1]
    } else {
        &parts[..]
    };
    if body.is_empty() {
        return PayCommandMode::Empty;
    }
    let first = body[0];
    if first.bytes().all(|b| b.is_ascii_digit()) {
        if let Ok(amount_sats) = first.parse::<u64>() {
            if amount_sats > 0 {
                let memo = if body.len() > 1 {
                    Some(body[1..].join(" "))
                } else {
                    None
                };
                return PayCommandMode::PocketWallet {
                    amount_sats,
                    memo,
                    public_confirmed,
                };
            }
        }
    }
    PayCommandMode::CashuToken {
        raw_token: body.join(" "),
        public_confirmed,
    }
}

/// Extended cross-platform slash command parser adding iOS `/ping`, `/trace`, `/help`,
/// and Pocket Wallet `/pay <amount> [memo] [public]` while keeping [`ParsedSlashCommand`] intact.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExtendedSlashCommand {
    Ping { target: Option<String> },
    Trace { target: Option<String> },
    Help,
    Pay(PayCommandMode),
    Standard(ParsedSlashCommand),
}

pub fn parse_extended_slash_command(raw: &str) -> Option<ExtendedSlashCommand> {
    if !raw.starts_with('/') {
        return None;
    }
    let trimmed = raw.trim();
    let first = split_whitespace_limit(trimmed, 2)
        .first()
        .copied()
        .unwrap_or(trimmed);
    match first.to_lowercase().as_str() {
        "/ping" => Some(ExtendedSlashCommand::Ping {
            target: nickname_argument(trimmed),
        }),
        "/trace" => Some(ExtendedSlashCommand::Trace {
            target: nickname_argument(trimmed),
        }),
        "/help" => Some(ExtendedSlashCommand::Help),
        "/pay" => {
            let rest = trimmed.strip_prefix(first).map(str::trim).unwrap_or("");
            Some(ExtendedSlashCommand::Pay(parse_pay_command_args(rest)))
        }
        _ => parse_slash_command(raw).map(ExtendedSlashCommand::Standard),
    }
}

/// Returns `true` when the active chat selection is a geohash or Nostr DM context
/// where mesh-only `/group` commands are unavailable.
pub fn is_geohash_command_context(
    is_location_channel: bool,
    selected_private_peer: Option<&str>,
) -> bool {
    is_location_channel
        || selected_private_peer.is_some_and(|p| p.starts_with("nostr_") || p.starts_with("nostr:"))
}

fn base_command_catalog() -> Vec<CommandSuggestion> {
    vec![
        CommandSuggestion {
            command: "/block".into(),
            aliases: vec!["/ban".into()],
            syntax: Some("[nickname]".into()),
            description: "block or list blocked peers".into(),
        },
        CommandSuggestion {
            command: "/channels".into(),
            aliases: Vec::new(),
            syntax: None,
            description: "show all discovered channels".into(),
        },
        CommandSuggestion {
            command: "/clear".into(),
            aliases: Vec::new(),
            syntax: None,
            description: "clear chat messages".into(),
        },
        CommandSuggestion {
            command: "/group".into(),
            aliases: Vec::new(),
            syntax: Some("<create|invite|remove|leave|list>".into()),
            description: "manage private groups".into(),
        },
        CommandSuggestion {
            command: "/hug".into(),
            aliases: Vec::new(),
            syntax: Some("<nickname>".into()),
            description: "send someone a warm hug".into(),
        },
        CommandSuggestion {
            command: "/j".into(),
            aliases: vec!["/join".into()],
            syntax: Some("<channel> [password]".into()),
            description: "join or create a channel".into(),
        },
        CommandSuggestion {
            command: "/m".into(),
            aliases: vec!["/msg".into()],
            syntax: Some("<nickname> [message]".into()),
            description: "send private message".into(),
        },
        CommandSuggestion {
            command: "/pay".into(),
            aliases: Vec::new(),
            syntax: Some("<token> [public]".into()),
            description: "send a Cashu ecash token".into(),
        },
        CommandSuggestion {
            command: "/slap".into(),
            aliases: Vec::new(),
            syntax: Some("<nickname>".into()),
            description: "slap someone with a trout".into(),
        },
        CommandSuggestion {
            command: "/unblock".into(),
            aliases: Vec::new(),
            syntax: Some("<nickname>".into()),
            description: "unblock a peer".into(),
        },
        CommandSuggestion {
            command: "/w".into(),
            aliases: vec!["/who".into()],
            syntax: None,
            description: "see who's online".into(),
        },
    ]
}

fn channel_command_catalog() -> Vec<CommandSuggestion> {
    vec![CommandSuggestion {
        command: "/pass".into(),
        aliases: Vec::new(),
        syntax: Some("[password]".into()),
        description: "change channel password".into(),
    }]
}

/// Computes context-aware slash-command autocomplete suggestions sorted alphabetically.
pub fn command_suggestions(
    input: &str,
    in_named_channel: bool,
    is_location_channel: bool,
    selected_private_peer: Option<&str>,
) -> Vec<CommandSuggestion> {
    if !input.starts_with('/') {
        return Vec::new();
    }
    let query = input.to_lowercase();
    let is_public_geohash = selected_private_peer.is_none() && is_location_channel;
    let is_geohash_context = is_geohash_command_context(is_location_channel, selected_private_peer);

    let mut all = base_command_catalog();
    if in_named_channel {
        all.extend(channel_command_catalog());
    }

    let mut filtered: Vec<CommandSuggestion> = all
        .into_iter()
        .filter(|cmd| {
            !(is_public_geohash && cmd.command == "/pay")
                && !(is_geohash_context && cmd.command == "/group")
        })
        .filter(|cmd| {
            cmd.command.starts_with(&query)
                || cmd.aliases.iter().any(|alias| alias.starts_with(&query))
        })
        .collect();
    bitchat_wire::compact_sort_unstable_by(&mut filtered, |a, b| a.command.cmp(&b.command));
    filtered
}

/// Splits a trailing `#xxxx` 4-hex-digit disambiguator suffix from a display name.
pub fn split_nickname_suffix(name: &str) -> (&str, &str) {
    let bytes = name.as_bytes();
    if bytes.len() <= 5 {
        return (name, "");
    }
    let split_at = bytes.len() - 5;
    if !name.is_char_boundary(split_at) || name[..split_at].trim().is_empty() {
        return (name, "");
    }
    let suffix = &bytes[split_at..];
    if suffix[0] == b'#' && suffix[1..].iter().all(|b| b.is_ascii_hexdigit()) {
        (&name[..split_at], &name[split_at..])
    } else {
        (name, "")
    }
}

/// Returns `true` for bare `anon` / `anon#abcd` unannounced geohash labels.
/// Names like `anon1234`, `anonymous`, or `anonracer` return `false`.
pub fn is_unannounced_nickname(display_name: &str) -> bool {
    let (base, _) = split_nickname_suffix(display_name.trim());
    base.eq_ignore_ascii_case("anon")
}

/// Extracts the active `@mention` prefix query at the end of `input`, or `None` if no
/// open `@mention` token is being typed (or if a space follows the last `@`).
pub fn extract_mention_query(input: &str) -> Option<String> {
    let at_index = input.rfind('@')?;
    let after = &input[at_index + 1..];
    if after.contains(' ') {
        return None;
    }
    Some(after.to_owned())
}

/// Replaces the trailing `@...` mention token in `current_text` with `@<nickname> `.
pub fn apply_mention_suggestion(current_text: &str, nickname: &str) -> String {
    match current_text.rfind('@') {
        Some(at_index) => format!("{}@{nickname} ", &current_text[..at_index]),
        None => format!("{current_text}@{nickname} "),
    }
}

/// Filters, deduplicates (case-insensitively), and sorts mention autocomplete candidates.
pub fn filter_mention_candidates(candidates: &[String], query: &str) -> Vec<String> {
    let query_lower = query.to_lowercase();
    let mut seen = HashSet::new();
    let mut out: Vec<String> = Vec::new();
    for raw in candidates {
        let trimmed = raw.trim();
        if trimmed.is_empty() || is_unannounced_nickname(trimmed) {
            continue;
        }
        let lower = trimmed.to_lowercase();
        if !lower.starts_with(&query_lower) {
            continue;
        }
        if seen.insert(lower) {
            out.push(trimmed.to_owned());
        }
    }
    bitchat_wire::compact_sort_unstable_by(&mut out, |a, b| {
        a.to_lowercase().cmp(&b.to_lowercase())
    });
    out
}

// ---------------------------------------------------------------------------
// Mid-String UTF-16 Composer Mention & Command Suggestions
// ---------------------------------------------------------------------------

/// Active `@mention` being typed around the cursor (UTF-16 code unit indices `[start_utf16, end_utf16)`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MentionQuery {
    pub start_utf16: u32,
    pub end_utf16: u32,
    pub query: String,
}

/// Resulting composer text and collapsed UTF-16 cursor index after completing or appending a mention.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MentionEditResult {
    pub text: String,
    pub cursor_utf16: u32,
}

/// Conversation context determining which slash commands are available in the composer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ComposerCommandContext {
    pub is_channel: bool,
    pub is_private: bool,
    pub is_location: bool,
}

/// Rich composer command suggestion including listing vs chosen next-step state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ComposerCommandSuggestion {
    pub command: String,
    pub aliases: Vec<String>,
    pub syntax: Option<String>,
    pub description: String,
    pub is_listed: bool,
    pub is_chosen: bool,
}

pub(crate) fn utf16_offset_to_byte(text: &str, target_utf16: u32) -> Option<usize> {
    let mut u16_pos = 0u32;
    for (byte_idx, ch) in text.char_indices() {
        if u16_pos == target_utf16 {
            return Some(byte_idx);
        }
        let step = ch.len_utf16() as u32;
        if u16_pos + step > target_utf16 {
            // Target landed inside a surrogate pair; not a valid UTF-8 boundary.
            return None;
        }
        u16_pos += step;
    }
    (u16_pos == target_utf16).then_some(text.len())
}

fn byte_to_utf16_offset(text: &str, byte_idx: usize) -> u32 {
    text[..byte_idx].chars().map(|c| c.len_utf16() as u32).sum()
}

#[inline]
fn is_mention_whitespace(ch: char) -> bool {
    if ch.is_ascii() {
        ch.is_ascii_whitespace() || ch == '\x0b'
    } else {
        ch.is_whitespace()
    }
}

#[inline]
fn is_mention_alnum(ch: char) -> bool {
    if ch.is_ascii() {
        ch.is_ascii_alphanumeric()
    } else {
        ch.is_alphanumeric()
    }
}

/// Allocation-free mention span detector backing `mention_query_at_utf16`.
/// Returns `(start_utf16, end_utf16, at_byte, cursor_byte)` when the cursor is inside a valid
/// `@mention` token.
pub(crate) fn mention_span_at_utf16_with<F, G>(
    text: &str,
    sel_start_utf16: u32,
    sel_end_utf16: u32,
    is_ws: F,
    is_alnum: G,
) -> Option<(u32, u32, usize, usize)>
where
    F: Fn(char) -> bool,
    G: Fn(char) -> bool,
{
    if sel_start_utf16 != sel_end_utf16 {
        return None;
    }
    let cursor_byte = utf16_offset_to_byte(text, sel_start_utf16)?;

    // Walk backwards from cursor to find `@`, aborting on whitespace.
    let mut at_byte: Option<usize> = None;
    for (byte_idx, ch) in text[..cursor_byte].char_indices().rev() {
        if ch == '@' {
            at_byte = Some(byte_idx);
            break;
        }
        if is_ws(ch) {
            return None;
        }
    }
    let at_byte = at_byte?;

    // Reject `@` preceded by letter/digit/`_`.
    if at_byte > 0 {
        if let Some(prev) = text[..at_byte].chars().next_back() {
            if is_alnum(prev) || prev == '_' {
                return None;
            }
        }
    }

    // Walk forward from cursor across mention continuation chars (`alnum | '_' | '#'`).
    let mut end_byte = cursor_byte;
    for ch in text[cursor_byte..].chars() {
        if is_alnum(ch) || ch == '_' || ch == '#' {
            end_byte += ch.len_utf8();
        } else {
            break;
        }
    }

    Some((
        byte_to_utf16_offset(text, at_byte),
        byte_to_utf16_offset(text, end_byte),
        at_byte,
        cursor_byte,
    ))
}

/// Detects the active `@mention` query surrounding a collapsed UTF-16 cursor anywhere in `text`.
///
/// - Returns `None` when a selection range is non-empty (`sel_start_utf16 != sel_end_utf16`) or
///   the cursor lands mid-surrogate-pair or out of bounds.
/// - Rejects `@` inside a word (e.g. `someone@example.com`).
/// - Extends `end_utf16` forward across `[alnum | '_' | '#']` so editing mid-word replaces the
///   entire partial mention token cleanly.
pub fn mention_query_at_utf16(
    text: &str,
    sel_start_utf16: u32,
    sel_end_utf16: u32,
) -> Option<MentionQuery> {
    let (start_utf16, end_utf16, at_byte, cursor_byte) = mention_span_at_utf16_with(
        text,
        sel_start_utf16,
        sel_end_utf16,
        is_mention_whitespace,
        is_mention_alnum,
    )?;
    Some(MentionQuery {
        start_utf16,
        end_utf16,
        query: text[at_byte + 1..cursor_byte].to_owned(),
    })
}

/// Replaces the `[start_utf16, end_utf16)` span with `@<nickname>` plus one trailing space
/// (avoiding double spaces when `after` already starts with `' '`) and positions the cursor right
/// after that space.
pub fn complete_mention_utf16(
    text: &str,
    start_utf16: u32,
    end_utf16: u32,
    nickname: &str,
) -> Option<MentionEditResult> {
    if start_utf16 > end_utf16 {
        return None;
    }
    let start_byte = utf16_offset_to_byte(text, start_utf16)?;
    let end_byte = utf16_offset_to_byte(text, end_utf16)?;
    let before = &text[..start_byte];
    let after = &text[end_byte..];
    let needs_space = !after.starts_with(' ');
    let mut new_text = String::with_capacity(
        before.len() + 1 + nickname.len() + usize::from(needs_space) + after.len(),
    );
    new_text.push_str(before);
    new_text.push('@');
    new_text.push_str(nickname);
    if needs_space {
        new_text.push(' ');
    }
    new_text.push_str(after);
    let mention_u16: u32 =
        1u32.saturating_add(nickname.chars().map(|c| c.len_utf16() as u32).sum());
    Some(MentionEditResult {
        text: new_text,
        cursor_utf16: start_utf16.saturating_add(mention_u16).saturating_add(1),
    })
}

/// Appends `@<nickname> ` to `text` (inserting a separating space when needed) and puts the cursor
/// at the end of the resulting string.
pub fn append_mention_utf16(text: &str, nickname: &str) -> MentionEditResult {
    let needs_sep = !text.is_empty() && !text.chars().next_back().is_some_and(char::is_whitespace);
    let mut new_text =
        String::with_capacity(text.len() + usize::from(needs_sep) + 1 + nickname.len() + 1);
    new_text.push_str(text);
    if needs_sep {
        new_text.push(' ');
    }
    new_text.push('@');
    new_text.push_str(nickname);
    new_text.push(' ');
    let cursor_utf16: u32 = new_text.chars().map(|c| c.len_utf16() as u32).sum();
    MentionEditResult {
        text: new_text,
        cursor_utf16,
    }
}

/// Filters, deduplicates (case-insensitively, preserving first casing), excludes blank &
/// unannounced `anon`/`anon#xxxx` names, matches substrings case-insensitively, and stably places
/// prefix matches ahead of non-prefix substring matches while preserving caller order within each
/// group.
pub fn rank_mention_candidates(candidates: &[String], query: &str) -> Vec<String> {
    let query_lower = query.to_lowercase();
    let mut seen = HashSet::new();
    let mut starting = Vec::new();
    let mut containing = Vec::new();

    for raw in candidates {
        let trimmed = raw.trim();
        if trimmed.is_empty() || is_unannounced_nickname(trimmed) {
            continue;
        }
        let lower = trimmed.to_lowercase();
        if !lower.contains(&query_lower) {
            continue;
        }
        if !seen.insert(lower.clone()) {
            continue;
        }
        if lower.starts_with(&query_lower) {
            starting.push(trimmed.to_owned());
        } else {
            containing.push(trimmed.to_owned());
        }
    }

    starting.extend(containing);
    starting
}

fn composer_catalog(context: ComposerCommandContext) -> Vec<ComposerCommandSuggestion> {
    let mut all = vec![
        ComposerCommandSuggestion {
            command: "/clear".into(),
            aliases: Vec::new(),
            syntax: None,
            description: "clear chat messages".into(),
            is_listed: true,
            is_chosen: false,
        },
        ComposerCommandSuggestion {
            command: "/hug".into(),
            aliases: Vec::new(),
            syntax: Some("<nickname>".into()),
            description: "send someone a warm hug".into(),
            is_listed: true,
            is_chosen: false,
        },
        ComposerCommandSuggestion {
            command: "/j".into(),
            aliases: vec!["/join".into()],
            syntax: Some("<channel> [password]".into()),
            description: "join or create a channel".into(),
            is_listed: true,
            is_chosen: false,
        },
        ComposerCommandSuggestion {
            command: "/pay".into(),
            aliases: Vec::new(),
            syntax: Some("<token> [public]".into()),
            description: "send a Cashu ecash token".into(),
            is_listed: true,
            is_chosen: false,
        },
        ComposerCommandSuggestion {
            command: "/slap".into(),
            aliases: Vec::new(),
            syntax: Some("<nickname>".into()),
            description: "slap someone with a trout".into(),
            is_listed: true,
            is_chosen: false,
        },
        ComposerCommandSuggestion {
            command: "/unblock".into(),
            aliases: Vec::new(),
            syntax: Some("<nickname>".into()),
            description: "unblock a peer".into(),
            is_listed: true,
            is_chosen: false,
        },
        ComposerCommandSuggestion {
            command: "/block".into(),
            aliases: vec!["/ban".into()],
            syntax: Some("[nickname]".into()),
            description: "block or list blocked peers".into(),
            is_listed: false,
            is_chosen: false,
        },
        ComposerCommandSuggestion {
            command: "/channels".into(),
            aliases: Vec::new(),
            syntax: None,
            description: "show all discovered channels".into(),
            is_listed: false,
            is_chosen: false,
        },
        ComposerCommandSuggestion {
            command: "/group".into(),
            aliases: Vec::new(),
            syntax: Some("<create|invite|remove|leave|list>".into()),
            description: "manage private groups".into(),
            is_listed: false,
            is_chosen: false,
        },
        ComposerCommandSuggestion {
            command: "/m".into(),
            aliases: vec!["/msg".into()],
            syntax: Some("<nickname> [message]".into()),
            description: "send private message".into(),
            is_listed: false,
            is_chosen: false,
        },
        ComposerCommandSuggestion {
            command: "/w".into(),
            aliases: vec!["/who".into()],
            syntax: None,
            description: "see who's online".into(),
            is_listed: false,
            is_chosen: false,
        },
    ];
    if context.is_channel {
        all.push(ComposerCommandSuggestion {
            command: "/pass".into(),
            aliases: Vec::new(),
            syntax: Some("[password]".into()),
            description: "change channel password".into(),
            is_listed: true,
            is_chosen: false,
        });
    }
    all.retain(|cmd| {
        !(cmd.command == "/pay" && !context.is_private && context.is_location)
            && !(cmd.command == "/group" && context.is_location)
    });
    all
}

/// Computes composer slash-command suggestions with `is_listed` / `is_chosen` trailing-space
/// semantics matching Android `ComposerSuggestions.suggestCommands`.
pub fn composer_command_suggestions(
    input: &str,
    context: ComposerCommandContext,
) -> Vec<ComposerCommandSuggestion> {
    if !input.starts_with('/') {
        return Vec::new();
    }
    let typed = input.to_lowercase();
    let word = typed.trim_end();
    let catalog = composer_catalog(context);

    if typed != word && !word.contains(' ') {
        return catalog
            .into_iter()
            .filter(|cmd| cmd.command == word || cmd.aliases.iter().any(|a| a == word))
            .map(|mut cmd| {
                cmd.is_chosen = true;
                cmd
            })
            .collect();
    }

    let mut listed: Vec<ComposerCommandSuggestion> = catalog
        .into_iter()
        .filter(|cmd| {
            cmd.is_listed
                && (cmd.command.starts_with(&typed)
                    || cmd.aliases.iter().any(|a| a.starts_with(&typed)))
        })
        .collect();
    bitchat_wire::compact_sort_unstable_by(&mut listed, |a, b| a.command.cmp(&b.command));
    listed
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_slash_commands_matches_irc_semantics() {
        assert_eq!(parse_slash_command("hello"), None);
        assert_eq!(parse_slash_command(" /clear"), None);

        assert_eq!(
            parse_slash_command("/JOIN backchannel secret123"),
            Some(ParsedSlashCommand::Join {
                channel: Some("#backchannel".into()),
                password: Some("secret123".into()),
            })
        );
        assert_eq!(
            parse_slash_command("/j #already"),
            Some(ParsedSlashCommand::Join {
                channel: Some("#already".into()),
                password: None,
            })
        );
        assert_eq!(
            parse_slash_command("/msg @alice   hello   mesh world"),
            Some(ParsedSlashCommand::Message {
                target: Some("alice".into()),
                message: Some("hello   mesh world".into()),
            })
        );
        assert_eq!(
            parse_slash_command("/pay cashuA123 PUBLIC"),
            Some(ParsedSlashCommand::Pay {
                raw_token: Some("cashuA123".into()),
                public_confirmed: true,
            })
        );
        assert_eq!(
            parse_slash_command("/pay"),
            Some(ParsedSlashCommand::Pay {
                raw_token: None,
                public_confirmed: false,
            })
        );
        assert_eq!(
            parse_slash_command("/ban @anon#a1b2"),
            Some(ParsedSlashCommand::Block {
                target: Some("anon#a1b2".into()),
            })
        );
        assert_eq!(
            parse_slash_command("/block"),
            Some(ParsedSlashCommand::Block { target: None })
        );
        assert_eq!(
            parse_slash_command("/pass newpass"),
            Some(ParsedSlashCommand::Pass {
                password: Some("newpass".into()),
            })
        );
        assert_eq!(
            parse_slash_command("/pass too many args"),
            Some(ParsedSlashCommand::Pass { password: None })
        );
        assert_eq!(
            parse_slash_command("/group create Crew Alpha"),
            Some(ParsedSlashCommand::Group {
                arguments: vec!["create".into(), "Crew".into(), "Alpha".into()],
            })
        );
        assert_eq!(
            parse_slash_command("/WTFJoin foo"),
            Some(ParsedSlashCommand::Unknown {
                command: "/wtfjoin".into(),
            })
        );
    }

    #[test]
    fn command_suggestions_filter_by_context_and_alias() {
        assert!(command_suggestions("hello", false, false, None).is_empty());

        let join_sugg = command_suggestions("/jo", false, false, None);
        assert_eq!(join_sugg.len(), 1);
        assert_eq!(join_sugg[0].command, "/j");
        assert_eq!(join_sugg[0].syntax.as_deref(), Some("<channel> [password]"));

        // Public geohash hides both /pay and /group
        let geo_all = command_suggestions("/", false, true, None);
        assert!(geo_all
            .iter()
            .all(|c| c.command != "/pay" && c.command != "/group"));

        // Nostr DM allows /pay but hides /group
        let nostr_dm = command_suggestions("/", false, false, Some("nostr_0123456789abcdef"));
        assert!(nostr_dm.iter().any(|c| c.command == "/pay"));
        assert!(nostr_dm.iter().all(|c| c.command != "/group"));

        // Named channel adds /pass, and nothing the parser does not know
        let chan = command_suggestions("/", true, false, None);
        assert!(chan.iter().any(|c| c.command == "/pass"));
        for suggestion in &chan {
            for name in suggestion.aliases.iter().chain([&suggestion.command]) {
                assert!(
                    !matches!(
                        parse_slash_command(name),
                        Some(ParsedSlashCommand::Unknown { .. })
                    ),
                    "{name}"
                );
            }
        }
    }

    #[test]
    fn nickname_commands_accept_names_with_spaces() {
        let name = || Some("Ada Lovelace".to_string());
        assert_eq!(
            parse_slash_command("/hug @Ada  Lovelace "),
            Some(ParsedSlashCommand::Hug { target: name() })
        );
        assert_eq!(
            parse_slash_command("/slap Ada Lovelace"),
            Some(ParsedSlashCommand::Slap { target: name() })
        );
        assert_eq!(
            parse_slash_command("/unblock @Ada Lovelace"),
            Some(ParsedSlashCommand::Unblock { target: name() })
        );
        assert_eq!(
            parse_slash_command("/ban @Ada Lovelace"),
            Some(ParsedSlashCommand::Block { target: name() })
        );
        for bare in ["/hug", "/hug @", "/hug  "] {
            assert_eq!(
                parse_slash_command(bare),
                Some(ParsedSlashCommand::Hug { target: None })
            );
        }
        assert_eq!(parse_slash_command("/WHO"), Some(ParsedSlashCommand::Who));
    }

    #[test]
    fn mention_query_apply_and_candidate_filtering() {
        assert_eq!(extract_mention_query("hi @al"), Some("al".into()));
        assert_eq!(extract_mention_query("hi @"), Some(String::new()));
        assert_eq!(extract_mention_query("hi @al "), None);
        assert_eq!(extract_mention_query("hello"), None);

        assert_eq!(apply_mention_suggestion("hey @al", "alice"), "hey @alice ");
        assert_eq!(apply_mention_suggestion("hey ", "alice"), "hey @alice ");

        assert!(is_unannounced_nickname("anon"));
        assert!(is_unannounced_nickname("ANON#a1B2"));
        assert!(!is_unannounced_nickname("anon1234"));
        assert!(!is_unannounced_nickname("anonymous"));

        let candidates = vec![
            "  anon  ".into(),
            "anon#dead".into(),
            "Anon1234".into(),
            "alice".into(),
            "ALICE".into(),
            "alex".into(),
            "bob".into(),
        ];
        assert_eq!(
            filter_mention_candidates(&candidates, "a"),
            vec!["alex", "alice", "Anon1234"]
        );
    }

    #[test]
    fn mid_string_utf16_mentions_ranking_and_composer_commands() {
        // Surrogate pair emoji (`🔥` = 2 UTF-16 units) before `@al|ic` mid-string.
        let s = "🔥 @alic how";
        // "🔥 " = 3 UTF-16 units, "@al" ends at 6, "@alic" ends at 8.
        let q = mention_query_at_utf16(s, 6, 6).expect("query");
        assert_eq!(
            q,
            MentionQuery {
                start_utf16: 3,
                end_utf16: 8,
                query: "al".into(),
            }
        );
        // Non-collapsed selection -> None.
        assert_eq!(mention_query_at_utf16(s, 4, 6), None);
        // Mid-surrogate-pair cursor -> None.
        assert_eq!(mention_query_at_utf16(s, 1, 1), None);
        // Complete mid-string without double space.
        let completed = complete_mention_utf16(s, q.start_utf16, q.end_utf16, "alice").unwrap();
        assert_eq!(completed.text, "🔥 @alice how");
        assert_eq!(completed.cursor_utf16, 10);

        let appended = append_mention_utf16("hello", "alice");
        assert_eq!(appended.text, "hello @alice ");
        assert_eq!(appended.cursor_utf16, 13);

        // Prefix-first stable partition preserving caller order.
        let ranked = rank_mention_candidates(
            &["zara".into(), "eliza".into(), "bob".into(), "zed".into()],
            "z",
        );
        assert_eq!(ranked, vec!["zara", "zed", "eliza"]);

        // Composer commands: listed vs chosen next-step on trailing space.
        let base_cmds: Vec<String> =
            composer_command_suggestions("/", ComposerCommandContext::default())
                .into_iter()
                .map(|c| c.command)
                .collect();
        assert_eq!(
            base_cmds,
            vec!["/clear", "/hug", "/j", "/pay", "/slap", "/unblock"]
        );
        let chosen = composer_command_suggestions("/ban ", ComposerCommandContext::default());
        assert_eq!(chosen.len(), 1);
        assert_eq!(chosen[0].command, "/block");
        assert!(chosen[0].is_chosen);
        assert!(
            composer_command_suggestions("/hug a", ComposerCommandContext::default()).is_empty()
        );
    }
}
