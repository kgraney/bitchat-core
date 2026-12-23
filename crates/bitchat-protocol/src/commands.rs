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
    filtered.sort_by(|a, b| a.command.cmp(&b.command));
    filtered
}

/// Splits a trailing `#xxxx` 4-hex-digit disambiguator suffix from a display name.
pub fn split_nickname_suffix(name: &str) -> (&str, &str) {
    let bytes = name.as_bytes();
    if bytes.len() < 5 {
        return (name, "");
    }
    let split_at = bytes.len() - 5;
    if !name.is_char_boundary(split_at) {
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
    out.sort_by_key(|a| a.to_lowercase());
    out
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
}
