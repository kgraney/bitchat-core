//! Cross-platform media MIME allowlist, magic-byte validation, filename sanitization,
//! and UTC privacy-preserving outgoing media filenames.
//!
//! Shared across iOS (`MimeType.swift`, `OutgoingMediaFilename.swift`, `BLEFileTransferPolicy.swift`,
//! `BitchatMessage+Media.swift`) and Android (`FileUtils.kt`, `VoiceRecorder.kt`, `ImageUtils.kt`).

use crate::file_packet::FilePacket;
use crate::limits::file_transfer_limits;

/// Maximum allowed sanitized filename length in bytes.
pub const MAX_MEDIA_FILENAME_BYTES: usize = 255;

/// Broad UI/storage media category for an allowed MIME type.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MediaCategory {
    Audio,
    Image,
    File,
}

impl MediaCategory {
    /// Canonical wire/UI chat preview prefix (ends with a space).
    pub const fn message_prefix(self) -> &'static str {
        match self {
            Self::Audio => "[voice] ",
            Self::Image => "[image] ",
            Self::File => "[file] ",
        }
    }

    /// Canonical storage subdirectory name.
    pub const fn media_dir(self) -> &'static str {
        match self {
            Self::Audio => "voicenotes",
            Self::Image => "images",
            Self::File => "files",
        }
    }
}

/// Canonical allowlisted MIME types accepted on BitChat file transfers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AllowedMimeType {
    ImageJpeg,
    ImagePng,
    ImageGif,
    ImageWebp,
    AudioMp4,
    AudioM4a,
    AudioAac,
    AudioMpeg,
    AudioWav,
    AudioOgg,
    ApplicationPdf,
    ApplicationOctetStream,
}

impl AllowedMimeType {
    /// All canonical allowlisted MIME types.
    pub const ALL: [Self; 12] = [
        Self::ImageJpeg,
        Self::ImagePng,
        Self::ImageGif,
        Self::ImageWebp,
        Self::AudioMp4,
        Self::AudioM4a,
        Self::AudioAac,
        Self::AudioMpeg,
        Self::AudioWav,
        Self::AudioOgg,
        Self::ApplicationPdf,
        Self::ApplicationOctetStream,
    ];

    /// Parses and normalizes a MIME string (trimmed, ASCII-lowercased, parameters stripped)
    /// against the strict cross-platform allowlist.
    pub fn parse(raw: &str) -> Option<Self> {
        let base = raw.split(';').next().unwrap_or(raw).trim();
        if base.is_empty() {
            return None;
        }
        let lower = base.to_ascii_lowercase();
        match lower.as_str() {
            "image/jpeg" | "image/jpg" => Some(Self::ImageJpeg),
            "image/png" => Some(Self::ImagePng),
            "image/gif" => Some(Self::ImageGif),
            "image/webp" => Some(Self::ImageWebp),
            "audio/mp4" => Some(Self::AudioMp4),
            "audio/m4a" | "audio/x-m4a" => Some(Self::AudioM4a),
            "audio/aac" => Some(Self::AudioAac),
            "audio/mpeg" | "audio/mp3" => Some(Self::AudioMpeg),
            "audio/wav" | "audio/x-wav" => Some(Self::AudioWav),
            "audio/ogg" => Some(Self::AudioOgg),
            "application/pdf" => Some(Self::ApplicationPdf),
            "application/octet-stream" => Some(Self::ApplicationOctetStream),
            _ => None,
        }
    }

    /// Canonical lowercase MIME string.
    pub const fn mime_string(self) -> &'static str {
        match self {
            Self::ImageJpeg => "image/jpeg",
            Self::ImagePng => "image/png",
            Self::ImageGif => "image/gif",
            Self::ImageWebp => "image/webp",
            Self::AudioMp4 => "audio/mp4",
            Self::AudioM4a => "audio/m4a",
            Self::AudioAac => "audio/aac",
            Self::AudioMpeg => "audio/mpeg",
            Self::AudioWav => "audio/wav",
            Self::AudioOgg => "audio/ogg",
            Self::ApplicationPdf => "application/pdf",
            Self::ApplicationOctetStream => "application/octet-stream",
        }
    }

    /// Default file extension without leading dot.
    pub const fn default_extension(self) -> &'static str {
        match self {
            Self::ImageJpeg => "jpg",
            Self::ImagePng => "png",
            Self::ImageGif => "gif",
            Self::ImageWebp => "webp",
            Self::AudioMp4 | Self::AudioM4a | Self::AudioAac => "m4a",
            Self::AudioMpeg => "mp3",
            Self::AudioWav => "wav",
            Self::AudioOgg => "ogg",
            Self::ApplicationPdf => "pdf",
            Self::ApplicationOctetStream => "bin",
        }
    }

    /// Safe lowercase file extensions permitted for this validated MIME type.
    pub const fn allowed_extensions(self) -> &'static [&'static str] {
        match self {
            Self::ImageJpeg => &["jpg", "jpeg"],
            Self::ImagePng => &["png"],
            Self::ImageGif => &["gif"],
            Self::ImageWebp => &["webp"],
            Self::AudioMp4 => &["m4a", "mp4"],
            Self::AudioM4a => &["m4a"],
            Self::AudioAac => &["aac", "m4a"],
            Self::AudioMpeg => &["mp3"],
            Self::AudioWav => &["wav"],
            Self::AudioOgg => &["ogg"],
            Self::ApplicationPdf => &["pdf"],
            Self::ApplicationOctetStream => &["bin", "txt"],
        }
    }

    /// Media category (`Audio`, `Image`, or `File`).
    pub const fn category(self) -> MediaCategory {
        match self {
            Self::ImageJpeg | Self::ImagePng | Self::ImageGif | Self::ImageWebp => {
                MediaCategory::Image
            }
            Self::AudioMp4
            | Self::AudioM4a
            | Self::AudioAac
            | Self::AudioMpeg
            | Self::AudioWav
            | Self::AudioOgg => MediaCategory::Audio,
            Self::ApplicationPdf | Self::ApplicationOctetStream => MediaCategory::File,
        }
    }

    /// Verifies that `data` is non-empty and begins with a valid container/magic signature
    /// matching this MIME type.
    pub fn matches_magic_bytes(self, data: &[u8]) -> bool {
        if data.is_empty() {
            return false;
        }
        match self {
            Self::ApplicationOctetStream => true,
            Self::ImageJpeg => {
                data.len() >= 3 && data[0] == 0xFF && data[1] == 0xD8 && data[2] == 0xFF
            }
            Self::ImagePng => {
                data.len() >= 8 && data[..8] == [0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A]
            }
            Self::ImageGif => {
                data.len() >= 6
                    && &data[..4] == b"GIF8"
                    && (data[4] == b'7' || data[4] == b'9')
                    && data[5] == b'a'
            }
            Self::ImageWebp => data.len() >= 12 && &data[..4] == b"RIFF" && &data[8..12] == b"WEBP",
            Self::AudioMp4 | Self::AudioM4a => matches_isobmff(data),
            Self::AudioAac => matches_adts_aac(data) || matches_isobmff(data),
            Self::AudioMpeg => {
                (data.len() >= 3 && &data[..3] == b"ID3")
                    || (data.len() >= 2 && data[0] == 0xFF && (data[1] & 0xE0) == 0xE0)
            }
            Self::AudioWav => data.len() >= 12 && &data[..4] == b"RIFF" && &data[8..12] == b"WAVE",
            Self::AudioOgg => data.len() >= 4 && &data[..4] == b"OggS",
            Self::ApplicationPdf => data.len() >= 4 && &data[..4] == b"%PDF",
        }
    }
}

/// ISO Base Media File Format (`ftyp` box) used by `.m4a` and `.mp4` audio.
pub fn matches_isobmff(data: &[u8]) -> bool {
    if data.len() < 12 {
        return false;
    }
    if &data[4..8] != b"ftyp" {
        return false;
    }
    let box_size = u32::from_be_bytes([data[0], data[1], data[2], data[3]]);
    if box_size == 1 {
        // Extended 64-bit box header: 4-byte size(1) + 4-byte 'ftyp' + 8-byte largesize + >=4-byte brand.
        if data.len() < 20 {
            return false;
        }
        let large_size = u64::from_be_bytes([
            data[8], data[9], data[10], data[11], data[12], data[13], data[14], data[15],
        ]);
        return large_size >= 20 && large_size <= data.len() as u64;
    }
    let size = box_size as usize;
    size >= 12 && size <= data.len()
}

/// ADTS-framed AAC: 12-bit syncword (`0xFFF`) with MPEG layer bits `00` and frame length `>= 7`.
pub fn matches_adts_aac(data: &[u8]) -> bool {
    if data.len() < 7 {
        return false;
    }
    if data[0] != 0xFF || (data[1] & 0xF6) != 0xF0 {
        return false;
    }
    let frame_len =
        (((data[3] & 0x03) as usize) << 11) | ((data[4] as usize) << 3) | ((data[5] as usize) >> 5);
    frame_len >= 7 && frame_len <= data.len()
}

/// Reason an inbound [`FilePacket`] was rejected prior to disk persistence or gossip caching.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IncomingFileRejection {
    EmptyPayload,
    PayloadTooLarge { bytes: usize },
    UnsupportedMime { mime_type: Option<String> },
    MagicMismatch { mime: AllowedMimeType },
}

/// Validates an inbound [`FilePacket`] for size bounds, MIME allowlist, and magic-byte match.
pub fn validate_incoming_file_packet(
    file: &FilePacket,
) -> Result<AllowedMimeType, IncomingFileRejection> {
    if file.content.is_empty() {
        return Err(IncomingFileRejection::EmptyPayload);
    }
    if file.content.len() > file_transfer_limits::MAX_PAYLOAD_BYTES {
        return Err(IncomingFileRejection::PayloadTooLarge {
            bytes: file.content.len(),
        });
    }
    let Some(mime) = file.mime_type.as_deref().and_then(AllowedMimeType::parse) else {
        return Err(IncomingFileRejection::UnsupportedMime {
            mime_type: file.mime_type.clone(),
        });
    };
    if !mime.matches_magic_bytes(&file.content) {
        return Err(IncomingFileRejection::MagicMismatch { mime });
    }
    Ok(mime)
}

/// Returns `true` iff `name` is a single safe basename with no path separators, traversal
/// segments (`.` / `..`), leading dot, NUL/control characters, or oversized length.
pub fn is_safe_media_filename(name: &str) -> bool {
    if name.is_empty() || name.len() > MAX_MEDIA_FILENAME_BYTES {
        return false;
    }
    if name == "." || name == ".." || name.starts_with('.') {
        return false;
    }
    !name.chars().any(|c| {
        c == '/'
            || c == '\\'
            || c == '\0'
            || c.is_ascii_control()
            || ('\u{0080}'..='\u{009F}').contains(&c)
    })
}

/// Sanitizes an untrusted wire filename into a single traversal-safe filename with a canonical
/// extension derived from `mime` when no extension is present.
pub fn sanitize_incoming_filename(raw: Option<&str>, mime: AllowedMimeType) -> String {
    let default_stem = match mime.category() {
        MediaCategory::Image => "img",
        MediaCategory::Audio => "voice",
        MediaCategory::File => "file",
    };

    // Strip any path prefix before sanitizing characters so `../../etc/passwd` keeps only `passwd`.
    let candidate = raw
        .unwrap_or("")
        .trim()
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or("");

    let cleaned: String = candidate
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-') {
                c
            } else {
                '_'
            }
        })
        .collect();

    // Prevent hidden dotfiles, `.` / `..`, trailing dots, or empty names in O(N) time.
    // Every byte in `cleaned` is guaranteed ASCII (`[A-Za-z0-9._-]`), so byte slicing is exact
    // and avoids UTF-8 pattern-searcher overhead (including CBMC/Kani loop unwinding).
    fn trim_dots(s: &str) -> &str {
        let bytes = s.as_bytes();
        let mut start = 0;
        let mut end = bytes.len();
        while start < end && bytes[start] == b'.' {
            start += 1;
        }
        while end > start && bytes[end - 1] == b'.' {
            end -= 1;
        }
        &s[start..end]
    }
    fn trim_end_dots(s: &str) -> &str {
        let bytes = s.as_bytes();
        let mut end = bytes.len();
        while end > 0 && bytes[end - 1] == b'.' {
            end -= 1;
        }
        &s[..end]
    }

    let trimmed = trim_dots(&cleaned);
    let allowed = mime.allowed_extensions();
    let last_dot = {
        let bytes = trimmed.as_bytes();
        let mut idx = bytes.len();
        let mut found = None;
        while idx > 0 {
            idx -= 1;
            if bytes[idx] == b'.' {
                found = Some(idx);
                break;
            }
        }
        found
    };
    let (raw_stem, safe_ext) = match last_dot {
        Some(dot) => {
            let s = &trimmed[..dot];
            let e = &trimmed[dot + 1..];
            let mut matched = None;
            for &a in allowed {
                if a.eq_ignore_ascii_case(e) {
                    matched = Some(a);
                    break;
                }
            }
            if let Some(ext) = matched {
                (trim_dots(s), ext)
            } else {
                // Reject arbitrary attacker-controlled extensions (.html, .svg, .apk, etc.)
                // by keeping the stem and assigning the validated MIME default extension.
                (trim_dots(s), mime.default_extension())
            }
        }
        None => (trimmed, mime.default_extension()),
    };

    let stem_source = if raw_stem.is_empty() || raw_stem.bytes().all(|b| b == b'_') {
        default_stem
    } else {
        raw_stem
    };

    let max_stem = MAX_MEDIA_FILENAME_BYTES.saturating_sub(safe_ext.len() + 1);
    let mut stem = if stem_source.len() > max_stem {
        trim_end_dots(&stem_source[..max_stem])
    } else {
        stem_source
    };
    if stem.is_empty() || stem.bytes().all(|b| b == b'_') {
        stem = default_stem;
    }

    let mut result = String::with_capacity(stem.len() + 1 + safe_ext.len());
    result.push_str(stem);
    result.push('.');
    result.push_str(safe_ext);
    if !is_safe_media_filename(&result) {
        let ext = mime.default_extension();
        let mut fallback = String::with_capacity(default_stem.len() + 1 + ext.len());
        fallback.push_str(default_stem);
        fallback.push('.');
        fallback.push_str(ext);
        return fallback;
    }
    result
}

/// Breaks a Unix timestamp (seconds since `1970-01-01T00:00:00Z`) into UTC calendar components
/// `(year, month 1..=12, day 1..=31, hour 0..=23, minute 0..=59, second 0..=59)` using Howard
/// Hinnant's exact civil-from-days algorithm (negative timestamps clamp to Unix epoch).
pub fn utc_datetime_components(unix_secs: i64) -> (i64, u8, u8, u8, u8, u8) {
    // Clamp to [1970-01-01T00:00:00Z, 9999-12-31T23:59:59Z] so calendar arithmetic is exact and
    // overflow-free in 32-bit day counts (2_932_896 days max).
    let clamped = unix_secs.clamp(0, 253_402_300_799) as u64;
    let secs_of_day = (clamped % 86_400) as u32;
    let days = (clamped / 86_400) as u32;

    let hour = (secs_of_day / 3_600) as u8;
    let minute = ((secs_of_day % 3_600) / 60) as u8;
    let second = (secs_of_day % 60) as u8;

    // Howard Hinnant's civil_from_days algorithm (exact proleptic Gregorian calendar).
    let z = days + 719_468;
    let era = z / 146_097;
    let doe = z - era * 146_097; // [0, 146096]
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365; // [0, 399]
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100); // [0, 365]
    let mp = (5 * doy + 2) / 153; // [0, 11]
    let d = (doy - (153 * mp + 2) / 5 + 1) as u8; // [1, 31]
    let m = (if mp < 10 { mp + 3 } else { mp - 9 }) as u8; // [1, 12]
    let year = i64::from(y) + i64::from(m <= 2);

    (year, m, d, hour, minute, second)
}

/// Formats `unix_secs` as `yyyyMMdd_HHmmss` in Gregorian UTC with ASCII POSIX digits so
/// transmitted filenames never leak the sender's local timezone, calendar, or locale.
pub fn format_utc_media_timestamp(unix_secs: i64) -> String {
    let (year, month, day, hour, minute, second) = utc_datetime_components(unix_secs);
    let y = year.clamp(0, 9999);
    format!("{y:04}{month:02}{day:02}_{hour:02}{minute:02}{second:02}")
}

/// Formats a UTC privacy-preserving outgoing image filename (`img_yyyyMMdd_HHmmss[_<uuid>].jpg`).
pub fn outgoing_image_filename(unix_secs: i64, uuid: Option<&str>) -> String {
    let ts = format_utc_media_timestamp(unix_secs);
    match uuid.map(str::trim).filter(|s| !s.is_empty()) {
        Some(id) => format!("img_{ts}_{id}.jpg"),
        None => format!("img_{ts}.jpg"),
    }
}

/// Formats a UTC privacy-preserving outgoing voice note filename (`voice_yyyyMMdd_HHmmss[_<uuid>].m4a`).
pub fn outgoing_voice_filename(unix_secs: i64, uuid: Option<&str>) -> String {
    let ts = format_utc_media_timestamp(unix_secs);
    match uuid.map(str::trim).filter(|s| !s.is_empty()) {
        Some(id) => format!("voice_{ts}_{id}.m4a"),
        None => format!("voice_{ts}.m4a"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mime_parse_and_magic_bytes_match_spec() {
        assert_eq!(
            AllowedMimeType::parse("IMAGE/JPEG; charset=utf-8"),
            Some(AllowedMimeType::ImageJpeg)
        );
        assert_eq!(
            AllowedMimeType::parse("image/jpg"),
            Some(AllowedMimeType::ImageJpeg)
        );
        assert_eq!(
            AllowedMimeType::parse("audio/x-m4a"),
            Some(AllowedMimeType::AudioM4a)
        );
        assert_eq!(AllowedMimeType::parse("text/html"), None);
        assert_eq!(AllowedMimeType::parse("application/x-executable"), None);

        assert!(AllowedMimeType::ImageJpeg.matches_magic_bytes(&[0xFF, 0xD8, 0xFF, 0xE0]));
        assert!(!AllowedMimeType::ImageJpeg.matches_magic_bytes(b"not a jpeg"));

        assert!(AllowedMimeType::ImagePng
            .matches_magic_bytes(&[0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0x00]));
        assert!(AllowedMimeType::ImageGif.matches_magic_bytes(b"GIF89a..."));
        assert!(AllowedMimeType::ImageWebp.matches_magic_bytes(b"RIFF\x24\x00\x00\x00WEBP"));

        // Valid ISO BMFF ftyp box (16 bytes)
        let mut m4a = vec![0x00, 0x00, 0x00, 0x10];
        m4a.extend_from_slice(b"ftypM4A \x00\x00\x00\x00");
        assert!(AllowedMimeType::AudioMp4.matches_magic_bytes(&m4a));
        assert!(AllowedMimeType::AudioM4a.matches_magic_bytes(&m4a));
        // Box claiming size larger than payload rejected
        let mut bad_m4a = vec![0x00, 0x00, 0x01, 0x00];
        bad_m4a.extend_from_slice(b"ftypM4A \x00\x00\x00\x00");
        assert!(!AllowedMimeType::AudioMp4.matches_magic_bytes(&bad_m4a));

        // Valid ADTS AAC header (frame_len = 7)
        let adts = [0xFF, 0xF1, 0x60, 0x40, 0x00, 0xE0, 0xFC];
        assert!(AllowedMimeType::AudioAac.matches_magic_bytes(&adts));
        assert!(!AllowedMimeType::AudioAac.matches_magic_bytes(&adts[..6]));

        assert!(AllowedMimeType::AudioMpeg.matches_magic_bytes(b"ID3\x03"));
        assert!(AllowedMimeType::AudioMpeg.matches_magic_bytes(&[0xFF, 0xFB]));
        assert!(AllowedMimeType::AudioWav.matches_magic_bytes(b"RIFF\x10\x00\x00\x00WAVE"));
        assert!(AllowedMimeType::AudioOgg.matches_magic_bytes(b"OggS\x00"));
        assert!(AllowedMimeType::ApplicationPdf.matches_magic_bytes(b"%PDF-1.7"));
        assert!(AllowedMimeType::ApplicationOctetStream.matches_magic_bytes(&[0x00]));
        assert!(!AllowedMimeType::ApplicationOctetStream.matches_magic_bytes(&[]));
    }

    #[test]
    fn incoming_file_validation_blocks_oversized_bad_mime_and_spoofed_magic() {
        let valid_jpeg = FilePacket {
            file_name: Some("pic.jpg".into()),
            file_size: Some(4),
            mime_type: Some("image/jpeg".into()),
            content: vec![0xFF, 0xD8, 0xFF, 0xE0],
        };
        assert_eq!(
            validate_incoming_file_packet(&valid_jpeg),
            Ok(AllowedMimeType::ImageJpeg)
        );

        let spoofed = FilePacket {
            file_name: Some("pic.jpg".into()),
            file_size: Some(4),
            mime_type: Some("image/jpeg".into()),
            content: b"%PDF".to_vec(),
        };
        assert_eq!(
            validate_incoming_file_packet(&spoofed),
            Err(IncomingFileRejection::MagicMismatch {
                mime: AllowedMimeType::ImageJpeg
            })
        );

        let bad_mime = FilePacket {
            file_name: Some("evil.html".into()),
            file_size: Some(5),
            mime_type: Some("text/html".into()),
            content: b"<svg>".to_vec(),
        };
        assert_eq!(
            validate_incoming_file_packet(&bad_mime),
            Err(IncomingFileRejection::UnsupportedMime {
                mime_type: Some("text/html".into())
            })
        );
    }

    #[test]
    fn filename_sanitization_blocks_traversal_and_dotfiles() {
        assert!(!is_safe_media_filename(""));
        assert!(!is_safe_media_filename("."));
        assert!(!is_safe_media_filename(".."));
        assert!(!is_safe_media_filename(".hidden"));
        assert!(!is_safe_media_filename("../secret.jpg"));
        assert!(!is_safe_media_filename("a/b.jpg"));
        assert!(!is_safe_media_filename("a\\b.jpg"));
        assert!(is_safe_media_filename("img_20261223_120000.jpg"));

        let s1 = sanitize_incoming_filename(
            Some("../../etc/passwd"),
            AllowedMimeType::ApplicationOctetStream,
        );
        assert_eq!(s1, "passwd.bin");
        assert!(is_safe_media_filename(&s1));

        let s2 = sanitize_incoming_filename(Some("..."), AllowedMimeType::ImageJpeg);
        assert_eq!(s2, "img.jpg");
        assert!(is_safe_media_filename(&s2));

        let s3 = sanitize_incoming_filename(None, AllowedMimeType::AudioMp4);
        assert_eq!(s3, "voice.m4a");
    }

    #[test]
    fn utc_outgoing_filenames_match_gregorian_calendar_and_leap_years() {
        // 1970-01-01 00:00:00Z
        assert_eq!(format_utc_media_timestamp(0), "19700101_000000");
        assert_eq!(format_utc_media_timestamp(-100), "19700101_000000");
        // 2000-02-29 23:59:59Z (leap year divisible by 400)
        assert_eq!(format_utc_media_timestamp(951_868_799), "20000229_235959");
        // 2024-02-29 12:34:56Z (leap day)
        assert_eq!(format_utc_media_timestamp(1_709_210_096), "20240229_123456");
        // 2026-12-23 16:45:00Z
        assert_eq!(format_utc_media_timestamp(1_798_044_300), "20261223_164500");

        assert_eq!(
            outgoing_image_filename(1_709_210_096, Some("abc-123")),
            "img_20240229_123456_abc-123.jpg"
        );
        assert_eq!(
            outgoing_voice_filename(1_709_210_096, None),
            "voice_20240229_123456.m4a"
        );
    }
}
