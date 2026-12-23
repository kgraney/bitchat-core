const BASE32_CHARS: &[u8; 32] = b"0123456789bcdefghjkmnpqrstuvwxyz";

/// Geographic bounding box of a geohash cell.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct GeohashBounds {
    pub lat_min: f64,
    pub lat_max: f64,
    pub lon_min: f64,
    pub lon_max: f64,
}

/// Center coordinate of a geohash cell.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct GeohashCenter {
    pub lat: f64,
    pub lon: f64,
}

fn decode_char(b: u8) -> Option<u8> {
    let lc = b.to_ascii_lowercase();
    BASE32_CHARS.iter().position(|&c| c == lc).map(|i| i as u8)
}

/// Validate a BitChat location-channel geohash (1..=12 valid base32 characters, case-insensitive).
pub fn is_valid_geohash(geohash: &str) -> bool {
    let bytes = geohash.as_bytes();
    if bytes.is_empty() || bytes.len() > 12 {
        return false;
    }
    bytes.iter().all(|&b| decode_char(b).is_some())
}

/// Maximum precision accepted by `encode` (32 chars = 160 bits > `f64` precision; prevents OOM DoS).
pub const MAX_ENCODE_PRECISION: usize = 32;

/// Encode `(latitude, longitude)` into a lowercase base32 geohash of length `precision`.
pub fn encode(latitude: f64, longitude: f64, precision: usize) -> String {
    let precision = precision.min(MAX_ENCODE_PRECISION);
    if precision == 0 {
        return String::new();
    }
    // Match IEEE minNum / Swift `max(-90, min(90, lat))` semantics on NaN.
    let lat = if latitude.is_nan() {
        90.0
    } else {
        latitude.clamp(-90.0, 90.0)
    };
    let lon = if longitude.is_nan() {
        180.0
    } else {
        longitude.clamp(-180.0, 180.0)
    };

    let mut lat_min = -90.0;
    let mut lat_max = 90.0;
    let mut lon_min = -180.0;
    let mut lon_max = 180.0;

    let mut is_even = true;
    let mut bit = 0u8;
    let mut ch = 0usize;
    let mut out = String::with_capacity(precision);

    while out.len() < precision {
        if is_even {
            let mid = (lon_min + lon_max) * 0.5;
            if lon >= mid {
                ch |= 1 << (4 - bit);
                lon_min = mid;
            } else {
                lon_max = mid;
            }
        } else {
            let mid = (lat_min + lat_max) * 0.5;
            if lat >= mid {
                ch |= 1 << (4 - bit);
                lat_min = mid;
            } else {
                lat_max = mid;
            }
        }
        is_even = !is_even;
        if bit < 4 {
            bit += 1;
        } else {
            out.push(BASE32_CHARS[ch] as char);
            bit = 0;
            ch = 0;
        }
    }
    out
}

/// Decode a geohash string into its `(lat_min, lat_max, lon_min, lon_max)` bounds.
pub fn decode_bounds(geohash: &str) -> GeohashBounds {
    let mut lat_min = -90.0;
    let mut lat_max = 90.0;
    let mut lon_min = -180.0;
    let mut lon_max = 180.0;
    let mut is_even = true;

    for &b in geohash.as_bytes() {
        let Some(cd) = decode_char(b) else {
            continue;
        };
        let mut mask = 16u8;
        while mask > 0 {
            if is_even {
                let mid = (lon_min + lon_max) * 0.5;
                if (cd & mask) != 0 {
                    lon_min = mid;
                } else {
                    lon_max = mid;
                }
            } else {
                let mid = (lat_min + lat_max) * 0.5;
                if (cd & mask) != 0 {
                    lat_min = mid;
                } else {
                    lat_max = mid;
                }
            }
            is_even = !is_even;
            mask >>= 1;
        }
    }

    GeohashBounds {
        lat_min,
        lat_max,
        lon_min,
        lon_max,
    }
}

/// Decode a geohash into the center `(lat, lon)` of its bounding box.
pub fn decode_center(geohash: &str) -> GeohashCenter {
    let b = decode_bounds(geohash);
    GeohashCenter {
        lat: (b.lat_min + b.lat_max) * 0.5,
        lon: (b.lon_min + b.lon_max) * 0.5,
    }
}

/// Return up to 8 neighboring geohash cells at the same precision in N, NE, E, SE, S, SW, W, NW order.
///
/// Uses exact integer bit-grid arithmetic for precisions `1..=12`, omitting cells past the
/// north/south poles and wrapping cleanly across the ±180° antimeridian.
pub fn neighbors(geohash: &str) -> Vec<String> {
    let bytes = geohash.as_bytes();
    let precision = bytes.len();
    if precision == 0 || precision > 12 {
        return Vec::new();
    }

    let mut lon_bits = 0u32;
    let mut lat_bits = 0u32;
    let mut lon_grid = 0u32;
    let mut lat_grid = 0u32;
    let mut is_even = true;

    for &b in bytes {
        let Some(cd) = decode_char(b) else {
            return Vec::new();
        };
        let mut mask = 16u8;
        while mask > 0 {
            let bit = u32::from((cd & mask) != 0);
            if is_even {
                lon_grid = (lon_grid << 1) | bit;
                lon_bits += 1;
            } else {
                lat_grid = (lat_grid << 1) | bit;
                lat_bits += 1;
            }
            is_even = !is_even;
            mask >>= 1;
        }
    }

    let lat_max = 1i64 << lat_bits;
    let lon_mask = (1u32 << lon_bits) - 1;
    const DELTAS: [(i64, i32); 8] = [
        (1, 0),
        (1, 1),
        (0, 1),
        (-1, 1),
        (-1, 0),
        (-1, -1),
        (0, -1),
        (1, -1),
    ];

    let mut result = Vec::with_capacity(8);
    for (d_lat, d_lon) in DELTAS {
        let next_lat = (lat_grid as i64) + d_lat;
        if next_lat < 0 || next_lat >= lat_max {
            continue;
        }
        let next_lon = (lon_grid.wrapping_add_signed(d_lon)) & lon_mask;
        result.push(encode_grid(
            next_lat as u32,
            lat_bits,
            next_lon,
            lon_bits,
            precision,
        ));
    }
    result
}

fn encode_grid(
    lat_grid: u32,
    lat_bits: u32,
    lon_grid: u32,
    lon_bits: u32,
    precision: usize,
) -> String {
    let mut out = String::with_capacity(precision);
    let mut is_even = true;
    let mut lon_rem = lon_bits;
    let mut lat_rem = lat_bits;

    for _ in 0..precision {
        let mut ch = 0usize;
        for bit in 0..5 {
            let b = if is_even {
                lon_rem -= 1;
                (lon_grid >> lon_rem) & 1
            } else {
                lat_rem -= 1;
                (lat_grid >> lat_rem) & 1
            };
            if b != 0 {
                ch |= 1 << (4 - bit);
            }
            is_even = !is_even;
        }
        out.push(BASE32_CHARS[ch] as char);
    }
    out
}
