use bitchat_nostr::{
    normalize_relay_url, validate_directory_relay_address, validate_relay_directory_csv,
    GeoRelayEntry, RelayDirectoryError, RelayDirectoryValidationPolicy,
};

fn build_csv(count: usize, prefix: &str) -> String {
    let mut csv = String::from("Relay URL,Latitude,Longitude\n");
    for i in 0..count {
        let lat = -45.0 + (i as f64) * 0.5;
        let lon = -100.0 + (i as f64) * 0.5;
        csv.push_str(&format!("{prefix}{i}.example.org,{lat},{lon}\n"));
    }
    csv
}

#[test]
fn strict_directory_address_and_legacy_ipv4_ssrf_blocking() {
    assert_eq!(
        validate_directory_relay_address("WSS://Relay.Example.COM:443/", false).as_deref(),
        Some("wss://relay.example.com")
    );
    assert_eq!(
        validate_directory_relay_address("https://relay.example.com:8443/", false).as_deref(),
        Some("wss://relay.example.com:8443")
    );
    assert_eq!(
        validate_directory_relay_address("relay.example.com", false).as_deref(),
        Some("wss://relay.example.com")
    );
    // Reject cleartext ws://, paths, queries, userinfo, non-ASCII, IPv4, legacy IPv4, .onion.
    assert!(validate_directory_relay_address("ws://relay.example.com", false).is_none());
    assert!(validate_directory_relay_address("http://relay.example.com", false).is_none());
    assert!(validate_directory_relay_address("wss://relay.example.com/nostr", false).is_none());
    assert!(validate_directory_relay_address("wss://relay.example.com?a=1", false).is_none());
    assert!(validate_directory_relay_address("wss://user@relay.example.com", false).is_none());
    assert!(validate_directory_relay_address("wss://rélay.example.com", false).is_none());
    assert!(validate_directory_relay_address("wss://1.1.1.1", false).is_none());
    assert!(validate_directory_relay_address("wss://127.0.0.1", false).is_none());
    assert!(validate_directory_relay_address("wss://0x7f.0.0.1", false).is_none());
    assert!(validate_directory_relay_address("wss://0177.0.0.1", false).is_none());
    assert!(validate_directory_relay_address("wss://2130706433", false).is_none());
    assert!(validate_directory_relay_address("wss://hidden.onion", false).is_none());
    assert_eq!(
        validate_directory_relay_address("wss://hidden.onion", true).as_deref(),
        Some("wss://hidden.onion")
    );

    // normalize_relay_url also blocks legacy octal/hex IPv4 SSRF bypasses.
    assert!(normalize_relay_url("wss://0x7f.0.0.1", None).is_none());
    assert!(normalize_relay_url("wss://0177.0.0.1", None).is_none());
    assert!(normalize_relay_url("wss://2130706433", None).is_none());
}

#[test]
fn strict_csv_rejects_bom_bad_header_bad_rows_conflicting_coords_and_eclipse() {
    let local = RelayDirectoryValidationPolicy::local_cache();
    let live = RelayDirectoryValidationPolicy::live_remote();

    // UTF-8 BOM rejected.
    let bom_csv = "\u{FEFF}Relay URL,Latitude,Longitude\nrelay.example.com,10.0,20.0\n";
    assert_eq!(
        validate_relay_directory_csv(bom_csv.as_bytes(), &local, None),
        Err(RelayDirectoryError::ContainsUtf8Bom)
    );

    // Invalid header rejected.
    let bad_hdr = "url,latitude,longitude\nrelay.example.com,10.0,20.0\n";
    assert_eq!(
        validate_relay_directory_csv(bad_hdr.as_bytes(), &local, None),
        Err(RelayDirectoryError::InvalidHeader)
    );

    // Alternate valid header `Relay URL,lat,lon` + identical duplicate deduplicates cleanly.
    let dup_ok =
        "Relay URL,lat,lon\nrelay.example.com,10.0,20.0\nwss://RELAY.EXAMPLE.COM:443/,10.0,20.0\n";
    let entries = validate_relay_directory_csv(dup_ok.as_bytes(), &local, None).unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].url, "wss://relay.example.com");

    // Conflicting coordinates for same host reject the ENTIRE CSV.
    let conflict = "Relay URL,Latitude,Longitude\nrelay.example.com,10.0,20.0\nwss://relay.example.com,11.0,20.0\n";
    assert_eq!(
        validate_relay_directory_csv(conflict.as_bytes(), &local, None),
        Err(RelayDirectoryError::ConflictingCoordinates)
    );

    // Out-of-range coordinate or extra column rejects entire CSV.
    let bad_lat = "Relay URL,Latitude,Longitude\nrelay.example.com,91.0,20.0\n";
    assert_eq!(
        validate_relay_directory_csv(bad_lat.as_bytes(), &local, None),
        Err(RelayDirectoryError::InvalidCoordinates)
    );
    let extra_col = "Relay URL,Latitude,Longitude\nrelay.example.com,10.0,20.0,extra\n";
    assert_eq!(
        validate_relay_directory_csv(extra_col.as_bytes(), &local, None),
        Err(RelayDirectoryError::MalformedRow)
    );

    // Live remote policy enforces minimum 50 entries.
    let small = build_csv(49, "r");
    assert_eq!(
        validate_relay_directory_csv(small.as_bytes(), &live, None),
        Err(RelayDirectoryError::TooFewEntries)
    );
    let baseline_csv = build_csv(60, "r");
    let baseline = validate_relay_directory_csv(baseline_csv.as_bytes(), &live, None).unwrap();
    assert_eq!(baseline.len(), 60);

    // Anti-eclipse baseline retention: replacing >50% of entries fails; keeping >=50% succeeds.
    let mut half_kept = String::from("Relay URL,Latitude,Longitude\n");
    for e in baseline.iter().take(29) {
        half_kept.push_str(&format!("{},{},{}\n", e.url, e.latitude, e.longitude));
    }
    for i in 0..31 {
        half_kept.push_str(&format!("attacker{i}.example.net,0.0,0.0\n"));
    }
    assert_eq!(
        validate_relay_directory_csv(half_kept.as_bytes(), &live, Some(&baseline)),
        Err(RelayDirectoryError::RetentionBelowThreshold)
    );

    // Rewriting coordinates of existing hosts to hijack a region also fails exact retention!
    let mut hijacked_coords = String::from("Relay URL,Latitude,Longitude\n");
    for e in &baseline {
        hijacked_coords.push_str(&format!("{},{},{}\n", e.url, e.latitude + 1.0, e.longitude));
    }
    assert_eq!(
        validate_relay_directory_csv(hijacked_coords.as_bytes(), &live, Some(&baseline)),
        Err(RelayDirectoryError::RetentionBelowThreshold)
    );

    // Retaining exact 30/60 (50%) + 30 new relays succeeds.
    let mut exact_half = String::from("Relay URL,Latitude,Longitude\n");
    for e in baseline.iter().take(30) {
        exact_half.push_str(&format!("{},{},{}\n", e.url, e.latitude, e.longitude));
    }
    for i in 0..30 {
        exact_half.push_str(&format!("new{i}.example.net,1.0,2.0\n"));
    }
    let updated =
        validate_relay_directory_csv(exact_half.as_bytes(), &live, Some(&baseline)).unwrap();
    assert_eq!(updated.len(), 60);
    assert!(updated.contains(&GeoRelayEntry {
        url: "wss://new0.example.net".to_string(),
        latitude: 1.0,
        longitude: 2.0,
    }));
}
