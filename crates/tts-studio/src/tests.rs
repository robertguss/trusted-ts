use std::ffi::OsString;

use super::{cli, host_is_loopback, parse_args};

fn args(items: &[&str]) -> Vec<OsString> {
    items.iter().map(OsString::from).collect()
}

#[test]
fn help_and_version_exit_zero_and_bad_usage_exits_two() {
    assert_eq!(cli(&args(&["--help"])), 0);
    assert_eq!(cli(&args(&["--version"])), 0);
    assert_eq!(cli(&[]), 2);
    assert_eq!(cli(&args(&["--bogus", "m.json", "w.db"])), 2);
    assert_eq!(cli(&args(&["--listen=nonsense", "m.json", "w.db"])), 2);
    assert_eq!(cli(&args(&["missing.json", "missing.db"])), 2);
}

#[test]
fn a_non_loopback_listen_address_needs_allow_remote() {
    assert!(parse_args(&args(&["--listen=0.0.0.0:4319", "m.json", "w.db"])).is_err());
    assert!(parse_args(&args(&["--listen=[::]:4319", "m.json", "w.db"])).is_err());
    assert!(parse_args(&args(&["--listen=[::1]:0", "m.json", "w.db"])).is_ok());
    let remote = ["--listen=0.0.0.0:4319", "--allow-remote", "m.json", "w.db"];
    assert!(parse_args(&args(&remote)).is_ok_and(|parsed| parsed.allow_remote));
}

#[test]
fn only_loopback_host_headers_pass_the_rebinding_guard() {
    for host in [
        "127.0.0.1:4319",
        "localhost:4319",
        "localhost",
        "[::1]:4319",
        "127.0.0.9",
    ] {
        assert!(host_is_loopback(host), "{host}");
    }
    for host in [
        "evil.example:4319",
        "192.168.1.5:4319",
        "",
        "localhost.evil.example",
    ] {
        assert!(!host_is_loopback(host), "{host}");
    }
}
