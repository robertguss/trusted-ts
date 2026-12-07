use super::{Command, Path, SocketAddr, TTS_BOX, http_request};

pub(super) fn assert_memory_bound(manifest: &Path, addr: SocketAddr, path: &str) {
    let doctor = Command::new(TTS_BOX)
        .args(["doctor", "--json"])
        .arg(manifest)
        .output()
        .unwrap();
    assert!(
        doctor.status.success(),
        "{}",
        String::from_utf8_lossy(&doctor.stdout)
    );
    let detail = String::from_utf8(doctor.stdout).unwrap();
    let probe = http_request(addr, "GET", path, &[], &[]);
    if detail.contains("mode=container") {
        assert_eq!(probe.status, 200, "{}", probe.body_text());
        assert_eq!(probe.body_text(), r#"{"memBomb":"blocked"}"#);
    } else {
        assert!(
            ["mode=systemd-user", "mode=direct-cgroup", "macos-seatbelt"]
                .iter()
                .any(|mode| detail.contains(mode)),
            "{detail}"
        );
        assert_eq!(probe.status, 502, "{}", probe.body_text());
        assert!(
            probe.body_text().contains("box_error:box_dead"),
            "{}",
            probe.body_text()
        );
    }
}
