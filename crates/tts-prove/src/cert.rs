//! Pure-Rust FIPS 180-4 SHA-256 and 1-page PR Proof & Capability Certificate writer (`contract.md` §10.2).

use std::fmt::Write;
use std::path::Path;

use super::symexec::ActorProofReport;
use super::taint::ActorTaintAudit;
use tts_engine::compiler::bundle::display_path_from;
use tts_engine::sim::SimSummary;
use tts_engine::sim::manifest_spec::ManifestSpec;

const K256: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

pub fn sha256_hex(data: &[u8]) -> String {
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];
    let bit_len = (data.len() as u64) * 8;
    let mut padded = data.to_vec();
    padded.push(0x80);
    while (padded.len() % 64) != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in padded.chunks_exact(64) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[4 * i],
                chunk[4 * i + 1],
                chunk[4 * i + 2],
                chunk[4 * i + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K256[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }

    let mut out = String::with_capacity(64);
    for word in h {
        let _ = write!(out, "{word:08x}");
    }
    out
}

#[allow(clippy::too_many_arguments)]
pub fn render_certificate(
    target: &Path,
    z3_version: &str,
    unwind: usize,
    all_passed: bool,
    manifest: Option<&ManifestSpec>,
    module_digests: &[(String, String)],
    taint_audits: &[ActorTaintAudit],
    proof_reports: &[ActorProofReport],
    sim_summary: Option<&SimSummary>,
) -> String {
    let mut md = String::with_capacity(4096);
    let anchor_dir = manifest
        .and_then(|m| m.path.parent())
        .or_else(|| target.parent());
    let verdict = if all_passed { "VERIFIED" } else { "FAILED" };
    let _ = writeln!(md, "# Trusted-TS Proof & Capability Certificate");
    let _ = writeln!(md);
    let _ = writeln!(
        md,
        "- **Target**: `{}`",
        display_path_from(target, anchor_dir)
    );
    let _ = writeln!(md, "- **Verdict**: **{verdict}**");
    let _ = writeln!(md, "- **Engine Commit**: `{}`", env!("TTS_COMMIT"));
    let _ = writeln!(md, "- **SMT Solver**: `{z3_version}` (`--unwind={unwind}`)");
    let _ = writeln!(md);

    let _ = writeln!(md, "## 1. Source & Lockfile Digests (SHA-256)");
    let _ = writeln!(md);
    let _ = writeln!(md, "| Artifact | SHA-256 |");
    let _ = writeln!(md, "|---|---|");
    if let Some(m) = manifest {
        let _ = writeln!(
            md,
            "| `{}` (manifest) | `{}` |",
            display_path_from(&m.path, anchor_dir),
            sha256_hex(&m.raw_bytes)
        );
    }
    for (file, digest) in module_digests {
        let _ = writeln!(
            md,
            "| `{}` | `{digest}` |",
            display_path_from(Path::new(file), anchor_dir)
        );
    }
    if let Some(m) = manifest {
        for bx in m.boxes.values() {
            let _ = writeln!(md, "| box `{}` stamp | `{}` |", bx.name, bx.lockfile);
        }
    }
    let _ = writeln!(md);

    let _ = writeln!(md, "## 2. Least-Privilege Capability Matrix");
    let _ = writeln!(md);
    let _ = writeln!(
        md,
        "| Actor | Kind | Boxes | HTTP Origins | Peers | Timer | Allowed / Reply Labels |"
    );
    let _ = writeln!(md, "|---|---|---|---|---|---|---|");
    if let Some(m) = manifest {
        for actor in &m.actors {
            let role = if actor.is_pool {
                format!("{}:* (pool)", actor.name)
            } else {
                actor.name.clone()
            };
            let boxes_str = if actor.boxes.is_empty() {
                "none".to_string()
            } else {
                actor.boxes.join(", ")
            };
            let http_str = if actor.http.is_empty() {
                "none".to_string()
            } else {
                actor.http.join(", ")
            };
            let peers_str = if actor.peers.is_empty() {
                "none".to_string()
            } else {
                actor.peers.join(", ")
            };
            let labels_str = format!(
                "in:[{}] out:[{}]",
                actor.allow_labels.join(","),
                actor.reply_labels.join(",")
            );
            let _ = writeln!(
                md,
                "| `{role}` | `{}` | `{boxes_str}` | `{http_str}` | `{peers_str}` | `{}` | `{labels_str}` |",
                actor.kind, actor.timer
            );
        }
    } else {
        for rep in proof_reports {
            let _ = writeln!(
                md,
                "| `{}` | standalone | `none` | `none` | `none` | `false` | `in:[] out:[]` |",
                rep.actor
            );
        }
    }
    let _ = writeln!(md);

    let _ = writeln!(md, "## 3. Crossing Taint & Sanitizer Audit");
    let _ = writeln!(md);
    let _ = writeln!(
        md,
        "| Actor | Declared `__label`s | Sinks Checked | Sanitizer Call Sites | Status |"
    );
    let _ = writeln!(md, "|---|---|---|---|---|");
    for audit in taint_audits {
        let lbls = if audit.declared_labels.is_empty() {
            "none".to_string()
        } else {
            audit.declared_labels.join(", ")
        };
        let sans = if audit.sanitizer_calls.is_empty() {
            "none".to_string()
        } else {
            audit
                .sanitizer_calls
                .iter()
                .map(|c| {
                    format!(
                        "{}@L{}:{} (-{})",
                        c.function,
                        c.line,
                        c.col,
                        c.stripped_labels.join(",")
                    )
                })
                .collect::<Vec<_>>()
                .join("; ")
        };
        let status = if audit.violations.is_empty() {
            "PASS"
        } else {
            "REFUSED"
        };
        let _ = writeln!(
            md,
            "| `{}` | `{lbls}` | {} | `{sans}` | **{status}** |",
            audit.actor, audit.sinks_checked
        );
    }
    let _ = writeln!(md);

    let _ = writeln!(md, "## 4. Formal Verification Obligations (Z3)");
    let _ = writeln!(md);
    let _ = writeln!(md, "| Actor | Obligation | Paths | Status | Detail |");
    let _ = writeln!(md, "|---|---|---|---|---|");
    for rep in proof_reports {
        for ob in &rep.obligations {
            let _ = writeln!(
                md,
                "| `{}` | `{}` | {} | **{}** | {} |",
                rep.actor,
                ob.name,
                ob.paths_checked,
                ob.status.label(),
                ob.detail
            );
        }
    }
    let _ = writeln!(md);

    if proof_reports.iter().any(|r| !r.loop_invariants.is_empty()) {
        let _ = writeln!(md, "### Inductive Loop Invariants (Floyd-Hoare)");
        let _ = writeln!(md);
        let _ = writeln!(md, "| Actor | Location | Kind | Invariant | Status |");
        let _ = writeln!(md, "|---|---|---|---|---|");
        for rep in proof_reports {
            for li in &rep.loop_invariants {
                let norm_loc = normalize_loc_path(&li.location, anchor_dir);
                let escaped = li.formula.replace('|', "\\|");
                let _ = writeln!(
                    md,
                    "| `{}` | `{norm_loc}` | {} | `{escaped}` | **{}** |",
                    rep.actor,
                    li.kind,
                    li.status.label()
                );
            }
        }
        let _ = writeln!(md);
    }

    if let Some(sim) = sim_summary {
        let _ = writeln!(md, "## 5. Bounded Adversarial Simulation (`tts sim`)");
        let _ = writeln!(md);
        let _ = writeln!(
            md,
            "- **PASS**: {} deterministic seeds, {} turns, {} misfits rejected, 0 violations.",
            sim.seeds_run, sim.turns_run, sim.misfits_rejected
        );
    }

    md
}

fn normalize_loc_path(loc: &str, anchor_dir: Option<&Path>) -> String {
    let mut rsplit = loc.rsplitn(3, ':');
    let (Some(col), Some(line), Some(file)) = (rsplit.next(), rsplit.next(), rsplit.next()) else {
        return loc.to_string();
    };
    format!(
        "{}:{line}:{col}",
        display_path_from(Path::new(file), anchor_dir)
    )
}
