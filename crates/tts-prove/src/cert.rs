//! 1-page PR Proof & Capability Certificate writer (`contract.md` §10.2).

use std::fmt::Write;
use std::path::Path;

use super::symexec::ActorProofReport;
use super::taint::ActorTaintAudit;
use tts_engine::compiler::bundle::display_path_from;
use tts_engine::sim::SimSummary;
use tts_engine::sim::manifest_spec::ManifestSpec;

pub use tts_kernel::crypto::sha256_hex;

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
    let target_disp = display_path_from(target, anchor_dir);
    let _ = write!(
        md,
        "# Trusted-TS Proof & Capability Certificate\n\n\
         - **Target**: `{target_disp}`\n\
         - **Verdict**: **{verdict}**\n\
         - **Engine Commit**: `{}`\n\
         - **SMT Solver**: `{z3_version}` (`--unwind={unwind}`)\n\n\
         ## 1. Source & Lockfile Digests (SHA-256)\n\n\
         | Artifact | SHA-256 |\n|---|---|\n",
        env!("TTS_COMMIT"),
    );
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

    let _ = write!(
        md,
        "\n## 2. Least-Privilege Capability Matrix\n\n\
         | Actor | Kind | Boxes | HTTP Origins | Peers | KV | Crypto | Timer | Allowed / Reply Labels |\n\
         |---|---|---|---|---|---|---|---|---|\n"
    );
    let join_or_none = |xs: &[String]| {
        if xs.is_empty() {
            "none".to_string()
        } else {
            xs.join(", ")
        }
    };
    if let Some(m) = manifest {
        for a in &m.actors {
            let role = if a.is_pool {
                format!("{}:* (pool)", a.name)
            } else {
                a.name.clone()
            };
            let _ = writeln!(
                md,
                "| `{role}` | `{}` | `{}` | `{}` | `{}` | `{}` | `{}` | `{}` | `in:[{}] out:[{}]` |",
                a.kind,
                join_or_none(&a.boxes),
                join_or_none(&a.http),
                join_or_none(&a.peers),
                join_or_none(&a.kv),
                join_or_none(&a.crypto),
                a.timer,
                a.allow_labels.join(","),
                a.reply_labels.join(","),
            );
        }
    } else {
        for rep in proof_reports {
            let _ = writeln!(
                md,
                "| `{}` | standalone | `none` | `none` | `none` | `none` | `none` | `false` | `in:[] out:[]` |",
                rep.actor
            );
        }
    }

    md.push_str(
        "\n## 3. Crossing Taint & Sanitizer Audit\n\n\
         | Actor | Declared `__label`s | Sinks Checked | Sanitizer Call Sites | Status |\n\
         |---|---|---|---|---|\n",
    );
    for audit in taint_audits {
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
        let _ = writeln!(
            md,
            "| `{}` | `{}` | {} | `{sans}` | **{}** |",
            audit.actor,
            join_or_none(&audit.declared_labels),
            audit.sinks_checked,
            if audit.violations.is_empty() {
                "PASS"
            } else {
                "REFUSED"
            },
        );
    }

    let _ = write!(
        md,
        "\n## 4. Formal Verification Obligations (Z3)\n\n\
         | Actor | Obligation | Paths | Status | Detail |\n|---|---|---|---|---|\n"
    );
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
    md.push('\n');

    if proof_reports.iter().any(|r| !r.loop_invariants.is_empty()) {
        md.push_str(
            "### Inductive Loop Invariants (Floyd-Hoare)\n\n\
             | Actor | Location | Kind | Invariant | Status |\n|---|---|---|---|---|\n",
        );
        for rep in proof_reports {
            for li in &rep.loop_invariants {
                let _ = writeln!(
                    md,
                    "| `{}` | `{}` | {} | `{}` | **{}** |",
                    rep.actor,
                    normalize_loc_path(&li.location, anchor_dir),
                    li.kind,
                    li.formula.replace('|', "\\|"),
                    li.status.label()
                );
            }
        }
        md.push('\n');
    }

    if let Some(sim) = sim_summary {
        let _ = writeln!(
            md,
            "## 5. Bounded Adversarial Simulation (`tts sim`)\n\n\
             - **PASS**: {} deterministic seeds, {} turns, {} misfits rejected, 0 violations.",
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
