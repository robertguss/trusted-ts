use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::path::PathBuf;
use std::process::{Command, Stdio};

use tts::sim::manifest_spec::{JsonVal, parse_json};

use super::{NODE_DRIVER, SplitMix64, TTS, TempDir};

// ============================================================================
// 1. Engine Differential Fuzzing vs Node 24 & Z3 `tts prove` Soundness
// ============================================================================

fn generate_sync_fuzz_actor(rng: &mut SplitMix64, idx: usize) -> String {
    let mask_hex = (rng.next_u64() & 0xFFFF) as u32 | 0x0101;
    let bin_lit = (rng.next_u64() & 0b1111_1111) as u32 | 0b0001_0101;
    let oct_lit = (rng.next_u64() & 0o777) as u32 | 0o12;
    let def_a = rng.range_i32(1, 9);
    let def_b = rng.range_i32(2, 11);
    let fill_val = rng.range_i32(-7, 13);
    let shift_amt = rng.range_usize(7) + 1;
    let astral_base = 0x1F600 + (idx as u32 * 7);

    format!(
        r#"interface BaseMsg {{
  readonly op: "compute" | "map_ops" | "unicode" | "throw_catch" | "violate";
  readonly x?: number;
  readonly y?: number;
  readonly tag?: string;
}}

interface Msg extends BaseMsg {{
  readonly nums: number[];
  readonly pairs: [string, number][];
  readonly text: string;
}}

interface State {{
  readonly turn: number;
  readonly acc: number;
  readonly note: string;
}}

export const start: State = {{ turn: 0, acc: 0o{oct_lit:o}, note: "init" }};

export function invariant(s: State): boolean {{
  return s.turn >= 0 && s.acc >= -1_000_000;
}}

function mixBits(a: number, b: number = {def_b}): number {{
  const h = 0x{mask_hex:X};
  const m = 0b{bin_lit:b};
  const p = Math.imul(a ^ h, b | m);
  const c = Math.clz32(p >>> {shift_amt});
  const s = Math.sign(a - b);
  const r = Math.trunc(Math.sqrt(Math.abs(a) + 9)) + Math.trunc(Math.pow(2, (Math.abs(b) % 5)));
  return ((p & 0x7FFF) | (c << 2)) + (a << 1) - (b >> 1) + (~c & 0xFF) + s + r + ((Math.abs(a) % 4) ** 3);
}}

export function handle(state: State, msg: Msg): [State, unknown] {{
  if (msg.op === "violate") {{
    return [{{ turn: -1, acc: state.acc, note: "bad" }}, "never"];
  }}

  const {{ x = {def_a}, y = {def_b}, ...restMsg }} = msg;
  const [headNum = 3, ...tailNums] = msg.nums;
  const trace: string[] = [];
  let acc = state.acc;

  switch (msg.op) {{
    case "compute": {{
      const base: number[] = [headNum, x, y, ...tailNums.slice(0, 4)];
      const filled = base.slice(0).fill({fill_val}, 1, 3);
      let replaced: number[] = filled;
      try {{
        replaced = filled.with(x % 5, x + y);
        trace.push("with_ok");
      }} catch (_e) {{
        trace.push("with_oob");
      }} finally {{
        trace.push(`len=${{replaced.length}}`);
      }}
      const sortedCopy = replaced.toSorted();
      const inplace = replaced.slice(0);
      inplace.sort();
      const flat = sortedCopy.flatMap((v) => [v, v & 7]);
      const folded = flat.reduceRight((prev, cur) => prev + cur, 0);

      let iter = 0;
      do {{
        iter += 1;
        try {{
          if (iter === 2) {{
            trace.push("c2");
            continue;
          }}
          acc = (acc + mixBits(x + iter, y) + folded) % 50_000;
          if (iter >= 4) {{
            trace.push("b4");
            break;
          }}
        }} finally {{
          trace.push(`f${{iter}}`);
        }}
      }} while (iter < (Math.abs(x) % 5));

      const nanA = 0 / 0;
      const negZ = -0 * Math.abs(x + 1);
      const isChecks = [
        Object.is(nanA, 0 / 0),
        Object.is(negZ, 0),
        Object.is(sortedCopy.join(","), inplace.join(",")),
      ];
      const merged = Object.assign(Object.assign({{ k: "v" }}, {{ a: x, b: y }}), {{ c: restMsg.op }});
      const next: State = {{ turn: state.turn + 1, acc, note: trace.join("|") }};
      return [next, {{ acc, isChecks, merged, sorted: sortedCopy, trace }}];
    }}
    case "map_ops": {{
      const m = new Map<string, number>();
      for (const [k, v] of msg.pairs) {{
        m.set(k, v + x);
      }}
      if (m.has("drop")) {{
        m.delete("drop");
      }}
      const snapKeys = [...m.keys()];
      const snapVals = [...m.values()];
      let sum = snapVals.reduceRight((a, b) => a + b, 0);
      const objFromMap = Object.fromEntries([...m.entries()]);
      if ((x & 1) === 1) {{
        m.clear();
      }}
      const next: State = {{ turn: state.turn + 1, acc: (acc + sum) % 50_000, note: `m:${{m.size}}` }};
      return [next, {{ ks: snapKeys, vals: snapVals, afterSize: m.size, obj: objFromMap }}];
    }}
    case "unicode": {{
      let built = msg.text;
      try {{
        const cp = {astral_base} + (x % 20);
        built = built + String.fromCodePoint(cp) + String.fromCodePoint(y);
        trace.push("cp_ok");
      }} catch (_err) {{
        trace.push("cp_err");
      }} finally {{
        trace.push(`u=${{built.length}}`);
      }}
      const pts: (number | null)[] = [];
      let idx = 0;
      do {{
        const cpAt = built.codePointAt(idx);
        pts.push(cpAt === undefined ? null : cpAt);
        idx += 1;
      }} while (idx <= built.length && idx < 8);
      const next: State = {{ turn: state.turn + 1, acc: acc + built.length, note: trace.join("|") }};
      return [next, {{ built, pts, trace }}];
    }}
    default: {{
      let log = "";
      try {{
        try {{
          if ((x & 3) === 0) {{
            throw {{ code: x, why: restMsg.text }};
          }}
          if ((x & 3) === 1) {{
            const parsed = JSON.parse(restMsg.text);
            log = typeof parsed;
          }} else {{
            log = String.fromCodePoint(-x - 1);
          }}
        }} catch (inner) {{
          log = typeof inner === "object" && inner !== null ? "caught_obj" : `caught_${{typeof inner}}`;
          if (y < 0) {{
            throw "rethrow_neg_y";
          }}
        }} finally {{
          trace.push("inner_fin");
        }}
      }} catch (outer) {{
        log = `${{log}}->outer:${{typeof outer === "string" ? outer : typeof outer}}`;
      }} finally {{
        trace.push("outer_fin");
      }}
      const next: State = {{ turn: state.turn + 1, acc: acc + 1, note: log }};
      return [next, {{ log, trace }}];
    }}
  }}
}}
"#
    )
}

fn generate_async_fuzz_actor(rng: &mut SplitMix64, idx: usize) -> String {
    let base_delay = (rng.range_usize(15) + 5) as u32;
    let mask = (rng.next_u64() & 0x3FF) as u32 | 0x25;
    format!(
        r#"type HttpRes =
  | {{ readonly ok: {{ readonly status: number; readonly headers: [string, string][]; readonly body: string }} }}
  | {{ readonly error: string }};

interface Caps {{
  timer(afterMs: number): Promise<{{ readonly ok: true }} | {{ readonly error: "cancelled" }}>;
  http(req: {{ readonly origin: string; readonly method: string; readonly path: string }}): Promise<HttpRes>;
}}

interface Msg {{
  readonly steps: number;
  readonly seed: number;
  readonly mode: "loop_await" | "try_await" | "bad_inv";
}}

interface State {{
  readonly runs: number;
  readonly score: number;
}}

export const start: State = {{ runs: 0, score: {idx} }};

export function invariant(s: State): boolean {{
  return s.runs >= 0 && s.score >= 0;
}}

export async function handle(state: State, msg: Msg, caps: Caps): Promise<[State, unknown]> {{
  const events: string[] = [];
  let score = state.score;
  let step = 0;

  if (msg.mode === "bad_inv") {{
    const t = await caps.timer({base_delay});
    if ("error" in t) {{
      return [{{ runs: -5, score: 0 }}, "violate_after_resume"];
    }}
    return [{{ runs: state.runs + 1, score }}, "ok_resume"];
  }}

  if (msg.mode === "try_await") {{
    try {{
      try {{
        const w = await caps.timer({base_delay} + (Math.abs(msg.seed) % 7));
        events.push("error" in w ? "timer_cancel" : "timer_ok");
        if (msg.seed < 0) {{
          throw `neg:${{msg.seed}}`;
        }}
        const h = await caps.http({{ origin: "api", method: "GET", path: `/item/${{msg.seed & 0xFF}}` }});
        if (!("error" in h)) {{
          score += (h.ok.status ^ 0x{mask:X}) & 0x7F;
          events.push(`http_${{h.ok.status}}_${{h.ok.body}}`);
        }} else {{
          events.push(`http_err_${{h.error}}`);
        }}
      }} catch (e) {{
        events.push(`caught_${{typeof e === "string" ? e : typeof e}}`);
        const rec = await caps.timer(3);
        events.push("error" in rec ? "rec_cancel" : "rec_ok");
      }} finally {{
        events.push("inner_finally");
      }}
    }} finally {{
      events.push("outer_finally");
    }}
    return [{{ runs: state.runs + 1, score }}, {{ score, events }}];
  }}

  do {{
    step += 1;
    try {{
      if (step === 2 && (msg.seed & 1) === 1) {{
        events.push("skip2");
        continue;
      }}
      const tw = await caps.timer({base_delay} + step);
      events.push("error" in tw ? `c${{step}}` : `t${{step}}`);
      score += Math.clz32((msg.seed + step) >>> 1) + (1 << (step & 3));
      if (step >= 3) {{
        events.push("brk3");
        break;
      }}
    }} finally {{
      events.push(`fin${{step}}`);
    }}
  }} while (step < msg.steps);

  const arr = [score, msg.seed & 0x3F, step].toSorted();
  return [{{ runs: state.runs + 1, score }}, {{ arr, events }}];
}}
"#
    )
}

fn extract_pending_cap_tag(line: &str) -> Option<(&'static str, String)> {
    let top = parse_json(line).ok()?;
    let reply = top.get("reply")?;
    for kind in ["timer", "http"] {
        if let Some(tag) = reply
            .get(kind)
            .and_then(|obj| obj.get("tag"))
            .and_then(JsonVal::as_str)
        {
            return Some((kind, tag.to_string()));
        }
    }
    None
}

fn run_interactive_jsonl(cmd: &mut Command, requests: &[String]) -> (i32, Vec<String>, String) {
    let mut child = cmd
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn interactive runner");
    let mut stdin = child.stdin.take().expect("stdin");
    let mut stdout = BufReader::new(child.stdout.take().expect("stdout"));
    let mut lines = Vec::with_capacity(requests.len());
    for req in requests {
        writeln!(stdin, "{req}").expect("write jsonl line");
        stdin.flush().expect("flush jsonl line");
        let mut resp = String::new();
        let n = stdout.read_line(&mut resp).expect("read jsonl reply");
        assert!(n > 0, "unexpected EOF on request: {req}");
        lines.push(resp.trim_end_matches(['\r', '\n']).to_string());
    }
    drop(stdin);
    let mut err = String::new();
    if let Some(mut s) = child.stderr.take() {
        s.read_to_string(&mut err).expect("read stderr");
    }
    let status = child.wait().expect("wait interactive runner");
    (status.code().unwrap_or(-1), lines, err)
}

#[test]
fn slice19_engine_differential_fuzz_vs_node24_and_z3_soundness() {
    let tmp = TempDir::new("diff-fuzz");
    let mut rng = SplitMix64::new(0x1902_2026_CAFE_BABE);

    // 1. Generate 5 sync + 3 async multi-feature TypeScript actor programs.
    let mut files: Vec<PathBuf> = Vec::new();
    for i in 0..5 {
        let p = tmp.0.join(format!("sync_fuzz_{i}.ts"));
        fs::write(&p, generate_sync_fuzz_actor(&mut rng, i)).unwrap();
        files.push(p);
    }
    for i in 0..3 {
        let p = tmp.0.join(format!("async_fuzz_{i}.ts"));
        fs::write(&p, generate_async_fuzz_actor(&mut rng, i)).unwrap();
        files.push(p);
    }

    // Strict `tts check` (`tsc` 7.0.2 + `tts` contract validation) on all 8 generated actors.
    let mut check_cmd = Command::new(TTS);
    check_cmd.arg("check");
    for f in &files {
        check_cmd.arg(f);
    }
    let check_out = check_cmd.output().expect("run tts check");
    assert_eq!(
        check_out.status.code(),
        Some(0),
        "generated actors must pass strict tts check:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&check_out.stdout),
        String::from_utf8_lossy(&check_out.stderr)
    );

    // 2. Drive interactive fuzzed JSONL schedule against Node 24 (`contract/node-driver.mjs`),
    // dynamically answering any suspended async `__k*` capability frames so both engines execute
    // the exact same deterministic 350+ line JSONL transcript!
    let mut node_child = Command::new("node")
        .arg(NODE_DRIVER)
        .args(&files)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn node-driver.mjs");
    let mut node_in = node_child.stdin.take().unwrap();
    let mut node_out = BufReader::new(node_child.stdout.take().unwrap());

    let mut transcript_reqs: Vec<String> = Vec::new();
    let mut node_resps: Vec<String> = Vec::new();
    let mut req_id: u64 = 1;

    let mut ask_node = |line: String| -> String {
        writeln!(node_in, "{line}").expect("write to node-driver");
        node_in.flush().expect("flush node-driver");
        let mut resp = String::new();
        let n = node_out.read_line(&mut resp).expect("read node-driver");
        assert!(n > 0, "unexpected EOF from node-driver on request: {line}");
        let trimmed = resp.trim_end_matches(['\r', '\n']).to_string();
        transcript_reqs.push(line);
        node_resps.push(trimmed.clone());
        trimmed
    };

    for i in 0..5 {
        let r = ask_node(format!(
            r#"{{"id":{req_id},"op":"spawn","kind":"sync_fuzz_{i}","name":"s{i}"}}"#
        ));
        req_id += 1;
        assert!(r.contains(r#""ok":true"#), "spawn s{i}: {r}");
    }
    for i in 0..3 {
        let r = ask_node(format!(
            r#"{{"id":{req_id},"op":"spawn","kind":"async_fuzz_{i}","name":"a{i}"}}"#
        ));
        req_id += 1;
        assert!(r.contains(r#""ok":true"#), "spawn a{i}: {r}");
    }

    let sample_texts = [
        "hello",
        r#"{\"ok\":1}"#,
        "{bad_json",
        r"A\uD83D\uDE80Z",
        r"\uD83Dsolo",
        r"trail\uDE00X",
    ];
    let ops = ["compute", "map_ops", "unicode", "throw_catch", "violate"];

    // 200 fuzzed sync turns + periodic snapshots + schema misfits.
    for step in 0..200 {
        let target_idx = rng.range_usize(5);
        let name = format!("s{target_idx}");
        if step % 37 == 36 {
            // Schema misfit check (`bad_message` at exact path)
            let _ = ask_node(format!(
                r#"{{"id":{req_id},"op":"send","to":"{name}","msg":{{"op":"compute","nums":"not_arr","pairs":[],"text":"x"}}}}"#
            ));
            req_id += 1;
            continue;
        }
        let op = if step % 29 == 28 {
            "violate"
        } else {
            ops[rng.range_usize(4)]
        };
        let x = rng.range_i32(-12, 48);
        let y = if op == "unicode" && rng.bool_pct(25) {
            // Out-of-range codePoint triggers caught RangeError inside `unicode` branch!
            0x11_0005
        } else if op == "unicode" {
            0x03B1 + rng.range_i32(0, 600)
        } else {
            rng.range_i32(-5, 64)
        };
        let nlen = rng.range_usize(6);
        let mut nums = Vec::with_capacity(nlen);
        for _ in 0..nlen {
            nums.push(rng.range_i32(-20, 99).to_string());
        }
        let plen = rng.range_usize(5);
        let keys_pool = ["alpha", "beta", "drop", "delta", "omega"];
        let mut pairs = Vec::with_capacity(plen);
        for _ in 0..plen {
            let k = keys_pool[rng.range_usize(keys_pool.len())];
            let v = rng.range_i32(-10, 50);
            pairs.push(format!(r#"["{k}",{v}]"#));
        }
        let text = sample_texts[rng.range_usize(sample_texts.len())];
        let x_field = if rng.bool_pct(80) {
            format!(r#","x":{x}"#)
        } else {
            String::new()
        };
        let y_field = if rng.bool_pct(80) {
            format!(r#","y":{y}"#)
        } else {
            String::new()
        };
        let msg = format!(
            r#"{{"op":"{op}"{x_field}{y_field},"nums":[{}],"pairs":[{}],"text":"{text}"}}"#,
            nums.join(","),
            pairs.join(",")
        );
        let _ = ask_node(format!(
            r#"{{"id":{req_id},"op":"send","to":"{name}","msg":{msg}}}"#
        ));
        req_id += 1;

        if step % 20 == 19 {
            let _ = ask_node(format!(
                r#"{{"id":{req_id},"op":"snapshot","name":"{name}"}}"#
            ));
            req_id += 1;
        }
    }

    // 45 fuzzed multi-step async workflows (expanding to ~130+ send/resume JSONL lines + snapshots).
    let async_modes = ["loop_await", "try_await", "bad_inv"];
    for step in 0..45 {
        let target_idx = step % 3;
        let name = format!("a{target_idx}");
        let mode = if step % 11 == 10 {
            "bad_inv"
        } else {
            async_modes[rng.range_usize(2)]
        };
        let steps = rng.range_i32(0, 5);
        let seed = rng.range_i32(-15, 40);
        let mut resp = ask_node(format!(
            r#"{{"id":{req_id},"op":"send","to":"{name}","msg":{{"steps":{steps},"seed":{seed},"mode":"{mode}"}}}}"#
        ));
        req_id += 1;

        let mut safety = 0;
        while let Some((cap_kind, tag)) = extract_pending_cap_tag(&resp) {
            safety += 1;
            assert!(safety <= 12, "async continuation loop exceeded bound");
            // Snapshot mid-suspension to verify `unwrap_async_snapshot` parity!
            if rng.bool_pct(35) {
                let _ = ask_node(format!(
                    r#"{{"id":{req_id},"op":"snapshot","name":"{name}"}}"#
                ));
                req_id += 1;
            }
            let resume_msg = if cap_kind == "timer" {
                if mode == "bad_inv" || rng.bool_pct(30) {
                    format!(r#"{{"from":"timer","tag":"{tag}","error":"cancelled"}}"#)
                } else {
                    format!(r#"{{"from":"timer","tag":"{tag}"}}"#)
                }
            } else if rng.bool_pct(25) {
                format!(r#"{{"from":"http","tag":"{tag}","error":"timeout"}}"#)
            } else {
                let st = if rng.bool_pct(75) { 200 } else { 503 };
                format!(
                    r#"{{"from":"http","tag":"{tag}","ok":{{"status":{st},"headers":[["x-k","v"]],"body":"ok_{step}"}}}}"#
                )
            };
            resp = ask_node(format!(
                r#"{{"id":{req_id},"op":"send","to":"{name}","msg":{resume_msg}}}"#
            ));
            req_id += 1;
            if mode == "bad_inv" {
                assert_eq!(
                    resp,
                    format!(r#"{{"id":{},"error":"invariant_violated"}}"#, req_id - 1)
                );
                resp = ask_node(format!(
                    r#"{{"id":{req_id},"op":"send","to":"{name}","msg":{{"from":"timer","tag":"{tag}"}}}}"#
                ));
                req_id += 1;
                assert!(resp.contains(r#""reply":"ok_resume""#), "{resp}");
            }
        }
        let _ = ask_node(format!(
            r#"{{"id":{req_id},"op":"snapshot","name":"{name}"}}"#
        ));
        req_id += 1;
    }

    // Final snapshots + clean stop of all actors.
    for name in ["s0", "s1", "s2", "s3", "s4", "a0", "a1", "a2"] {
        let _ = ask_node(format!(
            r#"{{"id":{req_id},"op":"snapshot","name":"{name}"}}"#
        ));
        req_id += 1;
        let _ = ask_node(format!(r#"{{"id":{req_id},"op":"stop","name":"{name}"}}"#));
        req_id += 1;
    }
    drop(node_in);
    let node_status = node_child.wait().expect("wait node-driver");
    assert!(node_status.success());
    assert!(
        transcript_reqs.len() >= 320,
        "expected >= 320 JSONL differential ops, got {}",
        transcript_reqs.len()
    );

    // 3. Replay identical JSONL transcript against `tts run` under tight `--fuel` slices:
    //    `--fuel=200`, `--fuel=500`, and `--fuel=1000`, asserting 100% byte-for-byte parity!
    for fuel in [200_u32, 500, 1000] {
        let mut cmd = Command::new(TTS);
        cmd.arg("run").arg(format!("--fuel={fuel}")).args(&files);
        let (code, tts_lines, stderr) = run_interactive_jsonl(&mut cmd, &transcript_reqs);
        assert_eq!(
            code, 0,
            "tts run --fuel={fuel} exited {code} (stderr: {stderr})"
        );
        assert!(
            stderr.is_empty(),
            "unexpected stderr under --fuel={fuel}: {stderr}"
        );
        assert_eq!(
            tts_lines.len(),
            node_resps.len(),
            "line count mismatch under --fuel={fuel}"
        );
        for (idx, (got, want)) in tts_lines.iter().zip(&node_resps).enumerate() {
            assert_eq!(
                got,
                want,
                "byte-for-byte parity mismatch at JSONL line {} under --fuel={fuel}\nrequest: {}\ntts : {got}\nnode: {want}",
                idx + 1,
                transcript_reqs[idx]
            );
        }
    }

    // 4. Z3 `tts prove` Soundness Spot-Checks vs VM Execution:
    //    - 3 valid actors (sync + async `do..while` + `try`/`finally` + guarded `String.fromCodePoint`
    //      + `a.with` + bitwise/clz32/Object.is) MUST prove `VERIFIED` (`ok: true`) AND hold on VM!
    //    - 3 defective actors (subtle invariant breach, uncaught out-of-range `fromCodePoint`,
    //      and post-`await` cancelled-timer invariant breach) MUST be `FALSIFIED` (`ok: false`)!
    let valid_actors: [(&str, &str, &[&str]); 3] = [
        (
            "prove_valid_sync",
            r#"interface Msg { readonly cp: number; readonly idx: number; readonly v: number }
export const start: number = 0;
export function invariant(s: number): boolean { return s >= 0; }
export function handle(state: number, msg: Msg): [number, string] {
  const arr: [number, number, number] = [1, 2, 3];
  let out = "none";
  if (Number.isInteger(msg.cp) && msg.cp >= 0 && msg.cp <= 0x10FFFF) {
    out = String.fromCodePoint(msg.cp);
  }
  let bonus = Math.clz32(msg.v >>> 1);
  if (Number.isInteger(msg.idx) && msg.idx >= 0 && msg.idx < 3) {
    const nextArr = arr.with(msg.idx, Math.abs(msg.v) & 0xFF);
    bonus += nextArr.length;
  }
  let step = 0;
  do {
    step += 1;
  } while (step < 2);
  const sameNan = Object.is(0 / 0, 0 / 0) ? 1 : 0;
  return [state + bonus + step + sameNan, out];
}
"#,
            &[
                r#"{"cp":65,"idx":0,"v":10}"#,
                r#"{"cp":128640,"idx":2,"v":-99}"#,
                r#"{"cp":-5,"idx":9,"v":0}"#,
                r#"{"cp":2000000,"idx":-1,"v":65535}"#,
            ],
        ),
        (
            "prove_valid_try_dowhile",
            r#"interface Msg { readonly raw: string; readonly mask: number }
export const start: { readonly ok: number; readonly errs: number } = { ok: 0, errs: 0 };
export function invariant(s: { readonly ok: number; readonly errs: number }): boolean {
  return s.ok >= 0 && s.errs >= 0;
}
export function handle(
  state: { readonly ok: number; readonly errs: number },
  msg: Msg,
): [{ readonly ok: number; readonly errs: number }, number] {
  let ok = state.ok;
  let errs = state.errs;
  let round = 0;
  do {
    round += 1;
    try {
      const p = JSON.parse(msg.raw);
      if (typeof p === "number") {
        ok += (p & 0x7F);
      } else {
        ok += 1;
      }
    } catch (_e) {
      errs += 1;
    } finally {
      ok += (msg.mask >>> 31);
    }
  } while (round < 2);
  return [{ ok, errs }, ok + errs];
}
"#,
            &[
                r#"{"raw":"42","mask":7}"#,
                r#"{"raw":"{broken","mask":-1}"#,
                r#"{"raw":"\"str\"","mask":0}"#,
            ],
        ),
        (
            "prove_valid_async",
            r#"interface Caps {
  timer(ms: number): Promise<{ readonly ok: true } | { readonly error: "cancelled" }>;
}
export const start: number = 0;
export function invariant(s: number): boolean { return s >= 0; }
export async function handle(state: number, msg: { readonly n: number }, caps: Caps): Promise<[number, number]> {
  let acc = state;
  try {
    const r = await caps.timer(10);
    acc += "error" in r ? 0 : 1;
  } finally {
    acc += (msg.n & 0xFF);
  }
  return [acc, acc];
}
"#,
            &[r#"{"n":0}"#, r#"{"n":255}"#, r#"{"n":-42}"#],
        ),
    ];

    for (name, src, sample_msgs) in valid_actors {
        let path = tmp.0.join(format!("{name}.ts"));
        fs::write(&path, src).unwrap();
        let out = Command::new(TTS)
            .args(["prove", "--json", path.to_str().unwrap()])
            .env_remove("TTS_PROVE_CACHE")
            .output()
            .expect("run tts prove on valid actor");
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert_eq!(
            out.status.code(),
            Some(0),
            "expected VERIFIED for {name}, got {:?}: {stdout} {}",
            out.status.code(),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(stdout.contains(r#""ok":true"#), "{name}: {stdout}");

        let mut reqs = vec![format!(
            r#"{{"id":1,"op":"spawn","kind":"{name}","name":"p"}}"#
        )];
        for m in sample_msgs {
            let id = reqs.len() + 1;
            reqs.push(format!(r#"{{"id":{id},"op":"send","to":"p","msg":{m}}}"#));
            if name == "prove_valid_async" {
                reqs.push(format!(
                    r#"{{"id":{},"op":"send","to":"p","msg":{{"from":"timer","tag":"__k1"}}}}"#,
                    id + 1
                ));
            }
        }
        let (rc, lines, _) = run_interactive_jsonl(Command::new(TTS).arg("run").arg(&path), &reqs);
        assert_eq!(rc, 0);
        for l in &lines[1..] {
            assert!(
                !l.contains(r#""error""#),
                "verified actor {name} unexpectedly faulted/violated in VM: {l}"
            );
        }
    }

    let defective_actors: [(&str, &str, &str, &str); 3] = [
        (
            "prove_bad_bitmask_inv",
            r#"export const start: number = 5;
export function invariant(s: number): boolean { return s >= 0; }
export function handle(state: number, msg: { readonly x: number }): [number, number] {
  if ((msg.x & 0xFF) === 0xA5) {
    return [-1, 0];
  }
  return [state + 1, state + 1];
}
"#,
            r#"{"x":165}"#,
            "invariant_violated",
        ),
        (
            "prove_bad_uncaught_codepoint",
            r#"export const start: number = 0;
export function invariant(s: number): boolean { return s >= 0; }
export function handle(state: number, msg: { readonly cp: number }): [number, string] {
  const ch = String.fromCodePoint(msg.cp);
  return [state + 1, ch];
}
"#,
            r#"{"cp":-1}"#,
            "ended",
        ),
        (
            "prove_bad_async_cancel",
            r#"interface Caps {
  timer(ms: number): Promise<{ readonly ok: true } | { readonly error: "cancelled" }>;
}
export const start: number = 1;
export function invariant(s: number): boolean { return s >= 0; }
export async function handle(state: number, _msg: { readonly k: number }, caps: Caps): Promise<[number, string]> {
  const w = await caps.timer(5);
  if ("error" in w) {
    return [-10, "cancelled_breach"];
  }
  return [state + 1, "ok"];
}
"#,
            r#"{"k":1}"#,
            "invariant_violated",
        ),
    ];

    for (name, src, witness_msg, expected_err) in defective_actors {
        let path = tmp.0.join(format!("{name}.ts"));
        fs::write(&path, src).unwrap();
        let out = Command::new(TTS)
            .args(["prove", "--json", path.to_str().unwrap()])
            .env_remove("TTS_PROVE_CACHE")
            .output()
            .expect("run tts prove on defective actor");
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert_eq!(
            out.status.code(),
            Some(1),
            "unsound prove result on defective {name}: {stdout}"
        );
        assert!(
            stdout.contains(r#""ok":false"#) && stdout.contains(r#""FALSIFIED""#),
            "{name}: {stdout}"
        );

        let mut reqs = vec![
            format!(r#"{{"id":1,"op":"spawn","kind":"{name}","name":"p"}}"#),
            format!(r#"{{"id":2,"op":"send","to":"p","msg":{witness_msg}}}"#),
        ];
        if name == "prove_bad_async_cancel" {
            reqs.push(
                r#"{"id":3,"op":"send","to":"p","msg":{"from":"timer","tag":"__k1","error":"cancelled"}}"#
                    .to_string(),
            );
        }
        let (rc, lines, _) = run_interactive_jsonl(Command::new(TTS).arg("run").arg(&path), &reqs);
        assert_eq!(rc, 0);
        let last = lines.last().unwrap();
        assert!(
            last.contains(expected_err),
            "expected VM {expected_err} on witness for {name}, got: {last}"
        );
    }
}
