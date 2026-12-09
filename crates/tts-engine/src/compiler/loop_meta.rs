//! Loop `@invariant` JSDoc metadata types and pure invariant extraction/purity checks (`contract/contract.md` §10.2).

use oxc_ast::{Comment, ast::Function};
use oxc_span::GetSpan;
use tts_kernel::bytecode::{self, Builtin, Op};

use super::bundle::Module;
use super::diag::{Allowed, Refused, top_function};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LoopKindMeta {
    While,
    DoWhile,
    For,
    ForOf {
        idx_slot: u32,
        items_slot: u32,
    },
    Hof,
    Sort {
        arr_slot: u32,
        src_slot: u32,
        left_val_slot: u32,
        right_val_slot: u32,
        cmp_start_pc: u32,
        cmp_end_pc: u32,
        in_place: bool,
    },
}

#[derive(Clone)]
pub struct LoopMeta {
    pub fn_id: u32,
    pub head_pc: u32,
    pub guard_jump_pc: Option<u32>,
    pub body_pc: u32,
    pub exit_pc: u32,
    pub live_slots: u32,
    pub slot_names: Vec<Option<String>>,
    pub kind: LoopKindMeta,
    pub location: String,
    pub inv_src: Option<String>,
    pub inv_fn: Option<bytecode::Function>,
}

impl std::fmt::Debug for LoopMeta {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LoopMeta")
            .field("fn_id", &self.fn_id)
            .field("head_pc", &self.head_pc)
            .field("location", &self.location)
            .field("inv_src", &self.inv_src)
            .finish()
    }
}

#[derive(Clone, Debug)]
pub struct AwaitSiteMeta {
    pub fn_id: u32,
    pub suspend_pc: u32,
    pub after_restore_pc: u32,
    pub op_name: &'static str,
}

pub(crate) type CompiledLoopInv = (u32, String, bytecode::Function);

fn extract_invariant_clauses(body: &str) -> Result<Vec<String>, &'static str> {
    let mut cleaned = String::with_capacity(body.len());
    for (idx, line) in body.lines().enumerate() {
        if idx > 0 {
            cleaned.push('\n');
        }
        let t = line.trim();
        cleaned.push_str(t.strip_prefix('*').map_or(t, str::trim_start));
    }

    let bytes = cleaned.as_bytes();
    let mut tag_positions: Vec<(usize, bool)> = Vec::new();
    let mut quote: Option<u8> = None;
    let mut escaped = false;
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if let Some(q) = quote {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == q {
                quote = None;
            }
            i += 1;
            continue;
        }
        if matches!(b, b'\'' | b'"' | b'`') {
            quote = Some(b);
            i += 1;
            continue;
        }
        let at_word_boundary = i == 0 || bytes[i - 1].is_ascii_whitespace();
        if b == b'@' && at_word_boundary {
            let rest = &cleaned[i + 1..];
            let tag_len = rest
                .bytes()
                .take_while(|c| c.is_ascii_alphanumeric() || *c == b'_')
                .count();
            if tag_len > 0 {
                let tag_name = &rest[..tag_len];
                let after = rest.as_bytes().get(tag_len).copied();
                if tag_name == "invariant" {
                    if after.is_none_or(|c| c.is_ascii_whitespace()) {
                        tag_positions.push((i, true));
                    }
                } else if i == 0 || bytes[i - 1] == b'\n' {
                    tag_positions.push((i, false));
                }
                i += 1 + tag_len;
                continue;
            }
        }
        i += 1;
    }

    let mut clauses = Vec::new();
    for (idx, &(pos, is_inv)) in tag_positions.iter().enumerate() {
        if !is_inv {
            continue;
        }
        let expr_start = pos + "@invariant".len();
        let expr_end = tag_positions
            .get(idx + 1)
            .map_or(cleaned.len(), |&(next_pos, _)| next_pos);
        let raw_expr = cleaned[expr_start..expr_end]
            .trim()
            .trim_end_matches(';')
            .trim();
        if raw_expr.is_empty() {
            return Err("empty @invariant expression");
        }
        clauses.push(raw_expr.to_string());
    }
    Ok(clauses)
}

pub(crate) fn find_loop_invariant_jsdoc(
    source: &str,
    comments: &[Comment],
    stmt_start: u32,
) -> Allowed<Option<(u32, String)>> {
    let end_idx = comments.partition_point(|c| c.span.end <= stmt_start);
    let mut cursor = stmt_start as usize;
    let mut matched_blocks: Vec<(u32, Vec<String>)> = Vec::new();

    for comment in comments[..end_idx].iter().rev() {
        let c_start = comment.span.start as usize;
        let c_end = comment.span.end as usize;
        if c_end > cursor || !source[c_end..cursor].trim().is_empty() {
            break;
        }
        let raw = &source[c_start..c_end];
        if raw.len() >= 5
            && raw.starts_with("/**")
            && !raw.starts_with("/***")
            && raw.ends_with("*/")
        {
            let inner = &raw[3..raw.len() - 2];
            let clauses = extract_invariant_clauses(inner).map_err(|msg| Refused {
                at: comment.span.start,
                what: msg.to_string(),
            })?;
            if !clauses.is_empty() {
                matched_blocks.push((comment.span.start, clauses));
            }
        }
        cursor = c_start;
    }

    if matched_blocks.is_empty() {
        return Ok(None);
    }
    matched_blocks.reverse();
    let first_at = matched_blocks[0].0;
    let all_clauses: Vec<String> = matched_blocks.into_iter().flat_map(|(_, cs)| cs).collect();
    let combined = match all_clauses.as_slice() {
        [single] => single.clone(),
        many => format!("({})", many.join(") && (")),
    };
    Ok(Some((first_at, combined)))
}

pub(crate) fn check_pure_code(code: &[Op], live_slots: u32, at: u32) -> Allowed<()> {
    let impure = code.iter().any(|op| {
        matches!(
            op,
            Op::Set(_)
                | Op::SetIndex
                | Op::Push
                | Op::Builtin(
                    Builtin::Pop
                        | Builtin::ArrReverse
                        | Builtin::ArrShift
                        | Builtin::ArrUnshift
                        | Builtin::ArrSort
                        | Builtin::ArrFill
                        | Builtin::ArrSplice
                        | Builtin::MapSet
                        | Builtin::SetAdd
                        | Builtin::MapDelete
                        | Builtin::MapClear
                        | Builtin::ObjAssign,
                    _
                )
        ) || matches!(op, Op::Store(s) if *s < live_slots)
    });
    if impure {
        return Err(Refused {
            at,
            what: "@invariant expression must be side-effect-free".into(),
        });
    }
    Ok(())
}

pub(crate) fn sanitizer_annotations<'a>(
    module: &'a Module<'a>,
) -> Allowed<Vec<(&'a Function<'a>, u32)>> {
    let source = module.source;
    let mut annotated = Vec::new();
    for comment in &module.program.comments {
        let raw = &source[comment.span.start as usize..comment.span.end as usize];
        let Some(body) = raw.strip_prefix("/**").and_then(|s| s.strip_suffix("*/")) else {
            continue;
        };
        let fail = |what: &str| Refused {
            at: comment.span.start,
            what: what.to_string(),
        };
        let mut tags = body
            .lines()
            .map(|line| line.trim().trim_start_matches('*').trim())
            .filter_map(|line| line.strip_prefix("@sanitizer"))
            .filter(|rest| !rest.starts_with(|c: char| c.is_ascii_alphanumeric() || c == '_'));
        let Some(suffix) = tags.next() else {
            continue;
        };
        if !suffix.is_empty() || tags.next().is_some() {
            return Err(fail(
                "@sanitizer takes no arguments and may appear only once",
            ));
        }
        let stmt = module
            .program
            .body
            .iter()
            .find(|stmt| stmt.span().start >= comment.span.end)
            .filter(|stmt| {
                source[comment.span.end as usize..stmt.span().start as usize]
                    .trim()
                    .is_empty()
            });
        let Some((function, _)) = stmt.and_then(top_function) else {
            return Err(fail(
                "@sanitizer must immediately precede a top-level helper function",
            ));
        };
        if function.id.as_ref().is_some_and(|id| {
            let name = id.name.as_str();
            matches!(name, "handle" | "invariant" | "migrate" | "prevInvariant")
                || name.starts_with("test_")
        }) {
            return Err(fail("@sanitizer is refused on entry and test functions"));
        }
        annotated.push((function, comment.span.start));
    }
    Ok(annotated)
}
