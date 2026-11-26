//! Loop `@invariant` JSDoc extraction and pure helper compilation for `tts prove` (`contract/contract.md` §10.2).

use oxc_allocator::Allocator;
use oxc_ast::Comment;
use oxc_parser::Parser;
use oxc_span::{SourceType, Span};
use tts_kernel::bytecode::{self, Builtin, Op};

use super::allow::{self, Allowed, Refused};
use super::bundle::line_col;
use super::emit::{Emitter, Local, Scope};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LoopKindMeta {
    While,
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

pub(super) type CompiledLoopInv = (u32, String, bytecode::Function);

fn extract_invariant_clauses(body: &str) -> Result<Vec<String>, &'static str> {
    let mut cleaned = String::with_capacity(body.len());
    for (idx, line) in body.lines().enumerate() {
        if idx > 0 {
            cleaned.push('\n');
        }
        let t = line.trim();
        let line_body = t.strip_prefix('*').map_or(t, str::trim_start);
        cleaned.push_str(line_body);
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

fn find_loop_invariant_jsdoc(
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

fn check_pure_code(code: &[Op], live_slots: u32, at: u32) -> Allowed<()> {
    for op in code {
        if matches!(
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
                        | Builtin::MapSet
                        | Builtin::MapDelete
                        | Builtin::MapClear
                        | Builtin::ObjAssign,
                    _
                )
        ) || matches!(op, Op::Store(s) if *s < live_slots)
        {
            return Err(Refused {
                at,
                what: "@invariant expression must be side-effect-free".into(),
            });
        }
    }
    Ok(())
}

impl<'a, 'n> super::emit::Context<'a, 'n> {
    pub(super) fn new_base(
        names: &'n mut tts_kernel::names::Names,
        files: Vec<String>,
        want_meta: bool,
    ) -> Self {
        Self {
            functions: std::collections::HashMap::new(),
            consts: std::collections::HashMap::new(),
            arity: Vec::new(),
            aliases: std::collections::HashSet::new(),
            disallowed_aliases: std::collections::HashSet::new(),
            names,
            program: bytecode::Program {
                files,
                ..bytecode::Program::default()
            },
            numbers: std::collections::HashMap::new(),
            texts: std::collections::HashMap::new(),
            shapes: std::collections::HashMap::new(),
            source: "",
            comments: &[],
            file_id: 0,
            cur_fn_id: 0,
            loop_invs: want_meta.then(Vec::new),
            await_sites: want_meta.then(Vec::new),
        }
    }
}

impl<'a> Emitter<'a, '_, '_> {
    pub(super) fn compile_loop_inv(&mut self, stmt_start: u32) -> Allowed<Option<CompiledLoopInv>> {
        if self.context.loop_invs.is_none() {
            return Ok(None);
        }
        let Some((at, inv_src)) =
            find_loop_invariant_jsdoc(self.context.source, self.context.comments, stmt_start)?
        else {
            return Ok(None);
        };
        allow::nesting(&inv_src).map_err(|r| Refused { at, what: r.what })?;
        let alloc = Allocator::default();
        let inv_text = inv_src.clone();
        let expr = Parser::new(&alloc, &inv_text, SourceType::ts())
            .parse_expression()
            .map_err(|errs| Refused {
                at,
                what: format!(
                    "invalid @invariant expression: {}",
                    errs.first().map_or("syntax error", |e| &*e.message)
                ),
            })?;

        let frozen_scopes: Vec<Scope<'_>> = self
            .scopes
            .iter()
            .map(|sc| Scope {
                declared: sc
                    .declared
                    .iter()
                    .map(|(&k, loc)| {
                        (
                            k,
                            Local {
                                slot: loc.slot,
                                constant: true,
                            },
                        )
                    })
                    .collect(),
                later: sc.later.iter().copied().collect(),
            })
            .collect();
        let live_slots = self.slots;
        let file_id = self.context.file_id;
        let lc = line_col(self.context.source, at);

        let mut tmp_ctx = super::emit::Context {
            functions: self
                .context
                .functions
                .iter()
                .map(|(&k, &v)| (k, v))
                .collect(),
            consts: self.context.consts.clone(),
            arity: std::mem::take(&mut self.context.arity),
            aliases: self.context.aliases.iter().copied().collect(),
            disallowed_aliases: self.context.disallowed_aliases.iter().copied().collect(),
            names: &mut *self.context.names,
            program: std::mem::take(&mut self.context.program),
            numbers: std::mem::take(&mut self.context.numbers),
            texts: std::mem::take(&mut self.context.texts),
            shapes: std::mem::take(&mut self.context.shapes),
            source: self.context.source,
            comments: &[],
            file_id,
            cur_fn_id: self.context.cur_fn_id,
            loop_invs: None,
            await_sites: None,
        };
        let emit_res = (|| -> Allowed<bytecode::Function> {
            let mut inv_em = Emitter::new(&mut tmp_ctx, Span::new(at, at));
            inv_em.scopes = frozen_scopes;
            inv_em.caps_name = self.caps_name;
            inv_em.slots = live_slots;
            inv_em.most_slots = live_slots;
            inv_em
                .expression(&expr)
                .map_err(|r| Refused { at, what: r.what })?;
            check_pure_code(&inv_em.code, live_slots, at)?;
            inv_em.emit(bytecode::Op::Return);
            inv_em.spans.fill(lc);
            Ok(bytecode::Function {
                name: "__loop_inv".to_string(),
                code: inv_em.code,
                params: live_slots,
                slots: inv_em.most_slots,
                frame: inv_em.most_slots + 2 + inv_em.most_depth,
                file: file_id,
                spans: inv_em.spans,
                handlers: inv_em.handlers,
            })
        })();
        self.context.arity = tmp_ctx.arity;
        self.context.program = tmp_ctx.program;
        self.context.numbers = tmp_ctx.numbers;
        self.context.texts = tmp_ctx.texts;
        self.context.shapes = tmp_ctx.shapes;
        let func = emit_res?;
        Ok(Some((at, inv_src, func)))
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn finish_loop_meta(
        &mut self,
        head_pc: u32,
        guard_jump_pc: Option<u32>,
        body_pc: u32,
        live_slots: u32,
        kind: LoopKindMeta,
        stmt_start: u32,
        compiled_inv: Option<CompiledLoopInv>,
    ) {
        let exit_pc = self.code.len() as u32;
        let Some(loops) = self.context.loop_invs.as_mut() else {
            return;
        };
        let loc_at = compiled_inv.as_ref().map_or(stmt_start, |c| c.0);
        let (line, col) = line_col(self.context.source, loc_at);
        let file = self
            .context
            .program
            .files
            .get(self.context.file_id as usize)
            .map_or("<input>", String::as_str);
        let location = format!("{file}:{line}:{col}");
        let (inv_src, inv_fn) = match compiled_inv {
            Some((_, src, f)) => (Some(src), Some(f)),
            None => (None, None),
        };
        loops.push(LoopMeta {
            fn_id: self.context.cur_fn_id,
            head_pc,
            guard_jump_pc,
            body_pc,
            exit_pc,
            live_slots,
            kind,
            location,
            inv_src,
            inv_fn,
        });
    }
}
