use std::collections::{HashMap, HashSet};

use tts_kernel::bytecode::Program;
use tts_kernel::names::Names;

use super::super::check::allow;
use super::super::check::async_helpers::HelperMap;
use super::super::loop_meta::{AwaitSiteMeta, LoopMeta};

pub(crate) struct Context<'a, 'n> {
    pub functions: HashMap<&'a str, (u32, u32)>,
    pub consts: HashMap<&'a str, allow::PrimConst>,
    pub arity: Vec<u32>,
    pub aliases: HashSet<&'a str>,
    pub disallowed_aliases: HashSet<&'a str>,
    pub names: &'n mut Names,
    pub program: Program,
    pub numbers: HashMap<u64, u32>,
    pub texts: HashMap<Box<[u16]>, u32>,
    pub shapes: HashMap<Box<[u32]>, u32>,
    pub source: &'a str,
    pub comments: &'a [oxc_ast::Comment],
    pub file_id: u32,
    pub cur_fn_id: u32,
    pub loop_invs: Option<Vec<LoopMeta>>,
    pub await_sites: Option<Vec<AwaitSiteMeta>>,
    pub test_mode: bool,
    pub test_handles: HashMap<u32, (u8, Option<u32>)>,
    pub async_helpers: Vec<HelperMap<'a>>,
    pub module_functions: Vec<HashMap<&'a str, (u32, u32)>>,
    pub module_consts: Vec<HashMap<&'a str, allow::PrimConst>>,
    pub module_aliases: Vec<HashSet<&'a str>>,
    pub module_disallowed_aliases: Vec<HashSet<&'a str>>,
    pub module_sources: Vec<&'a str>,
    pub module_comments: Vec<&'a [oxc_ast::Comment]>,
}

impl<'a, 'n> Context<'a, 'n> {
    pub(crate) fn new_base(names: &'n mut Names, files: Vec<String>, want_meta: bool) -> Self {
        Self {
            functions: HashMap::new(),
            consts: HashMap::new(),
            arity: Vec::new(),
            aliases: HashSet::new(),
            disallowed_aliases: HashSet::new(),
            names,
            program: Program {
                files,
                ..Program::default()
            },
            numbers: HashMap::new(),
            texts: HashMap::new(),
            shapes: HashMap::new(),
            source: "",
            comments: &[],
            file_id: 0,
            cur_fn_id: 0,
            loop_invs: want_meta.then(Vec::new),
            await_sites: want_meta.then(Vec::new),
            test_mode: false,
            test_handles: HashMap::new(),
            async_helpers: Vec::new(),
            module_functions: Vec::new(),
            module_consts: Vec::new(),
            module_aliases: Vec::new(),
            module_disallowed_aliases: Vec::new(),
            module_sources: Vec::new(),
            module_comments: Vec::new(),
        }
    }

    pub(crate) fn set_module(&mut self, module: usize) {
        self.functions = self.module_functions[module].clone();
        self.consts = self.module_consts[module].clone();
        self.aliases = self.module_aliases[module].clone();
        self.disallowed_aliases = self.module_disallowed_aliases[module].clone();
        self.source = self.module_sources[module];
        self.comments = self.module_comments[module];
        self.file_id = module as u32;
    }
}
