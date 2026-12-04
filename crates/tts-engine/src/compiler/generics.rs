use std::collections::{HashMap, HashSet};

use oxc_allocator::{Allocator, Box, CloneIn};
use oxc_ast::ast::{
    Declaration, FormalParameters, Statement, TSInterfaceDeclaration, TSSignature, TSType,
    TSTypeAliasDeclaration, TSTypeName, TSTypeParameterDeclaration, TSTypeParameterInstantiation,
};
use oxc_span::Span;

use super::bundle::Module;
use super::check::allow;
use super::diag::{
    AliasEntry, AliasTarget, Allowed, Refused, refuse, top_interface, top_type_alias,
};

const BUILTINS: &[&str] = &[
    "Array",
    "ReadonlyArray",
    "Map",
    "Set",
    "Record",
    "Promise",
    "RegExp",
];
const MAX_INSTANTIATIONS: usize = 16;
type Subst<'a> = HashMap<&'a str, TSType<'a>>;

pub(super) enum Specialized<'a> {
    Link(usize, &'a str),
    Instance(AliasEntry<'a>),
}

enum Definition<'a> {
    Alias(&'a TSTypeAliasDeclaration<'a>),
    Interface(&'a TSInterfaceDeclaration<'a>),
}

impl<'a> Definition<'a> {
    fn params(&self) -> Option<&'a TSTypeParameterDeclaration<'a>> {
        match *self {
            Definition::Alias(alias) => alias.type_parameters.as_deref(),
            Definition::Interface(iface) => iface.type_parameters.as_deref(),
        }
    }
}

pub(super) fn declaration<'a>(
    statement: &'a Statement<'a>,
) -> Option<(&'a str, Span, AliasTarget<'a>, bool, bool)> {
    if let Some((alias, exported)) = top_type_alias(statement) {
        Some((
            alias.id.name.as_str(),
            alias.id.span,
            AliasTarget::Type(&alias.type_annotation),
            false,
            exported,
        ))
    } else {
        let (iface, exported) = top_interface(statement)?;
        Some((
            iface.id.name.as_str(),
            iface.id.span,
            AliasTarget::Interface(iface),
            true,
            exported,
        ))
    }
}

fn parameters<'a>(
    name: &str,
    span: Span,
    declaration: Option<&'a TSTypeParameterDeclaration<'a>>,
) -> Allowed<Vec<&'a str>> {
    if BUILTINS.contains(&name) {
        return refuse(
            span,
            format!("the built-in type {name} may not be shadowed"),
        );
    }
    let mut names = Vec::new();
    if let Some(declaration) = declaration {
        for param in &declaration.params {
            let name = param.name.name.as_str();
            if param.default.is_some() {
                return refuse(param.span, "default type parameters are not allowed");
            }
            if BUILTINS.contains(&name) || names.contains(&name) {
                return refuse(param.span, format!("invalid type parameter {name}"));
            }
            names.push(name);
        }
    }
    Ok(names)
}

pub(super) fn validate_generic_alias<'a>(
    alias: &'a TSTypeAliasDeclaration<'a>,
    aliases: &HashSet<&'a str>,
) -> Allowed<()> {
    let mut locals = aliases.clone();
    locals.extend(parameters(
        alias.id.name.as_str(),
        alias.id.span,
        alias.type_parameters.as_deref(),
    )?);
    allow::alias_type(&alias.type_annotation, &locals)
}

pub(super) fn validate_generic_interface<'a>(
    iface: &'a TSInterfaceDeclaration<'a>,
    aliases: &HashSet<&'a str>,
) -> Allowed<()> {
    let mut locals = aliases.clone();
    locals.extend(parameters(
        iface.id.name.as_str(),
        iface.id.span,
        iface.type_parameters.as_deref(),
    )?);
    allow::interface_declaration(iface, &locals)
}

struct Specializer<'a> {
    allocator: &'a Allocator,
    definitions: HashMap<(usize, &'a str), Definition<'a>>,
    imports: HashMap<(usize, &'a str), (usize, &'a str)>,
    links: HashMap<(usize, &'a str), &'a str>,
    generated: Vec<(&'a str, Specialized<'a>)>,
}

impl<'a> Specializer<'a> {
    fn register(&mut self, entry: Specialized<'a>) -> &'a str {
        let name = self
            .allocator
            .alloc_str(&format!("@tts_type_{}", self.generated.len()));
        self.generated.push((name, entry));
        name
    }

    fn definition_key(&self, module: usize, name: &'a str) -> (usize, &'a str) {
        self.imports
            .get(&(module, name))
            .copied()
            .unwrap_or((module, name))
    }

    fn reference(
        &mut self,
        module: usize,
        name: &mut TSTypeName<'a>,
        args: &mut Option<Box<'a, TSTypeParameterInstantiation<'a>>>,
        subst: &Subst<'a>,
        depth: usize,
    ) -> Allowed<()> {
        let TSTypeName::IdentifierReference(id) = name else {
            return Ok(());
        };
        let name = id.name.as_str();
        let key = self.definition_key(module, name);
        let captures_scope = self
            .definitions
            .get(&key)
            .is_some_and(|definition| definition.params().is_some());
        if captures_scope && depth >= MAX_INSTANTIATIONS {
            return refuse(id.span, "generic type instantiation exceeds depth 16");
        }
        if let Some(args) = args {
            for arg in &mut args.params {
                self.ty(module, arg, subst, depth + usize::from(captures_scope))?;
            }
        }
        let Some(definition) = self.definitions.get(&key) else {
            return Ok(());
        };
        let Some(params) = definition.params() else {
            if args.is_some() {
                return refuse(id.span, format!("the type {name} has no type parameters"));
            }
            if depth > 0 {
                let link = if let Some(&linked) = self.links.get(&key) {
                    linked
                } else {
                    let linked = self.register(Specialized::Link(key.0, key.1));
                    self.links.insert(key, linked);
                    linked
                };
                id.name = link.into();
            }
            return Ok(());
        };
        let Some(arguments) = args.take() else {
            return refuse(id.span, format!("the type {name} requires type arguments"));
        };
        if arguments.params.len() != params.params.len() {
            return refuse(
                id.span,
                format!("wrong number of type arguments for {name}"),
            );
        }
        let replacements = params
            .params
            .iter()
            .zip(&arguments.params)
            .map(|(param, arg)| (param.name.name.as_str(), arg.clone_in(self.allocator)))
            .collect();
        let (target, origin) = match *definition {
            Definition::Alias(alias) => {
                let body = self
                    .allocator
                    .alloc(alias.type_annotation.clone_in(self.allocator));
                self.ty(key.0, body, &replacements, depth + 1)?;
                (AliasTarget::Type(body), alias as *const _ as usize)
            }
            Definition::Interface(iface) => {
                let body = self.allocator.alloc(iface.clone_in(self.allocator));
                body.type_parameters = None;
                self.interface(key.0, body, &replacements, depth + 1)?;
                (AliasTarget::Interface(body), iface as *const _ as usize)
            }
        };
        let specialized = self.register(Specialized::Instance(AliasEntry::Defined {
            module: key.0,
            target,
            generic_origin: Some(origin),
        }));
        id.name = specialized.into();
        Ok(())
    }

    fn ty(
        &mut self,
        module: usize,
        ty: &mut TSType<'a>,
        subst: &Subst<'a>,
        depth: usize,
    ) -> Allowed<()> {
        match ty {
            TSType::TSTypeReference(reference) => {
                if let TSTypeName::IdentifierReference(id) = &reference.type_name
                    && reference.type_arguments.is_none()
                    && let Some(bound) = subst.get(id.name.as_str())
                {
                    *ty = bound.clone_in(self.allocator);
                    return Ok(());
                }
                let reference = &mut **reference;
                self.reference(
                    module,
                    &mut reference.type_name,
                    &mut reference.type_arguments,
                    subst,
                    depth,
                )
            }
            TSType::TSArrayType(arr) => self.ty(module, &mut arr.element_type, subst, depth),
            TSType::TSParenthesizedType(inner) => {
                self.ty(module, &mut inner.type_annotation, subst, depth)
            }
            TSType::TSUnionType(union) => union
                .types
                .iter_mut()
                .try_for_each(|ty| self.ty(module, ty, subst, depth)),
            TSType::TSIntersectionType(inter) => inter
                .types
                .iter_mut()
                .try_for_each(|ty| self.ty(module, ty, subst, depth)),
            TSType::TSTupleType(tuple) => tuple
                .element_types
                .iter_mut()
                .try_for_each(|ty| self.ty(module, ty.to_ts_type_mut(), subst, depth)),
            TSType::TSTypeLiteral(literal) => {
                self.members(module, &mut literal.members, subst, depth)
            }
            TSType::TSFunctionType(fun) => {
                self.params(module, &mut fun.params, subst, depth)?;
                self.ty(module, &mut fun.return_type.type_annotation, subst, depth)
            }
            _ => Ok(()),
        }
    }

    fn params(
        &mut self,
        module: usize,
        params: &mut FormalParameters<'a>,
        subst: &Subst<'a>,
        depth: usize,
    ) -> Allowed<()> {
        for param in &mut params.items {
            if let Some(ann) = &mut param.type_annotation {
                self.ty(module, &mut ann.type_annotation, subst, depth)?;
            }
        }
        Ok(())
    }

    fn members(
        &mut self,
        module: usize,
        members: &mut [TSSignature<'a>],
        subst: &Subst<'a>,
        depth: usize,
    ) -> Allowed<()> {
        for sig in members {
            let annotation = match sig {
                TSSignature::TSPropertySignature(prop) => prop.type_annotation.as_mut(),
                TSSignature::TSIndexSignature(index) => Some(&mut index.type_annotation),
                TSSignature::TSMethodSignature(method) => {
                    self.params(module, &mut method.params, subst, depth)?;
                    method.return_type.as_mut()
                }
                _ => None,
            };
            if let Some(annotation) = annotation {
                self.ty(module, &mut annotation.type_annotation, subst, depth)?;
            }
        }
        Ok(())
    }

    fn interface(
        &mut self,
        module: usize,
        iface: &mut TSInterfaceDeclaration<'a>,
        subst: &Subst<'a>,
        depth: usize,
    ) -> Allowed<()> {
        for parent in &mut iface.extends {
            self.reference(
                module,
                &mut parent.type_name,
                &mut parent.type_arguments,
                subst,
                depth,
            )?;
        }
        self.members(module, &mut iface.body.body, subst, depth)
    }

    fn declaration(&mut self, module: usize, decl: &mut Declaration<'a>) -> Allowed<()> {
        let subst = Subst::new();
        match decl {
            Declaration::TSTypeAliasDeclaration(alias) if alias.type_parameters.is_none() => {
                self.ty(module, &mut alias.type_annotation, &subst, 0)
            }
            Declaration::TSInterfaceDeclaration(iface) if iface.type_parameters.is_none() => {
                self.interface(module, iface, &subst, 0)
            }
            Declaration::FunctionDeclaration(fun) => {
                self.params(module, &mut fun.params, &subst, 0)?;
                if let Some(ann) = &mut fun.return_type {
                    self.ty(module, &mut ann.type_annotation, &subst, 0)?;
                }
                Ok(())
            }
            Declaration::VariableDeclaration(vars) => {
                for var in &mut vars.declarations {
                    if let Some(ann) = &mut var.type_annotation {
                        self.ty(module, &mut ann.type_annotation, &subst, 0)?;
                    }
                }
                Ok(())
            }
            _ => Ok(()),
        }
    }
}

pub(super) fn specialize<'a>(
    modules: &mut [Module<'a>],
    allocator: &'a Allocator,
) -> Result<Vec<(&'a str, Specialized<'a>)>, (usize, Refused)> {
    let mut types = Specializer {
        allocator,
        definitions: HashMap::new(),
        imports: HashMap::new(),
        links: HashMap::new(),
        generated: Vec::new(),
    };
    for (module, file) in modules.iter().enumerate() {
        for statement in &file.program.body {
            let (name, span, definition) = if let Some((alias, _)) = top_type_alias(statement) {
                (
                    alias.id.name.as_str(),
                    alias.id.span,
                    Definition::Alias(allocator.alloc(alias.clone_in(allocator))),
                )
            } else if let Some((iface, _)) = top_interface(statement) {
                (
                    iface.id.name.as_str(),
                    iface.id.span,
                    Definition::Interface(allocator.alloc(iface.clone_in(allocator))),
                )
            } else {
                continue;
            };
            parameters(name, span, definition.params()).map_err(|error| (module, error))?;
            let name = allocator.alloc_str(name);
            types.definitions.insert((module, name), definition);
        }
        for import in &file.imports {
            if types
                .definitions
                .contains_key(&(import.target_module, import.imported))
            {
                if BUILTINS.contains(&import.local) {
                    return Err((
                        module,
                        Refused {
                            at: import.local_span.start,
                            what: format!("the built-in type {} may not be shadowed", import.local),
                        },
                    ));
                }
                types.imports.insert(
                    (module, import.local),
                    (import.target_module, import.imported),
                );
            }
        }
    }
    if !types.definitions.values().any(|def| def.params().is_some()) {
        return Ok(Vec::new());
    }
    for (module, file) in modules.iter_mut().enumerate() {
        for statement in &mut file.program.body {
            let declaration = match statement {
                Statement::ExportDeclaration(export) => Some(&mut export.declaration),
                other => other.as_declaration_mut(),
            };
            if let Some(decl) = declaration {
                types
                    .declaration(module, decl)
                    .map_err(|error| (module, error))?;
            }
        }
    }
    Ok(types.generated)
}
