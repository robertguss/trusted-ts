//! Actionable rewrite hints for human-facing strict TypeScript compiler refusals.

pub fn refusal_hint(what: &str) -> Option<&'static str> {
    if what.starts_with("the property name ") || what.ends_with(" may appear only as a method call")
    {
        return Some(
            "rename the object property so it does not collide with a JavaScript prototype member, or use the supported array method as a call such as items.map(...)",
        );
    }
    if what.starts_with("TSAsExpression")
        || what.starts_with("TSSatisfiesExpression")
        || what.starts_with("TSNonNullExpression")
    {
        return Some(
            "remove the type assertion and narrow at runtime with typeof, Array.isArray, in, or explicit null/undefined checks",
        );
    }
    if what == "the operator == is not allowed" {
        return Some("use === and make the operand types match explicitly");
    }
    if what == "the operator != is not allowed" {
        return Some("use !== and make the operand types match explicitly");
    }
    if what.starts_with("ForInStatement") {
        return Some("use for (const key of Object.keys(obj)) and index the object with key");
    }
    if what.starts_with("ArrowFunctionExpression") || what.starts_with("FunctionExpression") {
        return Some(
            "use a top-level named function, or a supported inline callback directly inside an array method such as map/filter/reduce",
        );
    }
    if what.starts_with("ClassDeclaration") || what.starts_with("ClassExpression") {
        return Some("use a plain interface plus top-level functions instead of a class");
    }
    if what.starts_with("TSEnumDeclaration") || what.starts_with("interface type parameters") {
        return Some(
            "use a string literal union or plain interface without type parameters; generics are outside the strict subset",
        );
    }
    if what == "var is not allowed" {
        return Some("use const for immutable bindings or let for bindings that are reassigned");
    }
    if what == "a declaration without an initialiser is not allowed" {
        return Some("initialise the binding explicitly, even if the value is undefined or 0");
    }
    if what
        == "async functions, generators, generics, this parameters and overloads are not allowed"
    {
        return Some(
            "use synchronous functions or a non-recursive async helper; generators, generics, this parameters and overloads are not allowed",
        );
    }
    if what.starts_with("recursive async helper ") {
        return Some(
            "use an iterative loop inside async handle or a non-recursive async helper instead of async recursion",
        );
    }
    if what.starts_with("await is only allowed") || what.starts_with("await receiver must be") {
        return Some(
            "write the capability call directly as const result = await caps.<op>(...) or as its own await statement",
        );
    }
    if what.starts_with("a top-level statement that is not allowed")
        || what.starts_with("only primitive const declarations are allowed at top level")
    {
        return Some(
            "move executable logic into functions; top level may contain imports, types, functions, start, invariant, handle, and primitive const declarations",
        );
    }
    if what.starts_with("a rest parameter is not allowed") || what.starts_with("SpreadElement") {
        return Some(
            "pass a fixed number of arguments or an array value explicitly instead of using rest/spread syntax",
        );
    }
    if what.starts_with("only plain properties are allowed in an object literal") {
        return Some(
            "use plain identifier properties with values; object methods, getters, setters, spreads, and computed keys are not supported",
        );
    }
    if what.contains("backreference")
        || what.contains("lookaround")
        || what.contains("Unicode property")
        || what.contains("regex")
    {
        return Some(
            "rewrite the regular expression using the supported linear-time NFA subset without backreferences, lookaround, or Unicode property classes",
        );
    }
    None
}

pub fn refusal_line_hint(message: &str) -> Option<&'static str> {
    let (location, body) = message.split_once(": ")?;
    let mut parts = location.rsplit(':');
    let column = parts.next()?;
    let line = parts.next()?;
    if !line.is_empty()
        && !column.is_empty()
        && line.bytes().all(|b| b.is_ascii_digit())
        && column.bytes().all(|b| b.is_ascii_digit())
    {
        refusal_hint(body)
    } else {
        None
    }
}

pub fn print_refusal(message: &str) {
    eprintln!("{message}");
    if let Some(hint) = refusal_line_hint(message) {
        eprintln!("  hint: {hint}");
    }
}

#[cfg(test)]
mod tests {
    use super::{refusal_hint, refusal_line_hint};

    #[test]
    fn matches_every_refusal_family() {
        let cases = [
            "the property name map is not allowed",
            "map may appear only as a method call",
            "TSAsExpression is not allowed",
            "TSSatisfiesExpression is not allowed",
            "TSNonNullExpression is not allowed",
            "the operator == is not allowed",
            "the operator != is not allowed",
            "ForInStatement is not allowed",
            "ArrowFunctionExpression is not allowed",
            "FunctionExpression is not allowed",
            "ClassDeclaration is not allowed",
            "ClassExpression is not allowed",
            "TSEnumDeclaration is not allowed",
            "interface type parameters are not allowed",
            "var is not allowed",
            "a declaration without an initialiser is not allowed",
            "async functions, generators, generics, this parameters and overloads are not allowed",
            "await is only allowed on caps.<op>(...)",
            "await receiver must be caps",
            "a top-level statement that is not allowed: ExpressionStatement",
            "only primitive const declarations are allowed at top level",
            "a rest parameter is not allowed",
            "SpreadElement is not allowed",
            "only plain properties are allowed in an object literal",
            "regular expressions cannot use backreference constructs",
            "regular expressions cannot use lookaround constructs",
            "regular expressions cannot use Unicode property classes",
            "unsupported regex escape",
        ];
        for case in cases {
            assert!(refusal_hint(case).is_some(), "{case}");
        }
    }

    #[test]
    fn equality_hints_are_specific() {
        assert_eq!(
            refusal_hint("the operator == is not allowed"),
            Some("use === and make the operand types match explicitly")
        );
        assert_eq!(
            refusal_hint("the operator != is not allowed"),
            Some("use !== and make the operand types match explicitly")
        );
    }

    #[test]
    fn extracts_hints_only_from_file_line_column_messages() {
        assert_eq!(
            refusal_line_hint("actor.ts:2:7: the operator == is not allowed"),
            Some("use === and make the operand types match explicitly")
        );
        assert_eq!(
            refusal_line_hint("/tmp/a:b/actor.ts:2:7: the operator != is not allowed"),
            Some("use !== and make the operand types match explicitly")
        );
        assert_eq!(
            refusal_line_hint("actor.ts:x:7: the operator == is not allowed"),
            None
        );
        assert_eq!(refusal_line_hint("the operator == is not allowed"), None);
    }

    #[test]
    fn unknown_refusals_have_no_hint() {
        assert_eq!(refusal_hint("missing export: start"), None);
        assert_eq!(refusal_hint(""), None);
        assert_eq!(refusal_hint("the operator + is not allowed"), None);
    }
}
