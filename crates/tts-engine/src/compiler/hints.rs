//! Actionable rewrite hints for human-facing strict TypeScript compiler refusals.

const TABLE: &str = "\
^the property name 	rename the object property so it does not collide with a JavaScript prototype member, or use the supported array method as a call such as items.map(...)
$ may appear only as a method call	rename the object property so it does not collide with a JavaScript prototype member, or use the supported array method as a call such as items.map(...)
^TSAsExpression	remove the type assertion and narrow at runtime with typeof, Array.isArray, in, or explicit null/undefined checks
^TSSatisfiesExpression	remove the type assertion and narrow at runtime with typeof, Array.isArray, in, or explicit null/undefined checks
^TSNonNullExpression	remove the type assertion and narrow at runtime with typeof, Array.isArray, in, or explicit null/undefined checks
=the operator == is not allowed	use === and make the operand types match explicitly
=the operator != is not allowed	use !== and make the operand types match explicitly
^ForInStatement	use for (const key of Object.keys(obj)) and index the object with key
^ArrowFunctionExpression	use a top-level named function, or a supported inline callback directly inside an array method such as map/filter/reduce
^FunctionExpression	use a top-level named function, or a supported inline callback directly inside an array method such as map/filter/reduce
^ClassDeclaration	use a plain interface plus top-level functions instead of a class
^ClassExpression	use a plain interface plus top-level functions instead of a class
^TSEnumDeclaration	use a string literal union or plain interface without type parameters; generics are outside the strict subset
^interface type parameters	use a string literal union or plain interface without type parameters; generics are outside the strict subset
=var is not allowed	use const for immutable bindings or let for bindings that are reassigned
=a declaration without an initialiser is not allowed	initialise the binding explicitly, even if the value is undefined or 0
=async functions, generators, generics, this parameters and overloads are not allowed	use synchronous functions or a non-recursive async helper; generators, generics, this parameters and overloads are not allowed
^recursive async helper 	use an iterative loop inside async handle or a non-recursive async helper instead of async recursion
^await is only allowed	write the capability call directly as const result = await caps.<op>(...) or as its own await statement
^await receiver must be	write the capability call directly as const result = await caps.<op>(...) or as its own await statement
^a top-level statement that is not allowed	move executable logic into functions; top level may contain imports, types, functions, start, invariant, handle, and primitive const declarations
^only primitive const declarations are allowed at top level	move executable logic into functions; top level may contain imports, types, functions, start, invariant, handle, and primitive const declarations
^a rest parameter is not allowed	pass a fixed number of arguments or an array value explicitly instead of using rest/spread syntax
^SpreadElement	pass a fixed number of arguments or an array value explicitly instead of using rest/spread syntax
^only plain properties are allowed in an object literal	use plain identifier properties with values; object methods, getters, setters, spreads, and computed keys are not supported
~backreference	rewrite the regular expression using the supported linear-time NFA subset without backreferences, lookaround, or Unicode property classes
~lookaround	rewrite the regular expression using the supported linear-time NFA subset without backreferences, lookaround, or Unicode property classes
~Unicode property	rewrite the regular expression using the supported linear-time NFA subset without backreferences, lookaround, or Unicode property classes
~regex	rewrite the regular expression using the supported linear-time NFA subset without backreferences, lookaround, or Unicode property classes";

pub fn refusal_hint(what: &str) -> Option<&'static str> {
    TABLE.lines().find_map(|row| {
        let (kind, rest) = row.split_at(1);
        let (pat, hint) = rest.split_once('\t')?;
        let hit = match kind {
            "=" => what == pat,
            "^" => what.starts_with(pat),
            "$" => what.ends_with(pat),
            _ => what.contains(pat),
        };
        hit.then_some(hint)
    })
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
