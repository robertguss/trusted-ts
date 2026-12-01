use tts::compiler::compile;
use tts_kernel::names::Names;

const ALLOWED: &str = r#"
type Pair = [number, string];
type Link = { value: number; next: Link | null; note?: string };
type State = { count: number; items: (number | "a" | -1 | true)[]; chain: Link | null | undefined };

function late(a: number, b?: number): number {
  return twice(a) + (b || 0);
}

function twice(x) {
  let total = x;
  const pair: Pair = [1, 'one'];
  if (total < 0) {
    total = -total;
  } else if (!(total >= 1e3 && total !== 1.5)) {
    total = total * 2 / 1 % 7 - 0;
  }
  while (total > 100) {
    total = total - 1;
    {
      const total = pair;
      total.push("x");
    }
  }
  return total;
}

function nothing(): undefined {
  "a directive is only a string";
  try {
    throw 1;
  } catch (err) {
    const seen: unknown = err;
    if (typeof seen === "undefined") return;
  } finally {
    const ok: unknown = true;
    if (typeof ok === "string") return;
  }
  return;
}

export const start: State = { count: 0, items: [], chain: null };

export function handle(state: State, msg: { kind: string; length: number }): [State, number | undefined] {
  const short = { state, msg };
  short.state.items[0] = late(1, 2, nothing());
  state.count = state.items.length + msg.length;
  nothing();
  if (msg.kind <= "b" || msg.kind > "y") return [state, undefined];
  return [state, state.items[state.count]];
}
"#;

fn outcome(source: &str) -> String {
    match compile(source, &mut Names::default()) {
        Ok(_) => String::from("compiled"),
        Err(refusal) => format!("{}:{}: {}", refusal.line, refusal.column, refusal.message),
    }
}

fn in_handler(statements: &str) -> String {
    outcome(&format!(
        "export const start = 0;\nexport function handle(state, msg: number) {{\n{statements}\n  return [state, msg];\n}}\n"
    ))
}

#[test]
fn every_allowed_construct_compiles() {
    assert_eq!(outcome(ALLOWED), "compiled");
}

#[test]
fn refused_constructs_are_named_with_their_position() {
    let table = [
        (
            "function inner() { return state; }",
            "3:1: a function inside a function",
        ),
        ("const f = () => 1;", "3:11: ArrowFunctionExpression"),
        ("const f = function () {};", "FunctionExpression"),
        ("class A {}", "ClassDeclaration"),
        (
            "try { } catch ({ a }) { }",
            "a catch parameter must be a plain identifier",
        ),
        (
            "try { } catch (e: unknown) { }",
            "a catch parameter may not have a type annotation",
        ),
        ("throw new Error('boom');", "NewExpression"),
        ("for (const k in state) {}", "ForInStatement"),
        ("while (true) { break outer; }", "unknown label outer"),
        ("while (true) { continue outer; }", "unknown label outer"),
        ("blk: { break blk; }", "labels are only allowed"),
        ("break;", "break is only allowed inside a loop or switch"),
        ("continue;", "continue is only allowed inside a loop"),
        ("const x = msg != 1;", "the operator !="),
        ("const x = msg == 1;", "the operator =="),
        ("const x = void msg;", "the operator void"),
        ("const x = String.raw`a`;", "TaggedTemplateExpression"),
        ("const x = Math.max(...[1, 2]);", "SpreadElement"),
        ("const x = [1, , 2];", "Elision"),
        (
            "const { [msg]: a } = { a: 1 };",
            "computed keys in destructuring",
        ),
        ("const [, a] = [1, 2];", "holes in array destructuring"),
        ("const [...[a]] = [1, 2];", "rest destructuring"),
        (
            "const f = handle;",
            "the function handle is used as a value",
        ),
        ("const p = [1].push;", "push may appear only as a call"),
        ("[1].push(1, 2);", "push takes exactly one argument"),
        ("const undefined = 1;", "may not be named undefined"),
        ("const handle = 1;", "may not be named handle"),
        (
            "const x = state.constructor;",
            "the property name constructor",
        ),
        ("const x = msg.toString;", "the property name toString"),
        ("const x = { __proto__: 1 };", "the property name __proto__"),
        ("const x = { a: 1, a: 2 };", "the key a is repeated"),
        ("const x = Math;", "Math is not declared"),
        ("const x = process;", "process is not declared"),
        ("const x = globalThis;", "globalThis is not declared"),
        (
            "const x = require('fs');",
            "require is not a declared function",
        ),
        (
            "const x = fetch('http://a');",
            "fetch is not a declared function",
        ),
        ("const x = eval('1');", "eval is not a declared function"),
        (
            "const x = Function('return 1');",
            "Function is not a declared function",
        ),
        ("const x = new Function('return 1');", "NewExpression"),
        ("const x = import('fs');", "ImportExpression"),
        ("const x = 010;", "legacy octal"),
        ("const x = 1n;", "BigIntLiteral"),
        ("const x = msg as number;", "TSAsExpression"),
        ("const x = msg!;", "TSNonNullExpression"),
        ("const x = msg?.();", "optional calls"),
        ("let x;", "without an initialiser"),
        ("let a = 1, b = 2;", "two names in one declaration"),
        ("var a = 1;", "var is not allowed"),
        (";", "EmptyStatement"),
        (
            "const a = 1; a = 2;",
            "the constant a may not be assigned to",
        ),
        ("handle = 2;", "handle is not a local or a parameter"),
        (
            "const x = (state = 1);",
            "an assignment inside an expression",
        ),
        (
            "const a = 1; const a = 2;",
            "a is declared twice in one block",
        ),
        (
            "const a = b; const b = 1;",
            "b is used before its declaration",
        ),
        (
            "if (msg) { const y = z; } const z = 1;",
            "z is used before its declaration",
        ),
        ("const x = start;", "a function may not refer to start"),
        ("const x: Array<number> = [];", "type arguments"),
        (
            "const x: Missing = 1;",
            "the type Missing is not a declared alias",
        ),
        ("const x: any = 1;", "TSAnyKeyword"),
        (
            "msg.kind();",
            "only a declared function or built-in method may be called",
        ),
    ];
    for (statements, expected) in table {
        let outcome = in_handler(statements);
        assert!(outcome.contains(expected), "{statements} gave {outcome}");
    }
}

#[test]
fn top_level_rules_are_enforced() {
    let handle = "export function handle(state, msg: number) { return [state, msg]; }";
    let table = [
        (
            format!("let x = 1;\nexport const start = 0;\n{handle}"),
            "1:1: a top-level statement that is not allowed: VariableDeclaration",
        ),
        (
            format!("import x from 'y';\nexport const start = 0;\n{handle}"),
            "ImportDeclaration",
        ),
        (
            format!("interface A<T> {{ x: T }}\nexport const start = 0;\n{handle}"),
            "interface type parameters are not allowed",
        ),
        (
            format!("type A<T> = T;\nexport const start = 0;\n{handle}"),
            "TSTypeAliasDeclaration",
        ),
        (
            format!("export const start = 0;\nexport function start() {{}}\n{handle}"),
            "a function may not be named start here",
        ),
        (
            format!("export const start = 0;\nexport const more = {{ a: 1 }};\n{handle}"),
            "top-level const must hold a primitive literal",
        ),
        (
            format!("export const start = 0;\nexport let more = 1;\n{handle}"),
            "may be exported",
        ),
        (
            format!("export const start = 0;\nfunction f(a, a) {{}}\n{handle}"),
            "the parameter a is declared twice",
        ),
        (
            format!("export const start = 0;\nfunction f({{ a }}) {{}}\n{handle}"),
            "a parameter must be a plain name",
        ),
        (
            String::from(
                "export const start = 0;\nexport function handle(state = 0, msg: number) { return [state, msg]; }",
            ),
            "default parameter initialisers are not allowed on entry handle",
        ),
        (
            format!(
                "export const start = 0;\nasync function invariant(state) {{ return true; }}\n{handle}"
            ),
            "async on invariant or test functions is not allowed",
        ),
        (
            format!("export const start = 0;\nfunction f() {{}}\nfunction f() {{}}\n{handle}"),
            "the function f is declared twice",
        ),
        (handle.to_string(), "1:1: missing export: start"),
        (
            String::from("export const start = 0;"),
            "missing export: handle",
        ),
        (
            format!("export const start = 0;\n{handle}\nexport const start = 1;"),
            "start is exported twice",
        ),
        (
            String::from("export const start = 0;\nexport function handle( {"),
            "2:26: Expected",
        ),
    ];
    for (source, expected) in table {
        let outcome = outcome(&source);
        assert!(outcome.contains(expected), "{source} gave {outcome}");
    }
}

#[test]
fn the_starting_state_must_be_constant_data() {
    let handle = "export function handle(state, msg: number) { return [state, msg]; }\nfunction f() { return 1; }";
    let with = |start: &str| outcome(&format!("export const start = {start};\n{handle}"));
    assert_eq!(
        with(
            "{ count: 0, items: [], low: -1, none: undefined, text: 'a', flag: true, gone: null }"
        ),
        "compiled"
    );
    let data = "the starting state must be constant data";
    for (start, message) in [
        ("f()", data),
        ("{ count: f() }", data),
        ("[1 + 1]", data),
        ("-'a'", data),
        ("(1)", data),
        (
            "{ constructor: 1 }",
            "the property name constructor is not allowed",
        ),
        ("{ a: 1, a: 2 }", "the key a is repeated"),
    ] {
        let refusal = with(start);
        assert!(
            refusal.starts_with("1:") && refusal.ends_with(message),
            "{start} gave {refusal}"
        );
    }
}

#[test]
fn message_type_rules_are_enforced() {
    let with = |aliases: &str, ty: &str| {
        outcome(&format!(
            "{aliases}export const start = 0;\nexport function handle(state: number, msg: {ty}) {{ return [state, msg]; }}\n"
        ))
    };

    // AE12: missing message parameter or missing type on it
    let missing_param =
        outcome("export const start = 0;\nexport function handle(state) { return [state, 0]; }\n");
    assert!(
        missing_param.contains("handle has no parameter for the message"),
        "{missing_param}"
    );
    let untyped_param = outcome(
        "export const start = 0;\nexport function handle(state, payload) { return [state, payload]; }\n",
    );
    assert!(
        untyped_param.contains("payload") && untyped_param.contains("no type"),
        "{untyped_param}"
    );

    // AE13 and non-apart unions
    let ae13 = with("", "{ a: number[] } | { a: string[] }");
    assert!(
        ae13.contains("{ a: number[] }") && ae13.contains("{ a: string[] }"),
        "{ae13}"
    );
    for (aliases, ty, expected) in [
        ("", "number[] | string[]", "number[]"),
        ("", "number[] | [number]", "number[]"),
        ("", "[number] | [string]", "[number]"),
        ("", "{ a?: number } | { b?: number }", "{ a?: number }"),
        (
            "",
            "{ a: number; b?: string } | { a: number }",
            "{ a: number }",
        ),
        ("", "{ a: 'x' } | { a?: 'y' }", "{ a: 'x' }"),
        (
            "type A = { x: number };\ntype B = { x: string };\n",
            "A | B",
            "{ x: number }",
        ),
        (
            "type A = B | number;\ntype B = A;\n",
            "A",
            "the type A stands for itself",
        ),
        (
            "type A = number;\ntype A = string;\n",
            "{ a: A }",
            "the type A is declared twice",
        ),
        (
            "",
            "{ a: number; a: string }[]",
            "the key a is declared twice",
        ),
        ("", "[{ a }]", "the key a has no type"),
    ] {
        let got = with(aliases, ty);
        assert!(got.contains(expected), "{aliases}{ty} gave {got}");
    }

    // Accepted forms
    let envelopes = r#"
type In =
  | { from: "caller"; msg: number }
  | { from: "box"; tag: number; ok: number }
  | { from: "box"; tag: number; error: string; code?: string; text?: string };
"#;
    let chain_40: String = std::iter::once("type T0 = number;\n".to_string())
        .chain((1..=40).map(|n| format!("type T{n} = T{} | T{};\n", n - 1, n - 1)))
        .collect();
    let unreached = "type Dup = number;\ntype Dup = string;\ntype BadKey = { a: number; a: string };\ntype NoType = { a };\nfunction helper(x: { a: number[] } | { a: string[] }) { return x; }\n";
    for (aliases, ty) in [
        ("", "[number] | [number, number]"),
        ("", r#"{ kind: "add"; n: number } | { kind: "list" }"#),
        (envelopes, "In"),
        ("type Loop = { next: Loop | null };\n", "Loop"),
        (&chain_40, "T40"),
        ("", r#"{ t: null; a: number } | { t: "x"; a: string }"#),
        (unreached, "number"),
    ] {
        assert_eq!(with(aliases, ty), "compiled", "{aliases}{ty}");
    }
}

#[test]
fn deep_nesting_is_refused_safely_and_constants_are_deduplicated() {
    let alias_chain: String = std::iter::once("type T0 = number;\n".to_string())
        .chain((1..=400).map(|n| format!("type T{n} = T{}[];\n", n - 1)))
        .collect();
    let deep_cases = [
        format!(
            "export const start = 0;\nexport function handle(state, msg: number) {{ return [state, {}1{}]; }}",
            "(".repeat(50000),
            ")".repeat(50000)
        ),
        format!(
            "export const start = 0;\nexport function handle(state, msg: number) {{ return [state, 1{}]; }}",
            " + 1".repeat(50000)
        ),
        format!(
            "export const start = 0;\nexport function handle(state, msg: number) {{ return [state, {}1]; }}",
            "!".repeat(50000)
        ),
        format!(
            "export const start = 0;\nexport function handle(state, msg: number) {{ return [state, {}msg]; }}",
            "typeof ".repeat(50000)
        ),
        format!(
            "export const start = 0;\nexport function handle(state, msg: number) {{ {}return [state, msg]; }}",
            "if (msg) ".repeat(50000)
        ),
        format!(
            "export const start = 0;\nexport function handle(state, msg: number) {{ const x = `${{{}1{}}}`; return [state, msg]; }}",
            "(".repeat(50000),
            ")".repeat(50000)
        ),
        format!(
            "export const start = 0;\nexport function handle(state, msg: number) {{ const x: {}number{} = 1; return [state, x]; }}",
            "A<".repeat(50000),
            ">".repeat(50000)
        ),
        format!(
            "type T = number{};\nexport const start = 0;\nexport function handle(state, msg: number) {{ return [state, msg]; }}",
            "[]".repeat(400)
        ),
        format!(
            "{alias_chain}export const start = 0;\nexport function handle(state, msg: T400) {{ return [state, msg]; }}"
        ),
        format!(
            "export const start = {}0{};\nexport function handle(state, msg: number) {{ return [state, msg]; }}",
            "[".repeat(50000),
            "]".repeat(50000)
        ),
        format!(
            "export const start = \"unterminated\nexport function handle(state, msg: number) {{ return [state, {}1{}]; }}",
            "(".repeat(50000),
            ")".repeat(50000)
        ),
    ];
    for case in &deep_cases {
        let refusal = outcome(case);
        assert!(
            refusal.ends_with("the program is nested too deeply"),
            "unexpected outcome: {refusal}"
        );
    }

    for boundary in [
        format!(
            "export const start = 0;\nexport function handle(state, msg: number) {{ return [state, {}true]; }}",
            "!".repeat(240)
        ),
        format!(
            "export const start = 0;\nexport function handle(state, msg: number) {{ return [state, {}msg]; }}",
            "typeof ".repeat(500)
        ),
    ] {
        let result = outcome(&boundary);
        assert!(!result.is_empty());
    }

    let parens_in_strings_and_comments = format!(
        "// {}\n/* é {} */\nexport const start = \"é\\n{}\";\nexport function handle(state, msg: number) {{ const s = '{}'; return [state, s]; }}",
        "(".repeat(5000),
        "(".repeat(5000),
        "(".repeat(5000),
        "(".repeat(5000),
    );
    assert_eq!(outcome(&parens_in_strings_and_comments), "compiled");

    let repeated = r#"
function helper(x) {
  const o = { a: 42, b: "same" };
  return [o, 42, "same", x];
}
export const start = 0;
export function handle(state, msg: number) {
  const first = { a: 42, b: "same" };
  const second = { a: 42, b: "same" };
  return [state, [helper(42), first, second, "same"]];
}
"#;
    let program = compile(repeated, &mut Names::default()).unwrap();
    assert_eq!(program.numbers.len(), 1);
    assert_eq!(program.texts.len(), 1);
    assert_eq!(program.shapes.len(), 1);
}
