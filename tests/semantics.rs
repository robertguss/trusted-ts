mod common;

use common::{Session, source};

const MSG: &str =
    r#""n":5,"f":1.5,"s":"abc","e":"","o":{"length":9,"k":1},"a":[10,20,30],"t":true,"z":null"#;
const ERROR: &str = r#""error":"ended","reason":"error""#;
const UNSUPPORTED: &str = r#""error":"ended","reason":"unsupported""#;
const HELPERS: &str = r#"
export const start = 0;
function spin() { while (true) {} }
function pair(a, b) { return [a, b]; }
function none() {}
function bare() { return; }
function forever(n) { return forever(n + 1) + 1; }
"#;

fn outcomes(cases: &[(&str, &str)]) {
    let mut program = format!(
        "{HELPERS}type Msg = {{ c: number; n: number; f: number; s: string; e: string; o: {{ length: number; k: number }}; a: number[]; t: boolean; z: null }};\nexport function handle(state, msg: Msg) {{\n"
    );
    for (case, (body, _)) in cases.iter().enumerate() {
        program.push_str(&format!("  if (msg.c === {case}) {{ {body} }}\n"));
    }
    program.push_str("}\n");
    let mut session = Session::start(&[], &[&source("p", &program)]);
    for (case, (body, expected)) in cases.iter().enumerate() {
        session.ask(&format!(
            r#"{{"id":{case},"op":"spawn","kind":"p","name":"{case}"}}"#
        ));
        let reply = session.ask(&format!(
            r#"{{"id":{case},"op":"send","to":"{case}","msg":{{"c":{case},{MSG}}}}}"#
        ));
        let expected = if expected.is_empty() {
            format!(r#"{{"id":{case}}}"#)
        } else {
            format!(r#"{{"id":{case},{expected}}}"#)
        };
        assert_eq!(reply, expected, "{body}");
    }
}

#[test]
fn property_index_and_push_rules_give_their_end_reasons() {
    outcomes(&[
        ("return [state, msg.u.b];", ERROR),
        ("return [state, msg.z.b];", ERROR),
        ("return [state, msg.z.length];", ERROR),
        (
            "return [state, [msg.o.k, msg.o.none, msg.a.k, msg.s.k, msg.n.k, msg.t.k]];",
            r#""reply":[1,null,null,null,null,null]"#,
        ),
        (
            "return [state, [msg.o.length, msg.a.length, msg.s.length, msg.n.length, msg.t.length]];",
            r#""reply":[9,3,3,null,null]"#,
        ),
        ("msg.z.b = 1;", ERROR),
        ("msg.u.b = 1;", ERROR),
        ("msg.s.b = 1;", ERROR),
        ("msg.n.b = 1;", ERROR),
        ("msg.t.b = 1;", ERROR),
        ("msg.a.b = 1;", UNSUPPORTED),
        (
            "msg.o.length = 4; return [state, msg.o.length];",
            r#""reply":4"#,
        ),
        ("msg.a.length = 0;", UNSUPPORTED),
        ("msg.s.length = 1;", ERROR),
        (
            "msg.o.b = 1; msg.o.k = 2; return [state, msg.o];",
            r#""reply":{"length":9,"k":2,"b":1}"#,
        ),
        ("return [state, msg.z[0]];", ERROR),
        ("return [state, msg.u[1.5]];", ERROR),
        (
            "const target: unknown = msg.o; return [state, target[0]];",
            UNSUPPORTED,
        ),
        (
            "const target: unknown = msg.s; return [state, target[0]];",
            UNSUPPORTED,
        ),
        ("return [state, msg.n[0]];", UNSUPPORTED),
        ("return [state, msg.t[0]];", UNSUPPORTED),
        ("return [state, msg.a[1.5]];", UNSUPPORTED),
        ("return [state, msg.a[-1]];", UNSUPPORTED),
        (
            "const key: unknown = msg.s; return [state, msg.a[key]];",
            UNSUPPORTED,
        ),
        ("return [state, msg.a[4294967295]];", UNSUPPORTED),
        ("return [state, msg.a[0 / 0]];", UNSUPPORTED),
        (
            "return [state, [msg.a[0], msg.a[2], msg.a[3], msg.a[4294967294], msg.a[-0]]];",
            r#""reply":[10,30,null,null,10]"#,
        ),
        ("msg.z[0] = 1;", ERROR),
        ("const target: unknown = msg.s; target[0] = 1;", ERROR),
        ("const target: unknown = msg.s; target[1.5] = 0;", ERROR),
        ("msg.n[0] = 1;", ERROR),
        ("msg.t[0] = 1;", ERROR),
        ("const target: unknown = msg.o; target[0] = 1;", UNSUPPORTED),
        ("msg.a[1.5] = 1;", UNSUPPORTED),
        ("msg.a[4] = 1;", UNSUPPORTED),
        (
            "msg.a[0] = 1; msg.a[3] = 4; return [state, msg.a];",
            r#""reply":[1,20,30,4]"#,
        ),
        ("msg.z.push(1);", ERROR),
        ("msg.u.push(spin());", ERROR),
        ("msg.o.push(1);", ERROR),
        ("msg.s.push(1);", ERROR),
        ("msg.n.push(1);", ERROR),
        (
            "return [state, [msg.a.push(7), msg.a.length]];",
            r#""reply":[4,4]"#,
        ),
    ]);
}

#[test]
fn operators_behave_as_javascript_or_end_with_unsupported() {
    outcomes(&[
        ("return [state, msg.n + msg.o];", UNSUPPORTED),
        ("return [state, msg.n + msg.t];", UNSUPPORTED),
        ("return [state, msg.s + msg.t];", UNSUPPORTED),
        ("return [state, msg.s + msg.z];", UNSUPPORTED),
        ("return [state, msg.a + msg.a];", UNSUPPORTED),
        ("return [state, msg.u + 1];", UNSUPPORTED),
        ("return [state, msg.n - msg.s];", UNSUPPORTED),
        ("return [state, msg.s * 2];", UNSUPPORTED),
        ("return [state, msg.n / msg.z];", UNSUPPORTED),
        ("return [state, msg.t % 2];", UNSUPPORTED),
        ("return [state, -msg.s];", UNSUPPORTED),
        ("return [state, msg.n < msg.s];", UNSUPPORTED),
        ("return [state, msg.z <= 1];", UNSUPPORTED),
        ("return [state, msg.a > msg.a];", UNSUPPORTED),
        ("return [state, msg.t >= msg.t];", UNSUPPORTED),
        (
            "return [state, [msg.s + msg.n, msg.n + msg.s, msg.s + msg.s, msg.n + msg.f, msg.s + msg.f, 1 / 0 + msg.e, -1 / 0 + msg.e, 0 / 0 + msg.e, -0 + msg.e]];",
            r#""reply":["abc5","5abc","abcabc",6.5,"abc1.5","Infinity","-Infinity","NaN","0"]"#,
        ),
        (
            "return [state, [!msg.e, !msg.s, !0, !(0 / 0), !-0, !msg.z, !msg.u, !msg.a, !msg.o, !1, !false]];",
            r#""reply":[true,false,true,true,true,true,true,false,false,false,true]"#,
        ),
        (
            "return [state, [msg.e && 1, msg.s && 1, msg.z || msg.s, msg.n || spin(), 0 && spin(), msg.u || msg.z]];",
            r#""reply":["",1,"abc",5,0,null]"#,
        ),
        (
            "return [state, [msg.s === 'abc', msg.a === msg.a, msg.a === [10, 20, 30], 0 / 0 === 0 / 0, 0 === -0, msg.z === msg.u, msg.z === null, 1 === '1', msg.s !== 'abd', msg.o !== msg.o]];",
            r#""reply":[true,true,false,false,true,false,true,false,true,false]"#,
        ),
        (
            "return [state, [5 % 3, -5 % 3, 5 % -3, -5 % -3, 5.5 % 2, 1 / (-1 % 1), 1 % 0, (0 / 0) % 1, 1 % (1 / 0), (1 / 0) % 1, 1 / (-0 % 5)]];",
            r#""reply":[2,-2,2,-2,1.5,null,null,null,1,null,null]"#,
        ),
        (
            "return [state, ['a' < 'b', 'a' < 'B', 'abc' < 'abd', 'ab' < 'abc', '' < 'a', '\\ud83d\\ude00' < '\\uffff', '10' < '9', 'a' <= 'a', 'b' > 'a', 'Z' >= 'a', 1 < 0 / 0, 0 / 0 >= 0 / 0]];",
            r#""reply":[true,false,true,true,true,true,true,true,true,false,false,false]"#,
        ),
    ]);
}

#[test]
fn calls_and_results_follow_the_contract() {
    outcomes(&[
        ("return [state, pair(1)];", r#""reply":[1,null]"#),
        (
            "return [state, [pair(1, 2, msg.a.push(5)), msg.a.length]];",
            r#""reply":[[1,2],4]"#,
        ),
        ("return [state, none()];", ""),
        ("return [state, bare()];", ""),
        ("return [state];", ""),
        ("return [];", ""),
        ("return 5;", ERROR),
        ("none();", ERROR),
        ("return { a: 1 };", ERROR),
        ("return 'ab';", ERROR),
        (
            "return [state, forever(0)];",
            r#""error":"ended","reason":"stack""#,
        ),
    ]);
}

#[test]
fn numbers_print_as_node_prints_them() {
    let table = [
        ("0.1 + 0.2", "0.30000000000000004", "0.30000000000000004"),
        ("1e21", "1e+21", "1e+21"),
        ("-0", "0", "0"),
        ("0 / 0", "NaN", "null"),
        ("1 / 3", "0.3333333333333333", "0.3333333333333333"),
        ("5e-324", "5e-324", "5e-324"),
        (
            "123456789012345680000",
            "123456789012345680000",
            "123456789012345680000",
        ),
        ("1e-7", "1e-7", "1e-7"),
        ("0.000001", "0.000001", "0.000001"),
        ("-1e-7", "-1e-7", "-1e-7"),
        (
            "1.7976931348623157e308",
            "1.7976931348623157e+308",
            "1.7976931348623157e+308",
        ),
        ("9007199254740992", "9007199254740992", "9007199254740992"),
        ("1.5e300", "1.5e+300", "1.5e+300"),
        ("-1 / 0", "-Infinity", "null"),
        ("4.35", "4.35", "4.35"),
        ("0.1 * 3", "0.30000000000000004", "0.30000000000000004"),
        ("123456.789e3", "123456789", "123456789"),
    ];
    let cases: Vec<(String, String)> = table
        .iter()
        .map(|(number, text, json)| {
            (
                format!("const x = {number}; return [state, ['' + x, x]];"),
                format!(r#""reply":["{text}",{json}]"#),
            )
        })
        .collect();
    outcomes(
        &cases
            .iter()
            .map(|(body, expected)| (body.as_str(), expected.as_str()))
            .collect::<Vec<_>>(),
    );
}

#[test]
fn object_keys_keep_javascript_order() {
    let mut session = Session::of(
        &[],
        "export const start = 0;\nexport function handle(state, msg: { b: number; c: number; a: number; d: number }) { msg.z = 1; msg.b = 2; return [state, msg]; }",
    );
    let reply = session.send(r#"{"b":1,"d":1,"c":1,"a":1,"a":3}"#);
    assert_eq!(reply, r#""reply":{"b":2,"d":1,"c":1,"a":3,"z":1}"#);
}
