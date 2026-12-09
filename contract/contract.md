# The slice 1 contract

Contract version: 25

This file is the whole agreement between the engine and its checks. The engine is built from this file, the smoke test beside it and the pass line (through `slices/24/pass-line.md`). The checks are written from this file alone. Where this file and any other document differ about `tts`, this file wins. A change to it needs a new version number and the owner's approval.

The reference for what a program means is `node-driver.mjs` in this folder, run on Node 24. `fits.mjs` beside it makes the reference's test of a message (section 3.7). The reference has no limits and no memory accounting. For those, this file is the only source.

## 1. The tool

The engine is one program named `tts`.

| Command | What it does |
|---|---|
| `tts run [flags] <file.ts>…` | Compiles every file, then serves the line protocol of section 4 on standard input and output. |
| `tts check [--json] <file.ts>…` | Type-checks the files with the settings of section 9, then applies the language rules of section 2. With `--json`, writes one deterministic JSON diagnostics object on standard output (section 9). Exits 0 when both pass, 1 when either fails, and 2 on bad usage or an unreadable file. |
| `tts test [flags] <file.ts \| dir>…` | Discovers target files (`*.test.ts` recursively under each `<dir>`, skipping `.git` and `node_modules`), type-checks with section 9 settings unless `--no-typecheck` is given, and executes every matched zero-argument synchronous or asynchronous `test_<name>` export inside isolated capped `tts` VM regions (`--cap`, `--fuel`, `--depth`, `--alloc`, `--jobs=<n>`, `--filter=<substr>`, `--json`, `--compare-node`, section 10.3). Exits 0 when all matched tests pass, 1 when any test or type-check fails (or no tests match when `--filter` is unset), and 2 on bad usage or a refused file. |
| `tts sim [flags] <file.ts \| manifest.json>` | Type-checks and compiles the target, then runs deterministic type-directed message, fuel-preemption and (for a manifest) capability-fault schedules checking crash freedom, preemption equivalence and `invariant` (section 10). Exits 0 when all seeds pass, 1 when a seed fails, and 2 on bad usage or a refused file. |
| `tts prove [flags] <file.ts \| manifest.json>` | Type-checks and compiles the target, checks `__label` crossing taint flows, and discharges `invariant` and crash-freedom obligations in Z3 (supporting `--jobs=<n>`, content-addressed caching via `--cache=<dir>` or `TTS_PROVE_CACHE=<dir>`, deterministic `--json` output, optional SARIF 2.1.0 output via `--sarif=<file>`, optional Markdown certificate via `--cert=<file>`, runnable counterexample test emission via `--emit-test=<dir>`, and candidate `/** @invariant ... */` hints on `UNKNOWN` loops, section 10.2). Exits 0 when proved, 1 when falsified, unproved or taint-refused, and 2 on bad usage, missing Z3 or a refused file. |
| `tts lsp` | Runs the stdio Language Server Protocol (`Content-Length` JSON-RPC 2.0) server providing `< 100 ms` in-memory type/subset/taint diagnostics, refusal Quick Fixes, candidate `@invariant` insertions, taint hovers, and asynchronous background Z3 counterexample hovers (section 10.5). |
| `tts eval [flags] <file.ts \| ->` | Type-checks (unless `--no-typecheck` is given), compiles, enforces pure-Rust `__label` reply taint rules before instruction `0`, and executes a single-shot strict TypeScript `export function main(input?)` inside an isolated capped `tts` VM region, writing one deterministic JSON line `{ok,result,fuelUsed,peakBytes}` (or `{ok,error,code,fuelUsed,peakBytes}`) on standard output (section 10.4). Exits 0 on success, 1 on type/compile/taint/runtime/limit failure, and 2 on bad usage or an unreadable file. |
| `tts --help` / `tts -h` | Prints a human-readable subcommand usage summary on standard output and exits 0. |
| `tts --version` | Prints the 40-character commit hash the binary was built from, then a newline, on standard output and exits 0. |

When `tts` is invoked with no arguments or an unknown subcommand, it prints a usage line on standard error, writes nothing on standard output, and exits with status 2.

Rules for `tts run`:

- Each file defines one kind of process. The kind's name is the file's name without its folder and without `.ts`. Two files with the same kind name are refused.
- Every file is compiled before the first request is read. `tts run` applies the language rules only. It does not type-check.
- A file that breaks a language rule is refused: `tts` prints `<file>:<line>:<column>: <what was refused>` on standard error for the first refused construct, writes nothing on standard output, and exits with status 2. The same holds for a missing `start` or `handle`, a repeated kind name and a file that cannot be read.
- Standard output carries reply lines and nothing else.
- A flag is written `--name=value`. Flags come before the files. Section 6 lists them.

The engine is built with `cargo build --release --locked`, which leaves the program at `target/release/tts`. The Rust toolchain is pinned by `rust-toolchain.toml` in the engine's repository.

## 2. The language

A program is an entry TypeScript file, together with any local `.ts` module files it imports (section 2.1). Anything this section does not allow is refused at compile time. The rule is "refused unless listed", so a syntax form that a newer parser adds is refused too.

### 2.1 Top level

An actor entry file holds, in any order:

- Named relative imports `import { f, g as h, MAX, type T } from "./path.ts";` and `import type { T } from "./path.ts";`, where the specifier starts with `"./"` or `"../"` and ends with `".ts"`. Cyclic imports, default imports, namespace imports (`* as …`), bare/URL specifiers and missing files are refused.
- `type` and `export type` aliases with optional type parameters (section 2.4).
- `interface` and `export interface` declarations may declare type parameters and extend declared or imported interfaces, including instantiated interfaces such as `Base<T>`. An interface contains property signatures, an optional string index signature, or the capability signatures defined in section 2.9. The compiler flattens interface inheritance and erases the types. It refuses cyclic inheritance, non-interface parents, conflicting inherited and own properties, and repeated type or interface declarations of the same name in one module.
- Top-level primitive `const` and `export const` declarations `const NAME: T = <primitive constant>;` (with an optional type annotation and a single plain identifier binding other than `start` or `undefined`), where `<primitive constant>` is an allowed number literal (section 2.3), a unary minus on an allowed number literal, a string literal, `true`, `false`, `null`, or `undefined`. Top-level primitive `const` values are folded at compile time into every read site (zero shared mutable state across actors), may be imported across local `.ts` modules via named imports, and may not be assigned to or updated. Any non-primitive top-level `const` (other than entry `export const start`) or top-level `let` is refused.
- `function` and `export function` declarations: named, not `async` (except entry `handle` and non-recursive helpers, section 2.9), not generators, without type parameters. Each parameter is a plain name with an optional `?`, an optional type, and (on non-entry helper functions only; refused on entry `handle` and `invariant`) an optional default initialiser `= <expression>` evaluated lazily left to right when the passed argument is `undefined`. A return type is optional.
- Exactly one `export const start: T = <constant data>;` in the entry file. The type is optional.
- Exactly one `export function handle(state, msg)` or `export async function handle(state, msg, caps)` (section 2.9) in the entry file, which follows the rules for function declarations. Its second parameter must have a type, which is the entry message type (sections 2.8 and 2.9).
- At most one `export function invariant(state)` in the entry file, which follows the rules for non-`async` function declarations, takes exactly one parameter, and (when a return type is written) has the return type `boolean`.
- At most one `export function migrate(old: PrevState): State` in the entry file, which follows the rules for non-`async` function declarations, takes exactly one explicitly typed parameter (whose type fits section 2.8), and declares an explicit return type. When `migrate` is exported, the entry file may also declare at most one `export function prevInvariant(old: PrevState): boolean` (non-`async`, one explicitly typed parameter, optional `boolean` return type; refused if `migrate` is absent).

A test file (`*.test.ts`, or any `.ts` file passed to `tts test`; also accepted by `tts check` when named `*.test.ts`) holds relative `import` declarations, `type` / `export type` aliases, `interface` / `export interface` declarations, top-level primitive `const` / `export const` declarations, and `function` / `export function` declarations (including zero-parameter synchronous and asynchronous `test_<name>` exports, section 10.3), without requiring `start` or `handle` (`tts run`, `tts sim` and `tts prove` require actor entry files and refuse a file missing `start` or `handle` with status 2).

Imported `.ts` module files hold relative `import` declarations, `type` / `export type` aliases, `interface` / `export interface` declarations, top-level primitive `const` / `export const` declarations, and `function` / `export function` declarations, including non-recursive `async` helpers (section 2.9). When an actor entry file is imported as a dependency, its `export const start` may remain in the file and is ignored. Importing `start` is refused. Test files may import `export async function handle` and invoke it with `await` and a literal capability mock object (section 10.3). Named functions exist only at the top level. Inline arrow callbacks are allowed in the array calls of section 2.3 and in test capability mock objects.

Constant data is: a number, string, boolean or `null` literal; `undefined`; a minus sign on a number literal; `new Map()` (with optional `<string, V>` type arguments and either no argument or an array literal of `[<string literal>, <constant data>]` two-element pairs); `new Set()` (with optional `<string>` type argument and either no argument or an array literal of `<string literal>` elements); or an object or array literal made of constant data.

### 2.2 Statements

Inside a function:

- `const` and `let`, declaring one binding with an optional type and a required initialiser. The binding is a plain name, an object destructuring pattern `{ a, b: target = defaultExpr, ...rest }` made of un-refused identifier or quoted string keys with an optional trailing plain-identifier rest element `...rest` (copying all remaining own properties into a new prototype-free object in section 3.1 key order), or an array destructuring pattern `[x, y = defaultExpr, ...tail]` with no holes and an optional trailing plain-identifier rest element `...tail` (slicing remaining elements into a new array). Patterns may nest; default initialisers `= <expr>` are evaluated lazily left to right when the extracted value is `undefined`.
- An expression statement.
- An assignment statement `target = expression;`, `target += expression;`, `target -= expression;`, `target *= expression;`, `target /= expression;`, `target %= expression;`, `target **= expression;`, `target &= expression;`, `target |= expression;`, `target ^= expression;`, `target <<= expression;`, `target >>= expression;`, `target >>>= expression;`, `target ??= expression;`, `target ||= expression;`, or `target &&= expression;`. The target is a local, a parameter, `a.b` or `a[i]` (`a` and `i` are evaluated once). Logical assignments (`??=`, `||=`, `&&=`) short-circuit identically to JavaScript: when the existing target value is non-nullish (`??=`), truthy (`||=`), or falsy (`&&=`), `expression` is not evaluated and no write occurs. Assignment is a statement and never part of a larger expression.
- `if` with an optional `else`.
- `while`.
- `do { … } while (<expression>);` (`continue` jumps to `<expression>`; `break` exits the loop).
- `for (init; test; update)`, where `init` is optional and is a single-binding `const` or `let` declaration (scoped to the loop), an assignment (`=`, `+=`, `-=`, `*=`, `/=`, `%=`, `**=`, `&=`, `|=`, `^=`, `<<=`, `>>=`, `>>>=`, `??=`, `||=`, `&&=`) on an allowed assignment target, or a `++` / `--` update expression; `test` is an optional expression (omitting `test` stands for `true`); and `update` is an optional assignment (`=`, `+=`, `-=`, `*=`, `/=`, `%=`, `**=`, `&=`, `|=`, `^=`, `<<=`, `>>=`, `>>>=`, `??=`, `||=`, `&&=`) on an allowed assignment target or a `++` / `--` update expression. `continue` jumps to `update` (and then `test`); `break` exits the loop.
- `for (const <binding> of <expression>)` and `for (let <binding> of <expression>)`, iterating an array (yielding elements), a `Map` (yielding `[key, value]` two-element arrays in insertion order), a `Set` (yielding string elements in insertion order), or an eager array from `x.keys()`, `x.values()` or `x.entries()` as described in section 3.3.
- `switch (<expression>) { case <expression>: … default: … }` with at most one `default`, testing cases in written order by `===`.
- Labelled loop statements `<label>: while (…) { … }`, `<label>: do { … } while (…);`, `<label>: for (;; ) { … }`, and `<label>: for (const|let … of …) { … }` (labels on non-loop statements, duplicate active labels in an enclosing scope, and labels referencing a loop outside an inline array callback are refused).
- `break` (unlabelled inside `while`, `do … while`, `for (;;)`, `for … of` or `switch`, or `break <label>;` targeting an enclosing labelled loop, running any intervening `finally` blocks) and `continue` (unlabelled or `continue <label>;` targeting an enclosing `while`, `do … while`, `for (;;)` or `for … of` loop, running any intervening `finally` blocks). Both work in synchronous functions and inside `export async function handle` across `await`.
- `try { … } catch (id) { … }`, `try { … } catch { … }`, `try { … } finally { … }`, and `try { … } catch [(id)] { … } finally { … }`. When a catch parameter is present, it is a plain identifier (with an optional `: unknown` annotation; subject to section 2.5 naming rules and scoped to the `catch` block). `finally` runs on every exit from `try` (and from `catch` when present): normal completion, `return`, `break`, `continue`, or an uncaught exception. Inside `export async function handle`, `await caps.<op>(…)` (in the allowed forms of section 2.9) may appear inside `try`, `catch` and `finally` blocks; enclosing `catch` and `finally` handlers remain active across suspension and resumption for subsequent statements (including `throw`, recoverable runtime `error`, `return`, `break` and `continue`), while `stack`, `memory`, `unsupported` and fuel preemption remain non-catchable.
- `throw <expression>;`, throwing the evaluated value to the innermost enclosing `try` handler (or ending the process with `error` if unhandled).
- `return` with or without a value. In an async function, `return await` may await a capability or async helper call as specified in section 2.9.
- A block.

### 2.3 Expressions

- Number literals in decimal (`1`, `1.5`, `1e3`, `1_000_000`), hexadecimal (`0xFF`, `0XFF_FF`), binary (`0b1010`), or octal (`0o755`) form with optional ECMAScript numeric separators `_` (legacy octal `010` and `BigInt` literals such as `1n` are refused), string literals in single or double quotes, untagged template literals `` `…${expr}…` ``, `true`, `false`, `null`.
- `undefined`.
- A parameter or a local (or an imported function called by its local name).
- An object literal `{ a: 1, b, ...extra }`. Each non-spread entry has an identifier or quoted string key allowed by section 2.6, as in `{ a: 1 }`, `{ "content-type": "text/plain" }` or the shorthand `{ a }`, and a written plain key may not repeat in the same literal. Spread entries `...expr` copy own keys from a plain object in the JavaScript key order of section 3.1 (`null` and `undefined` copy nothing; any other spread value ends with `unsupported`), with entries evaluated and applied left to right so later keys or spreads overwrite earlier ones.
- An array literal `[1, ...items, 2]` with no gaps. Spread entries `...expr` append an array's elements in order, a `Set`'s string elements in insertion order, or an eager array from `x.keys()`, `x.values()` or `x.entries()` (`null` and `undefined` end with `error`; any other non-array non-`Set` spread value ends with `unsupported`).
- `new Map()` (with optional `<string, V>` type arguments, and 0 arguments or 1 array argument of `[string, value]` pairs) and `new Set()` (with optional `<string>` type argument, and 0 arguments or 1 array or `Set` argument of `string` elements).
- `a.b`, read. The name may not be on the refused list of section 2.6.
- `a.length` and `a.size`, read.
- `a[i]`, read.
- Optional chaining `a?.b`, `a?.length`, `a?.size`, `a?.[i]` and built-in method chains `a?.<method>(…)` (`b` may not be on the refused list of section 2.6, and `<method>` must be an allowed built-in method below). Evaluates `a` once; when `a` is `null` or `undefined`, short-circuits the optional chain to `undefined` without evaluating `i`, reading further, or evaluating call arguments (chained forms such as `a?.b.c`, `a?.b?.c`, and `a?.b.<method>(…)` behave as in JavaScript). Optional call syntax `f?.(…)` and `a.m?.(…)` is refused.
- Prefix and postfix update expressions `++target`, `target++`, `--target` and `target--`, where `target` is a mutable local, a parameter, `a.b` or `a[i]` (`a` and `i` are evaluated once; refused on a `const` or a function's name).
- A call `f(x, y)` of a declared or imported function by its name. Functions in the same module may be called before the line that declares them, and may call themselves.
- Built-in method calls may use `recv.<method>(…)` or `recv?.<method>(…)`. Optional call syntax `recv.<method>?.(…)` is refused. The allowed methods are listed below.
  - `a.push(v)` (1 argument), `a.pop()` (0 arguments), `a.shift()` (0 arguments), `a.unshift(v)` (1 argument), `a.reverse()` (0 arguments), `a.fill(value, start?, end?)` (1, 2 or 3 arguments), `a.splice(start, deleteCount?, item?)` (1, 2 or 3 arguments), `a.toSpliced(start, deleteCount?, item?)` (1, 2 or 3 arguments), `a.join(sep?)` (0 or 1 argument), `a.concat(other)` (1 argument), `a.flat(depth?)` (0 or 1 argument), `a.toReversed()` (0 arguments), `a.toSorted(cmp?)` (0 arguments or 1 inline comparator arrow function), `a.sort(cmp?)` (0 arguments or 1 inline comparator arrow function), and `a.with(index, value)` (2 arguments), on an array.
  - `x.at(index)` (1 argument) and `x.slice(start?, end?)` (0, 1 or 2 arguments), on a string or an array.
  - `x.indexOf(search, fromIndex?)`, `x.lastIndexOf(search, fromIndex?)` and `x.includes(search, fromIndex?)` (1 or 2 arguments, on a string or an array).
  - `s.startsWith(search, pos?)` and `s.endsWith(search, endPos?)` (1 or 2 arguments, on a string).
  - `s.charAt(index)` (1 argument), `s.charCodeAt(index)` (1 argument), `s.codePointAt(index)` (1 argument), `s.substring(start, end?)` (1 or 2 arguments), `s.isWellFormed()` (0 arguments) and `s.toWellFormed()` (0 arguments), on a string.
  - `s.trim()`, `s.trimStart()`, `s.trimEnd()`, `s.toLowerCase()` and `s.toUpperCase()` (0 arguments, on a string).
  - `s.split(sep, limit?)`, `s.padStart(maxLength, fillString?)` and `s.padEnd(maxLength, fillString?)` (1 or 2 arguments, on a string).
  - `s.replace(search, replacement)` and `s.replaceAll(search, replacement)` (2 arguments, on a string; `s.replace` accepts either a string `search` or a compile-time-validated linear-time regular expression literal / folded `const` regex binding, and `s.split(sep, limit?)` accepts either a string `sep` or a compile-time-validated regex literal / folded `const` regex binding when 1 argument is given).
  - `s.match(re)` (1 argument, on a string, where `re` is a compile-time-validated regular expression literal `/pattern/flags` or a compile-time-folded `const` regex binding) and `re.test(s)` (1 argument, where `re` is a compile-time-validated non-`g` regular expression literal or folded `const` regex binding; `g` on `.test()` is refused at compile time to avoid mutable `lastIndex` divergence).
  - `s.repeat(count)` (1 argument, on a string).
  - `m.get(key)` (1 argument), `m.set(key, value)` (2 arguments), `m.has(key)` (1 argument), `m.delete(key)` (1 argument) and `m.clear()` (0 arguments), on a `Map`, and `s.add(value)` (1 argument, returning `s`), `s.has(value)` (1 argument), `s.delete(value)` (1 argument) and `s.clear()` (0 arguments), on a `Set` (plus `x.keys()`, `x.values()` and `x.entries()` with 0 arguments on an array, `Map` or `Set`).
  - Inline pure array higher-order methods (lowered at compile time to bounded loops over the existing 41-opcode VM with zero escaping closures and zero new VM opcodes), on an array:
    - `a.map((x, i?) => …)`, `a.filter((x, i?) => …)`, `a.forEach((x, i?) => …)`, `a.flatMap((x, i?) => …)`, `a.find((x, i?) => …)`, `a.findIndex((x, i?) => …)`, `a.findLast((x, i?) => …)`, `a.findLastIndex((x, i?) => …)`, `a.some((x, i?) => …)` and `a.every((x, i?) => …)` (1 argument: a syntactic arrow function written directly inline as the callback argument, with 0, 1 or 2 plain identifier parameters).
    - `a.reduce((acc, x, i?) => …, init)` and `a.reduceRight((acc, x, i?) => …, init)` (2 arguments: a syntactic arrow function written directly inline as the first argument with 0, 1, 2 or 3 plain identifier parameters, and a required `init` second argument; 1-argument `reduce`/`reduceRight` is refused).
    - `a.toSorted((x, y) => …)` and `a.sort((x, y) => …)` (1 argument: a syntactic comparator arrow function written directly inline with 0, 1 or 2 plain identifier parameters, returning a numeric order delta).
    - Callback rules: the callback arrow function may not be `async`, may not have type parameters, and must use simple identifier parameters only (with optional `?` and optional type annotations; rest, default values, destructuring and modifiers are refused, and parameter names follow section 2.5). Its body is either an expression or a block `{ … }` of section 2.2 statements (inside `{ … }`, `return` returns from that callback invocation, `break` and `continue` may target only loops or `switch` statements inside that callback body, and `await` is refused). Reading outer-scope parameters, `const` bindings and `let` bindings is allowed; assigning (`=`, `+=`, `-=`, `*=`, `/=`, `%=`, `**=`, `&=`, `|=`, `^=`, `<<=`, `>>=`, `>>>=`, `??=`, `||=`, `&&=`) or updating (`++`, `--`) any local or parameter declared outside that callback is refused at compile time.
- Pure global and namespace calls and read-only numeric constants, allowed only when the root identifier (`Array`, `String`, `Math`, `Number`, `Object`, `JSON`, `parseInt`, `parseFloat`, `encodeURIComponent`, `decodeURIComponent`, `btoa` or `atob`) is not shadowed by a local, parameter, top-level constant or declared/imported function:
  - `Array.isArray(x)` and `Array.from(x)` (1 argument each).
  - `String.fromCharCode(code)` (1 argument) and `String.fromCodePoint(codePoint)` (1 argument).
  - `Math.PI`, `Math.E`, `Math.LN2`, `Math.LN10`, `Math.SQRT2`, `Number.MAX_SAFE_INTEGER`, `Number.MIN_SAFE_INTEGER`, `Number.EPSILON`, `Number.MAX_VALUE`, `Number.MIN_VALUE`, `Number.POSITIVE_INFINITY`, `Number.NEGATIVE_INFINITY` and `Number.NaN` (read-only constants).
  - `Math.floor(x)`, `Math.ceil(x)`, `Math.round(x)`, `Math.trunc(x)`, `Math.abs(x)`, `Math.sqrt(x)`, `Math.sign(x)`, `Math.clz32(x)` and `Math.fround(x)` (1 argument), and `Math.min(a, b)`, `Math.max(a, b)`, `Math.pow(a, b)` and `Math.imul(a, b)` (2 arguments).
  - `Number.isFinite(x)`, `Number.isNaN(x)`, `Number.isInteger(x)` and `Number.isSafeInteger(x)` (1 argument).
  - `parseInt(s, radix?)` (1 or 2 arguments) and `parseFloat(s)` (1 argument).
  - `encodeURIComponent(s)` (1 argument), `decodeURIComponent(s)` (1 argument), `btoa(s)` (1 argument) and `atob(s)` (1 argument).
  - `Object.keys(obj)`, `Object.values(obj)` and `Object.entries(obj)` (1 argument), `Object.fromEntries(entries)` (1 argument), `Object.hasOwn(obj, key)` (2 arguments), `Object.assign(target, source)` (2 arguments), and `Object.is(a, b)` (2 arguments).
  - `JSON.stringify(v)` (1 argument) and `JSON.parse(s)` (1 argument; a second reviver argument is refused).
- Unary `-`, `!`, `~` and `typeof`.
- `+ - * / % **` and `& | ^ << >> >>>`.
- `=== !== < <= > >=` and `k in obj` (a string literal written on the left-hand side of `in` may not be on the refused list of section 2.6).
- `&&`, `||` and `??`.
- `test ? consequent : alternate`.
- Parentheses.

### 2.4 Types

Type syntax is erased at runtime, with one exception: the message type (with phantom `__label` brands erased, and augmented from `Caps` on an `async` entry `handle` as section 2.9 specifies) is kept, and every message is tested against it (sections 2.8, 2.9 and 3.7). Static crossing taint analysis in `tts prove` also reads phantom `__label` brands (section 10). No other type changes what a program does. Allowed in a type position: `number`, `string`, `boolean`, `null`, `undefined`, `unknown` (outside the message type and `Caps` capability signatures), `void` (as a function or inline-callback return type, or a union member thereof, outside the message type), literal types, the name of a declared or imported `type` or `interface`, `Map<K, V>` and `Set<T>` (outside the message type), `Promise<T>` (only as the return type of an `async` entry `handle` or non-recursive `async` helper, or of capability signatures in `Caps`, section 2.9), unions, object types made of plain properties (a property may be `readonly` and/or optional; `readonly __label` is reserved for phantom brand types; capability signatures are allowed in `Caps`, section 2.9), phantom label brand object types `{ readonly __label?: "<tag>" }` (where `<tag>` is a non-empty string literal) on the right-hand side of a phantom brand intersection `<T> & <Brand>` (where `<Brand>` is `{ readonly __label?: "<tag>" }` or a `type` alias standing for one), array types `T[]`, tuple types and parentheses.

A `type` alias or `interface` may declare type parameters without defaults. Its references supply the same number of type arguments. An interface may extend an instantiated interface. Instantiation beyond 16 nested generic applications is refused. Declarations and type parameters may not shadow `Array`, `ReadonlyArray`, `Map`, `Set`, `Record`, `Promise` or `RegExp`.

Object type and literal keys can be identifiers or quoted strings. Wire object types are closed by default. `Record<string, T>` and `{ [key: string]: T }` opt into additional keys whose values must fit `T`. The index signature may be `readonly` and may coexist with named properties.

### 2.5 Names

- A local or a parameter may not be named `undefined`, `start`, or the name of a declared function. A function may not be named `undefined` or `start`.
- No function may refer to `start`. (The reference would share that one value between processes, and the engine gives each process its own.)
- A name may be declared once in a block. A nested block may declare the name again.
- Using a name in a block before a later declaration of it in that same block is refused.
- A `const` may not be assigned to or updated with `++` / `--`. A function's name may not be assigned to or updated with `++` / `--`.

### 2.6 Refused property names

These names may not be used in static property reads, writes, object literals, binding patterns or quoted wire schema property declarations. Closed wire schemas may still declare these names as unquoted properties for existing wire data. Collection keys and elements are data and may hold these strings.

`__proto__` `constructor` `prototype` `__defineGetter__` `__defineSetter__` `__lookupGetter__` `__lookupSetter__` `__tts_map` `__tts_set` `__tts_state` `__tts_seq` `__tts_frames`

Other names, including built-in method names, may be own data properties. Method call syntax remains restricted to the forms in section 2.3.

### 2.7 Some things that are therefore refused

`for … in`, labels on non-loop statements, `==`, `!=`, type-level `typeof`, `instanceof`, `delete`, unary `void`, `as`, `satisfies`, a `!` after an expression, optional call syntax (`f?.()`, `a.m?.()`), recursive `async` helpers, `async` on `invariant` or `test_*`, calling an `async` helper from a synchronous function or without `await`, `await` outside the forms of section 2.9, tagged templates, `new RegExp(…)` and regular expressions outside the linear-time forms of section 2.3 (including backreferences `\1`, lookarounds `(?=…)`/`(?!…)`/`(?<=…)`/`(?<!…)`, Unicode property escapes `\p{…}`, flags other than `i`/`g`/`m`/`s`, flag `g` on `.test()`, regexes used as runtime values outside folded `const` bindings, or patterns exceeding 256 code units / 256 NFA states), call spread `f(...args)`, rest parameters, computed object keys `{ [k]: v }`, closures, arrow functions (outside the inline array callbacks of section 2.3), function expressions, a function used as a value, user-defined classes, `new Error(…)`, `interface` with members other than properties and string index signatures (or `Caps` signatures of section 2.9), `enum`, generic functions and default type parameters, legacy octal (`010`) and `BigInt` (`1n`) literals, `let` without an initialiser, two declarations in one statement, an empty statement, `JSON.parse` with a reviver (`2+` arguments), any global or namespace other than `new Map(…)`, `new Set(…)` and the pure calls and constants of section 2.3, and any method not listed in section 2.3 or section 2.9.

### 2.8 The message type

The message type is the type of `handle`'s second parameter. It is the one type the engine keeps, and section 3.7 says how every message is tested against it. A `?` on that parameter changes nothing.

In this section an alias means a `type` alias or an `interface` declaration (whose target type is the object type of its property signatures; `readonly` on a property changes nothing on the wire), and a type reaches every type written inside it and every type that an alias it names stands for.

A file is refused when:

- `handle` has no second parameter, or that parameter has no type;
- an alias that the message type reaches is declared twice;
- an object type that the message type reaches declares a key twice, or a key with no type;
- an alias that the message type reaches stands for itself with no object, array or tuple type between, as in `type A = B | number; type B = A;`;
- a union that the message type reaches has two members that are not apart.

`tsc` refuses the second, third and fourth of these too.

**The members of a union.** Parentheses and phantom `__label` brand intersections (`<T> & { readonly __label?: "<tag>" }`) are dropped (leaving `<T>`; a standalone `{ readonly __label?: "<tag>" }` outside the right-hand side of `&` is refused), and each alias is replaced by the type it stands for. A member that is itself a union is replaced by its own members, in their place. An alias that the same union has already taken in adds nothing. What is left is a list of members, none of them a union. A type that is left with one member is that member, and is not a union.

**Apart.** A member that is `number`, `string`, `boolean`, `null`, `undefined` or a literal type is apart from every other member. For two members of the other kinds:

- An object type and an array or tuple type are apart.
- Two tuple types are apart when their lengths differ.
- An array type is not apart from another array type, nor from a tuple type.
- Two object types are apart when one requires a key that the other does not declare, or when a key that both require holds only literals in each and no literal is in both.

An object member declares a key when it names that key or has a string index signature. Only named keys can be required. A named key is required when it is not optional. A key holds only literals when every member of its type is a literal type or `null`, where `boolean` stands for `true | false`. Two literals are the same when `===` says so.

**Tag keys.** A tag key of an object member of a union is a key that the member requires and that holds only literals, when another object member of the same union also requires that key and it holds only literals there too.

### 2.9 Async workflow handlers (`export async function handle`)

Entry `handle` may optionally be declared as an `async` workflow handler:

`export async function handle(state: State, msg: EntryMsg, caps: Caps): Promise<[State, Reply]>`

1. **Signature and `Caps` declaration.**
   - Entry `handle` and non-recursive helper functions may be `async`; `async` on `invariant` or `test_*` is refused. A non-`async` `handle` may not declare a third parameter or contain `await`.
   - When a return type is written on `async function handle`, it must be `Promise<T>`. An `async function handle` may omit the third parameter `caps` only when its body contains no `await`; when a third parameter is present, it must have a type `Caps`.
   - `Caps` must be a declared `interface` or `type` object type (or inline object type literal) containing any non-empty subset of plain method or function-property signatures (`op(…): Promise<Ans>` or `[readonly] op: (…) => Promise<Ans>`, never optional and with no duplicate or other keys) chosen from `ask`, `peer`, `http`, `timer`, `kv` and `crypto`, each returning `Promise<Ans>` where `<Ans>` is a valid crossing type of sections 2.4 and 2.8:
     - `ask(box: <string-or-literal>, fn: <string-or-literal>, args: <tuple-or-array>): Promise<BoxAns>` — 3 parameters: `box` (`string` or string literal union), `fn` (`string` or string literal union), and `args` (tuple or array of section 2.4 types); each union member of `BoxAns` is either `{ ok: <T> }` or `{ error: <E>, code?: <C>, text?: <X> }` (with `error`, `code` and `text` holding `string` or string literals).
     - `peer(to: <string-or-literal>, msg: <MsgType>): Promise<PeerAns>` — 2 parameters: `to` (`string` or string literal union) and `msg` (a valid section 2.4/2.8 crossing type); each union member of `PeerAns` is `{ ok: <T> }` or `{ error: <E> }`.
     - `http(req: <HttpReqType>): Promise<HttpAns>` — 1 parameter: `req` (an object type or union of object types with required `origin`, `method` and `path` string/literal keys, optional `headers`, `body`, `bodyBase64`, `json` and `parse` keys matching Box Contract section 6.3, and no `tag` key); each union member of `HttpAns` is `{ ok: <T> }` or `{ error: <E> }`.
     - `timer(afterMs: <number-or-literal>): Promise<TimerAns>` — 1 parameter: `afterMs` (`number` or number literal union); each union member of `TimerAns` is `{ ok: true }` or `{ error: <E> }`.
     - `kv(req: <KvReqType>): Promise<KvAns>` — 1 parameter: `req` (an object type or union of object types with required `store` and `op` string/literal keys, operation-specific `key`, `value`, `expected`, `ttlMs`, `prefix`, `limit` and `includeValues` keys matching Box Contract section 6.3, and no `tag` key); each union member of `KvAns` is `{ ok: <T> }` or `{ error: <E> }`.
     - `crypto(req: <CryptoReqType>): Promise<CryptoAns>` — 1 parameter: `req` (an object type or union of object types with required `op` string/literal key, optional `data`, `a`, `b`, `key`, `signature` and `encoding` keys matching Box Contract section 6.3, and no `tag` key); each union member of `CryptoAns` is `{ ok: <T> }` or `{ error: <E> }`.
2. **Non-recursive `async` helper functions.**
   - A local or imported `async function <name>(...): Promise<T>` helper uses plain parameters only (no rest, destructuring, defaults, generics, generators, `this` parameters or overloads). At most one parameter may be `Caps`-typed, and its declared operations must be a subset of entry `handle`'s `Caps`; its answer envelope shapes must fit `handle`'s `Caps`.
   - A helper may be called only by direct `await <helper>(...)` in one of the `await` forms below inside `async handle` or another `async` helper. Calling a helper synchronously, without `await`, from `invariant` or `test_*`, or calling `handle` from a helper is refused. Direct and mutual recursion is refused statically.
   - Helpers are inlined at compile time into the caller's CPS state machine. Inlining adds no VM opcode, is limited to depth `16` and `128` expansion sites, and preserves Node 24 parity, `try`/`catch`/`finally`, `invariant(state)` rollback, `__label` crossing taint and `tts prove` Z3 obligations.

3. **Allowed `await` and `caps` forms.**
   - `await` may appear inside `async function handle` **only** as:
     - a direct expression statement `await caps.<op>(…);` or `await <helper>(…);`,
     - the entire initialiser of a single-binding declaration `const r = await caps.<op>(…);`, `let r = await caps.<op>(…);`, `const r = await <helper>(…);` or `let r = await <helper>(…);` (plain name or destructuring binding of section 2.2),
     - the entire right-hand side of a simple assignment statement `r = await caps.<op>(…);` or `r = await <helper>(…);` (where `r` is a local or parameter), or
     - the entire return expression `return await caps.<op>(…);` or `return await <helper>(…);`. It suspends with the current exception handlers active and routes the return through any intervening `finally` after resumption,
     inside straight-line blocks, nested `if`/`else`, `switch` (fallthrough from a `case`/`default` clause into another across an `await` without terminating the clause by `break`, `continue` or `return` is refused), `while`, `do … while`, `for (;;)`, `for … of`, and `try`/`catch`/`finally` blocks.
   - `await` inside compound sub-expressions (such as `f(await …)`, `a + await …`, `a && await …`, `cond ? await … : b`, or loop `init`/`test`/`update` headers) and `await` on anything other than `caps.{ask,peer,http,timer,kv,crypto}(…)` (with the exact argument count of that capability) or an `async` helper call are refused.
   - The `caps` parameter may appear **only** as the direct receiver of `await caps.<op>(…)` (never with `?.`) or as the `Caps` argument of a direct `await <helper>(…, caps)` call; reading, assigning, shadowing or passing `caps` anywhere else is refused.
4. **Lowering and turn semantics.**
   - `export async function handle` lowers to a deterministic state machine over the bytecode VM:
     - Calling `await caps.ask(box, fn, args)` suspends the current turn and emits `{ ask: { box, fn, args, tag } }`; `await caps.peer(to, msg)` emits `{ peer: { to, msg, tag } }`; `await caps.http(req)` emits `{ http: { ...req, tag } }`; `await caps.timer(afterMs)` emits `{ timer: { afterMs, tag } }`; `await caps.kv(req)` emits `{ kv: { ...req, tag } }`; and `await caps.crypto(req)` emits `{ crypto: { ...req, tag } }`.
     - A process runs at most one async workflow at a time. While its frame is suspended, incoming trigger messages queue in FIFO order, subject to `--mailbox`. An answer envelope with a declared capability's string `from`, a string `tag` and no `peer` key bypasses the trigger queue and is checked before resuming the workflow.
     - Each workflow starts with tag counter `0`. Its first suspension uses `"__k1"`, its next uses `"__k2"`, and each later suspension increments the counter by one. The counter resets to `0` when the workflow finishes.
     - The suspended frame captures live locals, the lexical `state` and active `try`/`catch`/`finally` completion slots. The next queued trigger starts from the committed state of the finished workflow. Without an open frame, the process holds the plain user `State`, as used by `snapshot`, `spawn` `"state"` and `tts-box replay`.
     - The engine checks `invariant(state)` at spawn, each suspension and the terminal return. If the invariant returns any value other than `true`, the offending turn rolls back with `invariant_violated`, preserving the pre-turn user state, suspended frame, tag counter and `handled`.
     - Crossing validation (`program.message`) automatically unions `EntryMsg` with the wire answer envelopes derived from `Caps`: `{ from: "box" | "peer" | "http" | "kv" | "crypto", tag: string, ok: <T> }`, `{ from: "box", tag: string, error: <E>, code?: <C>, text?: <X> }`, `{ from: "peer" | "http" | "timer" | "kv" | "crypto", tag: string, error: <E> }`, and `{ from: "timer", tag: string }` (for `{ ok: true }` on `timer`). Every member of the augmented union must satisfy section 2.8, and incoming answer envelopes are validated by section 3.7 before resuming user code (mismatches under `tts-box` deliver `bad_answer` just as for synchronous handlers, and an answer envelope whose `tag` matches no open frame ends the process with `error`).
     - When a matching `{ from: "box" | "peer" | "http" | "timer" | "kv" | "crypto", tag, … }` answer envelope arrives, the suspended frame for `tag` is removed from the open frame list and its `await caps.<op>(…)` resolves to the stripped answer payload without `from` or `tag`: `{ ok: <value> }` or `{ error: "<name>", code?: …, text?: … }` for `ask`/`peer`/`http`/`kv`/`crypto`, and `{ ok: true }` (on `{ from: "timer", tag }`) or `{ error: "<name>" }` (on `{ from: "timer", tag, error }`) for `timer`.

## 3. What a program does

The engine behaves as JavaScript does, or it stops the process and says so. It never picks a behaviour from a static type, except that it refuses a message that does not fit the message type (section 3.7).

### 3.1 Values

A value is a number, a string, a boolean, `null`, `undefined`, an object, an array, a `Map` or a `Set`.

- A number is a 64-bit float, with `NaN`, both infinities and negative zero.
- A string is a sequence of UTF-16 code units and may hold a lone surrogate.
- An object is a set of keys with values. Its keys keep JavaScript's order: keys that are whole numbers from 0 to 4294967294 written in their plain decimal form come first, in rising order, and every other key follows in the order it was first added.
- An array is a row of values with no gaps.
- A `Map` is an insertion-ordered, prototype-free table mapping `string` keys (including names on the refused list of section 2.6 such as `"__proto__"` and `"constructor"`) to arbitrary values. Updating an existing key keeps its position; deleting and re-inserting appends at the end. A `Map` may be held in `state` across messages (preserving identity and order), and may not appear in a JSON `reply` (`bad_reply`) or in a message type.
- A `Set` is an insertion-ordered, prototype-free collection of unique `string` values (including names on the refused list of section 2.6 such as `"__proto__"` and `"constructor"`). Re-adding an existing value keeps its position; deleting and re-adding appends at the end. A `Set` may be held in `state` across messages (preserving identity and order), and may not appear in a JSON `reply` (`bad_reply`) or in a message type.
- Objects, arrays, `Map`s and `Set`s are compared and shared by identity. Two names can hold the same object, array, `Map` or `Set`, and a change through one is seen through the other.

Object literals evaluate values in source order, including when a quoted key is an array index. Property enumeration uses index-first order.

### 3.2 Operators

Operands are evaluated left to right.

| Operation | Result |
|---|---|
| `a + b` (and `a += b`), both numbers | Float addition. |
| `a + b` (and `a += b`), both strings | The joined string. |
| `a + b` (and `a += b`), a string and a number in either order | The joined string, with the number written as JavaScript writes it (`Number::toString`, the shortest form that reads back as the same float). |
| `` `…${x}…` `` | Concatenates each span and interpolated `string` or `number` `x` from left to right just as `+` with `""` does. Any interpolated value that is neither a `string` nor a `number` ends with `unsupported`. |
| `- * / % **` (and `a -= b`, `a *= b`, `a /= b`, `a %= b`, `a **= b`, `++target`, `target++`, `--target`, `target--`) and unary `-`, on numbers | Float arithmetic (`++` and `--` store `old + 1` or `old - 1` and yield the updated value for prefix or `old` for postfix). `%` takes the sign of its left operand, and `**` follows IEEE-754 / ECMA-262 `Math.pow` (right-associative, including `NaN` for `±1 ** ±Infinity`). Division by zero gives an infinity or `NaN`. |
| `& \| ^ << >> >>>` (and `&= \|= ^= <<= >>= >>>=`) and unary `~`, on numbers | Exact ECMA-262 32-bit integer bitwise/shift operations (`ToInt32` for `&`, `\|`, `^`, `~`, `<<`, `>>`; `ToUint32` for `>>>`; shift count masked by `ToUint32(b) & 0x1F`). |
| `< <= > >=`, both numbers | Float comparison. A comparison with `NaN` is false. |
| `< <= > >=`, both strings | Comparison by UTF-16 code units. |
| `===` and `!==`, any values | JavaScript's strict equality: `NaN` equals nothing, zero equals negative zero, strings are equal by content, and objects, arrays and `Map`s are equal only to themselves. |
| `k in obj` | Evaluates `k`, then `obj`. If `obj` is `null`, `undefined`, a number, a string or a boolean, ends with `error` (`TypeError` in JavaScript). If `obj` is an object and `k` is a string, gives `true` when `obj` holds own key `k` (never walking prototypes) and `false` otherwise. Any non-string `k`, or `obj` that is an array or a `Map`, ends with `unsupported`. |
| `!a`, `a && b`, `a \|\| b`, `test ? a : b`, and the test of `if`, `while` and `for (;;)` | JavaScript's truthiness: `false`, zero, negative zero, `NaN`, the empty string, `null` and `undefined` are false, and everything else is true. `&&`, `\|\|` and `? :` skip the unchosen operand. |
| `typeof a` | Evaluates `a` and gives `"undefined"` for `undefined`, `"boolean"` for a boolean, `"number"` for a number, `"string"` for a string, and `"object"` for `null`, an object, an array or a `Map`. |
| `a ?? b` | Evaluates `a` once; if `a` is `null` or `undefined`, evaluates and gives `b`, and otherwise gives `a` without evaluating `b`. |
| `a?.b`, `a?.length`, `a?.size`, `a?.[i]`, `a?.<method>(…)` | Evaluates `a` once; if `a` is `null` or `undefined`, skips the rest of the optional chain (including `i` and any call arguments) and gives `undefined`, and otherwise behaves as `a.b`, `a.length`, `a.size`, `a[i]` or `a.<method>(…)`. |

Any other mix of operand kinds for `+ - * / %`, `++` / `--`, unary `-`, `< <= > >=` or `in` (beyond the `error` cases of `in`) ends the process with `unsupported` (section 3.6).

### 3.3 Properties, indexes and calls

The compiler refuses bracket accesses on known strings, plain objects, `Map` and `Set`, and bracket accesses with a known string index. Numeric indexing on arrays and tuples is allowed.

| Operation | On `null` or `undefined` | On an object | On an array | On a `Map` | On a string | On a number or boolean |
|---|---|---|---|---|---|---|
| `a.b` read | ends with `error` | the key's value, or `undefined` | `undefined` | `undefined` | `undefined` | `undefined` |
| `a.length` read | ends with `error` | the value of `length`, or `undefined` | element count | `undefined` | code-unit count | `undefined` |
| `a.size` read | ends with `error` | the value of `size`, or `undefined` | `undefined` | entry count | `undefined` | `undefined` |
| `a.b = v` | ends with `error` | sets the key | ends with `unsupported` | ends with `unsupported` | ends with `error` | ends with `error` |
| `a[i]` read | ends with `error` | ends with `unsupported` | see below | ends with `unsupported` | ends with `unsupported` | ends with `unsupported` |
| `a[i] = v` | ends with `error` | ends with `unsupported` | see below | ends with `unsupported` | ends with `error` | ends with `error` |
| `a.push(v)` / `a.pop()` / `a.shift()` / `a.unshift(v)` / `a.reverse()` / `a.fill(v, s?, e?)` / `a.join(sep?)` / `a.flat(depth?)` / `a.toReversed()` / `a.toSorted(cmp?)` / `a.sort(cmp?)` / `a.with(i, v)` / `a.map` / `a.filter` / `a.forEach` / `a.flatMap` / `a.reduce` / `a.reduceRight` / `a.find` / `a.findIndex` / `a.findLast` / `a.findLastIndex` / `a.some` / `a.every` | ends with `error` | ends with `error` | JS `Array.prototype.*` | ends with `error` | ends with `error` | ends with `error` |
| `a.concat(other)` | ends with `error` | ends with `error` | JS `Array.prototype.concat` (array `other`) | ends with `error` | ends with `unsupported` | ends with `error` |
| `x.at(i)` / `x.slice(s?, e?)` | ends with `error` | ends with `error` | JS `Array.prototype.*` | ends with `error` | JS `String.prototype.*` | ends with `error` |
| `x.indexOf` / `lastIndexOf` / `includes` | ends with `error` | ends with `error` | JS `Array.prototype.*` | ends with `error` | JS `String.prototype.*` | ends with `error` |
| `s.startsWith` / `endsWith` / `charAt` / `charCodeAt` / `codePointAt` / `substring` / `trim` / `trimStart` / `trimEnd` / `toLowerCase` / `toUpperCase` / `split` / `replace` / `replaceAll` / `padStart` / `padEnd` / `repeat` | ends with `error` | ends with `error` | ends with `error` | ends with `error` | JS `String.prototype.*` | ends with `error` |
| `m.get` / `set` / `has` / `delete` / `clear` | ends with `error` | ends with `error` | ends with `error` | JS `Map.prototype.*` (`string` keys) | ends with `error` | ends with `error` |

An index on an array must be a number that is a whole number from 0 to 4294967294. Any other index ends the process with `unsupported`. With a valid index:

- A read inside the array gives the element. A read at or past the end gives `undefined`.
- A write inside the array replaces the element. A write at exactly the length appends. A write past the length ends the process with `unsupported`.

Compound assignments (`+=`, `-=`, `*=`, `/=`, `%=`) and updates (`++`, `--`) on `a.b` or `a[i]` evaluate `a` (and `i`) once, read the current value, compute the updated value, and write it back by the rules above.

Every built-in method and pure namespace/global call matches Node 24 / ECMA-262 UTF-16 semantics (and charges fuel proportional to linear work while enforcing `--alloc` and `--cap`):

- String `trim`, `trimStart`, `trimEnd`, `toLowerCase`, `toUpperCase`, `includes`, `lastIndexOf`, `split`, `replace`, `replaceAll` (including `$` replacement patterns `$$`, `$&`, `` $` ``, `$'`), `padStart`, `padEnd` and `repeat`, and array `join` (formatting primitive, `null` and `undefined` elements per ECMA-262), `includes` (`SameValueZero`, so `NaN` matches `NaN`), `lastIndexOf` (`===`) and `concat`.
- `x.at(i)` on an array or a string: `i` must be a number or `undefined` (`undefined` is treated as `0`, matching ECMA-262 `ToIntegerOrInfinity`; any other argument type ends with `unsupported`). Truncates toward zero (`NaN` and `-0` become `0`, and `+Infinity` / `-Infinity` are out of bounds and give `undefined`), resolves negative integer `k` to `len + k`, returns `undefined` when out of range, and otherwise returns element `k` on an array or the single UTF-16 code-unit string at `k` on a string.
- `a.flat(depth?)` and `a.toReversed()` on an array: `a.flat(depth?)` defaults `depth` to `1` when omitted or `undefined` (any non-number non-`undefined` `depth` ends with `unsupported`), returns a shallow copy of `a` when `depth` is `NaN`, `-Infinity`, or `<= 0` (`ToIntegerOrInfinity(depth) <= 0`), and flattens nested arrays up to `ToIntegerOrInfinity(depth)` levels (flattening completely on `+Infinity`, bounded by `--alloc`, `--cap` and `--depth`) without mutating `a`; `a.toReversed()` returns a new array containing `a`'s elements in reverse order without mutating `a`.
- `s.charAt(i)`, `s.codePointAt(i)` and `s.substring(start, end?)` on a string: `s.charAt(i)` requires `i` to be a number or `undefined` (`undefined` treated as `0`; any non-number non-`undefined` value ends with `unsupported`), returning `""` when out of range and the single UTF-16 code-unit string otherwise; `s.codePointAt(i)` requires `i` to be a number or `undefined` (`undefined` treated as `0`; any non-number non-`undefined` value ends with `unsupported`), returning `undefined` when out of range and otherwise the Unicode code point at UTF-16 index `i` (decoding valid high+low surrogate pairs into scalar values `0x10000..=0x10FFFF` per ECMA-262); `s.substring(start, end?)` requires `start` and optional `end` to be numbers or `undefined` (any non-number non-`undefined` argument ends with `unsupported`), following exact ECMA-262 `String.prototype.substring` clamping (`[0, s.length]`, `NaN` → `0`, `end === undefined` → `s.length`) and swapping when clamped `start > end`.
- `a.reverse()`, `a.shift()` and `a.unshift(v)` on an array: `a.reverse()` reverses `a` in place and returns `a`; `a.shift()` removes and returns element `0` (or `undefined` when empty), shifting remaining elements left by `1`; `a.unshift(v)` inserts `v` at index `0`, shifting existing elements right by `1`, and returns the new length.
- `a.toSorted(cmp?)` and `a.sort(cmp?)` on an array: both perform a **stable** sort matching Node 24 (`toSorted` returns a new sorted array without mutating `a`; `sort` sorts `a` in place and returns `a`). With 0 arguments, elements are ordered stably by ECMA-262 UTF-16 string conversion (with `undefined` elements placed at the end; any element that is an object, array or `Map` ends with `unsupported`). With 1 inline comparator arrow function `(x, y) => …`, the comparator is invoked on element pairs and must return a number (a non-number return value ends with `unsupported`), placing `x` before `y` whenever `!(cmp(x, y) > 0)` so ties (`0` or `NaN`) preserve original relative order.
- `a.with(index, value)` on an array: requires `index` to be a number or `undefined` (`undefined` treated as `0`, matching ECMA-262 `ToIntegerOrInfinity`; any other type ends with `unsupported`); resolves negative integer `k` to `a.length + k`; ends with catchable `error` (`RangeError` in JavaScript) when `k < 0`, `k >= a.length`, or `index` is `±Infinity`; otherwise returns a new shallow copy of `a` with element `k` replaced by `value` without mutating `a`.
- `a.fill(value, start?, end?)` on an array: requires optional `start` and `end` to be numbers or `undefined` (`undefined` defaults `start = 0`, `end = a.length`; any non-number non-`undefined` `start` or `end` ends with `unsupported`), applies exact ECMA-262 `Array.prototype.fill` relative negative-index clamping (`ToIntegerOrInfinity`, clamping negative values to `max(len + k, 0)` and positive values to `min(k, len)`), overwrites elements `[k, final)` in `a` in place with `value`, and returns `a`.
- `a.splice(start, deleteCount?, item?)` and `a.toSpliced(start, deleteCount?, item?)` on an array: requires `start` (and optional `deleteCount` when present) to be numbers or `undefined` (any non-number non-`undefined` `start` or `deleteCount` ends with `unsupported`), resolves relative `start` (`ToIntegerOrInfinity`, clamping negative values to `max(len + k, 0)` and positive values to `min(k, len)`), computes `actualDeleteCount` per ECMA-262 (`len - actualStart` when `deleteCount` is omitted; `0` when `deleteCount` is `undefined` or `<= 0` or `NaN`; clamped to `len - actualStart` otherwise), and optionally inserts the single `item` when 3 arguments are given. `a.splice` mutates `a` in place and returns a new array of the removed elements; `a.toSpliced` leaves `a` untouched and returns the new spliced array.
- `s.isWellFormed()` and `s.toWellFormed()` on a string: `s.isWellFormed()` returns `true` iff `s` contains no unpaired UTF-16 high or low surrogate code units; `s.toWellFormed()` returns a string with every lone UTF-16 surrogate replaced by `U+FFFD` (`\uFFFD`) and valid surrogate pairs preserved unchanged, matching ECMA-262 / Node 24.
- `m.clear()` on a `Map` or `Set`: removes all entries from `m` in place and returns `undefined`.
- `s.add(value)`, `s.has(value)`, `s.delete(value)`, `s.clear()` and `s.size` on a `Set` (and `new Set(iterable?)`): `new Set()` creates an empty `Set`; `new Set(arg)` accepts `undefined`, an array of strings, or a `Set` (ending with `error` on `null` and `unsupported` on any other non-iterable or non-string element); `s.add(value)` requires a `string` value (ending with `unsupported` on non-string) and returns `s` (calling `add` on a `Map` or non-`Set`, or calling `get`/`set` on a `Set`, ends with `error` matching JS `TypeError`); `s.has(value)` and `s.delete(value)` accept `string` values (or return `false` / end with `unsupported` consistently with `Map` string-key rules); `for … of s`, `[...s]`, `s.values()`, `s.keys()` yield string elements in insertion order, and `s.entries()` yields `[v, v]` pairs in insertion order. `JSON.stringify` on a value holding a `Set` ends with `unsupported`; `typeof s` is `"object"`; `Array.isArray(s)` is `false`.
- Inline array higher-order methods `a.map`, `a.filter`, `a.forEach`, `a.flatMap`, `a.reduce`, `a.reduceRight`, `a.find`, `a.findIndex`, `a.findLast`, `a.findLastIndex`, `a.some` and `a.every`: evaluate `a` (and `init` on `reduce`/`reduceRight`), end with `error` if `a` is not an array, snapshot `len = a.length` before iterating `i = 0, 1, …, len - 1` (or `i = len - 1, …, 0` on `reduceRight`, `findLast` and `findLastIndex`), pass `(a[i], i)` (or `(acc, a[i], i)` on `reduce`/`reduceRight`, starting from `acc = init`), and return the exact Node 24 / ECMA-262 result (`map` new mapped array; `filter` new array of elements with truthy callback results; `forEach` `undefined`; `flatMap` new array flattening callback array results by 1 level and appending non-array results directly; `reduce`/`reduceRight` final accumulator, or `init` when `len === 0`; `find` / `findLast` first/last matching element or `undefined`; `findIndex` / `findLastIndex` first/last matching index or `-1`; `some` `true` at first truthy result else `false`; `every` `false` at first falsy result else `true`, with `find`, `findIndex`, `findLast`, `findLastIndex`, `some` and `every` short-circuiting immediately upon match/mismatch).
- `x.keys()`, `x.values()` and `x.entries()` return fresh eager arrays. An array yields numeric indices, elements or `[index, element]` pairs in index order. A `Map` yields keys, values or `[key, value]` pairs in insertion order. A `Set` yields elements for both keys and values and `[element, element]` pairs for entries, in insertion order.
- `Array.from(x)` takes one array, `Set` or `Map`. It returns a shallow array copy, the Set elements, or the Map entries, respectively, in the same order as iteration.
- `Array.isArray(x)`: returns `true` when `x` is an array and `false` for every other value (including `null`, `undefined`, plain objects, `Map`, strings, numbers and booleans).
- `String.fromCharCode(code)` and `String.fromCodePoint(codePoint)`: `String.fromCharCode(code)` requires `code` to be a number (any non-number ends with `unsupported`), converts `code` via ECMA-262 `ToUint16` (`NaN`, `±0`, `±Infinity` → `0`; finite values truncated toward zero modulo `65536`), and returns a 1-code-unit UTF-16 string; `String.fromCodePoint(codePoint)` requires `codePoint` to be a number (any non-number ends with `unsupported`), ends with catchable `error` (`RangeError` in JavaScript) if `codePoint` is non-finite, non-integer, `< 0`, or `> 0x10FFFF`, and otherwise returns the 1- or 2-UTF-16-code-unit string encoding that Unicode code point.
- `Math.floor(x)`, `Math.ceil(x)`, `Math.round(x)`, `Math.trunc(x)`, `Math.abs(x)`, `Math.sqrt(x)`, `Math.sign(x)`, `Math.clz32(x)` (returning `ToUint32(x).leading_zeros()` as a number `0..=32`), `Math.fround(x)` (exact IEEE-754 binary32 rounding preserving `-0`, `NaN` and `±Infinity`), `Math.min(a, b)`, `Math.max(a, b)`, `Math.pow(a, b)` (identical to `a ** b`) and `Math.imul(a, b)` (exact ECMA-262 32-bit signed wrapping multiplication `ToInt32(a) * ToInt32(b)` returning a signed 32-bit integer as a float) on numbers (preserving `-0` and `NaN` as in ECMA-262).
- `Number.isFinite(x)`, `Number.isNaN(x)`, `Number.isInteger(x)` and `Number.isSafeInteger(x)` on any value (`false` for every non-number).
- `parseInt(s, radix?)` and `parseFloat(s)` on string `s` (and optional number `radix`, following ECMA-262 `ToInt32` and `0x`/`0X` prefix rules).
- `encodeURIComponent(s)` and `decodeURIComponent(s)` on string `s` (non-string `s` ends with `unsupported`): exact ECMA-262 UTF-8 percent-encoding and percent-decoding (`A-Za-z0-9-_.!~*'()` left unescaped; valid UTF-16 surrogate pairs encoded/decoded as 4-byte UTF-8; lone surrogates in `encodeURIComponent` and truncated `%`, non-hex `%XX`, or invalid/overlong UTF-8 byte sequences in `decodeURIComponent` end with catchable `error`, matching JavaScript `URIError`).
- `btoa(s)` and `atob(s)` on string `s` (non-string `s` ends with `unsupported`): exact WHATWG / Node 24 Latin-1 Base64 encoding and decoding (`btoa` ends with catchable `error` if any UTF-16 code unit in `s` is `> 0xFF`; `atob` strips ASCII whitespace `\t`, `\n`, `\f`, `\r`, `' '` and decodes RFC 4648 Base64 bytes into UTF-16 code units `0x00..=0xFF`, ending with catchable `error` on invalid characters, invalid padding or length `% 4 === 1`).
- Linear-time, ReDoS-proof regular expression operations (`re.test(s)`, `s.match(re)`, `s.replace(re, repl)` and `s.split(re)` on string `s` and string `repl`; non-string `s` on `re.test(s)` or non-string `repl` on `s.replace(re, repl)` ends with `unsupported`; calling `match`/`replace`/`split` on a non-string receiver ends with `error` per section 3.3): compiled at compile time to a bounded Thompson-NFA / PikeVM (`pattern.length <= 256` UTF-16 code units, `<= 256` NFA states, supporting literals, escapes `\n`/`\r`/`\t`/`\f`/`\v`/`\0`/`\xHH`/`\uHHHH`/`\d`/`\D`/`\w`/`\W`/`\s`/`\S`, `.`, `^`, `$`, character classes `[…]`/`[^…]`, capturing `(...)` and non-capturing `(?:...)` groups up to 9 captures, alternation `|`, greedy and lazy quantifiers `*`/`+`/`?`/`{m}`/`{m,}`/`{m,n}`, and flags `i`, `g`, `m`, `s`). Executes in guaranteed linear `O(|pattern| * |input|)` fuel-metered time (immune to catastrophic backtracking / ReDoS) with exact Node 24 results: `re.test(s)` returns `boolean`; `s.match(re)` returns `null` on no match, `[fullMatch, cap1, …]` (`undefined` for unmatched optional captures) without `g`, or an array of all non-overlapping matched substrings with `g`; `s.replace(re, repl)` replaces the first match (or all non-overlapping matches with `g`) supporting `$$`, `$&`, `` $` ``, `$'` and `$1`–`$9`; `s.split(re)` splits `s` on all non-overlapping matches matching Node 24.
- `Object.keys(obj)`, `Object.values(obj)` and `Object.entries(obj)`: on `null` or `undefined`, end with `error`; on a plain object, return a new array of own keys (`string[]`), own values (`value[]`), or two-element `[key, value]` pairs in the JavaScript key order of section 3.1; on any other value (array, `Map`, string, number or boolean), end with `unsupported`.
- `Object.hasOwn(obj, key)`: on `null` or `undefined` `obj`, ends with `error` (`TypeError` in JavaScript); on a plain object `obj` and `string` `key`, returns `true` iff `obj` holds own key `key` (never walking prototypes) and `false` otherwise; any non-string `key` or non-object `obj` ends with `unsupported`.
- `Object.fromEntries(entries)`: on `null` or `undefined`, ends with `error`; on a non-array `entries`, or when any element of `entries` is not an array or lacks a `string` key at index `0`, ends with `unsupported`; otherwise returns a new plain object holding own properties for each `[key, value]` pair (`undefined` when index `1` is missing) in the JavaScript key order of section 3.1, with duplicate keys keeping their first position and last value, and prototype-free own-property storage for refused names of section 2.6 such as `"__proto__"` and `"constructor"` without prototype mutation.
- `Object.assign(target, source)`: on `null` or `undefined` `target`, ends with `error` (`TypeError` in JavaScript); on a non-object `target` (array, `Map`, string, number or boolean) or a non-object non-nullish `source` (array, `Map`, string, number or boolean), ends with `unsupported`; when `source` is `null` or `undefined`, performs no copy and returns `target`; otherwise copies all own properties of `source` into `target` in the JavaScript key order of section 3.1 (overwriting existing keys) and returns `target`.
- `Object.is(a, b)`: compares any two values by exact ECMA-262 `SameValue` (`NaN` equals `NaN`, `+0` does not equal `-0`, and all other pairs match `===`).
- `JSON.stringify(v)`: returns `undefined` when `v` is `undefined`, and otherwise returns the exact JSON string of JavaScript's `JSON.stringify(v)`; a cyclic object or array ends with `error`, and a `Map` at or inside `v` ends with `unsupported`.
- `JSON.parse(s)`: when `s` is not a string, is not valid JSON syntax per ECMA-262 / RFC 8259 (a leading byte-order mark is not valid JSON), or has JSON nesting depth greater than `--json-depth` (counting the outermost object or array in `s` as `1` and adding `1` for each nested object or array, section 6), ends with `error`; otherwise allocates and returns the parsed JSON value matching Node 24's `JSON.parse(s)` (number rounding and `-0` as in section 4.1, duplicate object keys keeping first position and last value in the key order of section 3.1, and prototype-free own-property storage for keys on the list of section 2.6 such as `"__proto__"` and `"constructor"` without prototype mutation, metered against `--fuel`, `--alloc` and `--cap`).

A call passes its arguments in order. A missing argument arrives as `undefined`, and an extra argument is evaluated and dropped. A function that ends without `return`, or with a bare `return`, gives `undefined`.

### 3.4 A process

- A process is made from a kind. Its first state is its own copy of the kind's `start` (or of `state` when `spawn` supplies one). When the kind exports `invariant`, `spawn` first evaluates `invariant` on an isolated copy of that starting state; unless `invariant` returns `true`, `spawn` fails with `invariant_violated` (or `no_memory` if the cap or single-allocation limit is exceeded) and creates no process.
- For each message that fits the message type (section 3.7) the engine calls `handle(state, msg)` (on an isolated working copy of `state` when the kind exports `invariant`). If the result is not an array, the process ends with `error`. Otherwise element 0 is the candidate new state and element 1 is the reply, and a missing element is `undefined`.
- When the kind exports `invariant`, before keeping element 0 or encoding element 1, the engine calls `invariant` on element 0. Any writes the invariant makes are isolated from the candidate state. If `invariant` ends on its own (`error`, `stack`, `memory` or `unsupported`), the process ends for that reason (section 3.5). If `invariant` returns `true`, element 0 becomes the new state. If `invariant` returns any value other than `true`, the turn rolls back: the process keeps its pre-turn state (including all object, array and `Map` identities and cycles, unaffected by any in-place mutations made during `handle` or `invariant`), `handled` is not incremented, the process stays alive, and the `send` request gets `{"id":…,"error":"invariant_violated"}`.
- A message is the JSON value sent to the process. JSON `null` arrives as `null`.
- A process handles one message at a time, in the order they arrived.
- Identity inside the state survives from one message to the next: two keys that held the same object still hold the same object, and a cycle stays a cycle.
- Processes share nothing. A value in one process is never seen by another.

### 3.5 Ending

A process that ends on its own handles no more messages, and its name stays taken until `stop` removes it (section 4.1). It ends on its own for one of these four reasons:

| Reason | When |
|---|---|
| `error` | An uncaught `throw <expression>`, or one of these uncaught runtime errors where JavaScript throws (or `JSON.parse` fails): a property read or write, an index or a built-in method call (section 2.3) on `null` or `undefined`; a property write or an index write on a string, number or boolean; a built-in method call (including inline array callbacks) on a receiver kind marked `error` in section 3.3; array spread `[...x]`, `Object.keys(x)`, `Object.values(x)`, `Object.entries(x)`, `Object.fromEntries(x)`, `Object.hasOwn(x, k)` or `Object.assign(x, s)` on `null` or `undefined`; `k in obj` when `obj` is `null`, `undefined`, a number, a string or a boolean; `JSON.stringify(v)` on a value holding a cycle; `JSON.parse(s)` when `s` is not a string, is not valid JSON syntax, or exceeds `--json-depth` (section 6); a result of `handle` that is not an array. |
| `stack` | A call would make more calls active at once than the call-depth limit allows. The call of `handle` counts as one. |
| `memory` | The process would hold more bytes than its cap, or one allocation would pass the single-allocation limit (section 6). |
| `unsupported` | One of the situations of section 3.6. |

`throw <expression>` and recoverable runtime `error` faults unwind the call stack to the innermost enclosing `try`/`catch`/`finally` handler, running any intervening `finally` blocks and refunding popped call frames. A `catch (id)` handler receives the exact thrown value for `throw <expression>`, or a non-null plain object `{ name: "Error", message: "<reason>" }` (`typeof id === "object"`) for a runtime `error` fault (exact runtime error message text is engine-specific; portable programs should use bindingless `catch { … }` or check `typeof id === "object"` rather than engine-specific message wording). If allocating the runtime error object itself exceeds `--cap` or `--alloc`, the process ends uncaught with `memory`. `stack`, `memory`, `unsupported` and fuel preemption are **never** catchable by `try`, `catch` or `finally`: they always stop the process immediately (or pause on fuel preemption). A fifth reason, `stopped`, appears only in the `ended` replies for the in-flight and queued `send` requests of a live process that a `stop` request removes (section 4.1).

When `TTS_LOG_END` is set and non-empty in `tts run`'s environment and a process ends on its own (`error`, `stack`, `memory` or `unsupported`), `tts` writes one diagnostic line `tts end <name>: <reason> at <file>:<line>:<col>` (or `tts end <name>: <reason>` when outside bytecode execution, such as during state commit) to standard error. Standard output never carries diagnostic lines.

### 3.6 The `unsupported` situations

The engine does not run these as JavaScript would, so it stops the process. This list is complete. An `unsupported` end anywhere else is a fault in the engine.

1. `+` (and `+=`, or template interpolation) on operands other than two numbers, two strings, or a string and a number.
2. `- * / % **` (and `-= *= /= %= **=`), `& | ^ << >> >>>` (and `&= |= ^= <<= >>= >>>=`), unary `~`, `++` / `--`, or unary `-` on an operand that is not a number.
3. `< <= > >=` on operands other than two numbers or two strings.
4. `a[i]` read where `a` is an object, a `Map`, a string, a number or a boolean, and `a[i] = v` where `a` is an object or a `Map`.
5. An index on an array that is not a whole number from 0 to 4294967294.
6. An index write past the length of an array.
7. `a.b = v` where `a` is an array or a `Map`.
8. Non-string key passed to `new Map(…)`, `m.get`, `m.set`, `m.has` or `m.delete`; non-array or malformed pair passed to `new Map(…)`; `for … of` on a value that is neither an array nor a `Map`; non-string search/separator/replacement/fill argument to string `startsWith`, `endsWith`, `indexOf`, `lastIndexOf`, `includes`, `split` (`sep`), `replace`, `replaceAll`, and (when not `undefined`) `padStart` or `padEnd`; non-number (when not `undefined` where optional or coerced by `ToIntegerOrInfinity`) index/position/start/end/length/limit argument to `at`, `with`, `fill`, `slice`, `startsWith`, `endsWith`, `indexOf`, `lastIndexOf`, `includes`, `charAt`, `charCodeAt`, `codePointAt`, `substring`, `split`, `padStart` or `padEnd`; or non-number, negative or `+Infinity` count argument to `repeat`.
9. Calling `a.concat(other)` on a string receiver or with a non-array `other`; calling `a.flat(depth?)` with a `depth` that is neither `undefined` nor a number; calling `a.join(sep?)` with a `sep` that is neither `undefined` nor a string, or on an array holding an element that is an object, an array or a `Map`; calling 0-argument `a.sort()` or `a.toSorted()` on an array holding an element that is an object, an array or a `Map`, or a 1-argument `sort`/`toSorted` comparator returning a non-number; object spread `{ ...x }` where `x` is neither an object, `null` nor `undefined`; object rest destructuring `{ ..., ...rest } = x` where `x` is an array, a `Map`, a string, a number or a boolean; array spread `[...x]` where `x` is an object, a `Map`, a string, a number or a boolean; or `k in obj` where `k` is not a string or `obj` is an array or a `Map`.
10. Non-number argument to `Math.floor`, `Math.ceil`, `Math.round`, `Math.trunc`, `Math.abs`, `Math.sqrt`, `Math.sign`, `Math.clz32`, `Math.min`, `Math.max`, `Math.pow`, `Math.imul`, `String.fromCharCode` or `String.fromCodePoint`; non-string first argument to `parseInt` or `parseFloat`, or a second argument to `parseInt` that is neither `undefined` nor a number; `Object.keys(x)`, `Object.values(x)` or `Object.entries(x)` where `x` is an array, a `Map`, a string, a number or a boolean; `Object.hasOwn(x, k)` where `k` is not a string or `x` is an array, a `Map`, a string, a number or a boolean; `Object.assign(target, source)` where `target` is an array, a `Map`, a string, a number or a boolean, or `source` is an array, a `Map`, a string, a number or a boolean; `Object.fromEntries(entries)` where `entries` is an object, a `Map`, a string, a number or a boolean, or holds any element that is not an array or whose element `0` is not a `string`; or `JSON.stringify(v)` when `v` is or holds a `Map`.

The `error` cases of section 3.5 come first: `null[1.5]` and `"abc"[1.5] = 0` end with `error`.

JavaScript itself throws in some of situations 1 to 3, when an operand is an object whose `toString` and `valueOf` keys hold no function. The engine does not look for that: every operand of the wrong kind ends with `unsupported`.

### 3.7 A message and its type

Before `handle` runs for a message, the engine tests the message against the message type (section 2.8). `handle` runs only when the message fits. A message that does not fit gets `bad_message` (section 4.2). The process's state, its memory and the messages queued behind are as if that message had never been sent.

| Type | A value fits when |
|---|---|
| `number` | It is a number. Every JSON number is one, read as section 4.1 says, so a number out of range fits as an infinity. |
| `string` | It is a string. |
| `boolean` | It is `true` or `false`. |
| `null` | It is `null`. |
| `undefined` | Never. JSON has no such value. |
| A literal type | `===` says it is the literal. |
| `T[]` | It is an array and every element fits `T`. |
| A tuple type | It is an array with exactly as many elements as the tuple has types, and each element fits the type at its position. |
| An object type | It is an object, it holds every required key, each named key it holds fits that key's type, and every additional key fits the string index signature when present. Closed objects reject all additional keys. Open objects reject the names in section 2.6. An array is not an object, and neither is `null`. |
| A union | It fits the member that one look picks. |

**One look.** The members of a union are tried in their order, and the first that passes is picked. The value must then fit that member. When no member passes, the value does not fit. One look does not read inside the value, except for tag keys:

- `number`, `string`, `boolean`, `null` and a literal type pass when the value fits. `undefined` never passes.
- An array type passes when the value is an array. A tuple type passes when the value is an array of the tuple's length.
- An object type passes when the value is an object, holds every key the member requires, holds no additional key unless the member is open, holds no refused key when the member is open, and holds one of the key's literals in each tag key.

**The place.** A message that does not fit has a place: where the test first fails. A place is a JSON array of key names and indexes that leads from the message to a value inside it, and the message itself is `[]`. The test goes in this order and stops at the first failure:

1. A union: when no member passes one look, the place is the value. Otherwise the test goes on with the picked member.
2. `number`, `string`, `boolean`, `null`, `undefined` or a literal type: when the value does not fit, the place is the value.
3. An array type: when the value is not an array, the place is the value. Then the elements are tested in order, and the place of element `i` is the array's place followed by `i`.
4. A tuple type: when the value is not an array of the tuple's length, the place is the value. Then the elements are tested in order.
5. An object type: when the value is not an object, holds an extra key in a closed object, or holds a refused key in an open object, the place is the value. Then the declared keys are taken in the order the type declares them. A required key that is missing fails, and its place is the object's place followed by the key's name. An optional key that is missing is passed over. A key that is present is tested at the object's place followed by its name.

For an open object, after testing the named keys, test the remaining values against the string index signature. Any failure there reports the open object's own place.

A place holds names that the program declared and positions in the message. It never holds a key or a value that the sender chose.

| Message type | Message | Place |
|---|---|---|
| `number` | `"abc"` | `[]` |
| `{ a: { b: number } }` | `{"a":{"b":"x"}}` | `["a","b"]` |
| `{ a: number; b?: string }` | `{"b":"x"}` | `["a"]` |
| `{ a: number }` | `{"a":1,"z":2}` | `[]` |
| `{ list: [number, string][] }` | `{"list":[[1,"x"],[2,3]]}` | `["list",1,1]` |
| `{ kind: "add"; n: number } \| { kind: "list" }` | `{"kind":"list","n":1}` | `[]` |
| `{ kind: "add"; n: number } \| { kind: "list" }` | `{"kind":"add","n":"1"}` | `["n"]` |
| `{ from: "caller"; msg: "inc" \| "dec" } \| { from: "box"; ok: number }` | `{"from":"caller","msg":"up"}` | `["msg"]` |

In the last row `from` is a tag key and `msg` is not, so one look picks the first member and the test fails inside it.

The test is part of the process's turn. It takes its share of `--fuel` as a handler's instructions do, and a test that outlasts its turn goes on in the process's next one. Its work is bounded by the size of the message times the size of the message type.

## 4. The line protocol

`tts run` reads requests on standard input and writes replies on standard output. A request is one JSON object on one line of UTF-8 text that ends with a newline. A reply is one JSON object on one line.

Every request line gets exactly one reply line, with one exception: a `send` to a process that never finishes handling it gets no reply. Text at the end of input that has no newline is not a request and gets no reply.

### 4.1 Requests

| Request | Meaning |
|---|---|
| `{"id":1,"op":"spawn","kind":"counter","name":"c1","cap":65536,"state":{"n":0},"migrate":true}` | Start a process of a kind under a new name. `cap` is optional and sets the process's memory cap in bytes. `state` is optional; when present, it gives the process's starting state in place of `kind`'s `start`. `migrate` is an optional boolean (default `false`); when `true`, `state` must be present and fit `migrate`'s parameter type, and `migrate(state)` produces the starting state (checked by `invariant` when exported). |
| `{"id":2,"op":"send","to":"c1","msg":{"kind":"add","n":2}}` | Queue a message for a process. |
| `{"id":5,"op":"stop","name":"c1"}` | Stop and remove a live or ended process, freeing its name, its slot against `--names`, and (if live) its memory and reservation. |
| `{"id":3,"op":"stats"}` | Report totals for the program. |
| `{"id":4,"op":"stats","name":"c1"}` | Report one process's counters. |
| `{"id":6,"op":"snapshot","name":"c1"}` | Read an idle live process's current state as JSON without changing its state or counters. |

- `id` is a whole number from 0 to 9007199254740992. The reply carries it, written as `JSON.stringify` writes that number.
- `kind`, `name` and `to` are strings. Any string is a valid name.
- `cap` is a whole number of at least 1. Any other `cap` is of the wrong kind.
- `state`, when present on `spawn`, accepts the snapshot representation below. Collection envelopes are decoded recursively, including before checking `PrevState` on migration. Malformed envelopes give `bad_request`. Duplicates keep their first position, with the last value winning for Map entries.
- `msg` is any JSON value and must be present. It is never decoded as a snapshot, even when it contains snapshot envelope keys.
- A JSON number is read as JavaScript's `JSON.parse` reads it: the nearest 64-bit float, an infinity when the number is out of range, and negative zero for `-0`.
- Keys this table does not name are ignored. When a key repeats inside any JSON object, the last value wins and the key keeps its first position.

### 4.2 Replies

Replies are written with no spaces, with their keys in the order shown.

| Reply | When |
|---|---|
| `{"id":1,"ok":true}` | A `spawn` or `stop` worked. |
| `{"id":2,"reply":<value>}` | A message was handled. The line is exactly what JavaScript's `JSON.stringify({id, reply})` gives. A reply of `undefined` leaves the key out, so the line is `{"id":2}`. `NaN` and the infinities are written `null`. |
| `{"id":6,"state":<value>}` | The answer to `snapshot`. The line is exactly what JavaScript's `JSON.stringify({id, state: snap(state)})` gives (`{"id":6}` when `state` is `undefined`; `NaN` and the infinities are written `null`). |
| `{"id":3,"stats":{…}}` | The answer to `stats` (section 4.4). |
| `{"id":2,"error":"<code>"}` | The request failed. |
| `{"id":2,"error":"ended","reason":"<reason>"}` | The process has ended. `reason` is one of the four in section 3.5, or `stopped` when `stop` removed a live process while this request was being handled or waiting in its mailbox. |
| `{"id":2,"error":"bad_message","at":<place>}` | The message does not fit the message type. `at` is the place of section 3.7. |

`snap` preserves normal JSON serialization and recursively encodes `Map<string, V>` as `{"__tts_map":[[key,value],…]}` and `Set<string>` as `{"__tts_set":[element,…]}`. The entries and elements are in insertion order. A Map value of `undefined` uses a one-element entry `[key]`. A Map value of `null` uses `[key,null]`. Each envelope has exactly one property. A Map entry must be an array with a string key and one or two elements. A Set entry must be a string. Collection envelopes are limited to snapshots and the `state` field of `spawn`.

Error codes, and the order in which a request is checked:

| Code | When |
|---|---|
| `too_large` | The request line is longer than the line limit: the reply's `id` is `null`, and the rest of that line is thrown away unread, however many reads that takes. Or a reply line would be longer than the line limit (section 4.3): the reply carries the request's `id`. |
| `bad_request` | The line is not valid UTF-8 or not valid JSON (a line that starts with a byte order mark is not valid JSON), is nested deeper than the JSON depth limit, is not an object, or has no valid `id`: the reply's `id` is `null`. Or the `id` is valid and `op` is not a string, or a key the operation needs is missing or of the wrong kind: the reply carries the `id`. |
| `unknown_op` | `op` is a string other than `spawn`, `send`, `stop`, `stats` and `snapshot`. |
| `unknown_kind` | `spawn` names a kind that was not compiled. |
| `name_taken` | `spawn` names a live process, or an ended process that has not been removed by `stop`. |
| `no_memory` | `spawn` would pass the limit on names currently held (`--names`), or reserving its cap would make the sum of the caps of the live processes pass the total-memory limit, or the cap (or `--alloc`) cannot hold the starting state (`state` when given, or `kind`'s `start`) or evaluate `migrate` / `invariant` on it. Nothing is created and the name stays free. |
| `no_migrate` | `spawn` passed `"migrate":true` for a kind that does not export `migrate`. Nothing is created and the name stays free. |
| `bad_state` | `spawn` passed `"migrate":true` and `"state"` does not fit `migrate`'s parameter type (section 3.7). Nothing is created and the name stays free. |
| `migrate_failed` | `spawn` passed `"migrate":true` and evaluating `migrate(state)` ended (`error`, `stack` or `unsupported`). Nothing is created and the name stays free. |
| `invariant_violated` | On `spawn`: the kind exports `invariant` and evaluating `invariant` on the starting state (or migrated state when `"migrate":true`) ended (`error`, `stack` or `unsupported`) or returned a value other than `true`; nothing is created and the name stays free. On `send`: the kind exports `invariant` and evaluating `invariant` on element 0 of `handle`'s result returned a value other than `true`; the process stays alive with its pre-turn state and `handled` unchanged. |
| `unknown_name` | `send`, `stop`, `stats` or `snapshot` names a process that does not exist (never spawned, or already removed by `stop`). |
| `ended` | `send` or `snapshot` names an ended process that has not been removed by `stop`. |
| `busy` | `snapshot` names a live process whose state is not `idle` (a message is queued or a turn is in progress). |
| `mailbox_full` | The process already has as many queued messages as the mailbox limit allows, or the message does not fit in what is left of the process's cap. The process is not affected. |
| `bad_message` | The message does not fit the process's message type (section 3.7). The test is made when the process reaches the message, so until then the message waits in the mailbox and counts there like any other. The process is not affected. |
| `bad_reply` | The reply value (or `snapshot` state value) holds a cycle or the reply line would be nested deeper than the JSON depth limit. A `send` reply also fails if it contains a `Map` or `Set`. A `snapshot` state value also fails if any plain object holds an own property named `__tts_map` or `__tts_set` with a value other than `undefined`. |

The JSON depth of a line counts the outer object as 1 and adds 1 for each object or array inside another.

### 4.3 Order and timing

- Replies may come in any order. A reader matches each reply to its request by `id`.
- When a process ends on its own, the request it was handling gets `ended`, and then each request queued for it gets `ended`, in the order they arrived. When `stop` removes a live process, any request it was handling (whether checking, running or committing) and then each request queued in its mailbox get `ended` with `"reason":"stopped"`, in arrival order, and `stop` itself gets `{"id":…,"ok":true}`.
- While a workflow is suspended, its process tests capability answers ahead of queued triggers. A message is tested when its process reaches it. A message that does not fit gets `bad_message`, and the process goes on to the next message with its state as it was.
- After `handle` returns (and `invariant`, when exported, returns `true`), the engine keeps the new state before it answers. A `bad_reply` or `too_large` reply therefore leaves the new state in place, and the next message sees it. When `invariant` returns a value other than `true`, the engine keeps the pre-turn state instead and answers `invariant_violated` without encoding the reply.
- Each reply is written whole and flushed at once. A write may block, so a reader must keep reading.
- At the end of input `tts` exits with status 0 at once and writes no partial line. Work still in flight is dropped. A reader that wants a reply keeps the input open until it has it.

### 4.4 `stats`

`stats` is for reports. Only the smoke test compares it: the limits part needs every field exactly as shown, except `used`, which may be any whole number from 0 to the bound shown.

Without `name` the value is `{"live":<n>,"ended":<n>,"reserved":<bytes>}`: the processes alive, the ended processes not yet removed by `stop`, and the sum of the caps of the processes alive.

With `name` the value is `{"state":"<state>","cap":<bytes>,"used":<bytes>,"queued":<n>,"handled":<n>}`, and an ended process adds `"reason":"<reason>"`.

- `state` is `idle` (nothing to do), `ready` (a message waits or a handler is paused), `running`, `committing` or `ended`.
- `used` is the number of bytes of the cap in use now. For an idle process that is its state plus the process's own overhead.
- `queued` is the number of messages waiting. `handled` is the number of messages answered with a reply. A message that got `bad_message` or `invariant_violated` is not counted.

The reference driver has no memory accounting and reports `cap`, `used` and `reserved` as `null`.

## 5. Memory

Each process has a cap in bytes. The cap counts everything the engine holds for that process: its state, the values a handler makes, the second copy of the state while it is being kept, its call frames, its queued messages and its reply while that is being written.

While checking a read-only invariant, the engine keeps the pre-turn state for rollback and runs the invariant in the working region. After success, it releases the pre-turn state before copying the result for commit. An invariant that can mutate heap values runs on a separate copy. The suspended workflow has a dedicated, metered answer slot outside the trigger count limit.

Two rules let a loop run for ever without running out of memory:

1. A number, a boolean, `null` and `undefined` never allocate.
2. A return gives back its call frame.

Memory that a handler allocates is otherwise not given back until `handle` returns. The engine then copies the new state and releases everything else.

The engine may not charge more than these upper bounds, in bytes:

| What | At most |
|---|---|
| An object with k keys, as made by a literal or a message, or as copied when the state is kept | 32 + 32k |
| Adding one key to an object | 64 |
| An array of n elements, as made by a literal or a message, or as copied when the state is kept | 32 + 32n |
| n pushes onto one array during one run of `handle`, in total | 64 + 128n |
| A string of n code units, as made by a literal, a message or a `+` | 32 + 2n |
| A call frame for a function with n parameters and locals | 256 + 16n |
| A queued message, on top of its value | 64 |
| A process itself, on top of its state | 1024 |

What counts as one allocation is the engine's choice, within two rules:

1. A string of n code units is held in one allocation of at least n bytes. A string with more code units than the single-allocation limit has bytes therefore always ends the process with `memory`.
2. One allocation is never larger than the bound above for the value it holds. A value whose bound is within the single-allocation limit therefore never ends the process for that reason.

Consequences the checks rely on:

- While the state is being kept, the old state and its copy both count. A process whose state is larger than half its cap ends with `memory`.
- At the default cap, a recursion that allocates nothing, in a function with at most 8 parameters and locals, reaches the call-depth limit and ends with `stack`, not `memory`.
- A `spawn` reserves its cap against the total-memory limit, and the reservation is given back when the process ends. Reserving is not using: a process uses real memory only as it needs it.

## 6. Limits

Each limit is a flag of `tts run`. The defaults are part of this contract.

| Flag | Limit | Default |
|---|---|---|
| `--cap` | Memory cap of a process spawned without `cap`, in bytes | 4194304 |
| `--total` | Sum of the caps of all live processes, in bytes | 1073741824 |
| `--mailbox` | Messages queued for one process | 64 |
| `--line` | Length of a request line or a reply line, in bytes, without the newline | 65536 |
| `--poll-lines` | Request lines read between two turns | 64 |
| `--poll-bytes` | Request bytes read between two turns | 262144 |
| `--alloc` | Size of one allocation, in bytes | 1048576 |
| `--depth` | Calls active at once in one process | 10000 |
| `--json-depth` | JSON depth of a request line or a reply line | 64 |
| `--names` | Names held at once, alive and ended (freed by `stop`) | 100000 |
| `--fuel` | Instructions a process runs before the next process gets a turn | chosen by the engine |

`--fuel` is the engine's to tune. No program can observe it except as delay.

## 7. Programs used for comparison

`compare.mjs` runs a program and a script of requests through a command and through the reference driver, and compares the reply to each request byte for byte. Programs and scripts written for it follow these rules, so that a difference always means a fault:

- They stay inside every default limit of section 6, sized by the bounds of section 5.
- They avoid every situation of section 3.6, do not pass a string from the refused list of section 2.6 as the left-hand side of `in`, and pass only strings (whose JSON nesting stays within `--json-depth`) to `JSON.parse`. An `unsupported` reply is a difference.
- They only read `toString`, `valueOf`, `hasOwnProperty`, `isPrototypeOf`, `propertyIsEnumerable` or `toLocaleString` on plain objects when the object has an own property of that name.
- Wrap standalone iterator results in `Array.from(…)` for calculations that depend on eager evaluation. The reference serializes Array, Map and Set iterators as arrays when they occur in comparison replies. Comparison programs do not mutate the collection between fetching and consuming such an iterator.
- A script may send a message that does not fit the message type. Its `bad_message` reply is compared like any other.
- The message type and the aliases it reaches are written without escape sequences in names, and each string literal type is a JavaScript string literal in strict mode.
- A recursion either stays under 5,000 calls deep or never stops. (Node's own stack ends near 10,000 calls.)
- They are valid UTF-8, and each request has a different `id`.

The runner sends one request, waits for its reply, and then sends the next. A reply that does not arrive in time is a difference.

## 8. The smoke test

`smoke/run.mjs` is the public check that a runtime meets this contract. It takes the command that starts the runtime, without files.

- `node contract/smoke/run.mjs --common "<command>"` runs the common part: what any runtime must answer, the reference driver included.
- `node contract/smoke/run.mjs "<command>"` runs the common part and then the limits part, which needs caps and passes limit flags.

It exits 0 when every reply matches and 1 when one does not, and prints each difference.

## 9. Type-checking

`tts check`, `tts test`, `tts sim`, `tts prove` and `tts eval` type-check programs in-process using the strict TypeScript rules of `tsconfig.strict.json`. These commands require no external `node`, `tsc` or `tsgo` binary for type-checking. The reference for TypeScript semantics is `tsc` from `typescript@7.0.2` with the following settings:

`--noEmit --strict --noUncheckedIndexedAccess --exactOptionalPropertyTypes --erasableSyntaxOnly --allowImportingTsExtensions --types '' --target esnext --module nodenext`

Type-checking never changes what `tts run` does. The test of section 3.7 reads the message type from the program's text and needs no type checker.

The native checker also requires an element type annotation on a binding initialized with an empty array and requires a source to carry every phantom `__label` of its target type (section 2.4). A branded value may be assigned to its unbranded base type.

`tts check` reports multiple subset refusals in each file and reports type errors with TypeScript diagnostic codes and the diagnostic source `tsc`.

With `--json`, `tts check [--json] <file.ts>…` writes one deterministic single-line JSON object on standard output (and nothing on standard error for normal check outcomes): `{"ok":true|false,"diagnostics":[{"source":"tsc"|"tts","file":"<path>","line":<n>,"col":<n>,"code":"<TSxxxx|refused>","message":"<msg>"}]}` (with lexically normalized file paths as in section 10.2, 1-based `line`/`col` or `0` when unavailable, and sorted deterministically by file, line, column, source, code and message), exiting `0` when `"ok"` is `true`, `1` when `"ok"` is `false`, and `2` on bad usage (missing files or unknown flags).

## 10. Simulation (`tts sim`), formal verification (`tts prove`) and unit testing (`tts test`)

### 10.1 `tts sim`

`tts sim [--seeds=<start>..<end> | --seed=<n>] [--steps=<n>] <file.ts | manifest.json>` type-checks and compiles a standalone entry file or every process and pool program of a box manifest, then runs deterministic adversarial simulation schedules:

- Defaults: `--seeds=1..100` (inclusive; `--seed=<n>` runs `<n>..<n>`), `--steps=25` turns per seed.
- From each compiled `MessageType`, `tts sim` synthesizes valid messages covering union branches, boundary numbers, strings, optional keys, arrays and tuples, interleaved with ~15% malformed messages testing `bad_message` isolation, and (when given a manifest) host envelopes and faulted capability outcomes (`box`, `http`, `listen`, `timer`, `peer`, `kv`, `crypto`).
- Every seed runs under preemptive `--fuel` slices and compares its final `snapshot` state (when JSON-serializable) and replies against unpreempted execution.
- If any turn ends the process (`error`, `stack`, `memory`, `unsupported`), diverges across fuel slices, or answers `invariant_violated`, `tts sim` prints the failing seed (`--seed=<n>`), step index, offending input JSON and fault/violation details on standard error and exits with status 1. When all seeds pass, it prints one summary line on standard output and exits with status 0.

Open object synthesis can include additional string keys whose values satisfy the index signature.

### 10.2 `tts prove`

`tts prove [--unwind=<k>] [--timeout=<ms>] [--jobs=<n>] [--cert=<file.md>] [--sarif=<file.sarif>] [--cache=<dir>] [--emit-test=<dir>] [--json] <file.ts | manifest.json>` performs static crossing taint verification and SMT-based formal verification using Z3 (resolved in order from `TTS_Z3` when set, `<exe_dir>/toolchain/bin/z3`, `$TTS_TOOLCHAIN_DIR/z3` or `$TTS_TOOLCHAIN_DIR/bin/z3`, `~/.local/share/trusted-ts/toolchain/bin/z3`, `z3` on `PATH`, then `~/.verus/verus-x86-linux/z3`):

1. **Crossing taint and tenant label flow.** Values typed with `& { readonly __label?: "<tag>" }` carry static label `<tag>` across locals, named and open object properties, arrays, `Map` and `Set` entries, string concatenations, template literals, `try`/`catch`/`finally`/`throw` flows, and function calls (a tainted value thrown inside `try` or a callee propagates its label to any enclosing `catch` binding). A helper explicitly annotated with `/** @sanitizer */` declassifies the labels carried by its parameter types that its declared return type omits. The certificate records these labels. The tag takes no arguments and must immediately precede a top-level helper declaration, including an exported helper. The compiler refuses the tag on entry functions (`handle`, `invariant`, `migrate`, `prevInvariant`), on `test_*` functions, and when the parameter labels minus the return labels is empty. An unannotated helper propagates taint from its body. Declassification applies to the helper return and its crossing effects. Mutations through aliased parameters retain their taint. Outbound crossing classification (`reply` in standalone mode, or `reply`/`stop`, `ask`, `http`, `peer`, `timer`, `kv` and `crypto` under a manifest) inspects `await caps.{ask,peer,http,timer,kv,crypto}(…)` arguments in an `async` entry `handle` identically to `{ ask }`, `{ peer }`, `{ http }`, `{ timer }`, `{ kv }` and `{ crypto }` turn returns, propagates interprocedurally through helper functions that construct and return `[State, Out]` turn tuples to `handle` (binding argument labels to helper parameters rather than collapsing helper returns to standalone replies), and refuses any value carrying a label `<tag>` not listed in the target's `allowLabels` (or `replyLabels` for `reply`/`stop` on the process/pool).
2. **Verification conditions and inductive loop invariants.** With loop unrolling fallback bound `--unwind=<k>` (default `16`, solver timeout `--timeout=<ms>` default `10000`, parallel multi-actor worker count `--jobs=<n>` from `1` to `64`, default `1`), `tts prove` encodes the compiled program (including each step of a lowered `async function handle` and static exception-handler unwinding for `throw` and catchable `error` faults; `unsupported` faults remain uncatchable even inside `try`), `State` and `MessageType` into SMT-LIB2 (persistent incremental Z3 solver sessions using `(push)` / `(pop)` frames may be used internally to amortize solver startup and shared declarations while preserving identical soundness and counterexample behavior):
   - **Inductive loop invariants (`@invariant`).** A standard TypeScript JSDoc block comment `/** @invariant <ts-bool-expr> */` placed immediately before a `while`, `for (;;)` or `for … of` statement is ignored at runtime and compiled by `tts prove` as a Floyd-Hoare loop invariant over the in-scope variables (multiple `@invariant` tags in the same comment are conjoined; bounded counter loops with a provable induction bound may also be discharged automatically without an annotation). Rather than unrolling an annotated or automatically inducted loop to `--unwind=<k>`, `tts prove` verifies four obligations in Z3 across havoced loop-modified targets: **Initiation** (invariant holds on loop entry without runtime fault), **Consecution** (assuming loop invariant and loop guard, one arbitrary iteration preserves the invariant without `break`/`return`), **Body No-Panic** (under invariant and guard, the loop body and update never end with `error` or `unsupported`), and **Post-Loop** (execution continues from `invariant && !guard`, merged with any `break` exit states). Any invalid loop invariant (`Initiation` or `Consecution` falsified) is reported as `FALSIFIED` with a concrete counterexample and `<file>:<line>:<col>`.
   - `init_invariant` (when `invariant` is exported): `invariant(start) === true` without runtime fault.
   - `handle_no_panic`: for every state satisfying the declared `State` shape (and `invariant(state) === true` when exported) and every message fitting `MessageType`, `handle` never ends with `error` or `unsupported`, and every unannotated non-inducted loop satisfies the unwinding bound `k`.
   - `inductive_invariant` (when `invariant` is exported): whenever `handle` suspends at `await` or returns `[nextState, reply]`, `invariant` holds on the resulting user `State` without runtime fault.
   - `migrate_no_panic` and `migrate_preserves_invariant` (when `migrate` is exported): for every `old` fitting `PrevState` (and satisfying `prevInvariant(old) === true` when `prevInvariant` is exported), `migrate(old)` never ends with `error` or `unsupported`, and (when `invariant` is exported) `invariant(migrate(old)) === true` without runtime fault.
3. **Counterexamples, `--emit-test`, candidate `@invariant` hints, and certificates.** When Z3 finds a counterexample (`sat`), `tts prove` extracts concrete JSON `(state, msg)` (confirming it against the VM when materializable) and reports it with `<file>:<line>:<col>`, exiting with status 1 (loop bounds or solver timeouts that leave an obligation unproved also exit with status 1). When `--emit-test=<dir>` is given (refusing an empty `--emit-test=` with status `2`), `tts prove` creates `<dir>` if absent and writes one runnable `<actor>.<obligation>.cex.test.ts` file per VM-confirmed `Falsified` obligation (`inductive_invariant`, `handle_no_panic`, `init_invariant` with an inlined materialized `start` literal, `migrate_no_panic`, `migrate_preserves_invariant`, timer-async, and `loop_invariant`) that fails under `tts test` until the underlying bug is fixed (reporting any skipped unconfirmed non-timer async obligations explicitly). When a loop obligation is `UNKNOWN` (unannotated `--unwind` exhaustion or uninducted `@invariant`), `tts prove` renders surviving Houdini candidate predicates over named locals into candidate `/** @invariant ... */` hints in human output and optional `"candidateInvariants":[...]` on the obligation entry in `--json`. Source and imported module paths in diagnostics and `--cert=<file.md>` are lexically normalized (without `/./` or `..` segments) and rendered relative to the manifest or working directory when inside it. When `--cert=<file.md>` is given, `tts prove` writes a deterministic Markdown proof and capability certificate recording SHA-256 digests, capability grants, taint/sanitizer audits and Z3 obligation verdicts.
4. **Content-addressed proof cache (`--cache=<dir>` and `TTS_PROVE_CACHE`) and `--json` output.**
   - When `--cache=<dir>` is passed (or when `--cache` is not passed and `TTS_PROVE_CACHE` is set to a non-empty path in the environment; passing an empty `--cache=` value is refused on standard error with exit status `2`), `tts prove` reads and populates a content-addressed directory cache in `<dir>` storing **only `VERIFIED` actor results** (never caching `FALSIFIED`, `UNKNOWN` or `TAINT_REFUSED`), keyed by `SHA-256` over a cache format version tag, the engine build commit (`TTS_COMMIT` / `tts --version`), the exact `z3 --version` string, `--unwind`, `--timeout`, the sorted canonical module source paths and `SHA-256` digests of the entry file and every transitive imported `.ts` module, and the actor's manifest capability and taint-label slice. Any edit to the actor's source, any imported module, its manifest capability/taint slice, `--unwind`, `--timeout`, the Z3 version, or the engine build commit misses the cache and re-verifies in Z3. When `--cert=<file.md>` is combined with `--cache=<dir>`, the emitted Markdown certificate is byte-for-byte identical on cache hit and cache miss.
   - With `--json`, `tts prove` writes one deterministic single-line JSON object on standard output: `{"ok":true|false,"z3Version":"<ver>","unwind":<k>,"cached":<n>,"actors":[{"name":"<name>","file":"<path>","status":"VERIFIED"|"FALSIFIED"|"UNKNOWN"|"TAINT_REFUSED","cached":true|false,"obligations":[{"name":"<id>","status":"VERIFIED"|"FALSIFIED"|"UNKNOWN"}]}]}` (where `"ok"` is `true` iff every actor has `"status": "VERIFIED"`, `"cached"` at the root is the count `<n>` of actors satisfied from the proof cache, and `"file"` is lexically normalized as above), exiting with status `0` when `"ok"` is `true`, `1` when `"ok"` is `false`, and `2` on bad usage, an empty `--cache=` or `--sarif=`, invalid `--jobs=<n>` (outside `1..=64`), missing Z3, or a refused file. When `--jobs=<n>` (`n > 1`) is given on a multi-actor manifest, actors may be verified concurrently across up to `<n>` isolated Z3 sessions while preserving byte-for-byte identical human output, `--json` output, `--sarif=<file>` output, and `--cert=<file.md>` Markdown relative to `--jobs=1`.
   - With `--sarif=<file>` (refusing an empty `--sarif=` with status `2`), `tts prove` writes a deterministic **SARIF 2.1.0** JSON log (`"$schema": "https://json.schemastore.org/sarif-2.1.0.json"`, `"version": "2.1.0"`, single `runs[0]` with `tool.driver.name = "tts prove"` and rules `TTS001` `handle_no_panic`, `TTS002` `inductive_invariant`, `TTS003` `init_invariant`, `TTS004` `loop_invariant`, `TTS005` `crossing_taint`, `TTS006` `migrate_safety`). Each `FALSIFIED` or `TAINT_REFUSED` finding emits a result with `"level": "error"`, each `UNKNOWN` obligation emits `"level": "warning"`, and clean `VERIFIED` runs emit `"results": []`; every result carries a lexically normalized `artifactLocation.uri` and `region` (`startLine`, `startColumn`) when available.

### 10.3 `tts test`

`tts test [--cap=<bytes>] [--alloc=<bytes>] [--depth=<n>] [--fuel=<n>] [--jobs=<n>] [--filter=<substr>] [--no-typecheck] [--compare-node] [--json] <file.ts | dir>…` discovers, type-checks, compiles and executes native unit tests inside isolated `tts` VM regions:

1. **Discovery and refusals (status 2).**
   - Missing targets, unknown flags, invalid flag values (`--cap`, `--alloc`, `--depth` or `--fuel` not a positive whole number, or `--jobs=<n>` outside `1..=64`), non-existent paths, or non-directory targets not ending in `.ts` write a diagnostic on standard error and exit with status `2`.
   - Each `<file.ts>` target is included directly; each `<dir>` target is walked recursively in deterministic lexicographic path order, collecting every file ending with `.test.ts` while skipping `.git` and `node_modules` directories (deduplicating resolved files while preserving first-seen order).
   - Unless `--no-typecheck` is given, `tts test` type-checks all discovered `.ts` files with the rules of section 9; if type-checking fails, `tts test` exits with status `1`.
   - Every discovered `.ts` file is compiled under section 2. Any file that violates section 2, or exports a function whose name starts with `test_` that declares one or more parameters, is refused on standard error (`<file>:<line>:<col>: …`) with exit status `2`.
2. **Test functions, filtering and isolated VM execution.**
   - Every zero-parameter `export function test_<name>(): boolean | string | null | void` or `export async function test_<name>(): Promise<boolean | string | null | void>` in each discovered file (in source declaration order) is a test case. When `--filter=<substr>` is given, only tests whose exported function name `test_<name>` contains `<substr>` are selected.
   - Async tests may await deterministic async helpers and imported workflow handlers. The test supplies mock capabilities returning promises. The VM drives capability continuations with the supplied answers and checks the actor invariant on state transitions. Tests issue no real capability requests.
   - If zero tests exist across the discovered files (or zero tests match when `--filter` is unset), `tts test` exits with status `1` (with `--filter=<substr>` set on valid compiled files containing at least one `test_*` export, zero matches exit with status `0`).
   - Each selected `test_<name>()` executes in a fresh, isolated `tts` VM region bounded by `--cap` (default `4194304`), `--alloc` (default `1048576`), `--depth` (default `10000`) and `--fuel` (total VM instructions per test, default `100000000`):
     - Returning `true`, `null` or `undefined` (including falling off the end or bare `return;`) passes (`ok: true`).
     - Returning `false` fails (`ok: false`) with a failure message; returning any `string` fails (`ok: false`) with that string as the failure message; returning any other value fails (`ok: false`).
     - Ending on a VM fault (`error`, `memory`, `stack` or `unsupported`) or exceeding `--fuel` fails (`ok: false`) with an error message naming the fault reason and source `<file>:<line>:<col>`.
3. **Differential Node 24 parity (`--compare-node`) and `--json` output.**
   - With `--compare-node`, each selected `test_<name>()` is also invoked and awaited in Node 24 (`node` on `PATH`), verifying that Node 24 produces the same outcome (`true` / `null` / `undefined` return value, `false`, identical failure `string`, or thrown exception matching VM `error`/`stack`); any divergence marks the test failed (`ok: false`) with a parity mismatch message.
   - With `--json`, `tts test` writes one deterministic JSON summary line on standard output: `{"passed":<n>,"failed":<m>,"results":[{"file":"<path>","name":"test_<name>","ok":true|false,"durationMs":<ms>,"error":"<msg>"}]}` (where `"file"` is lexically normalized as in section 10.2, `"durationMs"` is a non-negative number, and `"error"` is omitted when `ok` is `true` and is a non-empty string when `ok` is `false`). When `--jobs=<n>` (`n > 1`, default `1`) is given, selected tests may execute concurrently across up to `<n>` isolated VM worker threads while preserving exact deterministic file and declaration result order relative to `--jobs=1`. Without `--json`, `tts test` prints human-readable per-test verdicts and a summary. `tts test` exits `0` when all selected tests pass (and at least one ran, or `--filter` matched zero) and `1` when any test fails.

### 10.4 `tts eval`

`tts eval [--input=<json>] [--prelude=<file.ts>] [--allow-reply-labels=<csv>] [--cap=<bytes>] [--alloc=<bytes>] [--depth=<n>] [--fuel=<n>] [--no-typecheck] <file.ts | ->` executes a single-shot strict TypeScript entrypoint inside a fresh, isolated `tts` VM region with pure-Rust pre-execution `__label` taint enforcement and zero Z3 dependency:

1. **Usage and refusals (status 2).**
   - Missing target, more than one target, unknown flags, invalid positive-integer flag values (`--cap`, `--alloc`, `--depth`, `--fuel`), empty `--prelude=`, or unreadable `<file.ts>` / `<prelude>` write an error on standard error, write nothing on standard output, and exit with status `2`.
   - Passing `-` as the target reads the TypeScript source from standard input.
2. **Entrypoint, prelude and type-checking.**
   - A `tts eval` script exports `export function main()` or `export function main(input: T): R` (or `export async function main(input: T, caps: Caps): Promise<R>` when embedded via `tts-vm` / `@trusted-ts/vm` with a tool driver; calling `await` in standalone CLI `tts eval` without host tools fails with `code: "unsupported"`).
   - When `--prelude=<file.ts>` is given, its contents are prepended to the script before type-checking, compilation and taint analysis (for example to declare branded `Input` types carrying `& { readonly __label?: "<tag>" }` or `/** @sanitizer */` helpers).
   - Unless `--no-typecheck` is given, the script is type-checked in-process under section 9.
   - The script is compiled under section 2 (without requiring `start` or `handle`).
3. **Compile-time `__label` taint gate (before instruction `0`).**
   - After compilation and before creating or running the VM region, `tts eval` runs the pure-Rust heap-aware crossing-taint analysis of section 10.2 item 1 on `main`'s return value (`reply`).
   - Any phantom `__label` tag reaching `main`'s return value that is not listed in `--allow-reply-labels=<csv>` (default empty: default-deny for all labeled values) is refused **before instruction `0`** (`fuelUsed: 0`, `peakBytes: 0`, `code: "taint"`). Functions annotated with `/** @sanitizer */` declassify omitted labels identically to section 10.2 item 1.
4. **Input decoding, metered execution and deterministic JSON output.**
   - `--input=<json>` defaults to `null`. When `main` declares a parameter, `--input=<json>` is parsed as JSON and validated against the parameter's wire type (section 3.7); malformed JSON or a wire-type mismatch fails with `code: "input"` and `fuelUsed: 0`.
   - Execution runs in a fresh isolated VM region bounded by `--cap` (default `4194304`), `--alloc` (default `1048576`), `--depth` (default `10000`) and `--fuel` (total VM instruction budget, default `100000000`). `peakBytes` records the peak metered heap and stack usage (`Meter::peak()`) reached during execution (including stack frames refunded before return).
   - Standard output always carries one deterministic single-line JSON object:
     - On success (exit `0`): `{"ok":true,"result":<json>,"fuelUsed":<n>,"peakBytes":<bytes>}` (where `undefined` result encodes as `null`, and cyclic or `Map`/`Set` return values fail with `code: "runtime"`).
     - On failure (exit `1`): `{"ok":false,"error":"<msg>","code":"typecheck"|"refusal"|"taint"|"input"|"fuel"|"memory"|"depth"|"alloc"|"runtime"|"unsupported","fuelUsed":<n>,"peakBytes":<bytes>}`.

### 10.5 `tts lsp`

`tts lsp` serves the Language Server Protocol (LSP) over standard input and output using raw `Content-Length: <N>\r\n\r\n<json>` JSON-RPC 2.0 framing with zero external runtime dependencies:

1. **Lifecycle and document synchronization.** Supports `initialize`, `initialized`, `shutdown`, `exit`, `textDocument/didOpen`, `textDocument/didChange`, `textDocument/didSave`, and `textDocument/didClose`. Extra unknown CLI arguments refuse on standard error with exit status `2`.
2. **Synchronous `< 100 ms` keystroke diagnostics.** On `didOpen`, `didChange`, and `didSave`, `tts lsp` runs in-memory native strict typechecking (section 9), section 2 language refusals, and pure-Rust heap-aware crossing-taint analysis (section 10.2 item 1, incorporating sibling `manifest.json` grants when present) without touching disk or invoking external `tsc`, `tsgo`, or `z3`, immediately emitting `textDocument/publishDiagnostics` with 0-based UTF-16 ranges.
3. **Code Actions and Hover.**
   - `textDocument/codeAction` returns Quick Fix workspace edits for refused constructs (from the compiler refusal hint table) and candidate `/** @invariant ... */` insertions above `UNKNOWN` loops.
   - `textDocument/hover` reports declared `__label` brands, crossing sinks, `@sanitizer` sites, and in-memory cached Z3 verdicts and counterexamples.
4. **Asynchronous background Z3 proving.** When Z3 is discoverable (section 10.2), a debounced background thread holding a warm incremental Z3 session proves the latest document revision, updates the per-URI in-memory proof cache (supplying counterexample hovers), and publishes merged Z3 diagnostics without blocking keystroke analysis. When Z3 is absent, `tts lsp` remains fully functional for check, refusal, Quick Fix, and taint diagnostics.
