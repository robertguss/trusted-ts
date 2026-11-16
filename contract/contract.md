# The slice 1 contract

Contract version: 1

This file is the whole agreement between the engine and its checks. The engine is built from this file, the smoke test beside it and the pass line. The checks are written from this file alone. Where this file and any other document differ, this file wins. A change to it needs a new version number and the owner's approval.

The reference for what a program means is `node-driver.mjs` in this folder, run on Node 24. The reference has no limits and no memory accounting. For those, this file is the only source.

## 1. The tool

The engine is one program named `tts`.

| Command | What it does |
|---|---|
| `tts run [flags] <file.ts>…` | Compiles every file, then serves the line protocol of section 4 on standard input and output. |
| `tts check <file.ts>…` | Type-checks the files with the settings of section 9, then applies the language rules of section 2. Exits 0 when both pass and 1 when either fails. |
| `tts --version` | Prints the 40-character commit hash the binary was built from, then a newline. |

Rules for `tts run`:

- Each file defines one kind of process. The kind's name is the file's name without its folder and without `.ts`. Two files with the same kind name are refused.
- Every file is compiled before the first request is read. `tts run` applies the language rules only. It does not type-check.
- A file that breaks a language rule is refused: `tts` prints `<file>:<line>:<column>: <what was refused>` on standard error for the first refused construct, writes nothing on standard output, and exits with status 2. The same holds for a missing `start` or `handle`, a repeated kind name and a file that cannot be read.
- Standard output carries reply lines and nothing else.
- A flag is written `--name=value`. Flags come before the files. Section 6 lists them.

The engine is built with `cargo build --release --locked`, which leaves the program at `target/release/tts`. The Rust toolchain is pinned by `rust-toolchain.toml` in the engine's repository.

## 2. The language

A program is one TypeScript file. Anything this section does not allow is refused at compile time. The rule is "refused unless listed", so a syntax form that a newer parser adds is refused too.

### 2.1 Top level

A file holds, in any order:

- `type` aliases without type parameters.
- `function` declarations: named, not `async`, not generators, without type parameters. Each parameter is a plain name with an optional `?` and an optional type. A return type is optional.
- Exactly one `export const start: T = <constant data>;`. The type is optional.
- Exactly one `export function handle(state, msg)`, which follows the rules for function declarations.

Nothing else may be exported, and nothing may be imported. Functions exist only at the top level.

Constant data is: a number, string, boolean or `null` literal; `undefined`; a minus sign on a number literal; or an object or array literal made of constant data.

### 2.2 Statements

Inside a function:

- `const` and `let`, declaring one name with an optional type and a required initialiser.
- An expression statement.
- An assignment statement `target = expression;`. The target is a local, a parameter, `a.b` or `a[i]`. Assignment is a statement and never part of a larger expression.
- `if` with an optional `else`.
- `while`.
- `return` with or without a value.
- A block.

### 2.3 Expressions

- Number literals in decimal form (`1`, `1.5`, `1e3`), string literals in single or double quotes, `true`, `false`, `null`.
- `undefined`.
- A parameter or a local.
- An object literal. Each key is a plain name, written `{ a: 1 }` or in the short form `{ a }`. A key may not repeat.
- An array literal with no gaps.
- `a.b`, read. The name may not be on the refused list of section 2.6.
- `a.length`, read.
- `a[i]`, read.
- A call `f(x, y)` of a declared function by its name. Functions may be called before the line that declares them, and may call themselves.
- `a.push(v)` with exactly one argument. `push` may appear only as such a call.
- Unary `-` and `!`.
- `+ - * / %`.
- `=== !== < <= > >=`.
- `&&` and `||`.
- Parentheses.

### 2.4 Types

Type syntax is erased and never changes what a program does. Allowed in a type position: `number`, `string`, `boolean`, `null`, `undefined`, literal types, the name of a declared alias, unions, object types made of plain properties (a property may be optional), array types `T[]`, tuple types and parentheses.

### 2.5 Names

- A local or a parameter may not be named `undefined`, `start`, or the name of a declared function. A function may not be named `undefined` or `start`.
- No function may refer to `start`. (The reference would share that one value between processes, and the engine gives each process its own.)
- A name may be declared once in a block. A nested block may declare the name again.
- Using a name in a block before a later declaration of it in that same block is refused.
- A `const` may not be assigned to. A function's name may not be assigned to.

### 2.6 Refused property names

These names may not be written after a dot or as a key in an object literal. They are the built-in property names of JavaScript's `Object`, `Array`, `String`, `Number` and `Boolean` prototypes in Node 24, without `length`:

`__defineGetter__` `__defineSetter__` `__lookupGetter__` `__lookupSetter__` `__proto__` `anchor` `at` `big` `blink` `bold` `charAt` `charCodeAt` `codePointAt` `concat` `constructor` `copyWithin` `endsWith` `entries` `every` `fill` `filter` `find` `findIndex` `findLast` `findLastIndex` `fixed` `flat` `flatMap` `fontcolor` `fontsize` `forEach` `hasOwnProperty` `includes` `indexOf` `isPrototypeOf` `isWellFormed` `italics` `join` `keys` `lastIndexOf` `link` `localeCompare` `map` `match` `matchAll` `normalize` `padEnd` `padStart` `pop` `propertyIsEnumerable` `push` `reduce` `reduceRight` `repeat` `replace` `replaceAll` `reverse` `search` `shift` `slice` `small` `some` `sort` `splice` `split` `startsWith` `strike` `sub` `substr` `substring` `sup` `toExponential` `toFixed` `toLocaleLowerCase` `toLocaleString` `toLocaleUpperCase` `toLowerCase` `toPrecision` `toReversed` `toSorted` `toSpliced` `toString` `toUpperCase` `toWellFormed` `trim` `trimEnd` `trimLeft` `trimRight` `trimStart` `unshift` `valueOf` `values` `with`

`push` is on the list and is allowed only in the call form of section 2.3. A message may carry a key with one of these names. The program cannot read that key, and it still travels inside the state and into a reply.

### 2.7 Some things that are therefore refused

`for`, `break`, `continue`, `switch`, `? :`, `+=`, `-=`, `++`, `--`, `==`, `!=`, `typeof`, `in`, `instanceof`, `as`, `satisfies`, a `!` after an expression, optional chaining, template literals, regular expressions, spread, destructuring, closures, arrow functions, function expressions, a function used as a value, classes, `throw`, `try`, `interface`, `enum`, generics, hexadecimal and other non-decimal numbers, `let` without an initialiser, two names in one declaration, an empty statement, any global such as `Math` or `JSON`, and any method other than `push`.

## 3. What a program does

The engine behaves as JavaScript does, or it stops the process and says so. It never picks a behaviour from a static type.

### 3.1 Values

A value is a number, a string, a boolean, `null`, `undefined`, an object or an array.

- A number is a 64-bit float, with `NaN`, both infinities and negative zero.
- A string is a sequence of UTF-16 code units and may hold a lone surrogate.
- An object is a set of keys with values. Its keys keep JavaScript's order: keys that are whole numbers from 0 to 4294967294 written in their plain decimal form come first, in rising order, and every other key follows in the order it was first added.
- An array is a row of values with no gaps.
- Objects and arrays are compared and shared by identity. Two names can hold the same object, and a change through one is seen through the other.

### 3.2 Operators

Operands are evaluated left to right.

| Operation | Result |
|---|---|
| `a + b`, both numbers | Float addition. |
| `a + b`, both strings | The joined string. |
| `a + b`, a string and a number in either order | The joined string, with the number written as JavaScript writes it (`Number::toString`, the shortest form that reads back as the same float). |
| `- * / %` and unary `-`, on numbers | Float arithmetic. `%` takes the sign of its left operand, as in JavaScript. Division by zero gives an infinity or `NaN`. |
| `< <= > >=`, both numbers | Float comparison. A comparison with `NaN` is false. |
| `< <= > >=`, both strings | Comparison by UTF-16 code units. |
| `===` and `!==`, any values | JavaScript's strict equality: `NaN` equals nothing, zero equals negative zero, strings are equal by content, and objects and arrays are equal only to themselves. |
| `!a`, `a && b`, `a \|\| b`, and the test of `if` and `while` | JavaScript's truthiness: `false`, zero, negative zero, `NaN`, the empty string, `null` and `undefined` are false, and everything else is true. `&&` and `\|\|` give back one of their operands and skip the right one when the left one decides. |

Any other mix of operand kinds for `+ - * / %`, unary `-` or `< <= > >=` ends the process with `unsupported` (section 3.6).

### 3.3 Properties, indexes and calls

| Operation | On `null` or `undefined` | On an object | On an array | On a string | On a number or boolean |
|---|---|---|---|---|---|
| `a.b` read | ends with `error` | the key's value, or `undefined` | `undefined` | `undefined` | `undefined` |
| `a.length` read | ends with `error` | the value of the key `length`, or `undefined` | the number of elements | the number of code units | `undefined` |
| `a.b = v` | ends with `error` | sets the key | ends with `unsupported` | ends with `error` | ends with `error` |
| `a[i]` read | ends with `error` | ends with `unsupported` | see below | ends with `unsupported` | ends with `unsupported` |
| `a[i] = v` | ends with `error` | ends with `unsupported` | see below | ends with `error` | ends with `error` |
| `a.push(v)` | ends with `error` | ends with `error` | appends `v` and gives the new length | ends with `error` | ends with `error` |

An index on an array must be a number that is a whole number from 0 to 4294967294. Any other index ends the process with `unsupported`. With a valid index:

- A read inside the array gives the element. A read at or past the end gives `undefined`.
- A write inside the array replaces the element. A write at exactly the length appends. A write past the length ends the process with `unsupported`.

A call passes its arguments in order. A missing argument arrives as `undefined`, and an extra argument is evaluated and dropped. A function that ends without `return`, or with a bare `return`, gives `undefined`.

### 3.4 A process

- A process is made from a kind. Its first state is its own copy of the kind's `start`.
- For each message the engine calls `handle(state, msg)`. If the result is not an array, the process ends with `error`. Otherwise element 0 is the new state and element 1 is the reply, and a missing element is `undefined`.
- A message is the JSON value sent to the process. JSON `null` arrives as `null`.
- A process handles one message at a time, in the order they arrived.
- Identity inside the state survives from one message to the next: two keys that held the same object still hold the same object, and a cycle stays a cycle.
- Processes share nothing. A value in one process is never seen by another.

### 3.5 Ending

A process that ends handles no more messages. Its name stays taken. It ends for one of these reasons:

| Reason | When |
|---|---|
| `error` | One of these, where JavaScript throws: a property read or write, an index or a `push` on `null` or `undefined`; a property write or an index write on a string, number or boolean; a `push` on a value that is not an array; a result of `handle` that is not an array. |
| `stack` | A call would make more calls active at once than the call-depth limit allows. The call of `handle` counts as one. |
| `memory` | The process would hold more bytes than its cap, or one allocation would pass the single-allocation limit (section 6). |
| `unsupported` | One of the situations of section 3.6. |

A program cannot catch or see any of these.

### 3.6 The `unsupported` situations

The engine does not run these as JavaScript would, so it stops the process. This list is complete. An `unsupported` end anywhere else is a fault in the engine.

1. `+` on operands other than two numbers, two strings, or a string and a number.
2. `- * / %` or unary `-` on an operand that is not a number.
3. `< <= > >=` on operands other than two numbers or two strings.
4. `a[i]` read where `a` is an object, a string, a number or a boolean, and `a[i] = v` where `a` is an object.
5. An index on an array that is not a whole number from 0 to 4294967294.
6. An index write past the length of an array.
7. `a.b = v` where `a` is an array.

The `error` cases of section 3.5 come first: `null[1.5]` and `"abc"[1.5] = 0` end with `error`.

JavaScript itself throws in some of situations 1 to 3, when an operand is an object whose `toString` and `valueOf` keys hold no function. The engine does not look for that: every operand of the wrong kind ends with `unsupported`.

## 4. The line protocol

`tts run` reads requests on standard input and writes replies on standard output. A request is one JSON object on one line of UTF-8 text that ends with a newline. A reply is one JSON object on one line.

Every request line gets exactly one reply line, with one exception: a `send` to a process that never finishes handling it gets no reply. Text at the end of input that has no newline is not a request and gets no reply.

### 4.1 Requests

| Request | Meaning |
|---|---|
| `{"id":1,"op":"spawn","kind":"counter","name":"c1","cap":65536}` | Start a process of a kind under a new name. `cap` is optional and sets the process's memory cap in bytes. |
| `{"id":2,"op":"send","to":"c1","msg":{"kind":"add","n":2}}` | Queue a message for a process. |
| `{"id":3,"op":"stats"}` | Report totals for the program. |
| `{"id":4,"op":"stats","name":"c1"}` | Report one process's counters. |

- `id` is a whole number from 0 to 9007199254740992. The reply carries it, written as `JSON.stringify` writes that number.
- `kind`, `name` and `to` are strings. Any string is a valid name.
- `cap` is a whole number of at least 1. Any other `cap` is of the wrong kind.
- `msg` is any JSON value and must be present.
- A JSON number is read as JavaScript's `JSON.parse` reads it: the nearest 64-bit float, an infinity when the number is out of range, and negative zero for `-0`.
- Keys this table does not name are ignored. When a key repeats inside any JSON object, the last value wins and the key keeps its first position.

### 4.2 Replies

Replies are written with no spaces, with their keys in the order shown.

| Reply | When |
|---|---|
| `{"id":1,"ok":true}` | A `spawn` worked. |
| `{"id":2,"reply":<value>}` | A message was handled. The line is exactly what JavaScript's `JSON.stringify({id, reply})` gives. A reply of `undefined` leaves the key out, so the line is `{"id":2}`. `NaN` and the infinities are written `null`. |
| `{"id":3,"stats":{…}}` | The answer to `stats` (section 4.4). |
| `{"id":2,"error":"<code>"}` | The request failed. |
| `{"id":2,"error":"ended","reason":"<reason>"}` | The process has ended. `reason` is one of the four in section 3.5. |

Error codes, and the order in which a request is checked:

| Code | When |
|---|---|
| `too_large` | The request line is longer than the line limit: the reply's `id` is `null`, and the rest of that line is thrown away unread, however many reads that takes. Or a reply line would be longer than the line limit (section 4.3): the reply carries the request's `id`. |
| `bad_request` | The line is not valid UTF-8 or not valid JSON (a line that starts with a byte order mark is not valid JSON), is nested deeper than the JSON depth limit, is not an object, or has no valid `id`: the reply's `id` is `null`. Or the `id` is valid and `op` is not a string, or a key the operation needs is missing or of the wrong kind: the reply carries the `id`. |
| `unknown_op` | `op` is a string other than `spawn`, `send` and `stats`. |
| `unknown_kind` | `spawn` names a kind that was not compiled. |
| `name_taken` | `spawn` names a process that exists or has ended. |
| `no_memory` | `spawn` would pass the limit on names, or reserving its cap would make the sum of the caps of the live processes pass the total-memory limit, or the cap cannot hold the kind's starting state. Nothing is created and the name stays free. |
| `unknown_name` | `send` or `stats` names a process that was never spawned. |
| `ended` | `send` names a process that has ended. |
| `mailbox_full` | The process already has as many queued messages as the mailbox limit allows, or the message does not fit in what is left of the process's cap. The process is not affected. |
| `bad_reply` | The reply value holds a cycle, or the reply line would be nested deeper than the JSON depth limit. |

The JSON depth of a line counts the outer object as 1 and adds 1 for each object or array inside another.

### 4.3 Order and timing

- Replies may come in any order. A reader matches each reply to its request by `id`.
- When a process ends, the request it was handling gets `ended`, and then each request queued for it gets `ended`, in the order they arrived.
- After `handle` returns, the engine keeps the new state before it answers. A `bad_reply` or `too_large` reply therefore leaves the new state in place, and the next message sees it.
- Each reply is written whole and flushed at once. A write may block, so a reader must keep reading.
- At the end of input `tts` exits with status 0 at once and writes no partial line. Work still in flight is dropped. A reader that wants a reply keeps the input open until it has it.

### 4.4 `stats`

`stats` is for reports. Only the smoke test compares it: the limits part needs every field exactly as shown, except `used`, which may be any whole number from 0 to the bound shown.

Without `name` the value is `{"live":<n>,"ended":<n>,"reserved":<bytes>}`: the processes alive, the processes ended, and the sum of the caps of the processes alive.

With `name` the value is `{"state":"<state>","cap":<bytes>,"used":<bytes>,"queued":<n>,"handled":<n>}`, and an ended process adds `"reason":"<reason>"`.

- `state` is `idle` (nothing to do), `ready` (a message waits or a handler is paused), `running`, `committing` or `ended`.
- `used` is the number of bytes of the cap in use now. For an idle process that is its state plus the process's own overhead.
- `queued` is the number of messages waiting. `handled` is the number of messages answered with a reply.

The reference driver has no memory accounting and reports `cap`, `used` and `reserved` as `null`.

## 5. Memory

Each process has a cap in bytes. The cap counts everything the engine holds for that process: its state, the values a handler makes, the second copy of the state while it is being kept, its call frames, its queued messages and its reply while that is being written.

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
| `--names` | Names ever spawned, alive and ended | 100000 |
| `--fuel` | Instructions a process runs before the next process gets a turn | chosen by the engine |

`--fuel` is the engine's to tune. No program can observe it except as delay.

## 7. Programs used for comparison

`compare.mjs` runs a program and a script of requests through a command and through the reference driver, and compares the reply to each request byte for byte. Programs and scripts written for it follow these rules, so that a difference always means a fault:

- They stay inside every default limit of section 6, sized by the bounds of section 5.
- They avoid every situation of section 3.6. An `unsupported` reply is a difference.
- A recursion either stays under 5,000 calls deep or never stops. (Node's own stack ends near 10,000 calls.)
- They are valid UTF-8, and each request has a different `id`.

The runner sends one request, waits for its reply, and then sends the next. A reply that does not arrive in time is a difference.

## 8. The smoke test

`smoke/run.mjs` is the public check that a runtime meets this contract. It takes the command that starts the runtime, without files.

- `node contract/smoke/run.mjs --common "<command>"` runs the common part: what any runtime must answer, the reference driver included.
- `node contract/smoke/run.mjs "<command>"` runs the common part and then the limits part, which needs caps and passes limit flags.

It exits 0 when every reply matches and 1 when one does not, and prints each difference.

## 9. Type-checking

Programs are type-checked by the standard `tsc` from the npm package `typescript` at version 7.0.2, with the settings of `tsconfig.strict.json` in this folder:

`--noEmit --strict --noUncheckedIndexedAccess --exactOptionalPropertyTypes --erasableSyntaxOnly --types '' --target esnext --module nodenext`

`tsc` refuses a project file together with file arguments, so `tts check` passes these settings as flags. Type-checking never changes what `tts run` does.
