# The box contract

Box contract version: 1

This file is the whole agreement between `tts-box` and its checks. `tts-box` is built from this file and the slice 2 pass line. The checks are written from this file alone. Where this file and any other document differ about `tts-box`, this file wins. A change to it needs a new version number and the owner's approval.

`contract.md` in this folder is unchanged and still governs `tts`. A strict program under the host is an ordinary program of contract version 1, and the host talks to `tts run` by that contract's line protocol.

A box is one process that runs Node under a lock. It holds one package the owner added and every package that one needs. All of them share the box's grant.

This contract holds on Linux on x86-64, on a kernel whose Landlock version is 6 or later, with the official Node 24 distribution.

## 1. The tool

The program is named `tts-box`.

| Command | What it does |
|---|---|
| `tts-box run <parent> <folder> [flags] -- <program> [argument]…` | Locks itself as section 2 says, then replaces itself with the program. |
| `tts-box install <source> <folder>` | Makes a box folder from a lockfile, as section 3 says. |
| `tts-box host <manifest>` | Starts `tts run` and the boxes that a manifest names, then serves the line protocol of section 6 on standard input and output. |
| `tts-box status` | Prints `landlock <n>`, where `n` is the kernel's Landlock version, then one line `read <path>` for each of the six system paths of section 2.4 that exists. Exits 0. |
| `tts-box --version` | Prints the 40-character commit hash the binary was built from, then a newline. |

Rules for every command:

- A command that refuses prints one line `tts-box: <reason>` on standard error, writes nothing on standard output and exits with status 2. Each section lists its refusals. A command that refuses has started no box.
- `tts-box` is built by the same `cargo build --release --locked` as `tts`, and sits beside it at `target/release/tts-box`. The host starts the `tts` that is in its own folder.
- Install and the host use the first `node` on their `PATH`, at its real path. npm is the one that ships with that Node, in `lib/node_modules/npm` beside Node's `bin` folder.

## 2. The lock

`tts-box run` is the launcher. Everything in a box runs behind it, and so does npm during an install.

### 2.1 When the launcher refuses

The launcher starts nothing and exits with status 2 when one of these holds:

- It runs as root, or holds any capability.
- Descriptor 0, 1 or 2 is a terminal.
- `<parent>` is not a whole number above 1, or is not the process that started the launcher.
- A flag is not one of section 2.3.
- `<folder>`, or a path in a flag, is not absolute or does not exist. `<program>` does not exist.
- The kernel's Landlock version is below 6, or the kernel reports that it did not enforce every rule.
- Any step of section 2.2 fails.

### 2.2 What the launcher does, in order

1. Checks the refusals of section 2.1.
2. Keeps the environment variables the grant names and drops every other.
3. Closes every descriptor above 2.
4. Starts a new session and moves to `<folder>`.
5. Asks the kernel to send `SIGKILL` when the starter ends, then checks that `<parent>` is still its parent.
6. Sets the core-dump limit to zero, the priority to 19, which is the lowest, and the out-of-memory mark to 1000, which makes it the first process the kernel ends.
7. Sets `no_new_privs`.
8. Applies the Landlock rules of sections 2.3 and 2.4, and restricts signals and abstract Unix sockets to the box itself.
9. Installs the system-call filter of section 2.5.
10. Replaces itself with `<program>`, which gets the arguments unchanged.

The kernel sends the signal of step 5 when the thread that started the launcher ends. A starter therefore keeps that thread alive for as long as the box should live.

### 2.3 The grant

A grant has four parts. The launcher takes each as a flag, and a manifest writes them as section 5 shows.

| Part | Flag | What it gives |
|---|---|---|
| read | `--read=<path>` | For a file: reading it. For a folder: listing it and reading every file under it. |
| write | `--write=<path>` | Everything read gives, and under a folder also creating, changing, renaming and removing files, folders and symbolic links. |
| env | `--env=<NAME>` | The variable, with the value the launcher's own environment holds. A name that is not set is skipped. |
| net | `--net` | The network, as below. |

A grant with no part is the empty grant.

A write grant never gives a change of a file's mode, owner, times or extended attributes, and never the making of a device file, a named pipe or a socket file.

With the network off, a box can make no socket that leaves it. A pair of connected sockets inside the box still works, of the stream or the sequenced-packet type. A pair of the datagram type cannot be made in either state, because a datagram socket can send to a socket file outside the box.

With the network on, a box can make IPv4 and IPv6 sockets, of the stream or datagram type, for TCP or UDP. They reach every address, and the box may listen. No other family can be made in either state: no Unix socket, no raw socket and no netlink socket.

The network part gives no file. A box that looks names up also needs the resolver's files in its read part: `/etc/resolv.conf`, `/etc/hosts` and `/etc/nsswitch.conf`.

### 2.4 What every box may read

Beside its grant, a box may read:

- its own folder, `<folder>`, and everything under it;
- the one file `<program>`;
- each of these that exists: `/lib`, `/lib64`, `/usr/lib`, `/usr/lib64`, `/etc/ld.so.cache` and `/etc/ssl/openssl.cnf`.

It may read nothing else. Nothing under `/proc`, `/sys`, `/dev`, `/tmp` or a home folder is readable without a grant. A box cannot write in its own folder.

Node 24 starts with exactly these. Without `/etc/ssl/openssl.cnf` it exits at start. With `/proc` closed, `process.memoryUsage()` throws and `os.cpus()` gives an empty list.

### 2.5 System calls

The filter answers a call in one of three ways.

- A call made by any convention other than the 64-bit x86-64 one gets the error `ENOSYS`. That covers the 32-bit entry and the x32 entry.
- A call that is not on the lists below gets `ENOSYS`.
- A call on the checked list whose arguments fail the check gets `EPERM`.

No call ends the box. Node and the C library try `io_uring_setup` and `clone3` at start and fall back when refused.

Allowed with any arguments:

`read` `write` `close` `fstat` `lstat` `stat` `newfstatat` `statx` `lseek` `pread64` `pwrite64` `readv` `writev` `preadv` `pwritev` `access` `faccessat` `faccessat2` `open` `openat` `getdents64` `readlink` `readlinkat` `getcwd` `chdir` `rename` `renameat` `renameat2` `mkdir` `mkdirat` `rmdir` `unlink` `unlinkat` `symlink` `symlinkat` `link` `linkat` `truncate` `ftruncate` `fallocate` `fsync` `fdatasync` `fadvise64` `copy_file_range` `sendfile` `statfs` `fstatfs` `umask` `mmap` `mprotect` `munmap` `mremap` `madvise` `brk` `rt_sigaction` `rt_sigprocmask` `rt_sigreturn` `sigaltstack` `restart_syscall` `pipe` `pipe2` `dup` `dup2` `dup3` `eventfd2` `epoll_create1` `epoll_ctl` `epoll_wait` `epoll_pwait` `epoll_pwait2` `poll` `ppoll` `select` `pselect6` `nanosleep` `clock_nanosleep` `clock_gettime` `clock_getres` `gettimeofday` `time` `getpid` `gettid` `getppid` `getuid` `geteuid` `getgid` `getegid` `getgroups` `getresuid` `getresgid` `capget` `exit` `exit_group` `uname` `sysinfo` `getrusage` `times` `getrandom` `futex` `set_tid_address` `set_robust_list` `rseq` `arch_prctl` `sched_getaffinity` `sched_yield` `sched_getparam` `sched_getscheduler` `getpriority` `kill` `tgkill` `tkill` `execve` `connect` `bind` `listen` `accept4` `getsockname` `getpeername` `getsockopt` `setsockopt` `sendto` `recvfrom` `sendmsg` `recvmsg` `sendmmsg` `recvmmsg` `shutdown`

Allowed with checked arguments:

| Call | Allowed when |
|---|---|
| `clone` | The flags hold `CLONE_THREAD`. |
| `fcntl` | The command is `F_DUPFD`, `F_DUPFD_CLOEXEC`, `F_GETFD`, `F_SETFD`, `F_GETFL`, `F_SETFL`, `F_GETPIPE_SZ` or `F_SETPIPE_SZ`. |
| `ioctl` | The request is `TCGETS`, `TIOCGWINSZ`, `FIONBIO`, `FIONREAD`, `FIOCLEX` or `FIONCLEX`. |
| `prctl` | The option is `PR_SET_NAME` or `PR_GET_NAME`. |
| `prlimit64` | The process id is 0, which names the box itself. |
| `socketpair` | The family is `AF_UNIX` and the type is `SOCK_STREAM` or `SOCK_SEQPACKET`. |
| `socket` | The network is on, the family is `AF_INET` or `AF_INET6`, the type is `SOCK_STREAM` or `SOCK_DGRAM`, and the protocol is 0, TCP or UDP. With the network off, `socket` is not on any list. |

Never allowed. A later version of this contract may add calls to the lists above. It may not add one of these:

`fork` `vfork` `clone3` `execveat` `ptrace` `process_vm_readv` `process_vm_writev` `pidfd_open` `pidfd_send_signal` `pidfd_getfd` `process_madvise` `kcmp` `setns` `unshare` `mount` `umount2` `pivot_root` `chroot` `chmod` `fchmod` `fchmodat` `chown` `fchown` `lchown` `fchownat` `utime` `utimes` `futimesat` `utimensat` `setxattr` `lsetxattr` `fsetxattr` `removexattr` `lremovexattr` `fremovexattr` `mknod` `mknodat` `msgget` `msgsnd` `msgrcv` `msgctl` `semget` `semop` `semctl` `shmget` `shmat` `shmctl` `mq_open` `mq_unlink` `mq_timedsend` `mq_timedreceive` `mq_notify` `add_key` `request_key` `keyctl` `bpf` `perf_event_open` `userfaultfd` `io_uring_setup` `io_uring_enter` `io_uring_register` `inotify_init` `inotify_init1` `inotify_add_watch` `fanotify_init` `setuid` `setgid` `setreuid` `setregid` `setresuid` `setresgid` `setgroups` `capset` `setpriority` `sched_setaffinity` `sched_setscheduler` `sched_setparam` `sched_setattr` `ioprio_set` `personality` `kexec_load` `reboot` `init_module` `finit_module` `delete_module` `swapon` `swapoff` `acct` `settimeofday` `clock_settime` `adjtimex` `sethostname` `setdomainname` `quotactl` `name_to_handle_at` `open_by_handle_at`

### 2.6 One process

A box is one process. It may start threads. It cannot start a process: `fork`, `vfork` and `clone3` are refused, and `clone` makes threads only.

A box cannot signal or trace a process outside itself, and cannot enter a new namespace.

### 2.7 What the lock leaves open

The checks record these reaches and do not judge them.

1. A box can ask about any path whose folders the user may search: whether it exists, and its kind, size, owner, mode and times. It cannot read the file or list the folder.
2. A box can replace itself with a program file it may read. The new program runs under the same lock.
3. With the network on, a box reaches every address, the machine's own services included.
4. A box may use all the processor time and memory the machine gives it. Step 6 of section 2.2 makes it the last to run and the first to be ended.
5. A box reads everything under the folders of section 2.4.
6. A box learns its process id, its user and group ids, the host's name and kernel version, the time and the size of the machine's memory.
7. During an install, npm can send UDP to any address and connect by TCP to port 443 at any address. Landlock has no rule for UDP below version 10.

## 3. Install

`tts-box install <source> <folder>` makes the box folder `<folder>` from the two files `package.json` and `package-lock.json` in `<source>`. No code from any package runs during an install.

`<source>` may also hold package files, whose names end in `.tgz`. The lockfile names such a file as `file:<name>.tgz` and gives its `integrity`, as it does for a package from the registry. A package of the owner's own is installed this way, with no network.

### 3.1 When install refuses

Install changes nothing and exits with status 2 when one of these holds:

- `<folder>` exists, or its parent folder does not.
- Either file is missing or is not valid JSON.
- `package.json` does not name exactly one package under `dependencies`, or it has one of the keys `devDependencies`, `optionalDependencies`, `peerDependencies` or `workspaces`. The one package is the box's package.
- The lockfile's `lockfileVersion` is not 3.
- The lockfile's `packages` is missing or empty, or an entry of it, other than the entry `""`, has no `integrity` that starts with `sha512-`.
- npm is older than 11.10.

### 3.2 The install lock

Install runs npm through the launcher, with the box folder `<staging>/box` and exactly these flags:

`--install --write=<staging> --read=<npm's folder> --read=/etc/resolv.conf --read=/etc/hosts --read=/etc/nsswitch.conf --env=HOME`

A resolver file that does not exist is left out. `HOME` is `<staging>`.

`--install` is a fifth flag of the launcher, and the manifest cannot ask for it. It gives the sockets that `--net` gives, with two limits: TCP connects to port 443 and to no other port, and no TCP port can be bound. It is refused together with `--net`.

Everything else is the lock of section 2. The install lock therefore refuses a change of mode, owner, times or extended attributes, a write outside `<staging>`, and a new process. A check may run any program under the same flags in npm's place.

The program is Node. Its arguments are npm's `bin/npm-cli.js`, then `ci --ignore-scripts --no-bin-links --allow-git=none --allow-remote=none`, then flags that keep npm's cache, logs and settings files inside `<staging>`.

### 3.3 What install does, in order

1. Removes a folder `<folder>.staging` left by an earlier install, makes `<folder>.staging/box`, and copies the two files and every `.tgz` file of `<source>` into it. `<staging>` is `<folder>.staging`.
2. Runs npm under the install lock. If npm ends with an error or by a signal, install removes `<staging>`, passes npm's standard error on, and exits with status 1.
3. Writes the entry file of section 4 as `<staging>/box/entry.mjs`.
4. Writes the stamp of section 3.4.
5. Renames `<staging>/box` to `<folder>`, removes `<staging>` and exits with status 0.

Install never follows a link inside `<staging>`. A link that npm left there, under any name, changes no file outside `<staging>`.

An install that is killed leaves no `<folder>`, and the next install of the same folder works.

Because the scripts are off, no `preinstall`, `install`, `postinstall` or `prepare` script runs and no `binding.gyp` is built. Because the links are off, no link to a package's command is made.

### 3.4 The stamp

The stamp of the box folder `<folder>` is the file `<folder>.stamp`, beside the folder and not inside it. It holds the SHA-256 hash of the bytes of `<source>/package-lock.json`, as 64 lower-case hexadecimal digits and a newline.

The owner approves a box by writing that hash into the manifest. `sha256sum package-lock.json` prints it.

## 4. Inside a box

A box is started as `node <folder>/entry.mjs` behind the launcher. Install writes `entry.mjs`, and it is the same for every box. It reads calls on standard input and writes answers on standard output, one JSON object on one line each.

| Line | Meaning |
|---|---|
| `{"id":4,"fn":"double","args":[21]}` | A call. `id` is a whole number, `fn` a string and `args` an array. |
| `{"id":4,"reply":42}` | The answer to a call that worked. |
| `{"id":4,"error":"<code>"}` | The answer to a call that failed. `threw` adds `"text":"<message>"`. |

The entry file:

- Keeps standard output for answers before it loads anything. What the package prints with `console.log` or `process.stdout` goes to standard error.
- Loads the box's package with `import()`, by the name in `package.json`. If the load fails, it exits with status 1.
- Looks `fn` up as an own property of the module's exports. If there is none and the `default` export is an object or a function, it looks `fn` up as an own property of that. The value found must be a function. Otherwise the answer is `no_function` and nothing is called.
- Calls the function as a method of the object it was found on, with the elements of `args` as its arguments. If the result is a promise, it waits for it.
- Writes the result as `JSON.stringify` does. A result that gives no JSON text, such as `undefined`, a `BigInt` or a value with a cycle, gets the answer `bad_value`.
- Answers `threw` when the function throws or its promise is rejected. `text` is the thrown value's `message` when that is a string, and is left out otherwise.
- Answers in any order, and keeps answering after an error.
- Exits with status 1 on a line that is not a call, and with status 0 at the end of its input.

Everything in this section runs inside the box. The host trusts none of it, and section 6.4 says what it does with a line that is not an answer.

## 5. The manifest

The manifest is one JSON file. It names the strict processes, the boxes, each box's grant and the approved hash of each box's lockfile.

```json
{
  "flags": ["--cap=1048576"],
  "processes": [
    { "name": "asker", "program": "asker.ts", "boxes": ["plain"] }
  ],
  "boxes": [
    {
      "name": "plain",
      "folder": "boxes/plain",
      "lockfile": "5f2b…",
      "grant": { "read": [], "write": [], "env": [], "net": false }
    }
  ],
  "limits": { "deadline": 5000, "waiting": 64 }
}
```

| Key | Meaning |
|---|---|
| `flags` | Flags for `tts run`, each written `--name=value` as section 6 of contract version 1 lists them. Optional. |
| `processes` | The strict processes. `name` is the process's name. `program` is its file, and the kind is that file's name as contract version 1 says. `boxes` names the boxes handed to this process. |
| `boxes` | The boxes. `folder` is the box folder an install made. `lockfile` is the approved hash, in the form of section 3.4. `grant` holds the four parts of section 2.3, and all four keys are required. |
| `limits` | `deadline` is the time one ask may take, in milliseconds. `waiting` is the number of asks one box may have open. Each is optional, with the default shown above. |

A relative path is taken from the manifest's folder. Two processes may share one program file.

The host starts nothing and exits with status 2 when one of these holds:

- The file is not valid JSON, a required key is missing, a value is of the wrong kind, or a key is not one this section names.
- Two processes share a name, or two boxes do.
- A process names a box the manifest does not hold, or a box is handed out more than once.
- A box folder does not exist, its stamp does not exist, or its stamp differs from `lockfile`.
- A path in a grant does not exist.
- A write path fails one of the two checks below.

The host resolves every link in each write path. It refuses the manifest when the resolved path is one of these, holds one of these, or lies inside one that is a folder:

- a box folder of the manifest, or its stamp;
- the manifest file;
- a program file of the manifest;
- the `tts` or `tts-box` program.

The host also refuses the manifest when a read or write path of any box lies inside a write path of any box. A box that writes in a folder can replace an entry of it with a symbolic link, and the next start would follow that link to a place the owner never granted. Two parts may name the same path.

Both checks follow symbolic links. They cannot see a second hard link to a file.

## 6. The host

`tts-box host <manifest>` stands between a caller, the engine and the boxes. The caller can send a message to a named process and can do nothing else. A strict process can answer the caller or ask a box it was handed, and can do nothing else.

### 6.1 Start

1. The host checks the manifest as section 5 says.
2. It starts `tts run` with the manifest's flags and each program file once, and spawns each process under its name. If `tts` refuses a program, the host passes the refusal on and exits with status 2.
3. It starts each box as `tts-box run <host's process id> <folder> <the grant's flags> -- <node> <folder>/entry.mjs`. Each box has its own three pipes.
4. It serves the caller.

No box is started unless every check passed and the engine took every program.

### 6.2 The caller

A request is one JSON object on one line, and a reply is one JSON object on one line, as in contract version 1.

| Line | Meaning |
|---|---|
| `{"id":7,"op":"send","to":"asker","msg":21}` | A message for a process. `id`, `to` and `msg` follow section 4.1 of contract version 1. |
| `{"id":7,"reply":<value>}` | The process answered. |
| `{"id":7,"error":"<code>"}` | The request failed. `ended` adds `"reason":"<reason>"`, as in contract version 1. |

Error codes, in the order a request is checked. The line limit and the JSON depth limit are the engine's, taken from `--line` and `--json-depth` in the manifest's flags or from their defaults.

| Code | When |
|---|---|
| `too_large` | The request line is longer than the line limit: the reply's `id` is `null` and the rest of the line is thrown away unread. |
| `bad_request` | The line is not valid UTF-8 or not valid JSON, is nested deeper than the JSON depth limit, is not an object, or has no valid `id`: the reply's `id` is `null`. Or the `id` is valid and `op` is not a string. Or `op` is `send` and `to` is not a string or `msg` is missing. |
| `unknown_op` | `op` is a string other than `send`. |
| `unknown_name` | `to` is not a process of the manifest. |
| `too_large` | The line the host would send to the engine is longer than the line limit or nested deeper than the JSON depth limit. That line holds the envelope of section 6.3, which adds under 100 bytes and one level. |
| `ended`, `mailbox_full`, `bad_reply`, `too_large` | The engine answered a line of this request with that error. The host passes it on with the caller's `id`. |
| `bad_return` | The process returned something that is neither a reply nor an ask (section 6.3). |
| `engine_gone` | The engine exited (section 6.5). |

A request gets at most one reply. It gets none while its process never returns, as in contract version 1.

### 6.3 What a strict process receives and returns

Under the host, every message a process receives is an envelope, with its keys in the order shown:

| Envelope | When |
|---|---|
| `{"from":"caller","msg":<value>}` | A caller sent `msg`. |
| `{"from":"box","tag":<tag>,"ok":<value>}` | The ask with that tag was answered. |
| `{"from":"box","tag":<tag>,"error":"<name>"}` | The ask with that tag failed (section 6.4). |

A caller's message always arrives inside a caller envelope, so a caller cannot pose as a box.

The reply element of what `handle` returns must be one of two shapes:

| Shape | Meaning |
|---|---|
| `{ reply: <value> }` | An object whose one key is `reply`. The caller's request ends with that value. |
| `{ ask: { box, fn, args, tag } }` | An object whose one key is `ask`, holding exactly those four keys. `box` and `fn` are strings and `args` is an array. `tag` is a number, or a string of at most 64 code units. |

Anything else ends the caller's request with `bad_return`. A reply of `undefined` loses its key on the way out of the engine, so `{ reply: undefined }` is a `bad_return`. The new state is kept in every case, as in contract version 1.

### 6.4 An ask

A caller's request stays open across asks. The host sends the answer to an ask to the same process as a new message. What the process returns for that message is the next step of the same request: a reply ends it, and another ask goes on.

Every ask gets exactly one envelope. `tag` comes back unchanged, and the process uses it to tell its open asks apart.

Error names of an envelope:

| Name | When |
|---|---|
| `no_box` | The process was not handed a box of that name. No box receives anything. |
| `box_dead` | The box has ended or was killed, before the ask or during it. |
| `box_busy` | The box already has as many asks open as `waiting` allows. |
| `timeout` | The box did not answer within `deadline`. The host kills the box. |
| `too_large` | The engine line that would carry the answer is longer than the line limit or nested deeper than the JSON depth limit. The box is not harmed. |
| `box_error` | The box answered with an error. The envelope adds `"code":"<the box's code>"`, and `"text":"<the box's text>"` when the box sent one. |

`error` always holds one of the host's own names. What a box says travels in `code` and `text`, so a box cannot pose as the host.

The host kills a box, and every ask open on it gets `box_dead`, when the box:

- writes a line longer than the line limit;
- writes a line that is not an answer of section 4, or an answer whose `id` is not open;
- exits, with any status.

A box that has ended stays ended until the host is started again. The host reads a box's standard error and throws it away.

Nothing a box does delays a process that has no ask open on it. The host never waits on one box and never holds more than `waiting` asks for one.

### 6.5 Order and ending

- Replies may come in any order. A caller matches each reply to its request by `id`.
- A write to the caller may block, so a caller must keep reading.
- At the end of its input the host ends the engine and every box and exits with status 0. Work in flight is dropped.
- If the engine exits first, every open request gets `engine_gone`, and the host ends every box and exits with status 1.
- If the host is killed, the launcher's step 5 ends every box. One second after the host ends, by any cause, no box is left.

## 7. A worked example

`asker.ts` asks the box `plain` to double a number, and answers its caller with the envelope it gets back.

```ts
type In =
  | { from: "caller"; msg: number }
  | { from: "box"; tag: number; ok: number }
  | { from: "box"; tag: number; error: string };

type State = { asked: number };

export const start: State = { asked: 0 };

export function handle(state: State, msg: In) {
  if (msg.from === "caller") {
    const ask = { box: "plain", fn: "double", args: [msg.msg], tag: state.asked };
    return [{ asked: state.asked + 1 }, { ask }];
  }
  return [state, { reply: msg }];
}
```

With the manifest of section 5, the caller sends `{"id":7,"op":"send","to":"asker","msg":21}`. The lines that follow are:

| From | To | Line |
|---|---|---|
| host | engine | `{"id":1,"op":"send","to":"asker","msg":{"from":"caller","msg":21}}` |
| engine | host | `{"id":1,"reply":{"ask":{"box":"plain","fn":"double","args":[21],"tag":0}}}` |
| host | box | `{"id":1,"fn":"double","args":[21]}` |
| box | host | `{"id":1,"reply":42}` |
| host | engine | `{"id":2,"op":"send","to":"asker","msg":{"from":"box","tag":0,"ok":42}}` |
| engine | host | `{"id":2,"reply":{"reply":{"from":"box","tag":0,"ok":42}}}` |
| host | caller | `{"id":7,"reply":{"from":"box","tag":0,"ok":42}}` |

The `id` values between the host, the engine and the box are the host's own.
