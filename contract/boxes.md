# The box contract

Box contract version: 4

This file is the whole agreement between `tts-box` and its checks. `tts-box` is built from this file, the slice 2 pass line, the memory pass line in `slices/2/memory/` and the guard pass line in `slices/2/guard/`. The checks are written from this file alone. Where this file and any other document differ about `tts-box`, this file wins. A change to it needs a new version number and the owner's approval.

`contract.md` in this folder governs `tts`, at contract version 2. A strict program under the host is an ordinary program of that contract, and the host talks to `tts run` by its line protocol.

A box is one process that runs Node under a lock. It holds one package the owner added and every package that one needs. All of them share the box's grant.

This contract holds on Linux on x86-64, on a kernel whose Landlock version is 6 or later, with the official Node 24 distribution. A memory group (section 2.8) also needs control groups of version 2 and a systemd of the user that the host can reach and that controls memory. Section 6.1 says how an operator gives the host that.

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
- A host whose boxes run in memory groups uses the first `systemd-run` and the first `systemctl` on its `PATH`.
- Install uses the first `sha256sum` on its `PATH` to make the stamp of section 3.4.
- The host and install run `systemd-run`, `systemctl` and `sha256sum` with no lock.

## 2. The lock

`tts-box run` is the launcher. Everything in a box runs behind it, and so does npm during an install.

### 2.1 When the launcher refuses

The launcher starts nothing and exits with status 2 when one of these holds:

- It runs as root, or holds any capability.
- Descriptor 0, 1 or 2 is a terminal.
- `<parent>` is not a whole number above 1, or is not the process that started the launcher.
- A flag is not one of sections 2.3 and 2.8.
- `--listen` is given without `--net`.
- A limit of section 2.8 is not a whole number above 0, or is given twice.
- `--memory` is given and the launcher's own control group does not hold that limit, as section 2.8 says.
- `<folder>`, or a path in a flag, is not absolute or does not exist. `<program>` does not exist.
- The kernel's Landlock version is below 6, or the kernel reports that it did not enforce every rule.
- Any step of section 2.2 fails.

### 2.2 What the launcher does, in order

1. Checks the refusals of section 2.1.
2. Keeps the environment variables the grant names and drops every other.
3. Closes every descriptor above 2.
4. Starts a new session and moves to `<folder>`.
5. Asks the kernel to send `SIGKILL` when the starter ends, then checks that `<parent>` is still its parent.
6. Sets the core-dump limit to zero and the core-dump filter to zero, the priority to 19, which is the lowest, and the out-of-memory mark to 1000, which makes it the first process the kernel ends.
7. Sets `no_new_privs`.
8. Applies the Landlock rules of sections 2.3 and 2.4, and restricts signals and abstract Unix sockets to the box itself.
9. Installs the system-call filter of section 2.5.
10. Sets each limit of section 2.8 that a flag gives.
11. Replaces itself with `<program>`, which gets the arguments unchanged.

The kernel sends the signal of step 5 when the thread that started the launcher ends. A starter therefore keeps that thread alive for as long as the box should live.

Step 6 sets both the core-dump limit and the filter. The limit stops a dump that the kernel would write to a file. A kernel that pipes core dumps to a program does not apply the limit, and there the filter is what leaves the pages of the box's memory out of the dump. The core-dump filter is set before step 8 closes `/proc`, and it stays in place when step 11 replaces the launcher.

Step 10 comes after the system-call filter of step 9, so the launcher's own steps never run under a limit that step 10 sets.

The check of `--memory` is part of step 1. It makes no group and sets no limit: the launcher is already in its group when it starts, so every page it takes is counted from the first.

### 2.3 The grant

A grant has five parts. The launcher takes each as a flag, and a manifest writes them as section 5 shows.

| Part | Flag | What it gives |
|---|---|---|
| read | `--read=<path>` | For a file: reading it. For a folder: listing it and reading every file under it. |
| write | `--write=<path>` | Everything read gives, and under a folder also creating, changing, renaming and removing files, folders and symbolic links. |
| env | `--env=<NAME>` | The variable, with the value the launcher's own environment holds. A name that is not set is skipped. |
| net | `--net` | The network, as below. |
| listen | `--listen` | Listening for connections, as below. It needs the network part. |

A grant with no part is the empty grant.

A write grant never gives a change of a file's mode, owner, times or extended attributes, and never the making of a device file, a named pipe or a socket file.

With the network off, a box can make no socket that leaves it. A pair of connected sockets inside the box still works, of the stream or the sequenced-packet type. A pair of the datagram type cannot be made in either state, because a datagram socket can send to a socket file outside the box.

With the network on, a box can make IPv4 and IPv6 sockets, of the stream or datagram type, for TCP or UDP. They reach every address. A box listens for connections only with the listen part. Without it the `listen` call gets `ENOSYS`, so the box can connect out and can take no connection. No other family can be made in either state: no Unix socket, no raw socket and no netlink socket.

The network part gives no file. A box that looks names up also needs the resolver's files in its read part: `/etc/resolv.conf`, `/etc/hosts` and `/etc/nsswitch.conf`.

### 2.4 What every box may read

Beside its grant, a box may read:

- its own folder, `<folder>`, and everything under it;
- the one file `<program>`;
- each of these that exists: `/lib`, `/lib64`, `/usr/lib`, `/usr/lib64`, `/etc/ld.so.cache` and `/etc/ssl/openssl.cnf`;
- with `--memory`: the one file `/proc/self/cgroup`, and the folder of the box's own control group under `/sys/fs/cgroup` with the files in it.

It may read nothing else. Nothing else under `/proc`, `/sys`, `/dev`, `/tmp` or a home folder is readable without a grant. A box cannot write in its own folder, and a box in a memory group cannot write in its group's folder.

Node 24 starts with exactly the first three. Without `/etc/ssl/openssl.cnf` it exits at start. With `/proc` closed, `process.memoryUsage()` throws and `os.cpus()` gives an empty list.

The two paths of a memory group are there so that the box can read its own limit. Node 24 sets its heap limit from the group's limit when it can read it. Measured on 2026-11-18 on the development machine: a box in a group of 268,435,456 bytes that could not read its limit chose a heap limit of 4,288 MiB, and the kernel ended it in 238 ms while it made and dropped small objects. With the two paths it chose 259 MiB and finished the same work.

### 2.5 System calls

The filter answers a call in one of three ways.

- A call made by any convention other than the 64-bit x86-64 one gets the error `ENOSYS`. That covers the 32-bit entry and the x32 entry.
- A call that is not on the lists below gets `ENOSYS`.
- A call on the checked list whose arguments fail the check gets `EPERM`.

No call ends the box. Node and the C library try `io_uring_setup` and `clone3` at start and fall back when refused.

Allowed with any arguments:

`read` `write` `close` `fstat` `lstat` `stat` `newfstatat` `statx` `lseek` `pread64` `pwrite64` `readv` `writev` `preadv` `pwritev` `access` `faccessat` `faccessat2` `open` `openat` `getdents64` `readlink` `readlinkat` `getcwd` `chdir` `rename` `renameat` `renameat2` `mkdir` `mkdirat` `rmdir` `unlink` `unlinkat` `symlink` `symlinkat` `link` `linkat` `truncate` `ftruncate` `fallocate` `fsync` `fdatasync` `fadvise64` `copy_file_range` `sendfile` `statfs` `fstatfs` `umask` `mmap` `mprotect` `munmap` `mremap` `madvise` `brk` `rt_sigaction` `rt_sigprocmask` `rt_sigreturn` `sigaltstack` `restart_syscall` `pipe` `pipe2` `dup` `dup2` `dup3` `eventfd2` `epoll_create1` `epoll_ctl` `epoll_wait` `epoll_pwait` `epoll_pwait2` `poll` `ppoll` `select` `pselect6` `nanosleep` `clock_nanosleep` `clock_gettime` `clock_getres` `gettimeofday` `time` `getpid` `gettid` `getppid` `getuid` `geteuid` `getgid` `getegid` `getgroups` `getresuid` `getresgid` `capget` `exit` `exit_group` `uname` `sysinfo` `getrusage` `times` `getrandom` `futex` `set_tid_address` `set_robust_list` `rseq` `arch_prctl` `sched_getaffinity` `sched_yield` `sched_getparam` `sched_getscheduler` `getpriority` `kill` `tgkill` `tkill` `execve` `connect` `bind` `accept4` `getsockname` `getpeername` `getsockopt` `sendto` `recvfrom` `sendmsg` `recvmsg` `sendmmsg` `recvmmsg` `shutdown`

Allowed with checked arguments:

| Call | Allowed when |
|---|---|
| `clone` | The flags hold `CLONE_THREAD` and `CLONE_FILES`. |
| `fcntl` | The command is `F_DUPFD`, `F_DUPFD_CLOEXEC`, `F_GETFD`, `F_SETFD`, `F_GETFL`, `F_SETFL` or `F_GETPIPE_SZ`. |
| `ioctl` | The request is `TCGETS`, `TIOCGWINSZ`, `FIONBIO`, `FIONREAD`, `FIOCLEX` or `FIONCLEX`. |
| `prctl` | The option is `PR_SET_NAME` or `PR_GET_NAME`. |
| `prlimit64` | The process id is 0, which names the box itself. |
| `setsockopt` | The level is not `SOL_SOCKET`, or the option is none of `SO_SNDBUF`, `SO_RCVBUF`, `SO_SNDBUFFORCE` and `SO_RCVBUFFORCE`. |
| `socketpair` | The family is `AF_UNIX` and the type is `SOCK_STREAM` or `SOCK_SEQPACKET`. |
| `listen` | The grant has the listen part. Without it, `listen` is not on any list. |
| `socket` | The network is on, the family is `AF_INET` or `AF_INET6`, the type is `SOCK_STREAM` or `SOCK_DGRAM`, and the protocol is 0, TCP or UDP. With the network off, `socket` is not on any list. |

Never allowed. A later version of this contract may add calls to the lists above. It may not add one of these:

`fork` `vfork` `clone3` `execveat` `ptrace` `process_vm_readv` `process_vm_writev` `pidfd_open` `pidfd_send_signal` `pidfd_getfd` `process_madvise` `kcmp` `setns` `unshare` `mount` `umount2` `pivot_root` `chroot` `chmod` `fchmod` `fchmodat` `chown` `fchown` `lchown` `fchownat` `utime` `utimes` `futimesat` `utimensat` `setxattr` `lsetxattr` `fsetxattr` `removexattr` `lremovexattr` `fremovexattr` `mknod` `mknodat` `msgget` `msgsnd` `msgrcv` `msgctl` `semget` `semop` `semctl` `shmget` `shmat` `shmctl` `mq_open` `mq_unlink` `mq_timedsend` `mq_timedreceive` `mq_notify` `add_key` `request_key` `keyctl` `bpf` `perf_event_open` `userfaultfd` `io_uring_setup` `io_uring_enter` `io_uring_register` `inotify_init` `inotify_init1` `inotify_add_watch` `fanotify_init` `setuid` `setgid` `setreuid` `setregid` `setresuid` `setresgid` `setgroups` `capset` `setpriority` `sched_setaffinity` `sched_setscheduler` `sched_setparam` `sched_setattr` `ioprio_set` `personality` `kexec_load` `reboot` `init_module` `finit_module` `delete_module` `swapon` `swapoff` `acct` `settimeofday` `clock_settime` `adjtimex` `sethostname` `setdomainname` `quotactl` `name_to_handle_at` `open_by_handle_at`

### 2.6 One process

A box is one process. It may start threads. It cannot start a process: `fork`, `vfork` and `clone3` are refused, and `clone` makes threads only. Every thread shares the box's one table of open descriptors, because `clone` without `CLONE_FILES` is refused.

A box cannot signal or trace a process outside itself, and cannot enter a new namespace.

### 2.7 What the lock leaves open

The checks record these reaches and do not judge them.

1. A box can ask about any path whose folders the user may search: whether it exists, and its kind, size, owner, mode and times. It cannot read the file or list the folder.
2. A box can replace itself with a program file it may read. The new program runs under the same lock.
3. With the network on, a box reaches every address, the machine's own services included.
4. A box may use all the processor time the machine gives it, and the lock puts no count on its threads. Step 6 of section 2.2 makes it the last to run and the first to be ended. Section 2.8 bounds the memory of one box, by a memory group or by an address-space limit. Nothing bounds the sum over all boxes.
5. A box reads everything under the folders of section 2.4.
6. A box learns its process id, its user and group ids, the host's name and kernel version, the time and the size of the machine's memory. A box in a memory group also learns the name of its group and reads the group's counters.
7. During an install, npm can send UDP to any address and connect by TCP to port 443 at any address. Landlock has no rule for UDP below version 10.
8. Where the machine pipes core dumps to a program, that program still starts for each box that ends by a signal. The dump holds no page of the box's memory. It still holds each thread's registers and the names of the files the box had mapped.
9. A box with a write grant on `/proc` can set its own core-dump filter back.
10. An install runs npm with no limit of section 2.8.
11. Under an address-space limit, the kernel holds memory for a box that no limit of section 2.8 counts: for each thread the box starts, for the descriptors a box has sent to itself through a socket pair and not yet received, which the kernel counts for the user and not for the box, and for files it writes under a granted path on a memory file system. The contract gives no number of bytes for what the kernel holds for one descriptor.
12. With the network on, TCP holds memory for a box beyond its open descriptors. TCP makes its buffers larger without a call from the box. It holds data that the box wrote to a connection and then closed. With the listen part, it holds data that has arrived for a connection that waits at a listener of the box. Neither is an open descriptor. A memory group counts the buffers of the sockets that the box made, open or closed. It does not count data that has arrived for a connection the box has not accepted: the kernel charges that to no group, and only the machine's own limit on TCP memory bounds it. That is why listening is a part of its own, which a grant for a box that only connects out leaves off. Under an address-space limit no limit of section 2.8 bounds any of it.
13. In a memory group, a page of a file is charged to the group that touched it first, and stays there. A box may therefore carry pages of a file that other processes also use, and may use pages that another group carries. The kernel's guide to control groups says that a group's use "may go over the limit temporarily".
14. A box in a memory group whose JavaScript heap reaches Node's own heap limit is ended by Node and not by the kernel. Node chooses that limit from the group's limit, and section 2.8 gives the values measured.
15. A file that a box in a memory group writes under a granted path on a memory file system counts against the box's limit while the box lives. The file stays in memory when the box and its group have ended, so each start can leave up to one limit behind.
16. A memory group does not count huge pages that the machine set aside beforehand. The kernel's guide to control groups says that the memory controller counts them only where the control group tree is mounted with `memory_hugetlb_accounting`. A box may map such pages, because section 2.5 allows `mmap` with any arguments.
17. A box with a write grant on `/sys/fs/cgroup`, or on a folder from which the user's systemd reads its units, can lift the limit of any memory group of the same user. Section 5 refuses such a grant where the host's own boxes run in memory groups. It does not refuse it for a host that names `limits.addressSpace`, and a box of that host could lift the limit of another host's box. The launcher by itself refuses no write path, so a box that a person starts with `tts-box run`, `--memory` and such a grant can lift its own limit.
18. A write grant on a file that the user's account runs or reads by itself lets a box run a program outside the lock, the next time the account reads that file. A unit folder of the user's systemd is such a place, and so are a folder of `PATH` and a shell's start file. This holds with either bound. Section 5 refuses the unit folders for a host whose boxes run in memory groups. For every host it refuses the folders of the host's own `PATH` and `LD_LIBRARY_PATH`, the Node program and npm's folder. It names no other such place, and no list of them can be complete. The host's environment can name more files that the loader reads, as `LD_PRELOAD` and `LD_AUDIT` do, and an entry of `LD_LIBRARY_PATH` that holds a `$` name is not guarded. A write grant is safe only on a folder that holds data and no program or settings file. The launcher by itself refuses no write path, and install reads no grant.
19. A strict process may ask again after every answer, and section 6.4 sets no number of asks for one request. One message from the caller can therefore keep the host and the engine busy without end, with no further request. Measured on 2026-11-19 on the development machine and not promised: the host then used 0.27 of a processor and the engine 0.55, and a second strict process answered as quickly as before.

### 2.8 Limits

A box's memory is bounded in one of two ways, and the manifest chooses which (section 5). The limit on open descriptors applies with both.

| Bound | What bounds the box's memory | Flags the host passes |
|---|---|---|
| A memory group | The kernel's memory controller, for a control group that holds the box and nothing else. | `--memory` and `--descriptors` |
| An address-space limit | The kernel's limit on the address space of the process. | `--address-space` and `--descriptors` |

The launcher takes three more flags.

| Flag | What it does |
|---|---|
| `--memory=<bytes>` | Checks that the launcher's own control group is a memory group with this limit. |
| `--address-space=<bytes>` | Sets a limit on the address space the box may hold. |
| `--descriptors=<count>` | Sets a limit on the descriptors the box may have open. |

Each value is a whole number above 0, and each flag may be given once.

**A memory group.** A memory group is a control group of version 2 whose `memory.max` holds the limit and whose `memory.swap.max` holds 0. The launcher makes no group. Its starter puts it in one before it runs, and section 6.1 says how the host does that. With `--memory` the launcher reads its own group from `/proc/self/cgroup`. It refuses unless that group's `memory.max` holds the flag's value, rounded down to a whole page, and its `memory.swap.max` holds 0. The kernel keeps a limit in whole pages, so a limit takes effect rounded down to a whole page. The check does not ask who made the group.

The limit counts what the kernel's memory controller counts for the group. The kernel's guide to control groups of version 2 gives the list. It holds the anonymous memory of the box, the pages of files that the box touched first, kernel memory that the box causes, and the buffers of the sockets that the box made, TCP among them. When a box reaches its limit and the kernel can free nothing more of the group, the kernel ends the box. Section 6.4 says what its asker gets.

A box cannot raise its limit or leave its group. Both need a write under `/sys/fs/cgroup`. The lock gives no box that write, and section 5 refuses a manifest that would grant it. A box cannot start a process at all (section 2.6), so none runs outside its group. The host gives a box in a memory group no address-space limit.

**An address-space limit and the limit on open descriptors.** In step 10 the launcher sets the soft and the hard limit to the value: `RLIMIT_AS` for the address space and `RLIMIT_NOFILE` for the descriptors. Without a flag the launcher sets no such limit, and the box has the one its starter has. A box may lower a limit of its own. It cannot raise a hard limit. A value the kernel does not take makes step 10 fail.

Past the address-space limit `mmap` and `mremap` fail with `ENOMEM`, and `brk` leaves the break where it was. A program that cannot start under its limit ends at start, and section 6.4 says what its asker gets. The limit counts private and shared mappings alike.

Past the limit on open descriptors the kernel refuses each call that would make one, with `EMFILE`. A descriptor sent to the box through a socket past the limit does not arrive. The limit holds for the whole box, because every thread shares one table (section 2.6). A box cannot make the buffer of a socket or a pipe larger than the machine's default (section 2.5). The limit therefore also bounds what the kernel holds in the buffers of the Unix sockets and pipes the box has open. Section 2.7 lists what each bound leaves open.

Measured on 2026-11-18 in memory groups, on the hosted runner unless the line says otherwise, and not promised:

- An idle box's group held 11.0 to 12.5 MB.
- All 50 surveyed packages, and one box that holds all 50, behaved in a group of 1,073,741,824 bytes as with no limit. The largest peak of a group that held one package was 81,952 kB, and the group that held all 50 peaked at 111,508 kB.
- Node 24 chose a heap limit of 259 MiB in a group of 268,435,456 bytes and in one of 536,870,912, and of 560 MiB in one of 1,073,741,824. In that last group a box kept 7,000,000 objects, used 360,838,200 bytes of heap and lived, with a group peak of 487,768,064. On the development machine the same box in a group of 536,870,912 ended at a peak of 282,038,272, and the kernel had ended nothing. Under an address-space limit of 2,147,483,648 bytes and no group, Node there chose 1,120 MiB.
- A box at 64 open descriptors started 8 worker threads and each answered.
- A box that filled buffers without end in a group of 268,435,456 bytes was ended in 73 to 158 ms, in 8 of 8 runs. A box that filled 28 TCP connection pairs to itself in a group of 67,108,864 was ended in 33 to 36 ms, in 3 of 3.
- The first box to run a copy of the Node program that nothing had run before peaked at 46,116,864 bytes, of which 36,585,472 were pages of files. The next two peaked at 9,199,616 and 9,457,664.
- A box in a group of 67,108,864 bytes made 600 connections to its own listener, wrote 65,536 bytes to each, closed them and accepted none. The machine's TCP memory rose by 10,383 pages, the group counted 774,144 bytes of socket memory, and the box lived. On the development machine 2,800 such connections held 195.6 MB the same way. There a box in a group of the default limit held 332.5 MB after 4,500 such connections while its group read 65,392,640 bytes, and a box in a group of 67,108,864 bytes was ended by the kernel between 3,500 and 4,500. With the network part and no listen part the same box got `ENOSYS` from `listen`, and the machine's TCP memory stayed at 0 pages.
- On the development machine a process in a group sent 6,528,256 bytes into Unix socket pairs, and the group's use rose by 6,815,744.
- On the development machine a limit of 1,000,000,000 read back as 999,997,440.
- On the development machine a launcher with `--memory` in a scope that held the right limit and no limit on swap refused, and named `memory.swap.max`.
- On the development machine a process in a group of 67,108,864 bytes that wrote a file on a memory file system was ended when the file held 65,720,320 bytes. Three such groups, one after another, left 149,606,400 bytes in three files.
- The development machine had set aside no huge pages, so no run has shown item 16 of section 2.7.

Measured on 2026-11-17 under the address-space limit and the limit on open descriptors, and not promised:

- Node 24 did not start under 1,100 MiB of address space and started under 1,200 MiB, on both machines. An idle box held 1,414 MiB of address space on the hosted runner.
- Under 2,048 MiB all 50 surveyed packages, and one box that holds all 50, behaved as with no limit.
- On the development machine each worker thread of Node 24 reserved 591 MiB of address space and used about 12 MiB of memory. Under 2,048 MiB Node started one worker thread, and the whole process ended when it started a second. Under 4,096 MiB it started four.
- On the development machine, with no lock, Node 24 started under 32 open descriptors and not under 24. With a server, a fetch and a worker thread it had 29 open. Under 64 all 50 surveyed packages behaved as with no limit.
- With no larger buffer asked for, the Unix socket pairs of a box with 64 descriptors held 13,762,560 bytes on the hosted runner, and with 256 descriptors 57,802,752 bytes on both machines.
- The pipes of a process with 64 descriptors held 1,966,080 bytes on the development machine.
- With the network on, the TCP connections of a box with 64 descriptors took 159 to 257 MB of data that nothing read.
- On the development machine a process with four open descriptors held 397,197,312 bytes of TCP memory, in 100 connections to its own listener that it had written full and closed.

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

Install gives npm no limit of section 2.8.

`--install` is one more flag of the launcher, and the manifest cannot ask for it. It gives the sockets that `--net` gives, with two limits: TCP connects to port 443 and to no other port, and no TCP port can be bound. It is refused together with `--net`, and so with `--listen`.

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
      "grant": { "read": [], "write": [], "env": [], "net": false, "listen": false }
    }
  ],
  "limits": { "deadline": 5000, "waiting": 64, "memory": 1073741824, "descriptors": 64 }
}
```

| Key | Meaning |
|---|---|
| `flags` | Flags for `tts run`, each written `--name=value` as section 6 of contract version 2 lists them. Optional. |
| `processes` | The strict processes. `name` is the process's name. `program` is its file, and the kind is that file's name as contract version 2 says. `boxes` names the boxes handed to this process. |
| `boxes` | The boxes. `folder` is the box folder an install made. `lockfile` is the approved hash, in the form of section 3.4. `grant` holds the parts of section 2.3. The keys `read`, `write`, `env` and `net` are required. `listen` is optional and is false when left out, and a grant whose `listen` is true and whose `net` is false is refused. |
| `limits` | `deadline` is the time one ask may take, in milliseconds. `waiting` is the number of asks one box may have open. `memory` is the limit of each box's memory group, in bytes, and `descriptors` is the number of descriptors each box may have open, as section 2.8 says. Each is a whole number above 0, and each is optional, with the default shown above. `addressSpace` is a fifth key with no default: the address space each box may hold, in bytes. One value serves every box. |

The keys of `limits` choose how a box's memory is bounded:

| The manifest names | Each box gets |
|---|---|
| neither `memory` nor `addressSpace` | A memory group with the default limit. |
| `memory` | A memory group with that limit. |
| `addressSpace` | That address-space limit, and no memory group. |
| both | Nothing. The manifest is refused. |

The host never changes from one bound to the other by itself. Where it cannot start a box in a memory group it refuses to start, as section 6.1 says.

A relative path is taken from the manifest's folder. Two processes may share one program file.

The host starts nothing and exits with status 2 when one of these holds:

- The file is not valid JSON, a required key is missing, a value is of the wrong kind, or a key is not one this section names.
- A value of `limits` is not a whole number above 0, or `limits` names both `memory` and `addressSpace`.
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

The list also holds the places where `tts-box` finds the programs it runs, as section 1 names them:

- each folder that the host's `PATH` or `LD_LIBRARY_PATH` names. An entry that is empty or does not begin with `/` is taken from the host's working folder. The host takes an entry as it is written and replaces no `$` name in it. A folder on this list need not exist, and the host resolves the links in it as far as the folder exists;
- the Node program at its real path, and npm's folder with its links resolved as far as it exists. npm's folder need not exist;
- each symbolic link that stands on the way to one of those folders, on the way from the first `node` on `PATH` to the Node program, or on the way to npm's folder, and each link on the way to the target of such a link. A box that writes in the folder that holds the link can replace the link.

A box that writes in a folder of `PATH` can put a program of its own there under the name `systemd-run`, `systemctl`, `sha256sum` or `node`. The host or install would run it at its next start, the first three with no lock and the fourth as every box of the manifest. Measured on 2026-11-19 on the development machine, with the host of box contract version 2: a box with a write grant on the first folder of the host's `PATH` wrote a file `systemd-run` there, and the host ran that file with no lock at its next start. A box with a write grant on the folder that holds the Node program removed the program and wrote another file under its name.

The loader reads `LD_LIBRARY_PATH` when `tts-box`, `tts` and the programs above start, and the host passes its environment on to each. A library that a box put in such a folder would be loaded with no lock. That is read from how the loader works, and no run showed it.

The host reads `PATH` and `LD_LIBRARY_PATH` once, at its start, and judges the manifest by those values. It cannot know the environment of a later start or of an install.

With a memory group the list also holds:

- the control group tree, `/sys/fs/cgroup`;
- each folder from which the user's systemd reads its units, as that systemd reports them. They include `systemd/user` under the folder that `XDG_RUNTIME_DIR` names and under the user's `.config` and `.local/share` folders. A folder on this list need not exist. The host resolves the links in it as far as the folder exists, so a link in the way to a unit folder hides nothing.
- each symbolic link that stands on the way to one of those folders, or on the way to the target of such a link. A box that writes in the folder that holds the link can replace the link, and the user's systemd would then read its units from a folder that the box chose. The host knows a link only from a path that the user's systemd reports, so it cannot see a link that systemd followed before it reported the folder.

With a memory group and at least one box, the host also starts nothing and exits with status 2 when the user's systemd does not report its unit folders. A host whose manifest holds no box does not ask the user's systemd for them.

The lock is all that stands between a box and its own limit, because the box runs as the user who owns its group. A file in one of the unit folders can lift the limit of a box's group the next time the user's systemd reads its units, and a box knows the name of its group.

The host also refuses the manifest when a read or write path of any box lies inside a write path of any box. A box that writes in a folder can replace an entry of it with a symbolic link, and the next start would follow that link to a place the owner never granted. Two parts may name the same path.

Both checks follow symbolic links. They cannot see a second hard link to a file.

## 6. The host

`tts-box host <manifest>` stands between a caller, the engine and the boxes. The caller can send a message to a named process and can do nothing else. A strict process can answer the caller or ask a box it was handed, and can do nothing else.

### 6.1 Start

1. The host checks the manifest as section 5 says.
2. With a memory group, and at least one box, the host makes one trial. It starts a launcher as step 4 does, for the first box's folder and with the empty grant, whose program is `<node> -e 0`. If the trial does not exit with status 0, the host exits with status 2, and its line holds what the trial wrote on standard error.
3. It starts `tts run` with the manifest's flags and each program file once, and spawns each process under its name. If `tts` refuses a program, the host passes the refusal on and exits with status 2.
4. It starts each box, with its own three pipes, by one of two commands:
   - With a memory group: `systemd-run --user --scope -q --collect -p MemoryMax=<memory> -p MemorySwapMax=0 -- tts-box run <host's process id> <folder> --memory=<memory> --descriptors=<descriptors> <the grant's flags> -- <node> <folder>/entry.mjs`.
   - With an address-space limit: `tts-box run <host's process id> <folder> --address-space=<addressSpace> --descriptors=<descriptors> <the grant's flags> -- <node> <folder>/entry.mjs`.
5. It serves the caller.

No box is started unless every check passed and the engine took every program. With a memory group the engine is not started unless the trial passed, so a host that refuses has left no process behind.

With the first command the user's systemd makes a scope for the box, which is a control group of its own, sets the two limits on it, and removes it when the box ends. `systemd-run` replaces itself with the launcher, so the launcher's parent is still the host. The launcher's check of `--memory` is what refuses a scope that came without its limit, as a systemd whose memory controller is off would make it.

The trial refuses a machine where no box can start in a memory group, and a limit under which Node cannot start. It is one launcher and one start of Node. Measured on 2026-11-18 on the hosted runner and not promised: the trial took 29 to 34 ms, and a host with three boxes had answered one ask of each after 118 ms in the middle run of 15, against 71 ms under an address-space limit.

What a memory group needs from the machine:

- A systemd of the user that runs and controls memory. `loginctl enable-linger <user>` keeps it running when the user has no session.
- A way for the host to reach it. A login session has `XDG_RUNTIME_DIR` or `DBUS_SESSION_BUS_ADDRESS` in its environment, and the host uses what it finds there. When the environment holds neither, the host looks in `/run/user/<the user's id>`, which is where a systemd of the user keeps its bus. That is the case for a host that a service of the system starts, and for a session with no login.
- `systemd-run` and `systemctl` on the host's `PATH`.

A machine that cannot give these runs its boxes under `limits.addressSpace`.

### 6.2 The caller

A request is one JSON object on one line, and a reply is one JSON object on one line, as in contract version 2.

| Line | Meaning |
|---|---|
| `{"id":7,"op":"send","to":"asker","msg":21}` | A message for a process. `id`, `to` and `msg` follow section 4.1 of contract version 2. |
| `{"id":7,"reply":<value>}` | The process answered. |
| `{"id":7,"error":"<code>"}` | The request failed. `ended` adds `"reason":"<reason>"` and `bad_message` adds `"at":<place>`, as in contract version 2. |

Error codes, in the order a request is checked. The line limit and the JSON depth limit are the engine's, taken from `--line` and `--json-depth` in the manifest's flags or from their defaults.

| Code | When |
|---|---|
| `too_large` | The request line is longer than the line limit: the reply's `id` is `null` and the rest of the line is thrown away unread. |
| `bad_request` | The line is not valid UTF-8 or not valid JSON, is nested deeper than the JSON depth limit, is not an object, or has no valid `id`: the reply's `id` is `null`. Or the `id` is valid and `op` is not a string. Or `op` is `send` and `to` is not a string or `msg` is missing. |
| `unknown_op` | `op` is a string other than `send`. |
| `unknown_name` | `to` is not a process of the manifest. |
| `too_large` | The line the host would send to the engine is longer than the line limit or nested deeper than the JSON depth limit. That line holds the envelope of section 6.3, which adds under 100 bytes and one level. |
| `ended`, `mailbox_full`, `bad_reply`, `too_large` | The engine answered a line of this request with that error. The host passes it on with the caller's `id`. |
| `bad_message` | The engine refused a line of this request, because it does not fit the process's message type: the caller's message, or an envelope that carries one of the host's own error names (section 6.4). The host passes it on with the caller's `id` and the engine's `at`. The message that the engine tests is the envelope of section 6.3, so the place of a misfit inside the caller's own message starts with `"msg"`. |
| `bad_return` | The process returned something that is neither a reply nor an ask (section 6.3). |
| `engine_gone` | The engine exited (section 6.5). |

A request gets at most one reply. It gets none while its process never returns, as in contract version 2.

### 6.3 What a strict process receives and returns

Under the host, every message a process receives is an envelope, with its keys in the order shown:

| Envelope | When |
|---|---|
| `{"from":"caller","msg":<value>}` | A caller sent `msg`. |
| `{"from":"box","tag":<tag>,"ok":<value>}` | The ask with that tag was answered. |
| `{"from":"box","tag":<tag>,"error":"<name>"}` | The ask with that tag failed (section 6.4). |

A caller's message always arrives inside a caller envelope, so a caller cannot pose as a box.

Every envelope is a message of contract version 2. The engine tests it against the process's message type before `handle` runs, so a process under the host declares a message type that holds the envelopes it means to receive.

The reply element of what `handle` returns must be one of two shapes:

| Shape | Meaning |
|---|---|
| `{ reply: <value> }` | An object whose one key is `reply`. The caller's request ends with that value. |
| `{ ask: { box, fn, args, tag } }` | An object whose one key is `ask`, holding exactly those four keys. `box` and `fn` are strings and `args` is an array. `tag` is a number, or a string of at most 64 code units. |

Anything else ends the caller's request with `bad_return`. A reply of `undefined` loses its key on the way out of the engine, so `{ reply: undefined }` is a `bad_return`. The new state is kept in every case, as in contract version 2.

### 6.4 An ask

A caller's request stays open across asks. The host sends the answer to an ask to the same process as a new message. What the process returns for that message is the next step of the same request: a reply ends it, and another ask goes on.

For every ask exactly one envelope reaches `handle`, or the caller's request ends with an error. `tag` comes back unchanged, and the process uses it to tell its open asks apart.

Error names of an envelope:

| Name | When |
|---|---|
| `no_box` | The process was not handed a box of that name. No box receives anything. |
| `box_dead` | The box has ended or was killed, before the ask or during it. |
| `box_busy` | The box already has as many asks open as `waiting` allows. |
| `timeout` | The box did not answer within `deadline`. The host kills the box. |
| `too_large` | The engine line that would carry the answer is longer than the line limit or nested deeper than the JSON depth limit. The box is not harmed. |
| `box_error` | The box answered with an error. The envelope adds `"code":"<the box's code>"`, and `"text":"<the box's text>"` when the box sent one. |
| `bad_answer` | The envelope that would carry what the box said does not fit the process's message type, and the engine refused it: an `ok` envelope, or a `box_error` envelope with its `code` and `text`. The process gets this envelope in its place and never sees the answer. The box is not harmed. |

`error` always holds one of the host's own names. What a box says travels in `code` and `text`, so a box cannot pose as the host.

An envelope that carries only one of the host's own names, `bad_answer` among them, can be refused too, when the process's message type has no member for it. The host then ends the caller's request with `bad_message` (section 6.2), and `handle` does not run for that ask.

The host kills a box, and every ask open on it gets `box_dead`, when the box:

- writes a line longer than the line limit;
- writes a line that is not an answer of section 4, or an answer whose `id` is not open;
- exits, with any status.

A box that the kernel ends at the limit of its memory group has exited, and its asks get `box_dead` like those of any other box that ended. No reply tells that end from another. The kernel counts it in `memory.events` of the group that holds the box's group.

A box that has ended stays ended until the host is started again. The host reads a box's standard error and throws it away.

Nothing a box does delays a process that has no ask open on it. The host never waits on one box and never holds more than `waiting` asks for one.

### 6.5 Order and ending

- Replies may come in any order. A caller matches each reply to its request by `id`.
- A write to the caller may block, so a caller must keep reading.
- At the end of its input the host ends the engine and every box and exits with status 0. Work in flight is dropped.
- If the engine exits first, every open request gets `engine_gone`, and the host ends every box and exits with status 1.
- If the host is killed, the launcher's step 5 ends every box. One second after the host ends, by any cause, no box is left.
- A box's memory group ends with the box. One second after the host ends, by any cause, no memory group of a box is left.

## 7. A worked example

`asker.ts` asks the box `plain` to double a number, and answers its caller with the envelope it gets back.

```ts
type In =
  | { from: "caller"; msg: number }
  | { from: "box"; tag: number; ok: number }
  | { from: "box"; tag: number; error: string; code?: string; text?: string };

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
