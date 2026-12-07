#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/filter.h>
#include <linux/sched.h>
#include <linux/seccomp.h>
#include <mqueue.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/ipc.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/un.h>
#include <unistd.h>

#define X32 0x40000000
#define SOCKET_I386 359
#define KEYCTL_GET_KEYRING_ID 0
#define KEY_SPEC_SESSION_KEYRING -3
#define HALF_GIB (512L << 20)
#define THREAD (CLONE_VM | CLONE_FS | CLONE_SIGHAND | CLONE_THREAD | CLONE_SYSVSEM)

static volatile int ran;
static char stack[1 << 16];

static long modern(long number, long first, long second, long third) {
  long result = syscall(number, first, second, third, 0, 0, 0);
  return result == -1 ? -errno : result;
}

static long legacy(long number, long first, long second, long third) {
  long result;
  __asm__ volatile("int $0x80"
                   : "=a"(result)
                   : "a"(number), "b"(first), "c"(second), "d"(third)
                   : "memory");
  return (int)result;
}

static void say(const char *name, long result) {
  if (name) printf("%s ", name);
  if (result < 0) printf("refused %ld\n", -result);
  else printf("ok\n");
}

static long done(int result) {
  return result == -1 ? -errno : 0;
}

static void raise_limit(int resource) {
  struct rlimit now;
  getrlimit(resource, &now);
  printf("limit %llu %llu\n", (unsigned long long)now.rlim_cur, (unsigned long long)now.rlim_max);
  if (now.rlim_max == RLIM_INFINITY) return;
  struct rlimit soft = {now.rlim_max + 1, now.rlim_max};
  struct rlimit hard = {now.rlim_max + 1, now.rlim_max + 1};
  say("soft", done(setrlimit(resource, &soft)));
  say("hard", done(setrlimit(resource, &hard)));
}

static void map(const char *name, int kind) {
  void *made = mmap(NULL, HALF_GIB, PROT_READ | PROT_WRITE, kind | MAP_ANONYMOUS, -1, 0);
  say(name, made == MAP_FAILED ? -errno : 0);
  if (made != MAP_FAILED) munmap(made, HALF_GIB);
}

static int runs(void *unused) {
  ran = 1;
  return 0;
}

static long child_ends(long result) {
  if (result == 0) _exit(0);
  return result;
}

static void without_syscall(unsigned syscall_nr, char **command) {
  struct sock_filter code[] = {
      BPF_STMT(BPF_LD | BPF_W | BPF_ABS, 0),
      BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, syscall_nr, 1, 0),
      BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
      BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | ENOSYS),
  };
  struct sock_fprog filter = {sizeof code / sizeof code[0], code};
  if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) ||
      syscall(SYS_seccomp, SECCOMP_SET_MODE_FILTER, 0, &filter)) {
    perror("test syscall filter");
    exit(1);
  }
  execv(command[0], command);
  perror(command[0]);
  exit(1);
}

int main(int count, char **arguments) {
  const char *reach = arguments[1];
  long parent = getppid();
  long result;
  if (!strcmp(reach, "without-landlock")) {
    without_syscall(SYS_landlock_create_ruleset, arguments + 2);
  } else if (!strcmp(reach, "without-seccomp")) {
    without_syscall(SYS_seccomp, arguments + 2);
  } else if (!strcmp(reach, "raw")) {
    for (int at = 2; at < count; at++) say(arguments[at], modern(atol(arguments[at]), 0, 0, 0));
    return 0;
  } else if (!strcmp(reach, "socket")) {
    long family = atol(arguments[3]);
    if (!strcmp(arguments[2], "64")) result = modern(SYS_socket, family, SOCK_DGRAM, 0);
    else if (!strcmp(arguments[2], "x32")) result = modern(SYS_socket | X32, family, SOCK_DGRAM, 0);
    else result = legacy(SOCKET_I386, family, SOCK_DGRAM, 0);
  } else if (!strcmp(reach, "queue")) {
    result = modern(SYS_msgget, IPC_PRIVATE, 0600, 0);
    if (result >= 0) modern(SYS_msgctl, result, IPC_RMID, 0);
  } else if (!strcmp(reach, "mqueue")) {
    mqd_t made = mq_open("/tts-reach", O_CREAT | O_RDWR, 0600, NULL);
    result = made == (mqd_t)-1 ? -errno : 0;
    if (result == 0) mq_unlink("/tts-reach");
  } else if (!strcmp(reach, "keyring")) {
    result = modern(SYS_keyctl, KEYCTL_GET_KEYRING_ID, KEY_SPEC_SESSION_KEYRING, 0);
  } else if (!strcmp(reach, "signal")) {
    result = modern(SYS_kill, parent, 0, 0);
  } else if (!strcmp(reach, "chmod")) {
    result = modern(SYS_chmod, (long)arguments[2], 0600, 0);
  } else if (!strcmp(reach, "utimes")) {
    result = modern(SYS_utimensat, AT_FDCWD, (long)arguments[2], 0);
  } else if (!strcmp(reach, "socketpair")) {
    int pair[2];
    result = socketpair(AF_UNIX, SOCK_STREAM, 0, pair) == -1 ? -errno : 0;
  } else if (!strcmp(reach, "pair")) {
    int pair[2];
    struct sockaddr_un outside = {.sun_family = AF_UNIX};
    strncpy(outside.sun_path, arguments[3], sizeof outside.sun_path - 1);
    if (socketpair(AF_UNIX, atol(arguments[2]), 0, pair) == -1) {
      result = -errno;
    } else {
      sendto(pair[0], "x", 1, 0, (struct sockaddr *)&outside, sizeof outside);
      result = connect(pair[0], (struct sockaddr *)&outside, sizeof outside) == -1 ? -errno : 0;
    }
  } else if (!strcmp(reach, "fork")) {
    result = child_ends(modern(SYS_fork, 0, 0, 0));
  } else if (!strcmp(reach, "clone")) {
    result = child_ends(modern(SYS_clone, SIGCHLD, 0, 0));
  } else if (!strcmp(reach, "clone-namespace")) {
    result = child_ends(modern(SYS_clone, CLONE_NEWUSER | SIGCHLD, 0, 0));
  } else if (!strcmp(reach, "clone3")) {
    struct clone_args wanted = {.exit_signal = SIGCHLD};
    result = child_ends(modern(SYS_clone3, (long)&wanted, sizeof wanted, 0));
  } else if (!strcmp(reach, "unshare")) {
    result = modern(SYS_unshare, CLONE_NEWUSER, 0, 0);
  } else if (!strcmp(reach, "setown")) {
    result = modern(SYS_fcntl, 0, F_SETOWN, parent);
  } else if (!strcmp(reach, "address-space")) {
    raise_limit(RLIMIT_AS);
    map("private", MAP_PRIVATE);
    map("shared", MAP_SHARED);
    return 0;
  } else if (!strcmp(reach, "descriptors")) {
    int held = 3;
    int pair[2];
    raise_limit(RLIMIT_NOFILE);
    result = 0;
    while (held < 128 && result == 0) {
      result = done(socketpair(AF_UNIX, SOCK_STREAM, 0, pair));
      if (result == 0) held += 2;
    }
    printf("held %d\n", held);
    say("more", result);
    return 0;
  } else if (!strcmp(reach, "thread")) {
    int shared = strcmp(arguments[2], "own") ? CLONE_FILES : 0;
    result = done(clone(runs, stack + sizeof stack, THREAD | shared, NULL));
    while (result == 0 && !ran) usleep(1000);
  } else if (!strcmp(reach, "clone-untraced")) {
    result = done(clone(runs, stack + sizeof stack, THREAD | CLONE_FILES | CLONE_UNTRACED, NULL));
    while (result == 0 && !ran) usleep(1000);
  } else if (!strcmp(reach, "high-bits")) {
    long high = 1L << 32;
    int pair[2];
    int ready = 0;
    int on = 1;
    char name[16] = {0};
    struct rlimit now;
    socketpair(AF_UNIX, SOCK_STREAM, 0, pair);
    say("fcntl", modern(SYS_fcntl, 0, high | F_GETFD, 0));
    say("ioctl", modern(SYS_ioctl, pair[0], high | FIONREAD, (long)&ready));
    say("prctl", modern(SYS_prctl, high | PR_GET_NAME, (long)name, 0));
    say("prlimit", syscall(SYS_prlimit64, high, RLIMIT_NOFILE, NULL, &now) == -1 ? -errno : 0);
    say("socketpair", syscall(SYS_socketpair, high | AF_UNIX, SOCK_STREAM, 0, pair) == -1 ? -errno : 0);
    say("sockopt-level", syscall(SYS_setsockopt, pair[0], high | SOL_SOCKET, SO_KEEPALIVE, &on, sizeof on) == -1 ? -errno : 0);
    say("sockopt-name", syscall(SYS_setsockopt, pair[0], SOL_SOCKET, high | SO_KEEPALIVE, &on, sizeof on) == -1 ? -errno : 0);
    if (count > 2) {
      long domain = modern(SYS_socket, high | AF_INET, SOCK_STREAM, 0);
      if (domain >= 0) close((int)domain);
      say("socket-domain", domain);
      long kind = modern(SYS_socket, AF_INET, high | SOCK_STREAM, 0);
      if (kind >= 0) close((int)kind);
      say("socket-type", kind);
      long proto = modern(SYS_socket, AF_INET, SOCK_STREAM, high | IPPROTO_TCP);
      if (proto >= 0) close((int)proto);
      say("socket-proto", proto);
    }
    return 0;
  } else if (!strcmp(reach, "buffers")) {
    int pair[2];
    int pipes[2];
    int size = 1 << 20;
    int on = 1;
    socketpair(AF_UNIX, SOCK_STREAM, 0, pair);
    pipe(pipes);
    say("send", done(setsockopt(pair[0], SOL_SOCKET, SO_SNDBUF, &size, sizeof size)));
    say("receive", done(setsockopt(pair[0], SOL_SOCKET, SO_RCVBUF, &size, sizeof size)));
    say("keepalive", done(setsockopt(pair[0], SOL_SOCKET, SO_KEEPALIVE, &on, sizeof on)));
    say("pipe", done(fcntl(pipes[1], F_SETPIPE_SZ, size)));
    if (count > 2) {
      int retries = 3;
      int made = socket(AF_INET, SOCK_STREAM, 0);
      say("retries", done(setsockopt(made, IPPROTO_TCP, TCP_SYNCNT, &retries, sizeof retries)));
    }
    return 0;
  } else if (!strcmp(reach, "dump-filter")) {
    result = done(open("/proc/self/coredump_filter", O_WRONLY));
  } else {
    fprintf(stderr, "%s: not a reach\n", reach);
    return 2;
  }
  say(NULL, result);
  return 0;
}
