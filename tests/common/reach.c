#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/filter.h>
#include <linux/sched.h>
#include <linux/seccomp.h>
#include <mqueue.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ipc.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/un.h>
#include <unistd.h>

#define X32 0x40000000
#define SOCKET_I386 359
#define KEYCTL_GET_KEYRING_ID 0
#define KEY_SPEC_SESSION_KEYRING -3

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

static long child_ends(long result) {
  if (result == 0) _exit(0);
  return result;
}

static void without_landlock(char **command) {
  struct sock_filter code[] = {
      BPF_STMT(BPF_LD | BPF_W | BPF_ABS, 0),
      BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_landlock_create_ruleset, 1, 0),
      BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
      BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | ENOSYS),
  };
  struct sock_fprog filter = {sizeof code / sizeof code[0], code};
  prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0);
  syscall(SYS_seccomp, SECCOMP_SET_MODE_FILTER, 0, &filter);
  execv(command[0], command);
  perror(command[0]);
  exit(1);
}

int main(int count, char **arguments) {
  const char *reach = arguments[1];
  long parent = getppid();
  long result;
  if (!strcmp(reach, "without-landlock")) {
    without_landlock(arguments + 2);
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
  } else {
    fprintf(stderr, "%s: not a reach\n", reach);
    return 2;
  }
  say(NULL, result);
  return 0;
}
