// Keep Docker's seccomp profile and add a one-way restriction before twistd.
// Listening, accepting and replying on established streams still work.
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <stddef.h>
#include <errno.h>
#include <stdio.h>
#include <unistd.h>

#define DENY(n) BPF_JUMP(BPF_JMP+BPF_JEQ+BPF_K, __NR_##n, 0, 1), \
                BPF_STMT(BPF_RET+BPF_K, SECCOMP_RET_ERRNO | EPERM)

int main(int argc, char **argv) {
    struct sock_filter rules[] = {
        BPF_STMT(BPF_LD+BPF_W+BPF_ABS, offsetof(struct seccomp_data, nr)),
        DENY(connect),
        // send() also uses sendto(), with a null destination.
        BPF_JUMP(BPF_JMP+BPF_JEQ+BPF_K, __NR_sendto, 0, 3),
        BPF_STMT(BPF_LD+BPF_W+BPF_ABS, offsetof(struct seccomp_data, args[5])),
        BPF_JUMP(BPF_JMP+BPF_JEQ+BPF_K, 0, 1, 0),
        BPF_STMT(BPF_RET+BPF_K, SECCOMP_RET_ERRNO | EPERM),
        BPF_STMT(BPF_RET+BPF_K, SECCOMP_RET_ALLOW)
    };
    struct sock_fprog program = {sizeof rules / sizeof *rules, rules};
    if (argc < 2 || prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) ||
        prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &program)) {
        perror("observe filter");
        return 1;
    }
    execv(argv[1], argv + 1);
    perror("observe exec");
    return 1;
}
