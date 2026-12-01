// test_noexec.c — checks whether gVisor enforces "noexec" for executable mmap (PROT_EXEC).
//
// Fable question: does gVisor block mmap(PROT_EXEC) of a file on a mount with
// "noexec", or only block execve()? This matters for codeStream, which dlopen()s a .so
// (dlopen uses mmap(PROT_EXEC) internally, not execve).
//
// The program:
//   1. writes a byte to the file given as argv[1].
//   2. attempts mmap(PROT_EXEC) on that file.
//   3. prints whether it succeeded or the error.
//
// Usage: test_noexec <file_to_test>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/mman.h>
#include <errno.h>

int main(int argc, char **argv) {
    if (argc < 2) {
        fprintf(stderr, "usage: %s <file>\n", argv[0]);
        return 2;
    }
    const char *path = argv[1];
    int fd = open(path, O_CREAT | O_RDWR, 0644);
    if (fd < 0) {
        printf("RESULT: open failed (%s): %s\n", path, strerror(errno));
        return 1;
    }
    // write some bytes (x64 NOP + ret = 0x90 0xC3)
    unsigned char code[] = {0x90, 0xC3};
    if (write(fd, code, sizeof(code)) != (ssize_t)sizeof(code)) {
        printf("RESULT: write failed: %s\n", strerror(errno));
        close(fd);
        return 1;
    }
    // try to map the file with PROT_EXEC
    void *p = mmap(NULL, sizeof(code), PROT_READ | PROT_EXEC, MAP_PRIVATE, fd, 0);
    if (p == MAP_FAILED) {
        printf("RESULT: mmap(PROT_EXEC) BLOCKED on %s: %s (errno=%d)\n",
               path, strerror(errno), errno);
        close(fd);
        return 1;
    }
    printf("RESULT: mmap(PROT_EXEC) ALLOWED on %s (p=%p)\n", path, p);
    munmap(p, sizeof(code));
    close(fd);
    return 0;
}
