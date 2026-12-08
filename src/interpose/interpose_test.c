// file: interpose_test.c - correctness checks for libthp_interpose.so (run it with LD_PRELOAD).
// Every check verifies memory contents; promotion is reported (AnonHugePages), not required.
# define _GNU_SOURCE
# include <malloc.h>
# include <pthread.h>
# include <signal.h>
# include <stdint.h>
# include <errno.h>
# include <stdio.h>
# include <stdlib.h>
# include <string.h>
# include <sys/mman.h>
# include <sys/wait.h>
# include <unistd.h>

# define MiB (1024UL * 1024UL)
static int failures;
# define CHECK(cond, name) do { if (cond) printf("ok   %s\n", name); else { printf("FAIL %s\n", name); ++failures; } } while (0)

static long anon_huge_kib(void)
{
    FILE * f = fopen("/proc/self/smaps_rollup", "r");
    char line[256];
    long kib = -1;
    while (f && fgets(line, sizeof line, f))
        if (sscanf(line, "AnonHugePages: %ld", &kib) == 1)
            break;
    if (f) fclose(f);
    return kib;
}

static void fill(unsigned char * p, size_t n, unsigned seed) { for (size_t i = 0; i < n; i += 512) p[i] = (unsigned char)(i / 512 * 31 + seed); }
static int verify(const unsigned char * p, size_t n, unsigned seed)
{
    for (size_t i = 0; i < n; i += 512)
        if (p[i] != (unsigned char)(i / 512 * 31 + seed)) return 0;
    return 1;
}
static int zero(const unsigned char * p, size_t n) { for (size_t i = 0; i < n; i += 4096) if (p[i]) return 0; return 1; }

static void * worker(void * arg)
{
    unsigned seed = (unsigned)(uintptr_t)arg;
    for (int round = 0; round < 4; ++round)
    {
        unsigned char * p = malloc(16 * MiB);
        if (!p) return (void *)1;
        fill(p, 16 * MiB, seed + round);
        if (!verify(p, 16 * MiB, seed + round)) return (void *)1;
        free(p);
    }
    return NULL;
}

static void app_segv_handler(int s) { (void)s; _exit(99); }

int main(void)
{
    long huge0 = anon_huge_kib();
    unsigned char * a = malloc(64 * MiB);
    CHECK(a && ((uintptr_t)a & (2 * MiB - 1)) == 0, "malloc 64 MiB is a 2 MiB-aligned container");
    memset(a, 0x5a, 64 * MiB);   // write first: read-first regions map the zero page and are not promoted
    usleep(300000);
    long huge1 = anon_huge_kib();
    printf("     AnonHugePages after dense 64 MiB: %ld KiB (before %ld)\n", huge1, huge0);
    const char * policy = getenv("THP_INTERPOSE_POLICY");
    if (policy && strcmp(policy, "selective_reclaim") == 0)
        printf("     (selective_reclaim demotes regions idle for reclaim_cold_epochs: promotion not checked)\n");
    else
        CHECK(huge1 - huge0 >= 32 * 1024, "dense container promoted (>= 32 MiB huge)");
    int same = 1;
    for (size_t i = 0; i < 64 * MiB; i += 4096) same &= a[i] == 0x5a;
    CHECK(same, "dense contents intact after promotion");
    CHECK(malloc_usable_size(a) >= 64 * MiB, "malloc_usable_size of a container");
    free(a);
    unsigned char * rz = malloc(16 * MiB);
    CHECK(rz && zero(rz, 16 * MiB), "fresh container reads as zeroes");
    rz[4096] = 7;
    CHECK(rz[4096] == 7 && rz[8192] == 0, "write after read-first works");
    free(rz);

    unsigned char * c = calloc(8, 4 * MiB);
    CHECK(c && zero(c, 32 * MiB), "calloc 32 MiB zeroed");
    fill(c, 32 * MiB, 7);
    unsigned char * r = realloc(c, 80 * MiB);
    CHECK(r && verify(r, 32 * MiB, 7) && zero(r + 32 * MiB, 48 * MiB), "realloc grow keeps contents");
    r = realloc(r, 20 * MiB);
    CHECK(r && verify(r, 20 * MiB, 7), "realloc shrink keeps contents");
    free(r);

    unsigned char * s = malloc(1 * MiB);          // below the threshold: regular malloc
    unsigned char * g = realloc(s, 12 * MiB);     // grows into a container
    CHECK(g && ((uintptr_t)g & (2 * MiB - 1)) == 0, "small block realloc'd into a container");
    free(g);

    void * al = NULL;
    CHECK(posix_memalign(&al, 2 * MiB, 16 * MiB) == 0 && ((uintptr_t)al & (2 * MiB - 1)) == 0, "posix_memalign 2 MiB");
    memset(al, 1, 16 * MiB);
    free(al);

    unsigned char * m = mmap(NULL, 48 * MiB, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    CHECK(m != MAP_FAILED && zero(m, 48 * MiB), "mmap 48 MiB container zeroed");
    fill(m, 48 * MiB, 3);
    CHECK(munmap(m + 16 * MiB, 8 * MiB) == 0, "partial munmap (eject)");
    int intact = 1;
    for (size_t i = 0; i < 16 * MiB; i += 512) intact &= m[i] == (unsigned char)(i / 512 * 31 + 3);
    for (size_t i = 24 * MiB; i < 48 * MiB; i += 512) intact &= m[i] == (unsigned char)(i / 512 * 31 + 3);
    CHECK(intact, "contents around the hole intact");
    munmap(m, 16 * MiB);
    munmap(m + 24 * MiB, 24 * MiB);

    unsigned char * x = mmap(NULL, 24 * MiB, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    fill(x, 24 * MiB, 9);
    unsigned char * y = mremap(x, 24 * MiB, 64 * MiB, MREMAP_MAYMOVE);
    int mremap_errno = errno;
    CHECK(y != MAP_FAILED && verify(y, 24 * MiB, 9) && zero(y + 24 * MiB, 40 * MiB), "mremap grow (eject) keeps contents");
    if (y == MAP_FAILED)
        printf("     mremap failed: %s\n", strerror(mremap_errno));
    else if (!verify(y, 24 * MiB, 9) || !zero(y + 24 * MiB, 40 * MiB))
    {
        size_t bad = 0, first = 0, nz = 0;
        for (size_t i = 0; i < 24 * MiB; i += 512)
            if (y[i] != (unsigned char)(i / 512 * 31 + 9) && bad++ == 0) first = i;
        for (size_t i = 24 * MiB; i < 64 * MiB; i += 4096) nz += y[i] != 0;
        printf("     moved %p -> %p: %zu bad samples (first at +%zu KiB = %u), %zu nonzero pages in the tail\n",
               (void *)x, (void *)y, bad, first >> 10, y[first], nz);
    }
    munmap(y, 64 * MiB);

    unsigned char * sp = mmap(NULL, 32 * MiB, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    for (size_t i = 0; i < 32 * MiB; i += 2 * MiB) sp[i] = 1;   // sparse: 1 page per region
    CHECK(sp[2 * MiB] == 1 && sp[4096] == 0, "sparse container correct");
    munmap(sp, 32 * MiB);

    pthread_t threads[8];
    for (uintptr_t i = 0; i < 8; ++i) pthread_create(&threads[i], NULL, worker, (void *)i);
    int threads_ok = 1;
    for (int i = 0; i < 8; ++i) { void * rv; pthread_join(threads[i], &rv); threads_ok &= rv == NULL; }
    CHECK(threads_ok, "8 threads x 4 rounds of 16 MiB malloc/free");

    unsigned char * f = malloc(32 * MiB);
    fill(f, 16 * MiB, 5);          // half touched before fork
    pid_t pid = fork();
    if (pid == 0)
    {
        int ok = verify(f, 16 * MiB, 5) && zero(f + 16 * MiB, 16 * MiB);
        f[20 * MiB] = 1;            // child writes an untouched page
        unsigned char * cm = malloc(16 * MiB);   // passes through in the child
        memset(cm, 2, 16 * MiB);
        free(cm);
        free(f);
        _exit(ok ? 0 : 1);
    }
    int status;
    waitpid(pid, &status, 0);
    CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0, "fork child sees parent data and frees safely");
    CHECK(f[20 * MiB] == 0 && verify(f, 16 * MiB, 5), "parent unaffected by child writes");
    fill(f + 16 * MiB, 16 * MiB, 6);
    free(f);

    signal(SIGSEGV, app_segv_handler);   // must not break anything (selective_reclaim defers it)
    unsigned char * z = malloc(128 * MiB);
    memset(z, 3, 128 * MiB);
    usleep(500000);                       // let reclaim sampling (if any) run a few epochs
    int z_ok = 1;
    for (size_t i = 0; i < 128 * MiB; i += 4096) z_ok &= z[i] == 3;
    CHECK(z_ok, "128 MiB contents intact under sampling");
    free(z);

    printf("%s (%d failures)\n", failures ? "FAILED" : "ALL OK", failures);
    return failures != 0;
}
