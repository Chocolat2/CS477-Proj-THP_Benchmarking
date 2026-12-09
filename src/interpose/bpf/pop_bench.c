// file: pop_bench.c
// Population microbenchmark for the interposer backends (no handler code inside: run it plain,
// under libthp_interpose.so or under libthp_interpose_bpf.so).
//   pop_bench <MiB> <dense|sparse|random> <threads> [steady_ms] [settle_max_ms]
// Allocates one block with malloc (a container under the interposer), first-touches it with the
// given pattern from <threads> threads and reports ns per first-touched 4 KiB page; then a random
// 8-byte read loop for steady_ms (ns/op) and the block's AnonHugePages (smaps).
// settle_max_ms > 0: before the read loop, poll AnonHugePages every 10 ms until it has not grown for
// 300 ms (or settle_max_ms passed) and report settle_ms = time until the last growth, i.e. how long the
// asynchronous promotions (selective / bpf) kept running after population (their collapse latency).
//   dense : every page, sequential per thread      sparse: 4 pages per 2 MiB region
//   random: every page, shuffled order
# define _GNU_SOURCE
# include <pthread.h>
# include <stdint.h>
# include <stdio.h>
# include <stdlib.h>
# include <string.h>
# include <time.h>

static unsigned char * block;
static size_t pages, threads;
static size_t * order;   // page indices to touch

static uint64_t now_ns(void)
{
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (uint64_t)t.tv_sec * 1000000000ull + (uint64_t)t.tv_nsec;
}

static size_t touched;

static void * toucher(void * arg)
{
    size_t id = (size_t)arg;
    for (size_t i = id; i < touched; i += threads)
        block[order[i] * 4096] = 1;
    return NULL;
}

static size_t anon_huge_kib(void)
{
    // Sum AnonHugePages over the mapping that contains block.
    FILE * f = fopen("/proc/self/smaps", "r");
    char line[512];
    int in = 0;
    size_t kib = 0;
    uintptr_t lo, hi, b = (uintptr_t)block;
    while (f && fgets(line, sizeof(line), f))
    {
        if (sscanf(line, "%lx-%lx", &lo, &hi) == 2 && strchr(line, '-') == line + strcspn(line, "-"))
            in = b < hi && b + pages * 4096 > lo;
        else if (in && strncmp(line, "AnonHugePages:", 14) == 0)
            kib += strtoul(line + 14, NULL, 10);
    }
    if (f)
        fclose(f);
    return kib;
}

int main(int argc, char ** argv)
{
    if (argc < 4)
    {
        fprintf(stderr, "usage: %s <MiB> <dense|sparse|random> <threads> [steady_ms] [settle_max_ms]\n", argv[0]);
        return 2;
    }
    size_t mib = strtoul(argv[1], NULL, 10);
    const char * pattern = argv[2];
    threads = strtoul(argv[3], NULL, 10);
    long steady_ms = argc > 4 ? atol(argv[4]) : 1000;
    long settle_max_ms = argc > 5 ? atol(argv[5]) : 0;
    pages = mib * 256;
    block = malloc(pages * 4096);
    order = malloc(pages * sizeof(*order));
    if (!block || !order || threads == 0)
        return 1;
    if (strcmp(pattern, "sparse") == 0)
    {
        for (size_t r = 0; r < pages / 512; ++r)
            for (size_t k = 0; k < 4; ++k)
                order[touched++] = r * 512 + k * 128;
    }
    else
    {
        for (size_t i = 0; i < pages; ++i)
            order[touched++] = i;
        if (strcmp(pattern, "random") == 0)
        {
            uint64_t x = 88172645463325252ull;
            for (size_t i = touched - 1; i > 0; --i)
            {
                x ^= x << 13; x ^= x >> 7; x ^= x << 17;
                size_t j = x % (i + 1), t = order[i];
                order[i] = order[j];
                order[j] = t;
            }
        }
        else if (threads > 1)   // dense: each thread gets a contiguous slice
        {
            size_t * sliced = malloc(pages * sizeof(*sliced)), per = pages / threads, k = 0;
            for (size_t i = 0; i < per; ++i)
                for (size_t t = 0; t < threads; ++t)
                    sliced[k++] = t * per + i;
            for (; k < pages; ++k)
                sliced[k] = k;
            free(order);
            order = sliced;
        }
    }
    pthread_t tid[256];
    uint64_t t0 = now_ns();
    for (size_t t = 0; t < threads && t < 256; ++t)
        pthread_create(&tid[t], NULL, toucher, (void *)t);
    for (size_t t = 0; t < threads && t < 256; ++t)
        pthread_join(tid[t], NULL);
    uint64_t pop = now_ns() - t0;

    // Give the promoter a moment (selective / bpf promote asynchronously), then measure.
    size_t huge_at_pop = anon_huge_kib() / 1024;
    double settle_ms = 0;
    if (settle_max_ms > 0)
    {
        struct timespec tick = { 0, 10 * 1000000L };
        uint64_t start = now_ns(), last_growth = start, last = anon_huge_kib();
        while (now_ns() - last_growth < 300 * 1000000ull && now_ns() - start < (uint64_t)settle_max_ms * 1000000ull)
        {
            nanosleep(&tick, NULL);
            uint64_t h = anon_huge_kib();
            if (h > last) { last = h; last_growth = now_ns(); }
        }
        settle_ms = (double)(last_growth - start) / 1e6;
    }
    else
    {
        struct timespec pause = { 0, 200 * 1000000L };
        nanosleep(&pause, NULL);
    }
    uint64_t x = 0x9E3779B97F4A7C15ull, ops = 0, sum = 0;
    uint64_t end = now_ns() + (uint64_t)steady_ms * 1000000ull;
    t0 = now_ns();
    while (now_ns() < end)
        for (int k = 0; k < 4096; ++k, ++ops)
        {
            x ^= x << 13; x ^= x >> 7; x ^= x << 17;
            sum += block[order[x % touched] * 4096 + (x >> 40) % 4096];
        }
    uint64_t steady = now_ns() - t0;
    printf("pattern=%s MiB=%zu threads=%zu pages=%zu populate_ns_per_page=%.1f steady_ns_per_op=%.2f "
           "anon_huge_MiB=%zu checksum=%lu huge_at_pop_MiB=%zu settle_ms=%.0f\n", pattern, mib, threads, touched,
           (double)pop / touched, (double)steady / ops, anon_huge_kib() / 1024, (unsigned long)sum, huge_at_pop, settle_ms);
    free(block);
    return 0;
}
