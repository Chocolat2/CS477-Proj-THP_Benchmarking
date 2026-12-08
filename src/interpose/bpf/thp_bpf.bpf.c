// SPDX-License-Identifier: GPL-2.0-only
// file: thp_bpf.bpf.c
// bpf_fault (SOSP'26, github.com/bpf-fault) port of the project's `selective` policy.
//
// The userfaultfd handler resolves every first touch in a user-space thread (UFFDIO_ZEROPAGE),
// counts distinct pages per 2 MiB region, and once a region is dense (>= density threshold pages,
// or a contiguous run >= run threshold) unregisters it and promotes it with MADV_COLLAPSE.
// Here the counting runs inside the kernel's fault path: handle_page_fault() is called
// synchronously in the faulting thread, the kernel installs the pre-zeroed 4 KiB page it handed us
// (return 0), and no context switch to a handler thread happens. A region that becomes dense is
// published once on a ring buffer; the user-space promoter (thp_bpf_backend.c) unregisters it and
// collapses it, exactly like the selective promotion thread. bpf_fault cannot install a 2 MiB page
// itself (it always allocates an order-0 folio), so promotion stays in user space.
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

char _license[] SEC("license") = "GPL";

#define PAGE_SHIFT 12
#define REGION_SHIFT 21
#define PAGES_PER_REGION 512
#define WORDS 8

// Set by user space before load (THP_DENSITY_THRESHOLD_PAGES / THP_RUN_THRESHOLD_PAGES).
const volatile __u32 density_threshold = 384;
const volatile __u32 run_threshold = 256;

struct thp_bpf_region
{
    __u64 bitmap[WORDS];  // 1 bit per touched 4 KiB page
    __u32 touched;        // distinct pages
    __u32 max_run;        // longest contiguous run seen (racy maximum, good enough for a threshold)
    __u32 queued;         // 1 once published for promotion (CAS)
    __u32 pad;
};

// Key: region base address. Entries are created on the first fault of a region and deleted by
// user space when the container is destroyed.
struct
{
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(map_flags, BPF_F_NO_PREALLOC);
    __uint(max_entries, 1 << 20);  // 2 TiB of tracked regions per process
    __type(key, __u64);
    __type(value, struct thp_bpf_region);
} regions SEC(".maps");

// Region base addresses ready for promotion.
struct
{
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 1 << 20);
} promote SEC(".maps");

// Counters read by user space through the skeleton's .bss.
__u64 fault_events;
__u64 distinct_pages;
__u64 duplicate_faults;
__u64 published;
__u64 ring_full;
__u64 map_full;

static __always_inline __u64 word_at(struct thp_bpf_region * r, __u32 pos)
{
    __u32 w = pos >> 6;
    barrier_var(w);  // keep the mask: the verifier needs the index provably in 0..7
    return r->bitmap[w & (WORDS - 1)];
}

// Index of the highest set bit of x (x != 0), without clz (BPF has none).
static __always_inline __u32 high_bit(__u64 x)
{
    x |= x >> 1; x |= x >> 2; x |= x >> 4; x |= x >> 8; x |= x >> 16; x |= x >> 32;
    return __builtin_popcountll(x) - 1;
}

// Set pages directly above / below `page`, counted a 64-bit word at a time (<= 8 steps each), so
// the verifier explores a few hundred instructions instead of two 511-step bit loops.
static __always_inline __u32 ones_above(struct thp_bpf_region * r, __u32 page)
{
    __u32 n = 0, pos = page + 1, k;
    for (k = 0; k < WORDS + 1; ++k)
    {
        if (pos >= PAGES_PER_REGION)
            break;
        __u32 b = pos & 63, room = 64 - b, ones;
        __u64 z = ~(word_at(r, pos) >> b);       // zeros of the shifted word; top b bits are 1
        ones = __builtin_popcountll((z & -z) - 1);  // trailing ones of the shifted word (z != 0 if b > 0)
        if (z == 0)
            ones = 64;
        if (ones > room)
            ones = room;
        n += ones;
        if (ones < room)
            break;
        pos += ones;
    }
    return n;
}

static __always_inline __u32 ones_below(struct thp_bpf_region * r, __u32 page)
{
    __u32 n = 0, pos = page, k;  // pos = one past the next page to look at
    for (k = 0; k < WORDS + 1; ++k)
    {
        if (pos == 0 || pos > PAGES_PER_REGION)
            break;
        __u32 b = (pos - 1) & 63, ones;
        __u64 mask = b == 63 ? ~0ULL : ((1ULL << (b + 1)) - 1);
        __u64 z = ~word_at(r, pos - 1) & mask;   // zeros at or below bit b
        ones = z == 0 ? b + 1 : b - high_bit(z);
        n += ones;
        if (ones < b + 1)
            break;
        pos -= ones;
    }
    return n;
}

SEC("struct_ops/handle_page_fault")
int BPF_PROG(handle_page_fault, struct bpf_fault_ops_ctx * fctx, unsigned char * page_data)
{
    struct thp_bpf_region zero = {};
    struct thp_bpf_region * r;
    __u64 key = fctx->address & ~((1ULL << REGION_SHIFT) - 1);
    __u32 page = (fctx->address >> PAGE_SHIFT) & (PAGES_PER_REGION - 1);
    __u64 bit = 1ULL << (page & 63);
    __u64 old;
    __u32 touched, left, right, run;

    __sync_fetch_and_add(&fault_events, 1);
    r = bpf_map_lookup_elem(&regions, &key);
    if (!r)
    {
        // Two threads may race here; BPF_NOEXIST lets exactly one insert.
        if (bpf_map_update_elem(&regions, &key, &zero, BPF_NOEXIST) != 0)
            ;
        r = bpf_map_lookup_elem(&regions, &key);
        if (!r)
        {
            __sync_fetch_and_add(&map_full, 1);
            return 0;  // still serve the fault: the region just is not tracked
        }
    }
    old = __sync_fetch_and_or(&r->bitmap[(page >> 6) & (WORDS - 1)], bit);
    if (old & bit)
    {
        __sync_fetch_and_add(&duplicate_faults, 1);
        return 0;
    }
    __sync_fetch_and_add(&distinct_pages, 1);
    touched = __sync_add_and_fetch(&r->touched, 1);
    if (r->queued)
        return 0;

    // Length of the contiguous run through this page.
    left = ones_below(r, page);
    right = ones_above(r, page);
    run = left + right + 1;
    if (run > r->max_run)
        r->max_run = run;

    if ((touched >= density_threshold || run >= run_threshold) &&
        __sync_val_compare_and_swap(&r->queued, 0, 1) == 0)
    {
        if (bpf_ringbuf_output(&promote, &key, sizeof(key), 0) == 0)
            __sync_fetch_and_add(&published, 1);
        else
        {
            r->queued = 0;  // ring full: the next first touch of this region publishes again
            __sync_fetch_and_add(&ring_full, 1);
        }
    }
    return 0;  // the kernel installs the zeroed page it allocated for this fault
}

SEC(".struct_ops.link")
struct fault_ops thp_bpf_ops = {
    .handle_page_fault = (void *)handle_page_fault,
};
