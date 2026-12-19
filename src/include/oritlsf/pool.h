#ifndef ORITLSF_POOL_H
#define ORITLSF_POOL_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#if defined(DEVELOPMENT)
static const size_t FOOTER_SIZE = sizeof(uint64_t);
#define GUARD_MAGIC 0xDEADBEEFABADBABEULL
#else
static const size_t FOOTER_SIZE = 0;
#endif

#define TLSF_BLOCKHEADER_PADDING_LEN 7
#define TLSF_BLOCKHEADER_DEBUGGING_LEN 48

#define FL_INDEX_COUNT 30
#define SL_INDEX_COUNT 8
#define SL_INDEX_COUNT_LOG2 3
#define MIN_BLOCK_PAYLOAD 8
#define ALIGN_SIZE 8u
#define ALIGN_SIZE_LOG2 3

#if SIZE_MAX == UINT64_MAX
#define ORITLSF_BITS 64
#elif SIZE_MAX == UINT32_MAX
#define ORITLSF_BITS 32
#else
#error "Unsupported size_t width"
#endif

#if FL_INDEX_COUNT > ORITLSF_BITS
#error "FL_INDEX_COUNT too large for size_t bitmapping"
#endif

#if SL_INDEX_COUNT > ORITLSF_BITS
#error "SL_INDEX_COUNT too large for size_t bitmapping"
#endif

static inline size_t align_up_size(size_t x) {
    return (x + (ALIGN_SIZE - 1)) & ~(size_t)(ALIGN_SIZE - 1);
}
static inline uintptr_t align_up_ptr(uintptr_t x) {
    return (x + (ALIGN_SIZE - 1)) & ~(uintptr_t)(ALIGN_SIZE - 1);
}
static inline uintptr_t align_down_ptr(uintptr_t x) {
    return x & ~(uintptr_t)(ALIGN_SIZE - 1);
}

typedef struct block_header_t {
    struct block_header_t *prev_phys_block;
    struct block_header_t *next_free;
    struct block_header_t *prev_free;
    size_t size;
    uint8_t status;
#if defined(DEVELOPMENT)
    uint8_t debugging[TLSF_BLOCKHEADER_DEBUGGING_LEN];
#endif
    uint8_t padding[TLSF_BLOCKHEADER_PADDING_LEN];
} block_header_t;

#define BLOCK_HEADER_RAW_SIZE sizeof(block_header_t)
#define OVERHEAD align_up_size(BLOCK_HEADER_RAW_SIZE)
#define MIN_BLOCK_TOTAL (OVERHEAD + MIN_BLOCK_PAYLOAD + FOOTER_SIZE)

typedef struct oritlsf_pool_t {
    block_header_t *free_lists[FL_INDEX_COUNT][SL_INDEX_COUNT];
    size_t fl_bitmap;
    size_t sl_bitmap[FL_INDEX_COUNT];
    uint8_t *pool_start;
    uint8_t *pool_end;
} oritlsf_pool_t;

static inline bool in_pool(const oritlsf_pool_t *pool, const void *p) {
    if (!pool || !pool->pool_start || !pool->pool_end || !p) {
        return false;
    }
    return ((uint8_t*)p >= pool->pool_start) && ((uint8_t*)p < pool->pool_end);
}
static inline bool header_aligned(const void *p) {
    return (((uintptr_t)p & (ALIGN_SIZE - 1)) == 0);
}

static inline int ffs_size_t(size_t x) {
    if (x == 0) {
        return 0;
    }
    return __builtin_ffsll((unsigned long long)x);
}

static inline int msb_index_size_t(size_t x) {
    if (x == 0) {
        return -1;
    }
    return (int)(sizeof(size_t) * 8 - 1) - __builtin_clzll((unsigned long long)x);
}

static inline void get_indices(size_t size, int *out_fl, int *out_sl) {
    size = align_up_size(size);
    if (size < MIN_BLOCK_TOTAL) size = MIN_BLOCK_TOTAL;

    int msb = msb_index_size_t(size);
    if (msb < 0) msb = 0;

    if (msb < SL_INDEX_COUNT_LOG2) {
        *out_fl = 0;
        size_t s = (size >> ALIGN_SIZE_LOG2);
        int sl = (int)(s ? (s - 1) : 0);
        if (sl < 0) sl = 0;
        if (sl >= SL_INDEX_COUNT) sl = SL_INDEX_COUNT - 1;
        *out_sl = sl;
        return;
    }

    int fl = msb - SL_INDEX_COUNT_LOG2;
    if (fl >= FL_INDEX_COUNT) fl = FL_INDEX_COUNT - 1;
    *out_fl = fl;

    int shift = fl + SL_INDEX_COUNT_LOG2;
    if (shift >= 0) {
        *out_sl = (int)((size >> shift) & (SL_INDEX_COUNT - 1));
    } else {
        *out_sl = 0;
    }
}

#if defined(DEVELOPMENT)
static inline void write_footer_guard(const oritlsf_pool_t *pool, block_header_t *block) {
    if (!pool || !block) return;
    if (block->size < OVERHEAD + FOOTER_SIZE) return;

    uint8_t *footer_ptr = (uint8_t*)block + block->size - FOOTER_SIZE;
    uint8_t *limit = pool->pool_end;
    if (in_pool(pool, footer_ptr) && (footer_ptr + FOOTER_SIZE) <= limit) {
        *(uint64_t*)footer_ptr = GUARD_MAGIC;
    }
}
#endif

static inline void link_next_phys(const oritlsf_pool_t *pool, block_header_t *block) {
    if (!pool || !block) return;
    if (block->size < OVERHEAD) return;

    uint8_t *next_addr = (uint8_t*)block + block->size;
    uint8_t *limit = pool->pool_end;

    if (next_addr > limit - OVERHEAD) return;

    block_header_t *next = (block_header_t*)next_addr;
    if (!in_pool(pool, next) || !header_aligned(next)) return;
    next->prev_phys_block = block;
}


static inline void init_free_block(block_header_t *block, size_t size, block_header_t *prev) {
    memset(block, 0, sizeof(block_header_t));
    block->size = size;
    block->status = 0;
    block->prev_phys_block = prev;
    block->next_free = block->prev_free = NULL;
}

static inline void tlsf_insert_block(oritlsf_pool_t *pool, block_header_t *block) {
    if (!pool || !block) return;
    block->status = 0;
    block->size = align_up_size(block->size);
    int fli, sli;
    get_indices(block->size, &fli, &sli);

    block->next_free = pool->free_lists[fli][sli];
    block->prev_free = NULL;
    if (pool->free_lists[fli][sli]) pool->free_lists[fli][sli]->prev_free = block;
    pool->free_lists[fli][sli] = block;

    pool->fl_bitmap |= ((size_t)1 << fli);
    pool->sl_bitmap[fli] |= ((size_t)1 << sli);

#if defined(DEVELOPMENT)
    write_footer_guard(pool, block);
#endif
    link_next_phys(pool, block);
}

static inline block_header_t *tlsf_remove_block(oritlsf_pool_t *pool, block_header_t *block) {
    if (!pool || !block) {
        return NULL;
    }
    int fli, sli;
    get_indices(block->size, &fli, &sli);
    block_header_t **head = &pool->free_lists[fli][sli];

    if (block->prev_free) {
        block->prev_free->next_free = block->next_free;
    } else {
        *head = block->next_free;
    }
    if (block->next_free) block->next_free->prev_free = block->prev_free;

    block->next_free = block->prev_free = NULL;

    if (*head == NULL) {
        pool->sl_bitmap[fli] &= ~((size_t)1 << sli);
        if (pool->sl_bitmap[fli] == 0) pool->fl_bitmap &= ~((size_t)1 << fli);
    }
    return block;
}

static inline void tlsf_init(oritlsf_pool_t *pool) {
    if (!pool) return;
    pool->fl_bitmap = 0;
    for (int i = 0; i < FL_INDEX_COUNT; ++i) {
        pool->sl_bitmap[i] = 0;
        for (int j = 0; j < SL_INDEX_COUNT; ++j) pool->free_lists[i][j] = NULL;
    }
    pool->pool_start = pool->pool_end = NULL;
}

static inline int tlsf_add_pool(oritlsf_pool_t *pool, uint8_t *buffer, size_t size) {
    if (!pool || !buffer || size < MIN_BLOCK_TOTAL + OVERHEAD) {
        return -1;
    }
    uintptr_t raw = (uintptr_t)buffer;
    uintptr_t start = align_up_ptr(raw);
    uintptr_t end = align_down_ptr(raw + size);
    if (end <= start + MIN_BLOCK_TOTAL) {
        return -1;
    }

    pool->pool_start = (uint8_t*)start;
    pool->pool_end = (uint8_t*)end;

    size_t usable = (size_t)(pool->pool_end - pool->pool_start);
    memset(pool->pool_start, 0, usable);

    uint8_t *sentinel_addr = pool->pool_end - OVERHEAD;
    block_header_t *sentinel = (block_header_t*)sentinel_addr;

    if (!header_aligned(sentinel)) {
        return -1;
    }

    memset(sentinel, 0, sizeof(block_header_t));
    sentinel->status = 1;
    sentinel->size = OVERHEAD;
    sentinel->prev_phys_block = NULL;
    sentinel->next_free = sentinel->prev_free = NULL;

    uint8_t *initial_addr = pool->pool_start;
    block_header_t *initial = (block_header_t*)initial_addr;
    memset(initial, 0, sizeof(block_header_t));
    size_t initial_size = (size_t)(sentinel_addr - (uint8_t*)initial);
    initial_size = (initial_size / ALIGN_SIZE) * ALIGN_SIZE;
    if (initial_size < MIN_BLOCK_TOTAL) {
        return -1;
    }
    initial->size = initial_size;
    initial->status = 0;
    initial->prev_phys_block = NULL;
    initial->next_free = initial->prev_free = NULL;

    sentinel->prev_phys_block = initial;
#if defined(DEVELOPMENT)
    write_footer_guard(pool, initial);
#endif

    tlsf_insert_block(pool, initial);
    return 0;
}

static inline int oritlsf_setup_pool(oritlsf_pool_t *pool, void *mem, size_t bytes) {
    if (!pool || !mem || bytes == 0) {
        return -1;
    }
    tlsf_init(pool);
    return tlsf_add_pool(pool, (uint8_t*)mem, bytes);
}

#endif
