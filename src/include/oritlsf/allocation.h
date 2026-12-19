#ifndef ORITLSF_ALLOCATION_H
#define ORITLSF_ALLOCATION_H

#include "oritlsf/pool.h"

static inline block_header_t* find_suitable_block(oritlsf_pool_t *pool, size_t required, int req_fl, int req_sl, int *out_fl, int *out_sl) {
    if (!pool) {
        return NULL;
    }
    for (int fl = req_fl; fl < FL_INDEX_COUNT; ++fl) {
        size_t slmap = pool->sl_bitmap[fl];
        if (slmap == 0) continue;
        size_t mask = (fl == req_fl) ? (~((size_t)0) << req_sl) : (~(size_t)0);
        size_t avail = slmap & mask;
        while (avail) {
            int sl = ffs_size_t(avail) - 1;
            if (sl < 0) break;
            block_header_t *b = pool->free_lists[fl][sl];
            while (b) {
                if (b->size >= required) {
                    if (out_fl) *out_fl = fl;
                    if (out_sl) *out_sl = sl;
                    return b;
                }
                b = b->next_free;
            }
            avail &= avail - 1;
        }
    }
    return NULL;
}

static inline void *oritlsf_malloc(const char *label, oritlsf_pool_t *pool, size_t size) {
    if (!pool || pool->pool_start == NULL) {
        return NULL;
    }
    if (size == 0) size = 1;

    size_t payload_aligned = align_up_size(size);
    size_t required_overhead = OVERHEAD + FOOTER_SIZE;

    if (payload_aligned > SIZE_MAX - required_overhead) {
        return NULL;
    }

    size_t required = payload_aligned + required_overhead;
    if (required < MIN_BLOCK_TOTAL) required = MIN_BLOCK_TOTAL;
    required = align_up_size(required);

    int req_fl = 0, req_sl = 0;
    get_indices(required, &req_fl, &req_sl);

    if ((pool->fl_bitmap & (~(size_t)0 << req_fl)) == 0) {
        return NULL;
    }

    int chosen_fl = -1, chosen_sl = -1;
    block_header_t *block = find_suitable_block(pool, required, req_fl, req_sl, &chosen_fl, &chosen_sl);
    if (!block) {
        return NULL;
    }

    tlsf_remove_block(pool, block);

    size_t bsize = block->size;
    if (bsize >= required + MIN_BLOCK_TOTAL) {
        uint8_t *new_addr = (uint8_t*)block + required;
        block_header_t *new_free = (block_header_t*)new_addr;

        uint8_t *limit = pool->pool_end;

        if (in_pool(pool, new_free) && (new_addr + MIN_BLOCK_TOTAL <= limit)) {
            size_t new_size = bsize - required;

            if (new_size >= MIN_BLOCK_TOTAL) {
                init_free_block(new_free, new_size, block);

                uint8_t *next_after_new_addr = (uint8_t*)new_free + new_free->size;
                if (next_after_new_addr <= limit - OVERHEAD) {
                    block_header_t *next_after_new = (block_header_t*)next_after_new_addr;
                    if (in_pool(pool, next_after_new) && header_aligned(next_after_new)) {
                        next_after_new->prev_phys_block = new_free;
                    }
                }

                block->size = required;
#if defined(DEVELOPMENT)
                write_footer_guard(pool, block);
                write_footer_guard(pool, new_free);
#endif
                tlsf_insert_block(pool, new_free);
                link_next_phys(pool, block);
            }
        }
    }

    block->status = 1;
#if defined(DEVELOPMENT)
    snprintf((char *)block->debugging, TLSF_BLOCKHEADER_DEBUGGING_LEN, "%s", label);
    write_footer_guard(pool, block);
#endif
    return (void*)((uint8_t*)block + OVERHEAD);
}

static inline void oritlsf_free(oritlsf_pool_t *pool, void **pptr) {
    if (!pool || !pptr) return;
    void *ptr = *pptr;
    *pptr = NULL;
    if (!ptr) return;

    block_header_t *block = (block_header_t*)((uint8_t*)ptr - OVERHEAD);
    if (!in_pool(pool, block) || !header_aligned(block)) return;

    block->status = 0;
    block_header_t *coalesce = block;
    uint8_t *limit = pool->pool_end;

    block_header_t *prev = block->prev_phys_block;
    if (prev && in_pool(pool, prev) && header_aligned(prev) && prev->status == 0) {
        if (prev->size < SIZE_MAX - coalesce->size) {
            tlsf_remove_block(pool, prev);
            prev->size = prev->size + coalesce->size;
            coalesce = prev;
#if defined(DEVELOPMENT)
            write_footer_guard(pool, coalesce);
#endif
        }
    }

    uint8_t *next_addr = (uint8_t*)coalesce + coalesce->size;
    if (next_addr <= limit - OVERHEAD) {
        block_header_t *next = (block_header_t*)next_addr;
        if (in_pool(pool, next) && header_aligned(next) && next->status == 0) {
            if (coalesce->size < SIZE_MAX - next->size) {
                tlsf_remove_block(pool, next);
                coalesce->size = coalesce->size + next->size;
#if defined(DEVELOPMENT)
                write_footer_guard(pool, coalesce);
#endif
            }
        }
    }

    uint8_t *next_next = (uint8_t*)coalesce + coalesce->size;
    if (next_next <= limit - OVERHEAD) {
        block_header_t *next_blk = (block_header_t*)next_next;
        if (in_pool(pool, next_blk) && header_aligned(next_blk)) {
            next_blk->prev_phys_block = coalesce;
        }
    }
    tlsf_insert_block(pool, coalesce);
}

static inline void *oritlsf_calloc(const char *file_name, int line_num, oritlsf_pool_t *pool, size_t nmemb, size_t size) {
    if (size != 0 && nmemb > SIZE_MAX / size) {
        return NULL;
    }
    char label[TLSF_BLOCKHEADER_DEBUGGING_LEN];
    snprintf(label, sizeof(label), "%s:%d", file_name, line_num);
    size_t total = nmemb * size;
    void *p = oritlsf_malloc(label, pool, total);
    if (p && total) memset(p, 0, total);
    return p;
}

static inline void *oritlsf_realloc(const char *file_name, int line_num, oritlsf_pool_t *pool, void *ptr, size_t newsize) {
    if (!pool) {
        return NULL;
    }
    char label[TLSF_BLOCKHEADER_DEBUGGING_LEN];
    snprintf(label, sizeof(label), "%s:%d", file_name, line_num);
    if (ptr == NULL) {
        return oritlsf_malloc(label, pool, newsize);
    }
    if (newsize == 0) { void *tmp = ptr; oritlsf_free(pool, &tmp); return NULL; }

    block_header_t *block = (block_header_t*)((uint8_t*)ptr - OVERHEAD);
    if (!in_pool(pool, block) || !header_aligned(block) || block->status != 1) {
        return NULL;
    }

#if defined(DEVELOPMENT)
    uint8_t *footer_ptr = (uint8_t*)block + block->size - FOOTER_SIZE;
    if (!in_pool(pool, footer_ptr) || footer_ptr + FOOTER_SIZE > pool->pool_end) {
        return NULL;
    }
    if (*(const uint64_t*)footer_ptr != GUARD_MAGIC) {
        return NULL;
    }
#endif

    size_t payload_aligned = align_up_size(newsize);
    size_t required_overhead = OVERHEAD + FOOTER_SIZE;

    if (payload_aligned > SIZE_MAX - required_overhead) {
        return NULL;
    }

    size_t required = payload_aligned + required_overhead;
    if (required < MIN_BLOCK_TOTAL) required = MIN_BLOCK_TOTAL;
    required = align_up_size(required);

    size_t old_block_size = block->size;
    size_t old_payload = (old_block_size > OVERHEAD + FOOTER_SIZE) ? (old_block_size - OVERHEAD - FOOTER_SIZE) : 0;
    uint8_t *limit = pool->pool_end;

    if (old_block_size >= required) {
        if (old_block_size >= required + MIN_BLOCK_TOTAL) {
            uint8_t *new_addr = (uint8_t*)block + required;
            block_header_t *new_free = (block_header_t*)new_addr;

            if (in_pool(pool, new_free) && (new_addr + MIN_BLOCK_TOTAL <= limit)) {
                size_t new_size = old_block_size - required;

                if (new_size >= MIN_BLOCK_TOTAL) {
                    init_free_block(new_free, new_size, block);

                    uint8_t *next_after_new = (uint8_t*)new_free + new_free->size;
                    if (next_after_new <= limit - OVERHEAD) {
                        block_header_t *next_after = (block_header_t*)next_after_new;
                        if (in_pool(pool, next_after) && header_aligned(next_after)) {
                            next_after->prev_phys_block = new_free;
                        }
                    }

                    block->size = required;
#if defined(DEVELOPMENT)
                    write_footer_guard(pool, block);
                    write_footer_guard(pool, new_free);
#endif
                    tlsf_insert_block(pool, new_free);
                    link_next_phys(pool, block);
                }
            }
        }
#if defined(DEVELOPMENT)
        write_footer_guard(pool, block);
#endif
        return ptr;
    }

    uint8_t *next_addr = (uint8_t*)block + old_block_size;
    if (next_addr <= limit - OVERHEAD) {
        block_header_t *next = (block_header_t*)next_addr;
        if (in_pool(pool, next) && header_aligned(next) && next->status == 0) {
            if (old_block_size < SIZE_MAX - next->size) {
                size_t combined = old_block_size + next->size;
                if (combined >= required) {
                    tlsf_remove_block(pool, next);
                    block->size = combined;

                    if (combined >= required + MIN_BLOCK_TOTAL) {
                        uint8_t *new_addr = (uint8_t*)block + required;
                        block_header_t *new_free = (block_header_t*)new_addr;
                        size_t new_size = combined - required;

                        if (new_size >= MIN_BLOCK_TOTAL) {
                            init_free_block(new_free, new_size, block);

                            uint8_t *next_next = (uint8_t*)new_free + new_free->size;
                            if (next_next <= limit - OVERHEAD) {
                                block_header_t *nn = (block_header_t*)next_next;
                                if (in_pool(pool, nn) && header_aligned(nn)) nn->prev_phys_block = new_free;
                            }

                            block->size = required;
#if defined(DEVELOPMENT)
                            write_footer_guard(pool, block);
                            write_footer_guard(pool, new_free);
#endif
                            tlsf_insert_block(pool, new_free);
                            link_next_phys(pool, block);
                        }
                    } else {
                        link_next_phys(pool, block);
#if defined(DEVELOPMENT)
                        write_footer_guard(pool, block);
#endif
                    }
                    return ptr;
                }
            }
        }
    }

    void *newptr = oritlsf_malloc(label, pool, newsize);
    if (!newptr) {
        return NULL;
    }
    size_t to_copy = (old_payload < newsize) ? old_payload : newsize;
    if (to_copy) memcpy(newptr, ptr, to_copy);
    void *tmp = ptr;
    oritlsf_free(pool, &tmp);
    return newptr;
}

#endif
