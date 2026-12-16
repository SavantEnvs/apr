/* Shared helpers for the apr fuzz harnesses: one apr_initialize() per process,
 * a fresh pool per input (destroyed after it), so no state crosses inputs. */
#ifndef FUZZ_COMMON_H
#define FUZZ_COMMON_H
#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include "apr_general.h"
#include "apr_pools.h"
#include "apr_strings.h"

static apr_pool_t *fuzz_pool_begin(void)
{
    static int init;
    apr_pool_t *p = NULL;
    if (!init) {
        apr_initialize();
        init = 1;
    }
    apr_pool_create(&p, NULL);
    return p;
}

/* NUL-terminated pool copy of [data, data+size). */
static char *fuzz_cstr(apr_pool_t *p, const uint8_t *data, size_t size)
{
    return apr_pstrmemdup(p, (const char *)data, size);
}

/* Split at the first NUL byte: a = before, b = after (both NUL-terminated). */
static void fuzz_split2(apr_pool_t *p, const uint8_t *data, size_t size,
                        char **a, char **b)
{
    const uint8_t *z = memchr(data, 0, size);
    size_t n = z ? (size_t)(z - data) : size;
    *a = apr_pstrmemdup(p, (const char *)data, n);
    *b = z ? apr_pstrmemdup(p, (const char *)z + 1, size - n - 1)
           : apr_pstrdup(p, "");
}
#endif
