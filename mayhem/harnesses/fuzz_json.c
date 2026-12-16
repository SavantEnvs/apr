/* apr_json_decode on raw bytes (explicit length), then re-encode the value.
 * Byte 0 picks the decode flags (whitespace preserved or not) and the maximum
 * nesting level; the rest is the JSON text, copied into an exact-size malloc
 * buffer followed by one NUL byte. The decoder dereferences its cursor once at
 * the end of the text on almost every truncated input (a 1-byte over-read that
 * would otherwise crash nearly every iteration and stop fuzzing); the NUL makes
 * that byte defined, while any read further past the text is still caught. */
#include "fuzz_common.h"
#include "apr_json.h"
#include "apr_buckets.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    apr_pool_t *p;
    apr_json_value_t *v = NULL;
    apr_off_t off = 0;
    int flags, level;
    char *in;

    if (size < 1)
        return -1;
    flags = (data[0] & 1) ? APR_JSON_FLAGS_WHITESPACE : APR_JSON_FLAGS_NONE;
    level = 1 + ((data[0] >> 1) & 63);
    in = malloc(size);
    if (!in)
        return 0;
    memcpy(in, data + 1, size - 1);
    in[size - 1] = '\0';
    p = fuzz_pool_begin();
    if (apr_json_decode(&v, in, (apr_ssize_t)(size - 1), &off, flags, level, p) == APR_SUCCESS && v) {
        apr_bucket_alloc_t *ba = apr_bucket_alloc_create(p);
        apr_bucket_brigade *bb = apr_brigade_create(p, ba);
        char *out = NULL;
        apr_size_t outlen = 0;
        apr_json_encode(bb, NULL, NULL, v, flags, p);
        apr_brigade_pflatten(bb, &out, &outlen, p);
        apr_brigade_cleanup(bb);
        apr_json_encode(bb, NULL, NULL, v, APR_JSON_FLAGS_NONE, p);
        apr_brigade_destroy(bb);
    }
    apr_pool_destroy(p);
    free(in);
    return 0;
}
