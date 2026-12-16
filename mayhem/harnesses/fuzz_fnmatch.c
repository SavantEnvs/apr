/* apr_fnmatch(pattern, string, flags): first byte = flags, rest split at NUL. */
#include "fuzz_common.h"
#include "apr_fnmatch.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    apr_pool_t *p;
    char *pat, *str;
    if (size < 1)
        return -1;
    p = fuzz_pool_begin();
    fuzz_split2(p, data + 1, size - 1, &pat, &str);
    apr_fnmatch(pat, str, data[0] & 0x0f);
    apr_fnmatch_test(pat);
    apr_pool_destroy(p);
    return 0;
}
