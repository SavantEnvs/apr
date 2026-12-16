/* apr_date_parse_http / apr_date_parse_rfc on the input; apr_date_checkmask on its two halves. */
#include "fuzz_common.h"
#include "apr_date.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    apr_pool_t *p = fuzz_pool_begin();
    char *s = fuzz_cstr(p, data, size), *a, *b;
    apr_date_parse_http(s);
    apr_date_parse_rfc(s);
    fuzz_split2(p, data, size, &a, &b);
    apr_date_checkmask(a, b);
    apr_pool_destroy(p);
    return 0;
}
