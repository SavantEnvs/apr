/* apr_cstr / apr_strings / apr_strnatcmp / apr_tokenize_to_argv / apr_uuid_parse /
 * apr_strmatch on the input (whole, and split at the first NUL for two-arg calls). */
#include "fuzz_common.h"
#include "apr_cstr.h"
#include "apr_lib.h"
#include "apr_tables.h"
#include "apr_uuid.h"
#include "apr_strmatch.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    apr_pool_t *p = fuzz_pool_begin();
    char *s = fuzz_cstr(p, data, size), *a, *b, *t, *tok;
    apr_array_header_t *arr;
    char **argv = NULL;
    apr_int64_t i64; apr_uint64_t u64; int ii; unsigned int uu; apr_off_t off;
    char *end;
    apr_uuid_t uuid;

    fuzz_split2(p, data, size, &a, &b);
    arr = apr_cstr_split(b, *a ? a : " ,", size & 1, p);
    apr_cstr_match_glob_list(s, arr);
    apr_cstr_match_list(s, arr);
    apr_cstr_count_newlines(s);
    apr_cstr_casecmp(a, b);
    apr_cstr_casecmpn(a, b, strlen(b));
    apr_cstr_skip_prefix(a, b);
    apr_cstr_strtoi64(&i64, s, APR_INT64_MIN, APR_INT64_MAX, 0);
    apr_cstr_strtoui64(&u64, s, 0, APR_UINT64_MAX, 16);
    apr_cstr_atoi(&ii, s);
    apr_cstr_atoui(&uu, s);
    t = apr_pstrdup(p, b);
    while ((tok = apr_cstr_tokenize(*a ? a : " ", &t)) != NULL)
        ;
    apr_tokenize_to_argv(s, &argv, p);
    apr_strtoff(&off, s, &end, 0);
    apr_strtoi64(s, &end, 10);
    apr_atoi64(s);
    apr_strnatcmp(a, b);
    apr_strnatcasecmp(a, b);
    apr_collapse_spaces(apr_pstrdup(p, s), s);
    apr_uuid_parse(&uuid, s);
    if (*a) {
        const apr_strmatch_pattern *pat = apr_strmatch_precompile(p, a, size & 2);
        if (pat)
            apr_strmatch(pat, b, strlen(b));
    }
    apr_pool_destroy(p);
    return 0;
}
