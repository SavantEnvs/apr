/* apr_uri_parse / apr_uri_parse_hostinfo + apr_uri_unparse with every flag mix. */
#include "fuzz_common.h"
#include "apr_uri.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static const unsigned flags[] = {
        0, APR_URI_UNP_REVEALPASSWORD, APR_URI_UNP_OMITSITEPART,
        APR_URI_UNP_OMITUSERINFO, APR_URI_UNP_OMITPATHINFO,
        APR_URI_UNP_OMITQUERY, APR_URI_UNP_OMITUSER | APR_URI_UNP_OMITPASSWORD
    };
    apr_pool_t *p = fuzz_pool_begin();
    char *s = fuzz_cstr(p, data, size);
    apr_uri_t u;
    size_t i;
    memset(&u, 0, sizeof(u));
    if (apr_uri_parse(p, s, &u) == APR_SUCCESS) {
        for (i = 0; i < sizeof(flags) / sizeof(flags[0]); i++)
            apr_uri_unparse(p, &u, flags[i]);
    }
    memset(&u, 0, sizeof(u));
    if (apr_uri_parse_hostinfo(p, s, &u) == APR_SUCCESS)
        apr_uri_unparse(p, &u, 0);
    if (u.scheme)
        apr_uri_port_of_scheme(u.scheme);
    apr_pool_destroy(p);
    return 0;
}
