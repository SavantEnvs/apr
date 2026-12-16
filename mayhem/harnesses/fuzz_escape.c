/* apr_escape_* / apr_unescape_*: the first byte picks the function and its
 * option; length query (dest NULL) then an exact-size buffer; pool variants too. */
#include "fuzz_common.h"
#include "apr_escape.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    apr_pool_t *p;
    const char *src;
    apr_ssize_t slen;
    apr_size_t len = 0;
    int sel, opt;
    char *buf, *cs;
    apr_status_t rv = APR_SUCCESS;

    if (size < 1)
        return -1;
    sel = data[0] & 0x0f;
    opt = (data[0] >> 4) & 0x0f;
    src = (const char *)data + 1;
    slen = (opt & 8) ? APR_ESCAPE_STRING : (apr_ssize_t)(size - 1);
    p = fuzz_pool_begin();
    cs = fuzz_cstr(p, data + 1, size - 1);
    /* Always pass the NUL-terminated copy, also with an explicit slen: the
     * escape loops test `*s && slen` in that order, so they read src[slen]
     * once at the end of every input (a 1-byte over-read that would crash
     * every iteration and stop fuzzing). The NUL makes that byte defined. */
    src = cs;

#define TWICE(call_null, call_buf) do { \
        len = 0; rv = (call_null); \
        if (rv == APR_SUCCESS && len > 0 && len < (1u << 24)) { \
            buf = malloc(len); if (buf) { (void)(call_buf); free(buf); } } \
    } while (0)

    switch (sel) {
    case 0: TWICE(apr_escape_shell(NULL, src, slen, &len), apr_escape_shell(buf, src, slen, &len)); break;
    case 1: TWICE(apr_escape_path_segment(NULL, src, slen, &len), apr_escape_path_segment(buf, src, slen, &len)); break;
    case 2: TWICE(apr_escape_path(NULL, src, slen, opt & 1, &len), apr_escape_path(buf, src, slen, opt & 1, &len)); break;
    case 3: TWICE(apr_escape_urlencoded(NULL, src, slen, &len), apr_escape_urlencoded(buf, src, slen, &len)); break;
    case 4: TWICE(apr_escape_entity(NULL, src, slen, opt & 1, &len), apr_escape_entity(buf, src, slen, opt & 1, &len)); break;
    case 5: TWICE(apr_escape_echo(NULL, src, slen, opt & 1, &len), apr_escape_echo(buf, src, slen, opt & 1, &len)); break;
    case 6: TWICE(apr_escape_hex(NULL, src, size - 1, opt & 1, &len), apr_escape_hex(buf, src, size - 1, opt & 1, &len)); break;
    case 7: TWICE(apr_escape_ldap(NULL, src, slen, (opt & 3) ? (opt & 3) : APR_ESCAPE_LDAP_ALL, &len),
                  apr_escape_ldap(buf, src, slen, (opt & 3) ? (opt & 3) : APR_ESCAPE_LDAP_ALL, &len)); break;
    case 8: TWICE(apr_escape_json(NULL, src, slen, opt & 1, &len), apr_escape_json(buf, src, slen, opt & 1, &len)); break;
    case 9: TWICE(apr_unescape_url(NULL, src, slen, (opt & 1) ? "/" : NULL, (opt & 2) ? "?&" : NULL, opt & 4, &len),
                  apr_unescape_url(buf, src, slen, (opt & 1) ? "/" : NULL, (opt & 2) ? "?&" : NULL, opt & 4, &len)); break;
    case 10: TWICE(apr_unescape_entity(NULL, src, slen, &len), apr_unescape_entity(buf, src, slen, &len)); break;
    case 11: TWICE(apr_unescape_hex(NULL, src, slen, opt & 1, &len), apr_unescape_hex(buf, src, slen, opt & 1, &len)); break;
    case 12: apr_punescape_url(p, cs, NULL, NULL, opt & 1); apr_punescape_entity(p, cs);
             apr_pescape_entity(p, cs, opt & 1); apr_pescape_echo(p, cs, opt & 1); break;
    case 13: { apr_size_t n = 0; apr_punescape_hex(p, cs, opt & 1, &n); apr_pescape_shell(p, cs);
               apr_pescape_urlencoded(p, cs); apr_pescape_path(p, cs, opt & 1); } break;
    default: apr_pescape_json(p, src, slen, opt & 1); apr_pescape_ldap(p, src, slen, APR_ESCAPE_LDAP_ALL);
             apr_pescape_hex(p, src, size - 1, opt & 1); apr_punescape_url(p, cs, "/", "&", 1); break;
    }
    (void)rv;
    apr_pool_destroy(p);
    return 0;
}
