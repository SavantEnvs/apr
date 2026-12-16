/* apr_parse_addr_port, apr_ipsubnet_create/test, numeric-only apr_sockaddr_info_get.
 * DNS is never reached: sockaddr lookups use APR_IPV4_ADDR_OK/IPV6 on literals
 * that apr_ipsubnet_create already accepted as numeric. */
#include "fuzz_common.h"
#include "apr_network_io.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    apr_pool_t *p = fuzz_pool_begin();
    char *s = fuzz_cstr(p, data, size), *addr = NULL, *scope = NULL, *slash;
    apr_port_t port = 0;
    apr_ipsubnet_t *sub = NULL;

    apr_parse_addr_port(&addr, &scope, &port, s, p);
    slash = strchr(s, '/');
    if (slash) *slash++ = '\0';
    if (apr_ipsubnet_create(&sub, s, slash, p) == APR_SUCCESS && sub) {
        static const char *probes[] = { "127.0.0.1", "10.1.2.3", "::1", "fe80::1", "192.168.0.255" };
        size_t i;
        for (i = 0; i < sizeof(probes) / sizeof(probes[0]); i++) {
            apr_sockaddr_t *sa = NULL;
            if (apr_sockaddr_info_get(&sa, probes[i], APR_UNSPEC, 80, 0, p) == APR_SUCCESS && sa)
                apr_ipsubnet_test(sub, sa);
        }
    }
    apr_pool_destroy(p);
    return 0;
}
