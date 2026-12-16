/* apr_password_validate(password, hash): input split at the first NUL.
 * bcrypt hashes are rejected when their cost exceeds 6: per apr_md5.h /
 * crypt_blowfish the cost is a work factor of 2^cost rounds chosen by the
 * hash, so a high cost only measures CPU, not parsing. */
#include "fuzz_common.h"
#include "apr_md5.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    apr_pool_t *p = fuzz_pool_begin();
    char *pw, *hash;
    fuzz_split2(p, data, size, &pw, &hash);
    if (hash[0] == '$' && hash[1] == '2' && strlen(hash) >= 6) {
        int cost = (hash[4] - '0') * 10 + (hash[5] - '0');
        if (hash[3] == '$' && cost > 6) {
            apr_pool_destroy(p);
            return -1;
        }
    }
    /* Unknown formats go to the system crypt(), whose "rounds=" field is the
     * same kind of hash-chosen work factor. */
    if (strstr(hash, "rounds=")) {
        apr_pool_destroy(p);
        return -1;
    }
    apr_password_validate(pw, hash);
    apr_pool_destroy(p);
    return 0;
}
