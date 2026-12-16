/* apr_sdbm on an attacker-supplied .dir/.pag pair. Input: 2-byte LE length of
 * the .dir part, then .dir bytes, then .pag bytes. Files go to a fresh mkdtemp
 * dir under $TMPDIR and are removed after each input. */
#include "fuzz_common.h"
#include "apr_sdbm.h"
#include <stdio.h>
#include <unistd.h>

static int write_file(const char *path, const uint8_t *d, size_t n)
{
    FILE *f = fopen(path, "wb");
    if (!f) return -1;
    if (n && fwrite(d, 1, n, f) != n) { fclose(f); return -1; }
    return fclose(f);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    apr_pool_t *p;
    const char *tmp = getenv("TMPDIR");
    char dir[4096], base[4200], dirf[4300], pagf[4300];
    size_t dlen;
    apr_sdbm_t *db = NULL;

    if (size < 2)
        return -1;
    dlen = data[0] | (data[1] << 8);
    data += 2; size -= 2;
    if (dlen > size) dlen = size;
    snprintf(dir, sizeof(dir), "%s/apr-sdbm-XXXXXX", tmp && *tmp ? tmp : "/tmp");
    if (!mkdtemp(dir))
        return 0;
    snprintf(base, sizeof(base), "%s/db", dir);
    snprintf(dirf, sizeof(dirf), "%s%s", base, APR_SDBM_DIRFEXT);
    snprintf(pagf, sizeof(pagf), "%s%s", base, APR_SDBM_PAGFEXT);
    p = fuzz_pool_begin();
    if (write_file(dirf, data, dlen) == 0 && write_file(pagf, data + dlen, size - dlen) == 0 &&
        apr_sdbm_open(&db, base, APR_FOPEN_READ | APR_FOPEN_WRITE, APR_FPROT_OS_DEFAULT, p) == APR_SUCCESS) {
        apr_sdbm_datum_t key, val, k2, v2;
        int n = 0;
        if (apr_sdbm_firstkey(db, &key) == APR_SUCCESS) {
            do {
                if (!key.dptr) break;
                apr_sdbm_fetch(db, &val, key);
            } while (++n < 1000 && apr_sdbm_nextkey(db, &key) == APR_SUCCESS);
        }
        k2.dptr = "fuzzkey"; k2.dsize = 7;
        v2.dptr = "fuzzvalue"; v2.dsize = 9;
        apr_sdbm_store(db, k2, v2, APR_SDBM_REPLACE);
        apr_sdbm_fetch(db, &val, k2);
        apr_sdbm_delete(db, k2);
        apr_sdbm_close(db);
    }
    apr_pool_destroy(p);
    unlink(dirf);
    unlink(pagf);
    rmdir(dir);
    return 0;
}
