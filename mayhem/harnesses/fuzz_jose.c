/* apr_jose_decode over a brigade holding the input (compact or JSON JWS/JWE/JWT,
 * JWK, JWK set). The first byte selects the media type apr_jose_decode dispatches on
 * (bits 0-2), whether callbacks are passed (bit 3) and DECODE_ALL (bit 4).
 * Stub callbacks accept every signature and pass ciphertext through, so the
 * decoder walks into nested payloads; no crypto library is involved. */
#include "fuzz_common.h"
#include "apr_jose.h"
#include "apr_buckets.h"

static apr_status_t cb_verify(apr_bucket_brigade *bb, apr_jose_t *jose,
        apr_jose_signature_t *signature, void *ctx, int *vflags, apr_pool_t *pool)
{
    (void)bb; (void)jose; (void)signature; (void)ctx; (void)vflags; (void)pool;
    return APR_SUCCESS;
}

static apr_status_t cb_decrypt(apr_bucket_brigade *bb, apr_jose_t *jose,
        apr_jose_recipient_t *recipient, apr_jose_encryption_t *encryption,
        apr_json_value_t *header, apr_jose_text_t *ph64,
        apr_jose_text_t *aad64, void *ctx, int *dflags, apr_pool_t *pool)
{
    (void)jose; (void)recipient; (void)header; (void)ph64; (void)aad64;
    (void)ctx; (void)dflags; (void)pool;
    if (encryption && encryption->cipher.data)
        return apr_brigade_write(bb, NULL, NULL,
                (const char *)encryption->cipher.data, encryption->cipher.len);
    return APR_SUCCESS;
}

static const char *const types[8] = {
    NULL, "JWT", "JOSE", "JOSE+JSON", "JWK+JSON", "JWK-SET+JSON",
    "application/jose+json", "application/jwt"
};

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    apr_pool_t *p;
    apr_bucket_alloc_t *ba;
    apr_bucket_brigade *bb;
    apr_jose_t *jose = NULL;
    apr_jose_cb_t cb;
    int sel;

    if (size < 1)
        return -1;
    sel = data[0];
    p = fuzz_pool_begin();
    ba = apr_bucket_alloc_create(p);
    bb = apr_brigade_create(p, ba);
    apr_brigade_write(bb, NULL, NULL, (const char *)data + 1, size - 1);
    memset(&cb, 0, sizeof(cb));
    cb.verify = cb_verify;
    cb.decrypt = cb_decrypt;
    apr_jose_decode(&jose, types[sel & 7], bb, (sel & 8) ? NULL : &cb,
                    10, (sel & 16) ? APR_JOSE_FLAG_DECODE_ALL : APR_JOSE_FLAG_NONE, p);
    apr_brigade_destroy(bb);
    apr_pool_destroy(p);
    return 0;
}
