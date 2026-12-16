/* apr_decode_* / apr_encode_* (base64/32/16, plain and _binary). The first byte
 * picks the codec and flags; the rest is the input. Length query (dest NULL)
 * first, then decode into an exact-size heap buffer. Also encode -> decode.
 * Also the legacy apr_base64.h codec (encoding/apr_base64.c, its own pr2six
 * table; httpd decodes "Authorization: Basic" with it) on the NUL-terminated copy. */
#include "fuzz_common.h"
#include "apr_encode.h"
#include "apr_base64.h"

typedef apr_status_t (*codec_fn)(char *, const char *, apr_ssize_t, int, apr_size_t *);
typedef apr_status_t (*bdec_fn)(unsigned char *, const char *, apr_ssize_t, int, apr_size_t *);
typedef apr_status_t (*benc_fn)(char *, const unsigned char *, apr_ssize_t, int, apr_size_t *);

static void run_codec(codec_fn f, const char *src, apr_ssize_t slen, int flags)
{
    apr_size_t len = 0;
    char *buf;
    if (f(NULL, src, slen, flags, &len) != APR_SUCCESS || len == 0 || len > (1u << 24))
        return;
    buf = malloc(len);
    if (!buf) return;
    f(buf, src, slen, flags, &len);
    free(buf);
}

static void run_bdec(bdec_fn f, const char *src, apr_ssize_t slen, int flags)
{
    apr_size_t len = 0;
    unsigned char *buf;
    if (f(NULL, src, slen, flags, &len) != APR_SUCCESS || len == 0 || len > (1u << 24))
        return;
    buf = malloc(len);
    if (!buf) return;
    f(buf, src, slen, flags, &len);
    free(buf);
}

static void run_benc(benc_fn f, const unsigned char *src, apr_ssize_t slen, int flags)
{
    apr_size_t len = 0;
    char *buf;
    if (f(NULL, src, slen, flags, &len) != APR_SUCCESS || len == 0 || len > (1u << 24))
        return;
    buf = malloc(len);
    if (!buf) return;
    f(buf, src, slen, flags, &len);
    free(buf);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static const codec_fn dec[] = { apr_decode_base64, apr_decode_base32, apr_decode_base16 };
    static const codec_fn enc[] = { apr_encode_base64, apr_encode_base32, apr_encode_base16 };
    static const bdec_fn bdec[] = { apr_decode_base64_binary, apr_decode_base32_binary, apr_decode_base16_binary };
    static const benc_fn benc[] = { apr_encode_base64_binary, apr_encode_base32_binary, apr_encode_base16_binary };
    apr_pool_t *p;
    const char *src;
    apr_ssize_t slen;
    int sel, flags, c;
    char *cs;

    if (size < 1)
        return -1;
    sel = data[0];
    src = (const char *)data + 1;
    slen = (apr_ssize_t)(size - 1);
    c = (sel & 3) % 3;
    flags = (sel >> 2) & 0x3f;     /* RELAXED|NOPADDING|URL|BASE32HEX|COLON|LOWER */
    p = fuzz_pool_begin();
    cs = fuzz_cstr(p, data + 1, size - 1);
    if (size == 1)      /* an empty payload is passed as "", not a pointer past the input */
        src = cs;

    run_codec(dec[c], src, slen, flags);
    run_bdec(bdec[c], src, slen, flags);
    run_codec(dec[c], cs, APR_ENCODE_STRING, flags);
    run_codec(enc[c], src, slen, flags);
    run_benc(benc[c], (const unsigned char *)src, slen, flags);
    run_codec(enc[c], cs, APR_ENCODE_STRING, flags);

    /* legacy apr_base64.h decoder/encoder: scans to the first byte outside the alphabet */
    apr_pbase64_decode(p, cs);
    {
        int n = apr_base64_decode_len(cs);
        if (n > 0) {
            char *b = malloc(n);
            if (b) { apr_base64_decode(b, cs); free(b); }
            b = malloc(n);
            if (b) { apr_base64_decode_binary((unsigned char *)b, cs); free(b); }
        }
    }
    apr_pbase64_encode(p, cs);

    /* pool variants: encode then decode back */
    {
        apr_size_t elen = 0, dlen = 0;
        const char *e = NULL;
        switch (c) {
        case 0: e = apr_pencode_base64(p, src, slen, flags, &elen);
                if (e) apr_pdecode_base64(p, e, (apr_ssize_t)elen, flags, &dlen); break;
        case 1: e = apr_pencode_base32(p, src, slen, flags, &elen);
                if (e) apr_pdecode_base32(p, e, (apr_ssize_t)elen, flags, &dlen); break;
        default: e = apr_pencode_base16(p, src, slen, flags, &elen);
                if (e) apr_pdecode_base16(p, e, (apr_ssize_t)elen, flags, &dlen); break;
        }
    }
    apr_pool_destroy(p);
    return 0;
}
