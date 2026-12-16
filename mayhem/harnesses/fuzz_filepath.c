/* apr_filepath_merge(root, add, flags) / apr_filepath_root / apr_filepath_list_split.
 * APR_FILEPATH_TRUENAME is masked off: it stats the real filesystem. */
#include "fuzz_common.h"
#include "apr_file_info.h"
#include "apr_tables.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    apr_pool_t *p;
    char *root, *add, *out = NULL;
    const char *r = NULL, *fp;
    apr_array_header_t *elts = NULL;
    apr_int32_t flags;
    if (size < 1)
        return -1;
    flags = data[0] & (APR_FILEPATH_SECUREROOT | APR_FILEPATH_NOTRELATIVE |
                       APR_FILEPATH_NOTABSOLUTE | APR_FILEPATH_NATIVE);
    p = fuzz_pool_begin();
    fuzz_split2(p, data + 1, size - 1, &root, &add);
    apr_filepath_merge(&out, *root ? root : NULL, add, flags, p);
    fp = add;
    apr_filepath_root(&r, &fp, flags & APR_FILEPATH_NATIVE, p);
    apr_filepath_list_split(&elts, root, p);
    if (elts)
        apr_filepath_list_merge(&out, elts, p);
    apr_pool_destroy(p);
    return 0;
}
