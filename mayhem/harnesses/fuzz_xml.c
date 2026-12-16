/* apr_xml_parser_feed/done (expat-backed) on the input, fed in two chunks at an
 * input-chosen split; then quote the tree and serialise it with each X2T style. */
#include "fuzz_common.h"
#include "apr_xml.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    apr_pool_t *p;
    apr_xml_parser *parser;
    apr_xml_doc *doc = NULL;
    size_t split;
    int style;

    if (size < 1)
        return -1;
    p = fuzz_pool_begin();
    split = size > 1 ? data[0] % size : 0;
    data++; size--;
    if (split > size) split = size;
    parser = apr_xml_parser_create(p);
    if (apr_xml_parser_feed(parser, (const char *)data, split) == APR_SUCCESS &&
        apr_xml_parser_feed(parser, (const char *)data + split, size - split) == APR_SUCCESS &&
        apr_xml_parser_done(parser, &doc) == APR_SUCCESS && doc && doc->root) {
        for (style = APR_XML_X2T_FULL; style <= APR_XML_X2T_PARSED; style++) {
            const char *buf = NULL;
            apr_size_t len = 0;
            /* namespaces: the document's own prefix table, as apr_xml.h says
             * the NS/PARSED styles need. */
            apr_xml_to_text(p, doc->root, style, doc->namespaces, NULL, &buf, &len);
        }
        apr_xml_empty_elem(p, doc->root);
        apr_xml_quote_elem(p, doc->root);
        {
            const char *buf = NULL;
            apr_size_t len = 0;
            apr_xml_to_text(p, doc->root, APR_XML_X2T_FULL, doc->namespaces, NULL, &buf, &len);
        }
    } else {
        char err[200];
        apr_xml_parser_geterror(parser, err, sizeof(err));
    }
    apr_pool_destroy(p);
    return 0;
}
