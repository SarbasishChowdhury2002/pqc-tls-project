#include <stdio.h>
#include <stdint.h>
#include <openssl/ssl.h>
#include <openssl/crypto.h>
#include <openssl/safestack.h>


/* Link-time reference only: a negotiated group does not exist yet. */
void api_symbol_reference(void)
{
    const char *(*volatile get_group_name)(SSL *) = SSL_get0_group_name;
    (void)get_group_name;
}

static int client_hello_cb(SSL *s, int *alert, void *arg)
{
    const unsigned char *ext = NULL;
    size_t extlen = 0;

    (void)alert;
    (void)arg;

    /* Compile/link checks for both ClientHello extensions. */
    (void)SSL_client_hello_get0_ext(s, 10, &ext, &extlen);
    (void)SSL_client_hello_get0_ext(s, 51, &ext, &extlen);

    /* Compile/link check for the per-connection group API. */
    (void)SSL_set1_groups_list(s, "X25519");

    return SSL_CLIENT_HELLO_SUCCESS;
}

static void message_cb(int write_p, int version, int content_type,
                       const void *buf, size_t len, SSL *ssl, void *arg)
{
    (void)write_p;
    (void)version;
    (void)content_type;
    (void)buf;
    (void)len;
    (void)ssl;
    (void)arg;
}

int main(void)
{
    SSL_CTX *ctx = NULL;
    SSL *ssl = NULL;
    STACK_OF(OPENSSL_CSTRING) *names = NULL;
    int i;

    if (!OPENSSL_init_ssl(0, NULL))
        return 1;

    ctx = SSL_CTX_new(TLS_server_method());
    if (ctx == NULL)
        return 2;

    ssl = SSL_new(ctx);
    if (ssl == NULL)
        return 3;

    /* ClientHello callback and message callback APIs. */
    SSL_CTX_set_client_hello_cb(ctx, client_hello_cb, NULL);
    SSL_CTX_set_msg_callback(ctx, message_cb);

    /* Session-resumption controls from the specification. */
    if (!SSL_CTX_set_num_tickets(ctx, 0))
        return 4;

    (void)SSL_CTX_set_options(ctx, SSL_OP_NO_TICKET);
    (void)SSL_CTX_set_session_cache_mode(ctx, SSL_SESS_CACHE_OFF);

    /* Negotiated-group and peer-group accessors. */

    {
        uint16_t *iana_groups = NULL;
        (void)SSL_get0_iana_groups(ssl, &iana_groups);
    }

    (void)SSL_get1_groups(ssl, NULL);

    /* Variant-B API availability check; no context swap is performed. */
    (void)SSL_set_SSL_CTX(ssl, ctx);

    /* OpenSSL 3.5 implemented-groups API and runtime dump. */
    names = sk_OPENSSL_CSTRING_new_null();
    if (names == NULL)
        return 5;

    if (!SSL_CTX_get0_implemented_groups(ctx, 0, names))
        return 6;

    printf("Implemented TLS groups reported by SSL_CTX:\n");
    for (i = 0; i < sk_OPENSSL_CSTRING_num(names); i++)
        printf("  %s\n", sk_OPENSSL_CSTRING_value(names, i));

    sk_OPENSSL_CSTRING_free(names);
    SSL_free(ssl);
    SSL_CTX_free(ctx);

    puts("T0_API_PROBE_SUCCESS");
    return 0;
}
