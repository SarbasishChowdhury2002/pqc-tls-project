#define _POSIX_C_SOURCE 200809L

#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#include <openssl/err.h>
#include <openssl/ssl.h>

#define SERVER_IP "10.200.1.2"
#define SERVER_PORT 44440

int main(int argc, char **argv)
{
    unsigned samples, i;
    SSL_CTX *ctx = NULL;
    unsigned successful_handshakes = 0;

    if (argc != 2) {
        fprintf(stderr, "Usage: %s <number-of-fresh-connections>\n",
                argv[0]);
        return 2;
    }

    errno = 0;
    char *end = NULL;
    unsigned long parsed = strtoul(argv[1], &end, 10);
    if (errno != 0 || end == argv[1] || *end != '\0' ||
        parsed == 0 || parsed > 10000) {
        fprintf(stderr, "Invalid sample count: %s\n", argv[1]);
        return 2;
    }
    samples = (unsigned)parsed;

    printf("T4_CLIENT=START\n");
    printf("FRESH_CONNECTIONS=%u\n", samples);

    ctx = SSL_CTX_new(TLS_client_method());
    if (ctx == NULL) {
        fprintf(stderr, "CLIENT_CTX_NEW_FAILED\n");
        ERR_print_errors_fp(stderr);
        return 1;
    }

    if (!SSL_CTX_set_min_proto_version(ctx, TLS1_3_VERSION) ||
        !SSL_CTX_set_max_proto_version(ctx, TLS1_3_VERSION) ||
        !SSL_CTX_set_ciphersuites(ctx, "TLS_AES_128_GCM_SHA256") ||
        SSL_CTX_load_verify_locations(
            ctx, "probes/certs/root.pem", NULL) != 1) {
        fprintf(stderr, "CLIENT_TLS_CONFIGURATION_FAILED\n");
        ERR_print_errors_fp(stderr);
        SSL_CTX_free(ctx);
        return 1;
    }

    SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, NULL);
    SSL_CTX_set_session_cache_mode(ctx, SSL_SESS_CACHE_OFF);

    for (i = 1; i <= samples; i++) {
        int fd = -1;
        int ret;
        SSL *ssl = NULL;
        struct sockaddr_in addr;

        fd = socket(AF_INET, SOCK_STREAM, 0);
        if (fd < 0) {
            perror("client socket");
            goto fail;
        }

        memset(&addr, 0, sizeof(addr));
        addr.sin_family = AF_INET;
        addr.sin_port = htons(SERVER_PORT);
        if (inet_pton(AF_INET, SERVER_IP, &addr.sin_addr) != 1) {
            fprintf(stderr, "SERVER_ADDRESS_INVALID\n");
            close(fd);
            goto fail;
        }

        if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
            perror("client connect");
            close(fd);
            goto fail;
        }

        ssl = SSL_new(ctx);
        if (ssl == NULL || SSL_set_fd(ssl, fd) != 1 ||
            SSL_set1_host(ssl, "probe.test") != 1 ||
            SSL_set_tlsext_host_name(ssl, "probe.test") != 1) {
            fprintf(stderr, "CLIENT_SSL_SETUP_FAILED sample=%u\n", i);
            ERR_print_errors_fp(stderr);
            SSL_free(ssl);
            close(fd);
            goto fail;
        }

        ret = SSL_connect(ssl);
        if (ret != 1) {
            fprintf(stderr, "CLIENT_HANDSHAKE_FAILED sample=%u ssl_error=%d\n",
                    i, SSL_get_error(ssl, ret));
            ERR_print_errors_fp(stderr);
            SSL_free(ssl);
            close(fd);
            goto fail;
        }

        successful_handshakes++;
        printf("CLIENT_HANDSHAKE_SUCCESS sample=%u\n", i);
        fflush(stdout);

        SSL_shutdown(ssl);
        SSL_free(ssl);
        close(fd);
    }

    printf("CLIENT_SUCCESSFUL_HANDSHAKES=%u\n",
           successful_handshakes);
    printf("T4_CLIENT_RESULT=%s\n",
           successful_handshakes == samples ? "PASS" : "FAIL");
    SSL_CTX_free(ctx);
    return successful_handshakes == samples ? 0 : 1;

fail:
    SSL_CTX_free(ctx);
    fprintf(stderr, "T4_CLIENT_RESULT=FAIL\n");
    return 1;
}
