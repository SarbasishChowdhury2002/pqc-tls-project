#define _DEFAULT_SOURCE
#define _POSIX_C_SOURCE 200809L

#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#include <openssl/err.h>
#include <openssl/ssl.h>

#define SERVER_IP "10.200.1.2"
#define SERVER_PORT 44440
#define BACKLOG 16

typedef struct {
    unsigned sample_index;
    unsigned callback_count;
    int measurement_ok;
} ProbeState;

static int client_hello_cb(SSL *ssl, int *alert, void *arg)
{
    ProbeState *state = (ProbeState *)arg;
    struct tcp_info info;
    socklen_t info_len = (socklen_t)sizeof(info);
    int fd = SSL_get_fd(ssl);

    state->callback_count++;

    memset(&info, 0, sizeof(info));
    if (fd < 0 ||
        getsockopt(fd, IPPROTO_TCP, TCP_INFO, &info, &info_len) != 0) {
        fprintf(stderr,
                "TCP_INFO_FAILED sample=%u errno=%d (%s)\n",
                state->sample_index, errno, strerror(errno));
        *alert = SSL_AD_INTERNAL_ERROR;
        return SSL_CLIENT_HELLO_ERROR;
    }

    printf("SAMPLE=%u CALLBACK_COUNT=%u TCP_INFO_RTT_US=%u "
           "TCP_INFO_RTT_MS=%.3f TCP_INFO_RTTVAR_US=%u\n",
           state->sample_index, state->callback_count,
           info.tcpi_rtt, (double)info.tcpi_rtt / 1000.0,
           info.tcpi_rttvar);
    fflush(stdout);
    state->measurement_ok = 1;

    return SSL_CLIENT_HELLO_SUCCESS;
}

static int make_listener(void)
{
    int fd, one = 1;
    struct sockaddr_in addr;

    fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0)
        return -1;

    (void)setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons(SERVER_PORT);
    if (inet_pton(AF_INET, SERVER_IP, &addr.sin_addr) != 1) {
        close(fd);
        return -1;
    }

    if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0 ||
        listen(fd, BACKLOG) != 0) {
        close(fd);
        return -1;
    }
    return fd;
}

int main(int argc, char **argv)
{
    unsigned samples, i;
    int listener = -1;
    unsigned successful_handshakes = 0;
    unsigned successful_measurements = 0;
    SSL_CTX *ctx = NULL;
    ProbeState state;

    memset(&state, 0, sizeof(state));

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

    printf("T4_SERVER=START\n");
    printf("SERVER_ADDRESS=%s:%d\n", SERVER_IP, SERVER_PORT);
    printf("EXPECTED_FRESH_CONNECTIONS=%u\n", samples);
    printf("MEASUREMENT=TCP_INFO_AT_CLIENT_HELLO_CALLBACK_ENTRY\n");

    ctx = SSL_CTX_new(TLS_server_method());
    if (ctx == NULL) {
        fprintf(stderr, "SSL_CTX_NEW_FAILED\n");
        ERR_print_errors_fp(stderr);
        goto fail;
    }

    if (!SSL_CTX_set_min_proto_version(ctx, TLS1_3_VERSION) ||
        !SSL_CTX_set_max_proto_version(ctx, TLS1_3_VERSION) ||
        !SSL_CTX_set_ciphersuites(ctx, "TLS_AES_128_GCM_SHA256") ||
        SSL_CTX_use_certificate_file(
            ctx, "probes/certs/leaf.pem", SSL_FILETYPE_PEM) != 1 ||
        SSL_CTX_use_PrivateKey_file(
            ctx, "probes/certs/leaf.key", SSL_FILETYPE_PEM) != 1 ||
        SSL_CTX_check_private_key(ctx) != 1) {
        fprintf(stderr, "SERVER_TLS_CONFIGURATION_FAILED\n");
        ERR_print_errors_fp(stderr);
        goto fail;
    }

    SSL_CTX_set_options(ctx, SSL_OP_NO_TICKET);
    if (SSL_CTX_set_num_tickets(ctx, 0) != 1) {
        fprintf(stderr, "DISABLE_TICKETS_FAILED\n");
        ERR_print_errors_fp(stderr);
        goto fail;
    }

    SSL_CTX_set_client_hello_cb(ctx, client_hello_cb, &state);

    listener = make_listener();
    if (listener < 0) {
        perror("make_listener");
        goto fail;
    }

    for (i = 1; i <= samples; i++) {
        int accepted = -1;
        int ret;
        SSL *ssl = NULL;

        memset(&state, 0, sizeof(state));
        state.sample_index = i;

        accepted = accept(listener, NULL, NULL);
        if (accepted < 0) {
            perror("accept");
            goto fail;
        }

        ssl = SSL_new(ctx);
        if (ssl == NULL || SSL_set_fd(ssl, accepted) != 1) {
            fprintf(stderr, "SERVER_SSL_SETUP_FAILED sample=%u\n", i);
            ERR_print_errors_fp(stderr);
            SSL_free(ssl);
            close(accepted);
            goto fail;
        }

        ret = SSL_accept(ssl);
        if (ret != 1) {
            fprintf(stderr, "SERVER_HANDSHAKE_FAILED sample=%u ssl_error=%d\n",
                    i, SSL_get_error(ssl, ret));
            ERR_print_errors_fp(stderr);
            SSL_free(ssl);
            close(accepted);
            goto fail;
        }

        successful_handshakes++;
        if (state.measurement_ok && state.callback_count == 1)
            successful_measurements++;

        printf("SERVER_HANDSHAKE_SUCCESS sample=%u\n", i);
        fflush(stdout);

        SSL_shutdown(ssl);
        SSL_free(ssl);
        close(accepted);
    }

    printf("SUCCESSFUL_HANDSHAKES=%u\n", successful_handshakes);
    printf("SUCCESSFUL_TCP_INFO_MEASUREMENTS=%u\n",
           successful_measurements);
    printf("T4_SERVER_RESULT=%s\n",
           successful_handshakes == samples &&
           successful_measurements == samples ? "PASS" : "FAIL");

    close(listener);
    SSL_CTX_free(ctx);

    return (successful_handshakes == samples &&
            successful_measurements == samples) ? 0 : 1;

fail:
    if (listener >= 0)
        close(listener);
    SSL_CTX_free(ctx);
    fprintf(stderr, "T4_SERVER_RESULT=FAIL\n");
    return 1;
}
