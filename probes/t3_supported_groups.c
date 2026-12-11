#define _POSIX_C_SOURCE 200809L

#include <arpa/inet.h>
#include <errno.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#include <openssl/err.h>
#include <openssl/ssl.h>

#define TEST_PORT 44339

typedef struct {
    uint16_t *raw_groups;
    size_t raw_count;
    int callback_count;
    int parse_ok;
} ProbeState;

typedef struct {
    SSL_CTX *ctx;
    int result;
} ClientTask;

static int u16_compare(const void *a, const void *b)
{
    uint16_t x = *(const uint16_t *)a;
    uint16_t y = *(const uint16_t *)b;
    return (x > y) - (x < y);
}

/*
 * supported_groups extension (type 10) body:
 *   uint16 vector_length
 *   NamedGroup groups[vector_length / 2]
 *
 * The vector entries are network-byte-order uint16 values.
 */
static int parse_supported_groups(const unsigned char *ext,
                                  size_t ext_len,
                                  uint16_t **out_groups,
                                  size_t *out_count)
{
    uint16_t *groups = NULL;
    uint16_t *sorted = NULL;
    size_t vector_len;
    size_t count;
    size_t i;

    *out_groups = NULL;
    *out_count = 0;

    if (ext == NULL || ext_len < 4)
        return 0;

    vector_len = ((size_t)ext[0] << 8) | (size_t)ext[1];

    if (vector_len == 0 || (vector_len & 1U) != 0)
        return 0;

    if (vector_len != ext_len - 2)
        return 0;

    count = vector_len / 2;

    if (count > SIZE_MAX / sizeof(*groups))
        return 0;

    groups = malloc(count * sizeof(*groups));
    sorted = malloc(count * sizeof(*sorted));
    if (groups == NULL || sorted == NULL)
        goto error;

    for (i = 0; i < count; i++) {
        size_t offset = 2 + (2 * i);
        groups[i] = (uint16_t)(((uint16_t)ext[offset] << 8) |
                               (uint16_t)ext[offset + 1]);
        sorted[i] = groups[i];
    }

    qsort(sorted, count, sizeof(*sorted), u16_compare);

    for (i = 1; i < count; i++) {
        if (sorted[i] == sorted[i - 1])
            goto error;
    }

    free(sorted);
    *out_groups = groups;
    *out_count = count;
    return 1;

error:
    free(sorted);
    free(groups);
    return 0;
}

static int client_hello_cb(SSL *ssl, int *alert, void *arg)
{
    ProbeState *state = (ProbeState *)arg;
    const unsigned char *ext = NULL;
    size_t ext_len = 0;
    uint16_t *parsed = NULL;
    size_t parsed_count = 0;

    state->callback_count++;

    if (SSL_client_hello_get0_ext(
            ssl, TLSEXT_TYPE_supported_groups, &ext, &ext_len) != 1) {
        fprintf(stderr, "T3_SUPPORTED_GROUPS_EXTENSION_MISSING\n");
        *alert = SSL_AD_MISSING_EXTENSION;
        return SSL_CLIENT_HELLO_ERROR;
    }

    if (!parse_supported_groups(ext, ext_len, &parsed, &parsed_count)) {
        fprintf(stderr, "T3_SUPPORTED_GROUPS_PARSE_FAILED ext_len=%zu\n",
                ext_len);
        *alert = SSL_AD_DECODE_ERROR;
        return SSL_CLIENT_HELLO_ERROR;
    }

    free(state->raw_groups);
    state->raw_groups = parsed;
    state->raw_count = parsed_count;
    state->parse_ok = 1;

    printf("CALLBACK_COUNT=%d\n", state->callback_count);
    printf("RAW_EXTENSION_TYPE=%u\n", TLSEXT_TYPE_supported_groups);
    printf("RAW_EXTENSION_LENGTH=%zu\n", ext_len);
    printf("RAW_VECTOR_LENGTH=%zu\n", parsed_count * 2);

    for (size_t i = 0; i < parsed_count; i++) {
        printf("RAW_GROUP[%zu]=0x%04x\n", i, parsed[i]);
    }
    fflush(stdout);

    return SSL_CLIENT_HELLO_SUCCESS;
}

static int make_listener(void)
{
    int fd;
    int one = 1;
    struct sockaddr_in addr;

    fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0)
        return -1;

    (void)setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));

    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons(TEST_PORT);
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);

    if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0 ||
        listen(fd, 1) != 0) {
        close(fd);
        return -1;
    }

    return fd;
}

static void *client_worker(void *arg)
{
    ClientTask *task = (ClientTask *)arg;
    int fd = -1;
    SSL *ssl = NULL;
    struct sockaddr_in addr;
    int ret;

    fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) {
        perror("client socket");
        goto done;
    }

    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons(TEST_PORT);
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);

    if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        perror("client connect");
        goto done;
    }

    ssl = SSL_new(task->ctx);
    if (ssl == NULL) {
        fprintf(stderr, "CLIENT_SSL_NEW_FAILED\n");
        ERR_print_errors_fp(stderr);
        goto done;
    }

    if (SSL_set_fd(ssl, fd) != 1 ||
        SSL_set1_host(ssl, "probe.test") != 1) {
        fprintf(stderr, "CLIENT_SSL_CONFIGURATION_FAILED\n");
        ERR_print_errors_fp(stderr);
        goto done;
    }

    ret = SSL_connect(ssl);
    if (ret != 1) {
        fprintf(stderr, "CLIENT_HANDSHAKE_FAILED ssl_error=%d\n",
                SSL_get_error(ssl, ret));
        ERR_print_errors_fp(stderr);
        goto done;
    }

    printf("CLIENT_HANDSHAKE_SUCCESS\n");
    fflush(stdout);
    task->result = 1;

done:
    SSL_free(ssl);
    if (fd >= 0)
        close(fd);
    return NULL;
}

int main(void)
{
    int listener = -1;
    int accepted = -1;
    int server_result;
    int success = 0;
    pthread_t client_thread;
    int thread_created = 0;

    SSL_CTX *server_ctx = NULL;
    SSL_CTX *client_ctx = NULL;
    SSL *server_ssl = NULL;

    ProbeState state;
    ClientTask client_task;

    const uint16_t *openssl_groups = NULL;
    int openssl_group_count;
    size_t i;

    memset(&state, 0, sizeof(state));
    memset(&client_task, 0, sizeof(client_task));
    client_task.result = 0;

    printf("T3_PROBE=START\n");
    printf("TLS_VERSION=TLS1.3\n");
    printf("TRANSPORT=TCP_LOOPBACK\n");
    printf("CLIENT_GROUP_CONFIGURATION="
           "X25519MLKEM768:X25519:MLKEM768\n");

    server_ctx = SSL_CTX_new(TLS_server_method());
    client_ctx = SSL_CTX_new(TLS_client_method());
    if (server_ctx == NULL || client_ctx == NULL) {
        fprintf(stderr, "SSL_CTX_NEW_FAILED\n");
        ERR_print_errors_fp(stderr);
        goto cleanup;
    }

    if (!SSL_CTX_set_min_proto_version(server_ctx, TLS1_3_VERSION) ||
        !SSL_CTX_set_max_proto_version(server_ctx, TLS1_3_VERSION) ||
        !SSL_CTX_set_min_proto_version(client_ctx, TLS1_3_VERSION) ||
        !SSL_CTX_set_max_proto_version(client_ctx, TLS1_3_VERSION)) {
        fprintf(stderr, "TLS_VERSION_CONFIGURATION_FAILED\n");
        ERR_print_errors_fp(stderr);
        goto cleanup;
    }

    if (!SSL_CTX_set1_groups_list(
            client_ctx, "X25519MLKEM768:X25519:MLKEM768")) {
        fprintf(stderr, "CLIENT_GROUP_CONFIGURATION_FAILED\n");
        ERR_print_errors_fp(stderr);
        goto cleanup;
    }

    if (!SSL_CTX_set_ciphersuites(server_ctx,
                                  "TLS_AES_128_GCM_SHA256") ||
        !SSL_CTX_set_ciphersuites(client_ctx,
                                  "TLS_AES_128_GCM_SHA256")) {
        fprintf(stderr, "CIPHERSUITE_CONFIGURATION_FAILED\n");
        ERR_print_errors_fp(stderr);
        goto cleanup;
    }

    if (SSL_CTX_use_certificate_file(
            server_ctx, "probes/certs/leaf.pem",
            SSL_FILETYPE_PEM) != 1 ||
        SSL_CTX_use_PrivateKey_file(
            server_ctx, "probes/certs/leaf.key",
            SSL_FILETYPE_PEM) != 1 ||
        SSL_CTX_check_private_key(server_ctx) != 1) {
        fprintf(stderr, "SERVER_CERTIFICATE_CONFIGURATION_FAILED\n");
        ERR_print_errors_fp(stderr);
        goto cleanup;
    }

    if (SSL_CTX_load_verify_locations(
            client_ctx, "probes/certs/root.pem", NULL) != 1) {
        fprintf(stderr, "CLIENT_CA_CONFIGURATION_FAILED\n");
        ERR_print_errors_fp(stderr);
        goto cleanup;
    }

    SSL_CTX_set_verify(client_ctx, SSL_VERIFY_PEER, NULL);
    SSL_CTX_set_session_cache_mode(server_ctx, SSL_SESS_CACHE_OFF);
    SSL_CTX_set_session_cache_mode(client_ctx, SSL_SESS_CACHE_OFF);
    SSL_CTX_set_options(server_ctx, SSL_OP_NO_TICKET);

    if (SSL_CTX_set_num_tickets(server_ctx, 0) != 1) {
        fprintf(stderr, "DISABLE_TICKETS_FAILED\n");
        ERR_print_errors_fp(stderr);
        goto cleanup;
    }

    SSL_CTX_set_client_hello_cb(server_ctx, client_hello_cb, &state);

    listener = make_listener();
    if (listener < 0) {
        perror("make_listener");
        goto cleanup;
    }

    client_task.ctx = client_ctx;
    if (pthread_create(&client_thread, NULL,
                       client_worker, &client_task) != 0) {
        perror("pthread_create");
        goto cleanup;
    }
    thread_created = 1;

    accepted = accept(listener, NULL, NULL);
    if (accepted < 0) {
        perror("accept");
        goto cleanup;
    }

    server_ssl = SSL_new(server_ctx);
    if (server_ssl == NULL || SSL_set_fd(server_ssl, accepted) != 1) {
        fprintf(stderr, "SERVER_SSL_CONFIGURATION_FAILED\n");
        ERR_print_errors_fp(stderr);
        goto cleanup;
    }

    server_result = SSL_accept(server_ssl);
    if (server_result != 1) {
        fprintf(stderr, "SERVER_HANDSHAKE_FAILED ssl_error=%d\n",
                SSL_get_error(server_ssl, server_result));
        ERR_print_errors_fp(stderr);
    } else {
        printf("SERVER_HANDSHAKE_SUCCESS\n");
    }

    pthread_join(client_thread, NULL);
    thread_created = 0;

    if (server_result != 1 || client_task.result != 1 ||
        state.parse_ok != 1) {
        goto cleanup;
    }

    /*
     * OpenSSL 3.5.9 source confirms this accessor returns a count
     * of host-order uint16_t NamedGroup values, not a byte length.
     * The pointer is borrowed from the SSL object; do not free it.
     */
    openssl_group_count = SSL_get0_iana_groups(server_ssl,
                                               &openssl_groups);
    if (openssl_group_count <= 0 || openssl_groups == NULL) {
        fprintf(stderr,
                "OPENSSL_IANA_GROUP_ACCESSOR_FAILED count=%d\n",
                openssl_group_count);
        goto cleanup;
    }

    printf("OPENSSL_ACCESSOR_GROUP_COUNT=%d\n", openssl_group_count);

    for (i = 0; i < (size_t)openssl_group_count; i++) {
        printf("OPENSSL_GROUP[%zu]=0x%04x\n",
               i, openssl_groups[i]);
    }

    if ((size_t)openssl_group_count != state.raw_count) {
        fprintf(stderr,
                "T3_COMPARISON_FAIL count raw=%zu openssl=%d\n",
                state.raw_count, openssl_group_count);
        goto cleanup;
    }

    for (i = 0; i < state.raw_count; i++) {
        if (state.raw_groups[i] != openssl_groups[i]) {
            fprintf(stderr,
                    "T3_COMPARISON_FAIL index=%zu raw=0x%04x "
                    "openssl=0x%04x\n",
                    i, state.raw_groups[i], openssl_groups[i]);
            goto cleanup;
        }
    }

    printf("T3_RAW_VS_OPENSSL_ORDERED_COMPARISON=PASS\n");
    printf("T3_RESULT=PASS\n");
    success = 1;

cleanup:
    if (thread_created)
        pthread_join(client_thread, NULL);

    SSL_free(server_ssl);
    SSL_CTX_free(server_ctx);
    SSL_CTX_free(client_ctx);

    if (accepted >= 0)
        close(accepted);
    if (listener >= 0)
        close(listener);

    free(state.raw_groups);

    if (success)
        return 0;

    fprintf(stderr, "T3_RESULT=FAIL\n");
    return 1;
}
