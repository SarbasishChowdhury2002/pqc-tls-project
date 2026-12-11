#define _POSIX_C_SOURCE 200809L
#include <arpa/inet.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>
#include <openssl/err.h>
#include <openssl/ssl.h>
#include <openssl/tls1.h>

#define TEST_PORT 44340

typedef struct {
    uint16_t group_id;
    uint16_t key_exchange_len;
} KeyShareEntry;

typedef struct {
    KeyShareEntry *entries;
    size_t count;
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
 * TLS 1.3 key_share ClientHello extension (type 51):
 *   uint16 client_shares_length
 *   repeated { uint16 group; uint16 key_exchange_length;
 *              opaque key_exchange[key_exchange_length]; }
 *
 * Only group IDs and key_exchange lengths are retained/logged.
 */
static int parse_client_key_share(const unsigned char *ext, size_t ext_len,
                                  KeyShareEntry **out_entries,
                                  size_t *out_count)
{
    KeyShareEntry *entries = NULL;
    uint16_t *sorted_groups = NULL;
    size_t vector_len, offset, count = 0, i;

    *out_entries = NULL;
    *out_count = 0;

    if (ext == NULL || ext_len < 2)
        return 0;

    vector_len = ((size_t)ext[0] << 8) | (size_t)ext[1];
    if (vector_len == 0 || vector_len != ext_len - 2)
        return 0;

    offset = 2;
    while (offset < ext_len) {
        size_t key_len;

        if (ext_len - offset < 4)
            return 0;

        key_len = ((size_t)ext[offset + 2] << 8) |
                  (size_t)ext[offset + 3];
        if (key_len == 0 || key_len > ext_len - offset - 4)
            return 0;

        offset += 4 + key_len;
        count++;
    }

    if (offset != ext_len || count == 0 ||
        count > SIZE_MAX / sizeof(*entries) ||
        count > SIZE_MAX / sizeof(*sorted_groups))
        return 0;

    entries = calloc(count, sizeof(*entries));
    sorted_groups = malloc(count * sizeof(*sorted_groups));
    if (entries == NULL || sorted_groups == NULL)
        goto error;

    offset = 2;
    for (i = 0; i < count; i++) {
        entries[i].group_id =
            (uint16_t)(((uint16_t)ext[offset] << 8) |
                       (uint16_t)ext[offset + 1]);
        entries[i].key_exchange_len =
            (uint16_t)(((uint16_t)ext[offset + 2] << 8) |
                       (uint16_t)ext[offset + 3]);
        sorted_groups[i] = entries[i].group_id;
        offset += 4 + (size_t)entries[i].key_exchange_len;
    }

    qsort(sorted_groups, count, sizeof(*sorted_groups), u16_compare);
    for (i = 1; i < count; i++) {
        if (sorted_groups[i] == sorted_groups[i - 1])
            goto error;
    }

    free(sorted_groups);
    *out_entries = entries;
    *out_count = count;
    return 1;

error:
    free(sorted_groups);
    free(entries);
    return 0;
}

static int client_hello_cb(SSL *ssl, int *alert, void *arg)
{
    ProbeState *state = (ProbeState *)arg;
    const unsigned char *ext = NULL;
    size_t ext_len = 0, i;
    KeyShareEntry *parsed = NULL;
    size_t parsed_count = 0;

    state->callback_count++;
    if (SSL_client_hello_get0_ext(
            ssl, TLSEXT_TYPE_key_share, &ext, &ext_len) != 1) {
        fprintf(stderr, "T3B_KEY_SHARE_EXTENSION_MISSING\n");
        *alert = SSL_AD_MISSING_EXTENSION;
        return SSL_CLIENT_HELLO_ERROR;
    }

    if (!parse_client_key_share(ext, ext_len, &parsed, &parsed_count)) {
        fprintf(stderr, "T3B_KEY_SHARE_PARSE_FAILED ext_len=%zu\n",
                ext_len);
        *alert = SSL_AD_DECODE_ERROR;
        return SSL_CLIENT_HELLO_ERROR;
    }

    free(state->entries);
    state->entries = parsed;
    state->count = parsed_count;
    state->parse_ok = 1;

    printf("CALLBACK_COUNT=%d\n", state->callback_count);
    printf("RAW_EXTENSION_TYPE=%u\n", TLSEXT_TYPE_key_share);
    printf("RAW_EXTENSION_LENGTH=%zu\n", ext_len);
    printf("RAW_CLIENT_SHARES_VECTOR_LENGTH=%zu\n", ext_len - 2);
    printf("RAW_KEY_SHARE_ENTRY_COUNT=%zu\n", parsed_count);
    for (i = 0; i < parsed_count; i++) {
        printf("RAW_KEY_SHARE[%zu].GROUP=0x%04x\n",
               i, parsed[i].group_id);
        printf("RAW_KEY_SHARE[%zu].KEY_EXCHANGE_LENGTH=%u\n",
               i, parsed[i].key_exchange_len);
    }
    fflush(stdout);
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
    int fd = -1, ret;
    SSL *ssl = NULL;
    struct sockaddr_in addr;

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
    int listener = -1, accepted = -1, server_result, success = 0;
    pthread_t client_thread;
    int thread_created = 0;
    SSL_CTX *server_ctx = NULL, *client_ctx = NULL;
    SSL *server_ssl = NULL;
    ProbeState state;
    ClientTask client_task;

    memset(&state, 0, sizeof(state));
    memset(&client_task, 0, sizeof(client_task));

    printf("T3B_PROBE=START\n");
    printf("TLS_VERSION=TLS1.3\n");
    printf("TRANSPORT=TCP_LOOPBACK\n");
    printf("CLIENT_GROUP_CONFIGURATION="
           "*X25519:*X25519MLKEM768:*MLKEM768\n");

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
            client_ctx, "*X25519:*X25519MLKEM768:*MLKEM768")) {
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
        state.parse_ok != 1 || state.count == 0)
        goto cleanup;

    printf("T3B_PARSE_COMPLETED=%zu_ENTRIES\n", state.count);
    printf("T3B_RESULT=PASS\n");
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
    free(state.entries);

    if (success)
        return 0;
    fprintf(stderr, "T3B_RESULT=FAIL\n");
    return 1;
}
