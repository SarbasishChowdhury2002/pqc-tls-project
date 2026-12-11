#define _POSIX_C_SOURCE 200809L

#include <arpa/inet.h>
#include <errno.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#include <openssl/err.h>
#include <openssl/ssl.h>
#include <openssl/x509v3.h>

#define HS_SERVER_HELLO 2

typedef struct {
    uint64_t callback_entry_ns;
    uint64_t first_server_hs_ns;
    unsigned int callback_count;
    unsigned int server_hs_count;
    int callback_seen;
    int first_server_hs_seen;
    int first_server_hs_type;
    int hrr_seen;
} Trace;

typedef struct {
    SSL *ssl;
    int result;
} ClientTask;

static uint64_t monotonic_ns(void)
{
    struct timespec ts;

    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        perror("clock_gettime");
        exit(EXIT_FAILURE);
    }

    return (uint64_t)ts.tv_sec * 1000000000ULL +
           (uint64_t)ts.tv_nsec;
}

static int client_hello_cb(SSL *ssl, int *alert, void *arg)
{
    Trace *trace = (Trace *)arg;
    uint64_t now = monotonic_ns();

    (void)ssl;
    (void)alert;

    trace->callback_count++;

    if (!trace->callback_seen) {
        trace->callback_entry_ns = now;
        trace->callback_seen = 1;
    }

    printf("EVENT client_hello_callback"
           " time_ns=%llu count=%u\n",
           (unsigned long long)now,
           trace->callback_count);
    fflush(stdout);

    return SSL_CLIENT_HELLO_SUCCESS;
}

static void message_cb(int write_p,
                       int version,
                       int content_type,
                       const void *buf,
                       size_t len,
                       SSL *ssl,
                       void *arg)
{
    Trace *trace = (Trace *)arg;
    uint64_t now;
    const unsigned char *bytes = (const unsigned char *)buf;

    (void)version;
    (void)ssl;

    /* Only inspect messages sent by the server. */
    if (!write_p || content_type != SSL3_RT_HANDSHAKE || len == 0) {
        return;
    }

    now = monotonic_ns();
    trace->server_hs_count++;

    /* RFC 8446 fixed HelloRetryRequest ServerHello random. */
    static const unsigned char hrr_random[32] = {
        0xcf,0x21,0xad,0x74,0xe5,0x9a,0x61,0x11,
        0xbe,0x1d,0x8c,0x02,0x1e,0x65,0xb8,0x91,
        0xc2,0xa2,0x11,0x16,0x7a,0xbb,0x8c,0x5e,
        0x07,0x9e,0x09,0xe2,0xc8,0xa8,0x33,0x9c
    };
    if (bytes[0] == 2 && len >= 38 &&
        memcmp(bytes + 6, hrr_random, sizeof(hrr_random)) == 0) {
        trace->hrr_seen = 1;
        printf("EVENT hello_retry_request time_ns=%llu\\n",
               (unsigned long long)now);
        fflush(stdout);
    }

    printf("EVENT server_handshake_message"
           " time_ns=%llu handshake_type=%u length=%zu\n",
           (unsigned long long)now,
           (unsigned int)bytes[0],
           len);
    fflush(stdout);

    if (!trace->first_server_hs_seen) {
        trace->first_server_hs_ns = now;
        trace->first_server_hs_type = bytes[0];
        trace->first_server_hs_seen = 1;
    }
}

static void *client_worker(void *arg)
{
    ClientTask *task = (ClientTask *)arg;

    task->result = SSL_connect(task->ssl);

    if (task->result != 1) {
        int ssl_error = SSL_get_error(task->ssl, task->result);
        fprintf(stderr, "CLIENT_SSL_CONNECT_FAILED ssl_error=%d\n",
                ssl_error);
        ERR_print_errors_fp(stderr);
    } else {
        printf("CLIENT_HANDSHAKE_SUCCESS\n");
        fflush(stdout);
    }

    return NULL;
}

int main(void)
{
    int sockets[2];
    int server_result;
    int server_error;
    int thread_created = 0;
    pthread_t client_thread;

    SSL_CTX *server_ctx = NULL;
    SSL_CTX *client_ctx = NULL;
    SSL *server_ssl = NULL;
    SSL *client_ssl = NULL;

    Trace trace;
    ClientTask client_task;

    memset(&trace, 0, sizeof(trace));
    memset(&client_task, 0, sizeof(client_task));

    printf("T1B_PROBE_START\n");
    printf("OpenSSL_runtime=%s\n", OpenSSL_version(OPENSSL_VERSION));

    server_ctx = SSL_CTX_new(TLS_server_method());
    client_ctx = SSL_CTX_new(TLS_client_method());

    if (server_ctx == NULL || client_ctx == NULL) {
        fprintf(stderr, "SSL_CTX_NEW_FAILED\n");
        ERR_print_errors_fp(stderr);
        goto failure;
    }

    if (!SSL_CTX_set_min_proto_version(server_ctx, TLS1_3_VERSION) ||
        !SSL_CTX_set_max_proto_version(server_ctx, TLS1_3_VERSION) ||
        !SSL_CTX_set_min_proto_version(client_ctx, TLS1_3_VERSION) ||
        !SSL_CTX_set_max_proto_version(client_ctx, TLS1_3_VERSION)) {
        fprintf(stderr, "TLS_VERSION_CONFIGURATION_FAILED\n");
        ERR_print_errors_fp(stderr);
        goto failure;
    }

    if (!SSL_CTX_set1_groups_list(server_ctx, "X25519") ||
        !SSL_CTX_set1_groups_list(client_ctx, "secp256r1:X25519")) {
        fprintf(stderr, "GROUP_CONFIGURATION_FAILED\n");
        ERR_print_errors_fp(stderr);
        goto failure;
    }

    if (!SSL_CTX_set_ciphersuites(server_ctx, "TLS_AES_128_GCM_SHA256") ||
        !SSL_CTX_set_ciphersuites(client_ctx, "TLS_AES_128_GCM_SHA256")) {
        fprintf(stderr, "CIPHERSUITE_CONFIGURATION_FAILED\n");
        ERR_print_errors_fp(stderr);
        goto failure;
    }

    if (SSL_CTX_use_certificate_file(
            server_ctx, "probes/certs/leaf.pem", SSL_FILETYPE_PEM) != 1 ||
        SSL_CTX_use_PrivateKey_file(
            server_ctx, "probes/certs/leaf.key", SSL_FILETYPE_PEM) != 1 ||
        SSL_CTX_check_private_key(server_ctx) != 1) {
        fprintf(stderr, "SERVER_CERTIFICATE_CONFIGURATION_FAILED\n");
        ERR_print_errors_fp(stderr);
        goto failure;
    }

    if (SSL_CTX_load_verify_locations(
            client_ctx, "probes/certs/root.pem", NULL) != 1) {
        fprintf(stderr, "CLIENT_CA_CONFIGURATION_FAILED\n");
        ERR_print_errors_fp(stderr);
        goto failure;
    }

    SSL_CTX_set_verify(client_ctx, SSL_VERIFY_PEER, NULL);

    /* Fresh handshakes only; no session resumption for this probe. */
    SSL_CTX_set_session_cache_mode(server_ctx, SSL_SESS_CACHE_OFF);
    SSL_CTX_set_session_cache_mode(client_ctx, SSL_SESS_CACHE_OFF);
    SSL_CTX_set_options(server_ctx, SSL_OP_NO_TICKET);

    if (SSL_CTX_set_num_tickets(server_ctx, 0) != 1) {
        fprintf(stderr, "DISABLE_TICKETS_FAILED\n");
        ERR_print_errors_fp(stderr);
        goto failure;
    }

    /* Register both callbacks on the server context. */
    SSL_CTX_set_client_hello_cb(server_ctx, client_hello_cb, &trace);
    SSL_CTX_set_msg_callback(server_ctx, message_cb);
    SSL_CTX_set_msg_callback_arg(server_ctx, &trace);

    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sockets) != 0) {
        perror("socketpair");
        goto failure;
    }

    server_ssl = SSL_new(server_ctx);
    client_ssl = SSL_new(client_ctx);

    if (server_ssl == NULL || client_ssl == NULL) {
        fprintf(stderr, "SSL_NEW_FAILED\n");
        ERR_print_errors_fp(stderr);
        close(sockets[0]);
        close(sockets[1]);
        goto failure;
    }

    if (SSL_set_fd(server_ssl, sockets[0]) != 1 ||
        SSL_set_fd(client_ssl, sockets[1]) != 1) {
        fprintf(stderr, "SSL_SET_FD_FAILED\n");
        ERR_print_errors_fp(stderr);
        close(sockets[0]);
        close(sockets[1]);
        goto failure;
    }

    if (SSL_set1_host(client_ssl, "probe.test") != 1) {
        fprintf(stderr, "CLIENT_HOSTNAME_CONFIGURATION_FAILED\n");
        ERR_print_errors_fp(stderr);
        goto failure;
    }

    SSL_set_accept_state(server_ssl);
    SSL_set_connect_state(client_ssl);

    client_task.ssl = client_ssl;
    client_task.result = -1;

    if (pthread_create(&client_thread, NULL,
                       client_worker, &client_task) != 0) {
        perror("pthread_create");
        goto failure;
    }
    thread_created = 1;

    server_result = SSL_accept(server_ssl);

    if (server_result != 1) {
        server_error = SSL_get_error(server_ssl, server_result);
        fprintf(stderr, "SERVER_SSL_ACCEPT_FAILED ssl_error=%d\n",
                server_error);
        ERR_print_errors_fp(stderr);
    } else {
        printf("SERVER_HANDSHAKE_SUCCESS\n");
        fflush(stdout);
    }

    pthread_join(client_thread, NULL);
    thread_created = 0;

    if (server_result != 1 || client_task.result != 1) {
        goto failure;
    }

    printf("callback_count=%u\n", trace.callback_count);
    printf("server_handshake_message_count=%u\n",
           trace.server_hs_count);

    if (!trace.callback_seen || !trace.first_server_hs_seen) {
        fprintf(stderr, "T1_INCOMPLETE_MISSING_EVENT\n");
        goto failure;
    }

    printf("callback_entry_ns=%llu\n",
           (unsigned long long)trace.callback_entry_ns);
    printf("first_server_handshake_ns=%llu\n",
           (unsigned long long)trace.first_server_hs_ns);
    printf("first_server_handshake_type=%d\n",
           trace.first_server_hs_type);

    if (trace.callback_entry_ns >= trace.first_server_hs_ns) {
        fprintf(stderr, "T1_FAIL_CALLBACK_NOT_BEFORE_SERVER_MESSAGE\n");
        goto failure;
    }

    if (trace.first_server_hs_type != HS_SERVER_HELLO) {
        fprintf(stderr, "T1_FAIL_FIRST_SERVER_HANDSHAKE_MESSAGE_NOT_SERVER_HELLO\n");
        goto failure;
    }

    if (!trace.hrr_seen || trace.callback_count != 2) {
        fprintf(stderr, "T1B_FAIL_HRR_OR_CALLBACK_COUNT\\n");
        goto failure;
    }
    printf("T1B_HRR_DETECTED=1\n");
    printf("T1B_RESULT=PASS\n");
    printf("T1B_SCOPE=forced_TLS1.3_HRR\n");

    SSL_free(server_ssl);
    SSL_free(client_ssl);
    SSL_CTX_free(server_ctx);
    SSL_CTX_free(client_ctx);
    close(sockets[0]);
    close(sockets[1]);

    return EXIT_SUCCESS;

failure:
    if (thread_created) {
        pthread_join(client_thread, NULL);
    }

    SSL_free(server_ssl);
    SSL_free(client_ssl);
    SSL_CTX_free(server_ctx);
    SSL_CTX_free(client_ctx);

    return EXIT_FAILURE;
}
