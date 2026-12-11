#define _POSIX_C_SOURCE 200809L

#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <unistd.h>

#include <openssl/err.h>
#include <openssl/ssl.h>

typedef struct {
    const char *target_group;
    int callback_count;
    int set_groups_result;
} CallbackState;

typedef struct {
    SSL *ssl;
    int result;
} ClientTask;

static int client_hello_cb(SSL *ssl, int *alert, void *arg)
{
    CallbackState *state = (CallbackState *)arg;

    (void)alert;

    state->callback_count++;

    state->set_groups_result =
        SSL_set1_groups_list(ssl, state->target_group);

    printf("CALLBACK target=%s count=%d set_groups_result=%d\n",
           state->target_group,
           state->callback_count,
           state->set_groups_result);
    fflush(stdout);

    if (state->set_groups_result != 1) {
        return SSL_CLIENT_HELLO_ERROR;
    }

    return SSL_CLIENT_HELLO_SUCCESS;
}

static void *client_worker(void *arg)
{
    ClientTask *task = (ClientTask *)arg;

    task->result = SSL_connect(task->ssl);

    if (task->result != 1) {
        fprintf(stderr, "CLIENT_HANDSHAKE_FAILED\n");
        ERR_print_errors_fp(stderr);
    } else {
        printf("CLIENT_HANDSHAKE_SUCCESS\n");
        fflush(stdout);
    }

    return NULL;
}

static int run_case(const char *case_name,
                    const char *target_group,
                    const char *context_default,
                    const char *client_groups)
{
    int sockets[2] = {-1, -1};
    int server_result;
    int success = 0;

    pthread_t client_thread;
    int thread_created = 0;

    SSL_CTX *server_ctx = NULL;
    SSL_CTX *client_ctx = NULL;

    SSL *server_ssl = NULL;
    SSL *client_ssl = NULL;

    CallbackState state;
    ClientTask client_task;

    const char *actual_group = NULL;

    memset(&state, 0, sizeof(state));
    memset(&client_task, 0, sizeof(client_task));

    state.target_group = target_group;

    printf("\n===== CASE %s =====\n", case_name);
    printf("target_group=%s\n", target_group);
    printf("server_context_default=%s\n", context_default);
    printf("client_groups=%s\n", client_groups);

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

    /*
     * Deliberately configure a server context default that differs
     * from the target requested in the ClientHello callback.
     */
    if (!SSL_CTX_set1_groups_list(server_ctx, context_default)) {
        fprintf(stderr, "SERVER_CONTEXT_GROUP_CONFIGURATION_FAILED\n");
        ERR_print_errors_fp(stderr);
        goto cleanup;
    }

    if (!SSL_CTX_set1_groups_list(client_ctx, client_groups)) {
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

    SSL_CTX_set_client_hello_cb(
        server_ctx, client_hello_cb, &state);

    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sockets) != 0) {
        perror("socketpair");
        goto cleanup;
    }

    server_ssl = SSL_new(server_ctx);
    client_ssl = SSL_new(client_ctx);

    if (server_ssl == NULL || client_ssl == NULL) {
        fprintf(stderr, "SSL_NEW_FAILED\n");
        ERR_print_errors_fp(stderr);
        goto cleanup;
    }

    if (SSL_set_fd(server_ssl, sockets[0]) != 1 ||
        SSL_set_fd(client_ssl, sockets[1]) != 1) {
        fprintf(stderr, "SSL_SET_FD_FAILED\n");
        ERR_print_errors_fp(stderr);
        goto cleanup;
    }

    if (SSL_set1_host(client_ssl, "probe.test") != 1) {
        fprintf(stderr, "CLIENT_HOSTNAME_CONFIGURATION_FAILED\n");
        ERR_print_errors_fp(stderr);
        goto cleanup;
    }

    SSL_set_accept_state(server_ssl);
    SSL_set_connect_state(client_ssl);

    client_task.ssl = client_ssl;
    client_task.result = -1;

    if (pthread_create(&client_thread, NULL,
                       client_worker, &client_task) != 0) {
        perror("pthread_create");
        goto cleanup;
    }

    thread_created = 1;

    server_result = SSL_accept(server_ssl);

    if (server_result != 1) {
        int ssl_error = SSL_get_error(server_ssl, server_result);

        fprintf(stderr,
                "SERVER_HANDSHAKE_FAILED ssl_error=%d\n",
                ssl_error);
        ERR_print_errors_fp(stderr);
    } else {
        printf("SERVER_HANDSHAKE_SUCCESS\n");
    }

    pthread_join(client_thread, NULL);
    thread_created = 0;

    if (server_result != 1 || client_task.result != 1) {
        goto cleanup;
    }

    actual_group = SSL_get0_group_name(server_ssl);

    printf("callback_count=%d\n", state.callback_count);
    printf("set_groups_result=%d\n", state.set_groups_result);
    printf("actual_negotiated_group=%s\n",
           actual_group != NULL ? actual_group : "(null)");

    if (state.callback_count < 1 ||
        state.set_groups_result != 1 ||
        actual_group == NULL ||
        strcasecmp(actual_group, target_group) != 0) {
        fprintf(stderr, "CASE_RESULT=FAIL\n");
        goto cleanup;
    }

    printf("CASE_RESULT=PASS\n");
    success = 1;

cleanup:
    if (thread_created) {
        pthread_join(client_thread, NULL);
    }

    SSL_free(server_ssl);
    SSL_free(client_ssl);
    SSL_CTX_free(server_ctx);
    SSL_CTX_free(client_ctx);

    if (sockets[0] >= 0) {
        close(sockets[0]);
    }

    if (sockets[1] >= 0) {
        close(sockets[1]);
    }

    return success;
}

int main(void)
{
    int c1, c2, c3;

    printf("T2_VARIANT_A_START\n");
    printf("OpenSSL_runtime=%s\n", OpenSSL_version(OPENSSL_VERSION));

    c1 = run_case(
        "C1",
        "X25519",
        "X25519MLKEM768",
        "X25519:X25519MLKEM768:MLKEM768"
    );

    c2 = run_case(
        "C2",
        "X25519MLKEM768",
        "X25519",
        "X25519MLKEM768:X25519:MLKEM768"
    );

    c3 = run_case(
        "C3",
        "MLKEM768",
        "X25519MLKEM768",
        "MLKEM768:X25519MLKEM768:X25519"
    );

    printf("\n===== T2 SUMMARY =====\n");
    printf("C1=%s\n", c1 ? "PASS" : "FAIL");
    printf("C2=%s\n", c2 ? "PASS" : "FAIL");
    printf("C3=%s\n", c3 ? "PASS" : "FAIL");

    if (c1 && c2 && c3) {
        printf("T2_VARIANT_A_RESULT=PASS\n");
        return EXIT_SUCCESS;
    }

    printf("T2_VARIANT_A_RESULT=FAIL\n");
    return EXIT_FAILURE;
}
