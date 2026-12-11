#define _POSIX_C_SOURCE 200809L

#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <strings.h>
#include <sys/socket.h>
#include <unistd.h>

#include <openssl/err.h>
#include <openssl/ssl.h>

#include "tls_adapter.h"

struct client_task {
    SSL *ssl;
    int result;
    int ssl_error;
    unsigned long error_code;
};

static void *client_worker(void *arg)
{
    struct client_task *task = arg;

    ERR_clear_error();
    task->result = SSL_connect(task->ssl);
    task->ssl_error = (task->result == 1)
        ? SSL_ERROR_NONE : SSL_get_error(task->ssl, task->result);
    task->error_code = ERR_peek_last_error();

    if (task->result != 1)
        fprintf(stderr, "CLIENT_HANDSHAKE_FAILED\n");

    return NULL;
}

static int run_case(
    const char *case_name,
    enum pqc_mode mode,
    const char *expected_group,
    const char *client_groups,
    const char *server_context_group,
    int expect_hrr)
{
    SSL_CTX *server_ctx = NULL;
    SSL_CTX *client_ctx = NULL;
    SSL *server_ssl = NULL;
    SSL *client_ssl = NULL;

    struct pqc_tls_adapter_config config = {
        .policy = PQC_P0,
        .migration = PQC_M0,
        .mode = mode,
        .loss_probability = 0.0,
        .n_segments = NULL
    };

    struct client_task task = {
        .ssl = NULL, .result = -1,
        .ssl_error = -1, .error_code = 0
    };
    const struct pqc_tls_connection_state *state = NULL;

    pthread_t thread;
    int thread_created = 0;
    int sockets[2] = { -1, -1 };
    int server_result = -1;
    int server_ssl_error = -1;
    unsigned long server_error_code = 0;
    int success = 0;
    long negotiated_nid = 0;

    printf("\nCASE=%s\n", case_name);
    fflush(stdout);

    server_ctx = SSL_CTX_new(TLS_server_method());
    client_ctx = SSL_CTX_new(TLS_client_method());

    if (server_ctx == NULL || client_ctx == NULL)
        goto cleanup;

    if (SSL_CTX_set_min_proto_version(server_ctx, TLS1_3_VERSION) != 1 ||
        SSL_CTX_set_max_proto_version(server_ctx, TLS1_3_VERSION) != 1 ||
        SSL_CTX_set_min_proto_version(client_ctx, TLS1_3_VERSION) != 1 ||
        SSL_CTX_set_max_proto_version(client_ctx, TLS1_3_VERSION) != 1)
        goto cleanup;

    if (SSL_CTX_set_ciphersuites(
            server_ctx, "TLS_AES_128_GCM_SHA256") != 1 ||
        SSL_CTX_set_ciphersuites(
            client_ctx, "TLS_AES_256_GCM_SHA384") != 1)
        goto cleanup;

    if (SSL_CTX_use_certificate_file(
            server_ctx, "probes/certs/leaf.pem", SSL_FILETYPE_PEM) != 1 ||
        SSL_CTX_use_PrivateKey_file(
            server_ctx, "probes/certs/leaf.key", SSL_FILETYPE_PEM) != 1 ||
        SSL_CTX_check_private_key(server_ctx) != 1)
        goto cleanup;

    if (SSL_CTX_load_verify_locations(
            client_ctx, "probes/certs/root.pem", NULL) != 1)
        goto cleanup;

    SSL_CTX_set_verify(client_ctx, SSL_VERIFY_PEER, NULL);

    SSL_CTX_set_session_cache_mode(server_ctx, SSL_SESS_CACHE_OFF);
    SSL_CTX_set_session_cache_mode(client_ctx, SSL_SESS_CACHE_OFF);
    SSL_CTX_set_options(server_ctx, SSL_OP_NO_TICKET);

    if (SSL_CTX_set_num_tickets(server_ctx, 0) != 1)
        goto cleanup;

    /*
     * Deliberately set a context default different from the
     * selected configuration. The callback must override it.
     */
    if (SSL_CTX_set1_groups_list(
            server_ctx, server_context_group) != 1)
        goto cleanup;

    if (!pqc_tls_adapter_install(server_ctx, &config))
        goto cleanup;

    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sockets) != 0)
        goto cleanup;

    server_ssl = SSL_new(server_ctx);
    client_ssl = SSL_new(client_ctx);

    if (server_ssl == NULL || client_ssl == NULL)
        goto cleanup;

    if (SSL_set_fd(server_ssl, sockets[0]) != 1 ||
        SSL_set_fd(client_ssl, sockets[1]) != 1)
        goto cleanup;

    if (SSL_set1_groups_list(client_ssl, client_groups) != 1)
        goto cleanup;

    if (SSL_set1_host(client_ssl, "probe.test") != 1)
        goto cleanup;

    SSL_set_accept_state(server_ssl);
    SSL_set_connect_state(client_ssl);

    task.ssl = client_ssl;

    if (pthread_create(
            &thread, NULL, client_worker, &task) != 0)
        goto cleanup;

    thread_created = 1;
    ERR_clear_error();
    server_result = SSL_accept(server_ssl);

    if (server_result != 1) {
        server_ssl_error = SSL_get_error(server_ssl, server_result);
        server_error_code = ERR_peek_last_error();
    }

    pthread_join(thread, NULL);
    thread_created = 0;
    state = pqc_tls_adapter_get_state(server_ssl);

    printf("SERVER_HANDSHAKE_RESULT=%d\n", server_result);
    printf("CLIENT_HANDSHAKE_RESULT=%d\n", task.result);
    printf("SERVER_SSL_ERROR=%d\n", server_ssl_error);
    printf("CLIENT_SSL_ERROR=%d\n", task.ssl_error);
    printf("SERVER_ERROR_REASON=%d\n",
           server_error_code ? ERR_GET_REASON(server_error_code) : 0);
    printf("CLIENT_ERROR_REASON=%d\n",
           task.error_code ? ERR_GET_REASON(task.error_code) : 0);

    if (state != NULL) {
        printf("CALLBACK_COUNT=%d\n", state->callback_count);
        printf("SELECTED_CONFIG=%s\n",
               pqc_config_name((enum pqc_config)state->selected_config));
        printf("ADAPTER_STATE_FAILED=%d\n", state->failed);
        printf("ADAPTER_FAILURE_ALERT=%d\n", state->failure_alert);
    }

    if (server_result != 1 && task.result != 1 &&
        server_ssl_error == SSL_ERROR_SSL &&
        task.ssl_error == SSL_ERROR_SSL &&
        server_error_code != 0 && task.error_code != 0 &&
        ERR_GET_REASON(server_error_code) == SSL_R_NO_SHARED_CIPHER &&
        ERR_GET_REASON(task.error_code) ==
            SSL_R_SSLV3_ALERT_HANDSHAKE_FAILURE &&
        state != NULL && state->callback_count == 1 &&
        state->selected_config == PQC_C1 && !state->failed) {
        printf("F3A_CLASSIFICATION=TLS_NEGOTIATION_FAILURE\n");
        printf("F3A_GROUP_SELECTION=PASS\n");
        printf("F3A_CLIENT_RECEIVED_HANDSHAKE_FAILURE=PASS\n");
        success = 1;
    }

    goto cleanup;

    if (SSL_get_verify_result(client_ssl) != X509_V_OK) {
        fprintf(stderr, "CLIENT_CERTIFICATE_VERIFICATION_FAILED\n");
        goto cleanup;
    }

    state = pqc_tls_adapter_get_state(server_ssl);

    if (state == NULL) {
        fprintf(stderr, "CONNECTION_STATE_MISSING\n");
        goto cleanup;
    }

    printf("CALLBACK_COUNT=%d\n", state->callback_count);
    printf("SELECTED_CONFIG=%s\n",
           pqc_config_name((enum pqc_config)state->selected_config));
    printf("SECOND_CLIENT_HELLO=%d\n",
           state->second_client_hello_seen);

    printf("CERTIFICATE_VERIFY=PASS\n");

    if (!pqc_tls_adapter_verify_negotiated(
            server_ssl, &negotiated_nid)) {
        fprintf(stderr, "NEGOTIATED_GROUP_VERIFICATION_FAILED\n");
        fprintf(stderr, "SSL_get0_group_name=%s\n",
                SSL_get0_group_name(server_ssl) != NULL
                ? SSL_get0_group_name(server_ssl) : "(null)");
        fprintf(stderr, "SSL_get_negotiated_group_NID=%ld\n",
                SSL_get_negotiated_group(server_ssl));
        goto cleanup;
    }

    printf("NEGOTIATED_GROUP=%s\n",
           SSL_get0_group_name(server_ssl));
    printf("NEGOTIATED_GROUP_NID=%ld\n", negotiated_nid);

    if (strcasecmp(
            SSL_get0_group_name(server_ssl),
            expected_group) != 0)
        goto cleanup;

    if (expect_hrr) {
        if (state->callback_count != 2 ||
            !state->second_client_hello_seen)
            goto cleanup;
    } else {
        if (state->callback_count != 1 ||
            state->second_client_hello_seen)
            goto cleanup;
    }

    printf("CASE_RESULT=PASS\n");
    success = 1;

cleanup:
    if (thread_created)
        pthread_join(thread, NULL);

    if (!success) {
        fprintf(stderr, "CASE_RESULT=FAIL\n");
        ERR_print_errors_fp(stderr);
    }

    SSL_free(server_ssl);
    SSL_free(client_ssl);
    SSL_CTX_free(server_ctx);
    SSL_CTX_free(client_ctx);

    if (sockets[0] >= 0)
        close(sockets[0]);
    if (sockets[1] >= 0)
        close(sockets[1]);

    return success;
}

int main(void)
{
    int passed = 0;

    printf("F3A_NEGOTIATION_FAILURE_START\n");
    printf("OPENSSL=%s\n", OpenSSL_version(OPENSSL_VERSION));

    if (!pqc_tls_adapter_init()) {
        fprintf(stderr, "ADAPTER_INIT_FAILED\n");
        return 1;
    }

    passed = run_case(
        "F3A_CIPHER_SUITE_MISMATCH",
        PQC_B1A, "X25519", "X25519",
        "X25519MLKEM768", 0
    );

    printf("F3A_RESULT=%s\n", passed ? "PASS" : "FAIL");
    return passed ? 0 : 1;
}