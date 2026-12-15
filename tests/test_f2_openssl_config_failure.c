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


static int f2_inject_enabled;
static int f2_inject_calls;
static SSL *f2_target_ssl;

long __real_SSL_ctrl(SSL *ssl, int cmd, long larg, void *parg);

long __wrap_SSL_ctrl(SSL *ssl, int cmd, long larg, void *parg)
{
    if (f2_inject_enabled && ssl == f2_target_ssl && cmd == 92) {
        f2_inject_calls++;
        return 0;
    }

    return __real_SSL_ctrl(ssl, cmd, larg, parg);
}

struct client_task {
    SSL *ssl;
    int result;
};

static void *client_worker(void *arg)
{
    struct client_task *task = arg;
    task->result = SSL_connect(task->ssl);

    if (task->result != 1) {
        fprintf(stderr, "CLIENT_HANDSHAKE_FAILED\n");
        ERR_print_errors_fp(stderr);
    }

    return NULL;
}

static int run_case(
    const char *case_name,
    enum pqc_mode mode,
    const char *expected_group,
    const char *client_groups,
    const char *server_context_group,
    int expect_hrr,
    int inject_f2)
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

    struct client_task task = { NULL, -1 };
    const struct pqc_tls_connection_state *state = NULL;

    pthread_t thread;
    int thread_created = 0;
    int sockets[2] = { -1, -1 };
    int server_result = -1;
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
            client_ctx, "TLS_AES_128_GCM_SHA256") != 1)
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

    if (inject_f2) {
        f2_inject_calls = 0;
        f2_target_ssl = server_ssl;
        f2_inject_enabled = 1;
    }

    if (pthread_create(
            &thread, NULL, client_worker, &task) != 0)
        goto cleanup;

    thread_created = 1;
    server_result = SSL_accept(server_ssl);

    if (server_result != 1) {
        fprintf(stderr, "SERVER_HANDSHAKE_FAILED\n");
        ERR_print_errors_fp(stderr);
    }

    pthread_join(thread, NULL);
    thread_created = 0;
    f2_inject_enabled = 0;
    f2_target_ssl = NULL;

    if (inject_f2) {
        state = pqc_tls_adapter_get_state(server_ssl);

        if (server_result == 1 || task.result == 1 ||
            f2_inject_calls != 1 ||
            state == NULL || !state->failed ||
            state->failure_alert != SSL_AD_INTERNAL_ERROR ||
            state->selected_config != PQC_C1 ||
            pqc_tls_adapter_verify_negotiated(server_ssl, NULL))
            goto cleanup;

        printf("FAULT_INJECTION=true\\n");
        printf("F2_INJECTED_API=SSL_set1_groups_list\\n");
        printf("F2_INJECTED_CALLS=%d\\n", f2_inject_calls);
        printf("F2_SELECTED_CONFIG=C1\\n");
        printf("F2_STATE_FAILED=%d\\n", state->failed);
        printf("F2_FAILURE_ALERT=%d\\n", state->failure_alert);
        printf("F2_EXPECTED_ALERT=%d\\n", SSL_AD_INTERNAL_ERROR);
        printf("F2_NEGOTIATED_VERIFIER_REJECTED=1\\n");
        printf("F2_RESULT=PASS\\n");
    if (!state->first_decision_sealed || state->first_decision_json == NULL)
        goto cleanup;
    printf("RA1_F2 ");
    for (unsigned int j = 0; j < 32; ++j)
        printf("%02x", (unsigned)state->first_decision_sha256[j]);
    printf(" %s\n", state->first_decision_json);
        success = 1;
        goto cleanup;
    }

    if (server_result != 1 || task.result != 1)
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
    int total = 5;

    printf("TLS_ADAPTER_SMOKE_START\n");
    printf("OPENSSL=%s\n", OpenSSL_version(OPENSSL_VERSION));

    if (!pqc_tls_adapter_init()) {
        fprintf(stderr, "ADAPTER_INIT_FAILED\n");
        return 1;
    }

    passed += run_case(
        "C1_NO_HRR",
        PQC_B1A,
        "X25519",
        "X25519",
        "X25519MLKEM768",
        0,
        0
    );

    passed += run_case(
        "C2_NO_HRR",
        PQC_B1B,
        "X25519MLKEM768",
        "X25519MLKEM768",
        "X25519",
        0,
        0
    );

    passed += run_case(
        "C3_NO_HRR",
        PQC_B1C,
        "MLKEM768",
        "MLKEM768",
        "X25519MLKEM768",
        0,
        0
    );

    /*
     * The client initially offers a hybrid key share first.
     * The server selects X25519, forcing HRR.
     */
    passed += run_case(
        "C1_FORCED_HRR",
        PQC_B1A,
        "X25519",
        "X25519MLKEM768:X25519:MLKEM768",
        "X25519MLKEM768",
        1,
        0
    );

    passed += run_case(
        "F2_OPENSSL_GROUP_APPLICATION_FAILURE",
        PQC_B1A,
        "X25519",
        "X25519",
        "X25519MLKEM768",
        0,
        1
    );

    printf("\nSMOKE_CASES=%d\n", total);
    printf("SMOKE_PASSED=%d\n", passed);
    printf("SMOKE_FAILED=%d\n", total - passed);
    printf("TLS_ADAPTER_SMOKE_RESULT=%s\n",
           passed == total ? "PASS" : "FAIL");

    return passed == total ? 0 : 1;
}
