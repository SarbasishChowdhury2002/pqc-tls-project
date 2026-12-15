#define _POSIX_C_SOURCE 200809L

#include <pthread.h>
#include <stdio.h>
#include <strings.h>
#include <sys/socket.h>
#include <unistd.h>

#include <openssl/err.h>
#include <openssl/ssl.h>

#include "tls_adapter.h"

struct client_task {
    SSL *ssl;
    int result;
};

static void *client_worker(void *arg)
{
    struct client_task *task = (struct client_task *)arg;
    task->result = SSL_connect(task->ssl);
    return NULL;
}

static int run_case(
    const char *name,
    enum pqc_mode mode,
    enum pqc_policy policy,
    enum pqc_migration migration,
    double loss_probability,
    const unsigned int n_segments[3],
    pqc_mask_t unavailable_mask,
    int expected_handshake_success,
    int expected_selected,
    unsigned int expected_alternatives,
    int expected_exhausted)
{
    SSL_CTX *server_ctx = NULL;
    SSL_CTX *client_ctx = NULL;
    SSL *server_ssl = NULL;
    SSL *client_ssl = NULL;
    int sockets[2] = { -1, -1 };
    pthread_t thread;
    int thread_created = 0;
    struct client_task task = { NULL, -1 };
    struct pqc_tls_adapter_config config = {
        .policy = policy,
        .migration = migration,
        .mode = mode,
        .loss_probability = loss_probability,
        .n_segments = n_segments,
        .test_unavailable_mask = unavailable_mask
    };
    const struct pqc_tls_connection_state *state;
    int server_result = -1;
    int handshake_success;
    int pass = 0;
    long negotiated_nid = 0;

    printf("\nF4_CASE=%s\n", name);
    printf("INJECT_UNAVAILABLE_MASK=0x%02x\n", unavailable_mask);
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

    if (SSL_CTX_set_ciphersuites(server_ctx, "TLS_AES_128_GCM_SHA256") != 1 ||
        SSL_CTX_set_ciphersuites(client_ctx, "TLS_AES_128_GCM_SHA256") != 1)
        goto cleanup;

    if (SSL_CTX_use_certificate_file(
            server_ctx, "probes/certs/leaf.pem", SSL_FILETYPE_PEM) != 1 ||
        SSL_CTX_use_PrivateKey_file(
            server_ctx, "probes/certs/leaf.key", SSL_FILETYPE_PEM) != 1 ||
        SSL_CTX_check_private_key(server_ctx) != 1 ||
        SSL_CTX_load_verify_locations(
            client_ctx, "probes/certs/root.pem", NULL) != 1)
        goto cleanup;

    SSL_CTX_set_verify(client_ctx, SSL_VERIFY_PEER, NULL);
    SSL_CTX_set_session_cache_mode(server_ctx, SSL_SESS_CACHE_OFF);
    SSL_CTX_set_session_cache_mode(client_ctx, SSL_SESS_CACHE_OFF);
    SSL_CTX_set_options(server_ctx, SSL_OP_NO_TICKET);
    if (SSL_CTX_set_num_tickets(server_ctx, 0) != 1)
        goto cleanup;

    /* Deliberately different context default; callback must constrain it. */
    if (SSL_CTX_set1_groups_list(server_ctx, "X25519") != 1 ||
        !pqc_tls_adapter_install(server_ctx, &config))
        goto cleanup;

    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sockets) != 0)
        goto cleanup;

    server_ssl = SSL_new(server_ctx);
    client_ssl = SSL_new(client_ctx);
    if (server_ssl == NULL || client_ssl == NULL)
        goto cleanup;

    if (SSL_set_fd(server_ssl, sockets[0]) != 1 ||
        SSL_set_fd(client_ssl, sockets[1]) != 1 ||
        SSL_set1_groups_list(
            client_ssl, "X25519:X25519MLKEM768:MLKEM768") != 1 ||
        SSL_set1_host(client_ssl, "probe.test") != 1)
        goto cleanup;

    SSL_set_accept_state(server_ssl);
    SSL_set_connect_state(client_ssl);
    task.ssl = client_ssl;

    if (pthread_create(&thread, NULL, client_worker, &task) != 0)
        goto cleanup;
    thread_created = 1;
    server_result = SSL_accept(server_ssl);
    pthread_join(thread, NULL);
    thread_created = 0;

    handshake_success = (server_result == 1 && task.result == 1);
    state = pqc_tls_adapter_get_state(server_ssl);
    if (state == NULL)
        goto cleanup;

    printf("SERVER_RESULT=%d CLIENT_RESULT=%d\n", server_result, task.result);
    printf("HANDSHAKE_SUCCESS=%d\n", handshake_success);
    printf("RANKED_COUNT=%u RANKED=", state->ranked_count);
    {
        unsigned int i;
        for (i = 0; i < state->ranked_count; ++i)
            printf("%s%s", i == 0 ? "" : ",",
                   pqc_config_name((enum pqc_config)state->ranked_candidates[i]));
        printf("\n");
    }
    printf("SELECTED_CONFIG=%d\n", state->selected_config);
    printf("ALTERNATIVE_OCCURRED=%d ALTERNATIVE_COUNT=%u\n",
           state->alternative_occurred, state->alternative_count);
    {
        unsigned int i;
        for (i = 0; i < state->alternative_count; ++i) {
            printf("ALTERNATIVE_%u_FROM=%s TO=%s CAUSE=%d\n", i,
                   pqc_config_name((enum pqc_config)state->alternative_from[i]),
                   pqc_config_name((enum pqc_config)state->alternative_to[i]),
                   state->alternative_cause[i]);
        }
    }
    printf("FAILED=%d FAILURE_ALERT=%d ALTERNATIVE_EXHAUSTED=%d\n",
           state->failed, state->failure_alert, state->alternative_exhausted);

    if (handshake_success != expected_handshake_success)
        goto cleanup;
    if (mode == PQC_B1A) {
        if (state->ranked_count != 1 ||
            state->ranked_candidates[0] != PQC_C1)
            goto cleanup;
    } else if (state->valid_first == PQC_ALL_CONFIGS) {
        if (state->ranked_count != 3 ||
            state->ranked_candidates[0] != PQC_C1 ||
            state->ranked_candidates[1] != PQC_C3 ||
            state->ranked_candidates[2] != PQC_C2)
            goto cleanup;
    } else if (state->valid_first == (PQC_C2_BIT | PQC_C3_BIT)) {
        if (state->ranked_count != 2 ||
            state->ranked_candidates[0] != PQC_C3 ||
            state->ranked_candidates[1] != PQC_C2)
            goto cleanup;
    } else if (state->valid_first == PQC_C3_BIT) {
        if (state->ranked_count != 1 ||
            state->ranked_candidates[0] != PQC_C3)
            goto cleanup;
    } else if (state->valid_first == PQC_C1_BIT) {
        if (state->ranked_count != 1 ||
            state->ranked_candidates[0] != PQC_C1)
            goto cleanup;
    } else {
        goto cleanup;
    }
    if (state->alternative_count != expected_alternatives ||
        state->alternative_exhausted != expected_exhausted)
        goto cleanup;
    {
        unsigned int i;
        for (i = 0; i < state->alternative_count; ++i) {
            if (state->alternative_from[i] != state->ranked_candidates[i] ||
                state->alternative_to[i] != state->ranked_candidates[i + 1] ||
                state->alternative_cause[i] !=
                    PQC_ALTERNATIVE_CAUSE_TEST_INJECTED_UNAVAILABLE)
                goto cleanup;
        }
    }
    if (expected_selected >= 0 && state->selected_config != expected_selected)
        goto cleanup;

    if (expected_handshake_success) {
        if (state->failed || SSL_get_verify_result(client_ssl) != X509_V_OK ||
            !pqc_tls_adapter_verify_negotiated(server_ssl, &negotiated_nid))
            goto cleanup;
        printf("NEGOTIATED_GROUP=%s NID=%ld\n",
               SSL_get0_group_name(server_ssl), negotiated_nid);
        if (strcasecmp(SSL_get0_group_name(server_ssl),
                       state->selected_config == PQC_C1 ? "X25519" :
                       state->selected_config == PQC_C2 ? "X25519MLKEM768" :
                       "MLKEM768") != 0)
            goto cleanup;
    } else {
        if (!state->failed || state->failure_alert != SSL_AD_HANDSHAKE_FAILURE ||
            state->selected_config != -1 || !state->alternative_exhausted)
            goto cleanup;
    }

    if (!state->first_decision_sealed || state->first_decision_json == NULL)
        goto cleanup;
    printf("RA1_F4 ");
    for (unsigned int j = 0; j < 32; ++j)
        printf("%02x", (unsigned)state->first_decision_sha256[j]);
    printf(" %s\n", state->first_decision_json);
    pass = 1;
    printf("F4_CASE_RESULT=PASS\n");

cleanup:
    if (thread_created)
        pthread_join(thread, NULL);
    if (!pass) {
        printf("F4_CASE_RESULT=FAIL\n");
        ERR_print_errors_fp(stderr);
    }
    SSL_free(server_ssl);
    SSL_free(client_ssl);
    SSL_CTX_free(server_ctx);
    SSL_CTX_free(client_ctx);
    if (sockets[0] >= 0) close(sockets[0]);
    if (sockets[1] >= 0) close(sockets[1]);
    return pass;
}

int main(void)
{
    static const unsigned int measured_n[3] = { 4, 5, 5 };
    int passed = 0;
    int total = 8;

    printf("F4_ALTERNATIVE_SELECTION_START\n");
    printf("OPENSSL=%s\n", OpenSSL_version(OPENSSL_VERSION));
    printf("FAULT_INJECTION=COMPILE_TIME_TEST_ONLY\n");

    if (!pqc_tls_adapter_init())
        return 2;

    /* B2 rank order is C1 (immediate), C3, C2. */
    passed += run_case("B2_SKIP_RANK_0_TO_RANK_1", PQC_B2, PQC_P0, PQC_M0, 0.0, NULL,
        PQC_C1_BIT, 1, PQC_C3, 1, 0);
    passed += run_case("B2_SKIP_RANK_0_AND_1_TO_RANK_2", PQC_B2, PQC_P0, PQC_M0, 0.0, NULL,
        (pqc_mask_t)(PQC_C1_BIT | PQC_C3_BIT), 1, PQC_C2, 2, 0);
    passed += run_case("B2_ALL_CANDIDATES_UNAVAILABLE", PQC_B2, PQC_P0, PQC_M0, 0.0, NULL,
        PQC_ALL_CONFIGS, 0, -1, 2, 1);

    /* B3 with measured n={4,5,5}: C1, then C3, then C2. */
    passed += run_case("B3_SKIP_RANK_0_TO_RANK_1", PQC_B3, PQC_P0, PQC_M0, 0.01, measured_n,
        PQC_C1_BIT, 1, PQC_C3, 1, 0);
    passed += run_case("B3_SKIP_RANK_0_AND_1_TO_RANK_2", PQC_B3, PQC_P0, PQC_M0, 0.01, measured_n,
        (pqc_mask_t)(PQC_C1_BIT | PQC_C3_BIT), 1, PQC_C2, 2, 0);
    passed += run_case("B3_ALL_CANDIDATES_UNAVAILABLE", PQC_B3, PQC_P0, PQC_M0, 0.01, measured_n,
        PQC_ALL_CONFIGS, 0, -1, 2, 1);

    /* Static baselines must never fall through to another candidate. */
    passed += run_case("B1_STATIC_C1_NO_FALLBACK", PQC_B1A, PQC_P0, PQC_M0, 0.0, NULL,
        PQC_C1_BIT, 0, -1, 0, 1);

    /* Policy/migration intersection excludes immediate C1: only C3 then C2 are authorized. */
    passed += run_case("B2_POLICY_CONSTRAINED_NO_ESCAPE", PQC_B2, PQC_P1, PQC_M1, 0.0, NULL,
        PQC_C3_BIT, 1, PQC_C2, 1, 0);

    printf("\nF4_CASES=%d\n", total);
    printf("F4_PASSED=%d\n", passed);
    printf("F4_FAILED=%d\n", total - passed);
    printf("F4_RESULT=%s\n", passed == total ? "PASS" : "FAIL");
    return passed == total ? 0 : 1;
}
