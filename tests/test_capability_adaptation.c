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

#include "tls_adapter.h"

struct client_task {
    SSL *ssl;
    int result;
};

struct profile {
    const char *name;
    const char *groups;
    pqc_mask_t supported;
};

static const struct profile profiles[] = {
    { "A_C1_ONLY", "X25519", PQC_C1_BIT },
    { "B_C2_ONLY", "X25519MLKEM768", PQC_C2_BIT },
    { "C_C3_ONLY", "MLKEM768", PQC_C3_BIT },
    {
        "R_ALL_THREE",
        "*X25519:*X25519MLKEM768:*MLKEM768",
        PQC_ALL_CONFIGS
    }
};

static const pqc_mask_t policy_masks[] = {
    PQC_ALL_CONFIGS,
    (pqc_mask_t)(PQC_C2_BIT | PQC_C3_BIT),
    PQC_C3_BIT
};

static const pqc_mask_t migration_masks[] = {
    PQC_ALL_CONFIGS,
    (pqc_mask_t)(PQC_C2_BIT | PQC_C3_BIT),
    PQC_C3_BIT
};

static const char *mode_names[] = {
    "B1a", "B1b", "B1c", "B2", "B3"
};

static const char *group_names[] = {
    "X25519", "X25519MLKEM768", "MLKEM768"
};

static void *client_worker(void *arg)
{
    struct client_task *task = arg;
    task->result = SSL_connect(task->ssl);
    return NULL;
}

/* Independent expected-result calculation from the §13 table. */
static enum pqc_status expected_result(
    pqc_mask_t valid,
    enum pqc_mode mode,
    int *selected)
{
    int target = -1;

    *selected = -1;

    if (valid == 0)
        return PQC_STATUS_EMPTY_VALID_SET;

    if (mode <= PQC_B1C) {
        target = (int)mode;

        if ((valid & (pqc_mask_t)(1u << target)) == 0)
            return PQC_STATUS_STATIC_TARGET_INADMISSIBLE;

        *selected = target;
        return PQC_STATUS_OK;
    }

    /* At p=0, B2 and B3 both use C3 > C2 > C1.
       Every profile in this experiment offers key shares
       for every group it declares supported. */
    if (valid & PQC_C3_BIT)
        target = PQC_C3;
    else if (valid & PQC_C2_BIT)
        target = PQC_C2;
    else if (valid & PQC_C1_BIT)
        target = PQC_C1;

    if (target < 0)
        return PQC_STATUS_EMPTY_VALID_SET;

    *selected = target;
    return PQC_STATUS_OK;
}

static int run_case(
    const struct profile *profile,
    enum pqc_policy policy,
    enum pqc_migration migration,
    enum pqc_mode mode,
    pqc_mask_t expected_valid,
    enum pqc_status expected_status,
    int expected_selected)
{
    SSL_CTX *server_ctx = NULL;
    SSL_CTX *client_ctx = NULL;
    SSL *server_ssl = NULL;
    SSL *client_ssl = NULL;

    struct pqc_tls_adapter_config config = {
        .policy = policy,
        .migration = migration,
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
    int ok = 0;
    long negotiated_nid = 0;

    printf("CASE=%s_P%d_M%d_%s\n",
           profile->name, (int)policy, (int)migration,
           mode_names[mode]);

    server_ctx = SSL_CTX_new(TLS_server_method());
    client_ctx = SSL_CTX_new(TLS_client_method());

    if (server_ctx == NULL || client_ctx == NULL)
        goto cleanup;

    if (SSL_CTX_set_min_proto_version(server_ctx, TLS1_3_VERSION) != 1 ||
        SSL_CTX_set_max_proto_version(server_ctx, TLS1_3_VERSION) != 1 ||
        SSL_CTX_set_min_proto_version(client_ctx, TLS1_3_VERSION) != 1 ||
        SSL_CTX_set_max_proto_version(client_ctx, TLS1_3_VERSION) != 1)
        goto cleanup;

    if (SSL_CTX_set_ciphersuites(server_ctx,
            "TLS_AES_128_GCM_SHA256") != 1 ||
        SSL_CTX_set_ciphersuites(client_ctx,
            "TLS_AES_128_GCM_SHA256") != 1)
        goto cleanup;

    if (SSL_CTX_use_certificate_file(server_ctx,
            "probes/certs/leaf.pem", SSL_FILETYPE_PEM) != 1 ||
        SSL_CTX_use_PrivateKey_file(server_ctx,
            "probes/certs/leaf.key", SSL_FILETYPE_PEM) != 1 ||
        SSL_CTX_check_private_key(server_ctx) != 1)
        goto cleanup;

    if (SSL_CTX_load_verify_locations(client_ctx,
            "probes/certs/root.pem", NULL) != 1)
        goto cleanup;

    SSL_CTX_set_verify(client_ctx, SSL_VERIFY_PEER, NULL);
    SSL_CTX_set_session_cache_mode(server_ctx, SSL_SESS_CACHE_OFF);
    SSL_CTX_set_session_cache_mode(client_ctx, SSL_SESS_CACHE_OFF);
    SSL_CTX_set_options(server_ctx, SSL_OP_NO_TICKET);

    if (SSL_CTX_set_num_tickets(server_ctx, 0) != 1)
        goto cleanup;

    /* Deliberately different context default: the callback must
       constrain each connection to its selected configuration. */
    if (SSL_CTX_set1_groups_list(
            server_ctx, "X25519MLKEM768") != 1)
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

    if (SSL_set1_groups_list(client_ssl, profile->groups) != 1)
        goto cleanup;

    if (SSL_set1_host(client_ssl, "probe.test") != 1)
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

    state = pqc_tls_adapter_get_state(server_ssl);

    if (state == NULL)
        goto cleanup;

    /* Every profile offers key_share for every supported group.
       Thus C_immediate must equal C_supported and HRR is not expected. */
    {
        pqc_mask_t expected_immediate =
            (expected_valid == 0)
                ? profile->supported
                : (pqc_mask_t)(profile->supported & expected_valid);

        if (state->callback_count != 1 ||
            state->second_client_hello_seen ||
            state->supported_first != profile->supported ||
            state->immediate_first != expected_immediate ||
            state->valid_first != expected_valid)
            goto cleanup;
    }

    if (expected_status == PQC_STATUS_OK) {
        if (server_result != 1 || task.result != 1 ||
            state->failed ||
            state->selected_config != expected_selected)
            goto cleanup;

        if (SSL_get_verify_result(client_ssl) != X509_V_OK)
            goto cleanup;

        if (!pqc_tls_adapter_verify_negotiated(
                server_ssl, &negotiated_nid))
            goto cleanup;

        if (strcasecmp(SSL_get0_group_name(server_ssl),
                       group_names[expected_selected]) != 0)
            goto cleanup;

        printf("EXPECTED=SUCCESS SELECTED=%s NEGOTIATED=%s\n",
               pqc_config_name((enum pqc_config)expected_selected),
               SSL_get0_group_name(server_ssl));
    } else {
        if (server_result == 1 || task.result == 1 ||
            !state->failed ||
            state->selected_config != -1 ||
            state->failure_alert != SSL_AD_HANDSHAKE_FAILURE)
            goto cleanup;

        if (expected_status == PQC_STATUS_EMPTY_VALID_SET &&
            expected_valid != 0)
            goto cleanup;

        if (expected_status ==
                PQC_STATUS_STATIC_TARGET_INADMISSIBLE &&
            expected_valid == 0)
            goto cleanup;

        printf("EXPECTED=%s FAIL_CLOSED=PASS\n",
               pqc_status_name(expected_status));
    }

    printf("SUPPORTED=0x%02x IMMEDIATE=0x%02x VALID=0x%02x\n",
           state->supported_first,
           state->immediate_first,
           state->valid_first);
    printf("CASE_RESULT=PASS\n");
    ok = 1;

cleanup:
    if (thread_created)
        pthread_join(thread, NULL);

    if (!ok) {
        fprintf(stderr,
                "CASE_RESULT=FAIL profile=%s P=%d M=%d mode=%s "
                "server=%d client=%d\n",
                profile->name, (int)policy, (int)migration,
                mode_names[mode], server_result, task.result);

        if (state != NULL) {
            fprintf(stderr,
                    "STATE callback=%d failed=%d alert=%d "
                    "selected=%d supported=0x%02x immediate=0x%02x "
                    "valid=0x%02x second_CH=%d\n",
                    state->callback_count, state->failed,
                    state->failure_alert, state->selected_config,
                    state->supported_first, state->immediate_first,
                    state->valid_first, state->second_client_hello_seen);
        }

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

    return ok;
}

int main(void)
{
    unsigned int total = 0;
    unsigned int passed = 0;
    unsigned int failed = 0;
    unsigned int f1a = 0;
    unsigned int f1b = 0;
    unsigned int successful = 0;
    unsigned int profile_index;
    unsigned int p;
    unsigned int m;
    unsigned int mode;

    printf("CAPABILITY_ADAPTATION_START\n");
    printf("OPENSSL=%s\n", OpenSSL_version(OPENSSL_VERSION));
    printf("NETWORK_LOSS=0\n");

    if (!pqc_tls_adapter_init()) {
        fprintf(stderr, "ADAPTER_INIT_FAILED\n");
        return 1;
    }

    for (profile_index = 0;
         profile_index < sizeof(profiles) / sizeof(profiles[0]);
         ++profile_index) {

        const struct profile *profile = &profiles[profile_index];

        for (p = 0; p < 3; ++p) {
            for (m = 0; m < 3; ++m) {
                pqc_mask_t valid = (pqc_mask_t)(
                    profile->supported &
                    policy_masks[p] &
                    migration_masks[m]
                );

                for (mode = 0; mode < 5; ++mode) {
                    int selected = -1;
                    enum pqc_status expected =
                        expected_result(valid, (enum pqc_mode)mode,
                                        &selected);

                    int result;

                    ++total;

                    result = run_case(
                        profile,
                        (enum pqc_policy)p,
                        (enum pqc_migration)m,
                        (enum pqc_mode)mode,
                        valid,
                        expected,
                        selected
                    );

                    if (result) {
                        ++passed;

                        if (expected == PQC_STATUS_EMPTY_VALID_SET)
                            ++f1a;
                        else if (expected ==
                                 PQC_STATUS_STATIC_TARGET_INADMISSIBLE)
                            ++f1b;
                        else
                            ++successful;
                    } else {
                        ++failed;
                    }
                }
            }
        }
    }

    printf("\nCAPABILITY_CASES=%u\n", total);
    printf("CAPABILITY_PASSED=%u\n", passed);
    printf("CAPABILITY_FAILED=%u\n", failed);
    printf("EXPECTED_F1A=%u\n", f1a);
    printf("EXPECTED_F1B=%u\n", f1b);
    printf("EXPECTED_SUCCESSFUL_HANDSHAKES=%u\n", successful);
    printf("CAPABILITY_ADAPTATION_RESULT=%s\n",
           (total == 180 && passed == 180 && failed == 0)
               ? "PASS" : "FAIL");

    return (total == 180 && passed == 180 && failed == 0) ? 0 : 1;
}
