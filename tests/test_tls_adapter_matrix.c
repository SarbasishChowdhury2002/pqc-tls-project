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
#include "client_hello_parser.h"

struct client_task {
    SSL *ssl;
    int result;
};

static const char *group_names[3] = {
    "X25519",
    "X25519MLKEM768",
    "MLKEM768"
};

static const unsigned int segment_fixture[3] = {4, 5, 5};

/* Explicit RFC 8446 HelloRetryRequest detector for the server. */
static int matrix_hrr_seen;

static void matrix_message_callback(
    int write_p,
    int version,
    int content_type,
    const void *buffer,
    size_t length,
    SSL *ssl,
    void *arg)
{
    static const unsigned char hrr_random[32] = {
        0xcf,0x21,0xad,0x74,0xe5,0x9a,0x61,0x11,
        0xbe,0x1d,0x8c,0x02,0x1e,0x65,0xb8,0x91,
        0xc2,0xa2,0x11,0x16,0x7a,0xbb,0x8c,0x5e,
        0x07,0x9e,0x09,0xe2,0xc8,0xa8,0x33,0x9c
    };
    const unsigned char *bytes = buffer;

    (void)version;
    (void)ssl;
    (void)arg;

    if (write_p && content_type == SSL3_RT_HANDSHAKE &&
        bytes != NULL && length >= 38 &&
        bytes[0] == 2 &&
        memcmp(bytes + 6, hrr_random, sizeof(hrr_random)) == 0) {
        matrix_hrr_seen = 1;
    }
}

static void *client_worker(void *arg)
{
    struct client_task *task = arg;
    task->result = SSL_connect(task->ssl);
    return NULL;
}

static void append_group(
    char *buffer,
    size_t capacity,
    const char *name)
{
    if (buffer[0] != '\0')
        strncat(buffer, ":", capacity - strlen(buffer) - 1);

    strncat(buffer, name, capacity - strlen(buffer) - 1);
}

/* Client order: C2, C1, C3. OpenSSL normally sends the first share. */
static void make_client_groups(pqc_mask_t mask, char *buffer, size_t size)
{
    buffer[0] = '\0';

    if (mask & PQC_C2_BIT)
        append_group(buffer, size, group_names[PQC_C2]);

    if (mask & PQC_C1_BIT)
        append_group(buffer, size, group_names[PQC_C1]);

    if (mask & PQC_C3_BIT)
        append_group(buffer, size, group_names[PQC_C3]);
}

/* Independent policy/migration intersection. */
static pqc_mask_t reference_valid(
    pqc_mask_t supported,
    enum pqc_policy policy,
    enum pqc_migration migration)
{
    static const pqc_mask_t policy_masks[3] = {
        PQC_ALL_CONFIGS,
        PQC_C2_BIT | PQC_C3_BIT,
        PQC_C3_BIT
    };

    static const pqc_mask_t migration_masks[3] = {
        PQC_ALL_CONFIGS,
        PQC_C2_BIT | PQC_C3_BIT,
        PQC_C3_BIT
    };

    return (pqc_mask_t)(
        supported &
        policy_masks[policy] &
        migration_masks[migration]
    );
}

/* Independent reference implementation of B1/B2/B3 selection. */
static int reference_select(
    pqc_mask_t valid,
    pqc_mask_t immediate,
    enum pqc_mode mode,
    double loss_probability)
{
    static const int priority[3] = {
        PQC_C3, PQC_C2, PQC_C1
    };

    int i;
    int best = -1;

    if (valid == 0)
        return -1;

    if (mode == PQC_B1A)
        return (valid & PQC_C1_BIT) ? PQC_C1 : -1;

    if (mode == PQC_B1B)
        return (valid & PQC_C2_BIT) ? PQC_C2 : -1;

    if (mode == PQC_B1C)
        return (valid & PQC_C3_BIT) ? PQC_C3 : -1;

    if (mode == PQC_B2 || loss_probability == 0.0) {
        for (i = 0; i < 3; ++i) {
            int c = priority[i];
            if ((immediate & (1u << c)) &&
                (valid & (1u << c)))
                return c;
        }

        for (i = 0; i < 3; ++i) {
            int c = priority[i];
            if (valid & (1u << c))
                return c;
        }

        return -1;
    }

    /*
     * For p > 0, 1-(1-p)^n is strictly increasing in n.
     * Minimize n; ties use immediate availability, then PQ priority.
     */
    for (i = 0; i < 3; ++i) {
        int c = priority[i];

        if (!(valid & (1u << c)))
            continue;

        if (best < 0 ||
            segment_fixture[c] < segment_fixture[best] ||
            (segment_fixture[c] == segment_fixture[best] &&
             (immediate & (1u << c)) &&
             !(immediate & (1u << best)))) {
            best = c;
        }
    }

    return best;
}

static int run_case(
    int case_number,
    pqc_mask_t supported,
    enum pqc_policy policy,
    enum pqc_migration migration,
    enum pqc_mode mode,
    double loss_probability,
    pqc_mask_t expected_valid,
    int expected,
    int *hrr_observed,
    int *f1a_observed,
    int *f1b_observed)
{
    SSL_CTX *server_ctx = NULL;
    SSL_CTX *client_ctx = NULL;
    SSL *server_ssl = NULL;
    SSL *client_ssl = NULL;

    struct pqc_tls_adapter_config config = {
        .policy = policy,
        .migration = migration,
        .mode = mode,
        .loss_probability = loss_probability,
        .n_segments = segment_fixture
    };

    struct client_task task = { NULL, -1 };
    const struct pqc_tls_connection_state *state = NULL;

    pthread_t thread;
    int thread_created = 0;
    int sockets[2] = {-1, -1};
    int server_result = -1;
    int ok = 0;

    char client_groups[128];
    char context_group[32];

    pqc_mask_t immediate = 0;
    int first_group = -1;
    int expected_callbacks = 1;
    long negotiated_nid = 0;

    matrix_hrr_seen = 0;
    make_client_groups(supported, client_groups, sizeof(client_groups));

    /* Determine the first offered key share from the configured order. */
    if (supported & PQC_C2_BIT)
        first_group = PQC_C2;
    else if (supported & PQC_C1_BIT)
        first_group = PQC_C1;
    else if (supported & PQC_C3_BIT)
        first_group = PQC_C3;

    if (first_group >= 0)
        immediate = (pqc_mask_t)(1u << first_group);

    if (expected >= 0) {
        int context_config = (expected + 1) % 3;
        snprintf(context_group, sizeof(context_group),
                 "%s", group_names[context_config]);

        if (expected != first_group)
            expected_callbacks = 2;
    } else {
        snprintf(context_group, sizeof(context_group), "%s",
                 group_names[PQC_C2]);
    }

    server_ctx = SSL_CTX_new(TLS_server_method());
    client_ctx = SSL_CTX_new(TLS_client_method());

    if (server_ctx == NULL || client_ctx == NULL)
        goto cleanup;

    SSL_CTX_set_msg_callback(server_ctx, matrix_message_callback);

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
            server_ctx, "probes/certs/leaf.pem",
            SSL_FILETYPE_PEM) != 1 ||
        SSL_CTX_use_PrivateKey_file(
            server_ctx, "probes/certs/leaf.key",
            SSL_FILETYPE_PEM) != 1 ||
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

    if (SSL_CTX_set1_groups_list(server_ctx, context_group) != 1 ||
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
        SSL_set1_groups_list(client_ssl, client_groups) != 1 ||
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

    state = pqc_tls_adapter_get_state(server_ssl);

    if (expected < 0) {
        /*
         * F1a: empty authorization intersection.
         * F1b: non-empty intersection but static target inadmissible.
         */
        ok = server_result != 1 &&
             task.result != 1 &&
             state != NULL &&
             state->failed &&
             state->callback_count == 1 &&
             state->selected_config == -1 &&
             state->supported_first == supported &&
             state->valid_first == expected_valid &&
             state->failure_alert == SSL_AD_HANDSHAKE_FAILURE &&
             matrix_hrr_seen == 0;

        if (ok) {
            if (expected_valid == 0)
                (*f1a_observed)++;
            else
                (*f1b_observed)++;
        }
    } else {
        /* An admissible selection must complete and match. */
        if (server_result == 1 &&
            task.result == 1 &&
            state != NULL &&
            !state->failed &&
            state->selected_config == expected &&
            state->supported_first == supported &&
            state->valid_first == expected_valid &&
            state->immediate_first ==
                (pqc_mask_t)(immediate & expected_valid) &&
            state->callback_count == expected_callbacks &&
            SSL_get_verify_result(client_ssl) == X509_V_OK &&
            pqc_tls_adapter_verify_negotiated(
                server_ssl, &negotiated_nid) &&
            matrix_hrr_seen == (expected_callbacks == 2)) {

            const char *actual = SSL_get0_group_name(server_ssl);

            if (actual != NULL &&
                strcasecmp(actual, group_names[expected]) == 0) {
                ok = 1;
                if (expected_callbacks == 2)
                    (*hrr_observed)++;
            }
        }
    }

    if (state != NULL && state->first_decision_sealed &&
        state->first_decision_json != NULL) {
        printf("RA1_MATRIX %d %d %u %d %d %d ", case_number, expected,
               (unsigned)expected_valid, (int)policy, (int)migration, (int)mode);
        for (unsigned int j = 0; j < 32; ++j)
            printf("%02x", (unsigned)state->first_decision_sha256[j]);
        printf(" %s\n", state->first_decision_json);
    } else {
        fprintf(stderr, "RA1_MISSING_SEAL case=%d\n", case_number);
        ok = 0;
    }

    if (!ok) {
        fprintf(stderr,
                "MATRIX_MISMATCH case=%d supported=0x%02x "
                "policy=%d migration=%d mode=%d p=%.4f "
                "expected=%d server=%d client=%d",
                case_number, supported, policy, migration,
                mode, loss_probability, expected,
                server_result, task.result);

        if (state != NULL) {
            fprintf(stderr,
                    " selected=%d callbacks=%d failed=%d "
                    "valid=0x%02x immediate=0x%02x",
                    state->selected_config, state->callback_count,
                    state->failed, state->valid_first,
                    state->immediate_first);
        }

        fprintf(stderr, "\n");
    }

cleanup:
    if (thread_created)
        pthread_join(thread, NULL);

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
    int total = 0;
    int passed = 0;
    int failed = 0;
    int hrr_observed = 0;
    int f1a_observed = 0;
    int f1b_observed = 0;
    int case_number = 0;

    int mask, p, m, mode, loss_case;

    printf("TLS_ADAPTER_MATRIX_START\n");
    printf("OPENSSL=%s\n", OpenSSL_version(OPENSSL_VERSION));
    printf("N_SEGMENTS_FIXTURE=C1:4,C2:5,C3:5\n");
    printf("FIXTURE_STATUS=T10_MEASURED\n");
    printf("POSITIVE_LOSS_INPUT=0.01 NETWORK_PACKET_LOSS=0\n");

    if (!pqc_tls_adapter_init()) {
        printf("MATRIX_INIT=FAIL\n");
        return 1;
    }

    for (mask = 1; mask <= 7; ++mask) {
        for (p = 0; p <= 2; ++p) {
            for (m = 0; m <= 2; ++m) {
                pqc_mask_t valid = reference_valid(
                    (pqc_mask_t)mask,
                    (enum pqc_policy)p,
                    (enum pqc_migration)m
                );

                for (mode = 0; mode <= 4; ++mode) {
                    for (loss_case = 0; loss_case <= 1; ++loss_case) {
                        double loss = loss_case ? 0.01 : 0.0;

                        int immediate_group =
                            (mask & PQC_C2_BIT) ? PQC_C2 :
                            (mask & PQC_C1_BIT) ? PQC_C1 : PQC_C3;

                        pqc_mask_t immediate =
                            (pqc_mask_t)(1u << immediate_group);

                        int expected = reference_select(
                            valid, immediate, (enum pqc_mode)mode, loss
                        );

                        case_number++;
                        total++;

                        if (run_case(
                                case_number, (pqc_mask_t)mask,
                                (enum pqc_policy)p,
                                (enum pqc_migration)m,
                                (enum pqc_mode)mode,
                                loss, valid, expected, &hrr_observed,
                                &f1a_observed, &f1b_observed))
                            passed++;
                        else
                            failed++;
                    }
                }
            }
        }
    }

    printf("MATRIX_TOTAL=%d\n", total);
    printf("MATRIX_PASSED=%d\n", passed);
    printf("MATRIX_FAILED=%d\n", failed);
    printf("MATRIX_HRR_HANDSHAKES=%d\n", hrr_observed);
    printf("MATRIX_EXPECTED_F1A=%d\n", f1a_observed);
    printf("MATRIX_EXPECTED_F1B=%d\n", f1b_observed);
    printf("TLS_ADAPTER_MATRIX_RESULT=%s\n",
           failed == 0 && total == 630 ? "PASS" : "FAIL");

    return failed == 0 && total == 630 ? 0 : 1;
}
