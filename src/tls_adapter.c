#define _POSIX_C_SOURCE 200809L

#include "tls_adapter.h"
#include "client_hello_parser.h"

#include <limits.h>
#include <string.h>
#include <stdio.h>
#include <strings.h>
#include <stdlib.h>

#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/evp.h>

/* TLS extension type values from the TLS specification. */
#define PQC_EXT_SUPPORTED_GROUPS 10U
#define PQC_EXT_KEY_SHARE        51U

static int pqc_ssl_ex_index = -1;
static int pqc_ctx_ex_index = -1;

struct pqc_adapter_context_config {
    struct pqc_tls_adapter_config config;
    unsigned int n_segments[3];
    CRYPTO_RWLOCK *lock;
};

static void pqc_context_config_free(
    void *parent,
    void *ptr,
    CRYPTO_EX_DATA *ad,
    int idx,
    long argl,
    void *argp)
{
    struct pqc_adapter_context_config *owned = ptr;

    (void)parent;
    (void)ad;
    (void)idx;
    (void)argl;
    (void)argp;

    if (owned != NULL) {
        CRYPTO_THREAD_lock_free(owned->lock);
        free(owned);
    }
}

static void pqc_copy_context_config(
    struct pqc_adapter_context_config *owned,
    const struct pqc_tls_adapter_config *config)
{
    owned->config = *config;

    if (config->n_segments != NULL) {
        memcpy(owned->n_segments, config->n_segments,
               sizeof(owned->n_segments));
        owned->config.n_segments = owned->n_segments;
    } else {
        memset(owned->n_segments, 0, sizeof(owned->n_segments));
        owned->config.n_segments = NULL;
    }
}

static const char *pqc_openssl_group_name(int config)
{
    switch (config) {
    case PQC_C1: return "X25519";
    case PQC_C2: return "X25519MLKEM768";
    case PQC_C3: return "MLKEM768";
    default: return NULL;
    }
}

static void pqc_connection_state_free(
    void *parent,
    void *ptr,
    CRYPTO_EX_DATA *ad,
    int idx,
    long argl,
    void *argp)
{
    (void)parent;
    (void)ad;
    (void)idx;
    (void)argl;
    (void)argp;

    struct pqc_tls_connection_state *state = ptr;
    if (state != NULL) {
        free(state->first_metadata_json);
        free(state->first_decision_json);
        free(state);
    }
}

int pqc_tls_adapter_init(void)
{
    if (pqc_ssl_ex_index < 0) {
        pqc_ssl_ex_index = SSL_get_ex_new_index(
            0, NULL, NULL, NULL, pqc_connection_state_free
        );
    }

    if (pqc_ctx_ex_index < 0) {
        pqc_ctx_ex_index = SSL_CTX_get_ex_new_index(
            0, NULL, NULL, NULL, pqc_context_config_free
        );
    }

    return pqc_ssl_ex_index >= 0 && pqc_ctx_ex_index >= 0;
}

const struct pqc_tls_connection_state *
pqc_tls_adapter_get_state(const SSL *ssl)
{
    if (ssl == NULL || pqc_ssl_ex_index < 0)
        return NULL;

    return (const struct pqc_tls_connection_state *)
        SSL_get_ex_data(ssl, pqc_ssl_ex_index);
}

/* Seal the first decision only; subsequent callbacks cannot overwrite it. */
static int pqc_seal_first(struct pqc_tls_connection_state *s, int result)
{
    char *buf = NULL;
    size_t capacity = 0;
    FILE *stream;
    unsigned int digest_len = 0;
    int len;
    if (s->first_decision_sealed || s->callback_count != 1)
        return result;
    s->first_callback_result = result;
    stream = open_memstream(&buf, &capacity);
    if (stream == NULL) return SSL_CLIENT_HELLO_ERROR;
    len = fprintf(stream,
        "{\"policy\":%d,\"migration\":%d,\"mode\":%d,"
        "\"loss_probability\":%.17g,\"n_segments\":[%u,%u,%u],"
        "\"supported\":%u,\"immediate_raw\":%u,\"immediate\":%u,\"valid\":%u,"
        "\"ranked_count\":%u,\"ranked_slots\":[%d,%d,%d],"
        "\"selected_config\":%d,\"parse_status\":%d,\"callback_result\":%d,"
        "\"failed\":%d,\"failure_alert\":%d,\"alternative_count\":%u,",
        (int)s->config_snapshot.policy, (int)s->config_snapshot.migration,
        (int)s->config_snapshot.mode, s->config_snapshot.loss_probability,
        s->n_segments_snapshot[0], s->n_segments_snapshot[1], s->n_segments_snapshot[2],
        (unsigned)s->supported_first, (unsigned)s->immediate_raw_first,
        (unsigned)s->immediate_first, (unsigned)s->valid_first,
        s->ranked_count, s->ranked_candidates[0], s->ranked_candidates[1],
        s->ranked_candidates[2], s->selected_config, s->first_parse_status,
        result, s->failed, s->failure_alert, s->alternative_count);
    if (len >= 0) {
        unsigned int unavailable = 0;
#ifdef PQC_ENABLE_TEST_FAULT_INJECTION
        unavailable = (unsigned)s->config_snapshot.test_unavailable_mask;
#endif
        len = fprintf(stream,
            "\"test_unavailable_mask\":%u,\"alternative_exhausted\":%d,"
            "\"alternative_events\":[", unavailable, s->alternative_exhausted);
        for (unsigned int i = 0; len >= 0 && i < s->alternative_count; ++i)
            len = fprintf(stream, "%s[%d,%d,%d]", i ? "," : "",
                s->alternative_from[i], s->alternative_to[i], s->alternative_cause[i]);
        if (len >= 0) len = fprintf(stream, "],");
    }
    if (len < 0 || fprintf(stream, "\"client_hello\":%s}",
            s->first_metadata_json != NULL ? s->first_metadata_json : "null") < 0) {
        fclose(stream); free(buf); return SSL_CLIENT_HELLO_ERROR;
    }
    if (fclose(stream) != 0) { free(buf); return SSL_CLIENT_HELLO_ERROR; }
    s->first_decision_json = buf;
    if (EVP_Digest(buf, capacity, s->first_decision_sha256, &digest_len,
                   EVP_sha256(), NULL) != 1 || digest_len != 32) {
        free(s->first_decision_json);
        s->first_decision_json = NULL;
        return SSL_CLIENT_HELLO_ERROR;
    }
    s->first_decision_sealed = 1;
    if (s->config_snapshot_valid && s->config_snapshot.decision_observer != NULL)
        s->config_snapshot.decision_observer(s);
    return result;
}

static int pqc_fail(
    struct pqc_tls_connection_state *state,
    int *alert,
    int alert_value)
{
    state->failed = 1;
    state->failure_alert = alert_value;

    fprintf(stderr,
            "ADAPTER_FAILURE callback_count=%d alert=%d "
            "selected_config=%d supported=0x%02x valid=0x%02x\n",
            state->callback_count, alert_value,
            state->selected_config,
            state->supported_first, state->valid_first);
    fflush(stderr);

    if (alert != NULL)
        *alert = alert_value;

    return pqc_seal_first(state, SSL_CLIENT_HELLO_ERROR);
}

static int pqc_parse_client_hello(
    SSL *ssl,
    struct pqc_group_list *supported,
    struct pqc_key_share_list *shares,
    enum pqc_parse_status *parse_status)
{
    const unsigned char *supported_data = NULL;
    const unsigned char *share_data = NULL;
    size_t supported_len = 0;
    size_t share_len = 0;

    int has_supported;
    int has_shares;

    has_supported = SSL_client_hello_get0_ext(
        ssl,
        PQC_EXT_SUPPORTED_GROUPS,
        &supported_data,
        &supported_len
    );

    has_shares = SSL_client_hello_get0_ext(
        ssl,
        PQC_EXT_KEY_SHARE,
        &share_data,
        &share_len
    );

    *parse_status = pqc_parse_supported_groups(
        has_supported,
        supported_data,
        supported_len,
        supported
    );

    if (*parse_status != PQC_PARSE_OK)
        return 0;

    *parse_status = pqc_parse_client_key_share(
        has_shares,
        share_data,
        share_len,
        shares
    );

    return *parse_status == PQC_PARSE_OK;
}

static int pqc_record_metadata(struct pqc_tls_connection_state *state,
    const struct pqc_group_list *groups, const struct pqc_key_share_list *shares)
{
    char *buf = NULL;
    size_t size = 0, i;
    FILE *f = open_memstream(&buf, &size);
    int ok;
    if (f == NULL) return 0;
    ok = fprintf(f, "{\"supported_ids\":[") >= 0;
    for (i = 0; ok && i < groups->count; ++i)
        ok = fprintf(f, "%s%u", i ? "," : "", (unsigned)groups->ids[i]) >= 0;
    if (ok) ok = fprintf(f, "],\"key_shares\":[") >= 0;
    for (i = 0; ok && i < shares->count; ++i)
        ok = fprintf(f, "%s[%u,%u]", i ? "," : "",
            (unsigned)shares->entries[i].group_id,
            (unsigned)shares->entries[i].key_exchange_len) >= 0;
    if (ok) ok = fprintf(f, "]}") >= 0;
    if (fclose(f) != 0) ok = 0;
    if (!ok) { free(buf); return 0; }
    state->first_metadata_json = buf;
    return 1;
}

static int pqc_client_hello_callback(
    SSL *ssl,
    int *alert,
    void *arg)
{
    struct pqc_adapter_context_config *owned =
        (struct pqc_adapter_context_config *)arg;
    const struct pqc_tls_adapter_config *config;
    struct pqc_tls_connection_state *state;
    struct pqc_group_list supported_groups = { NULL, 0 };
    struct pqc_key_share_list key_shares = { NULL, 0 };

    enum pqc_parse_status parse_status;

    pqc_mask_t supported_mask = 0;
    pqc_mask_t immediate_mask = 0;
    pqc_mask_t valid_mask = 0;

    enum pqc_status selector_status;
    unsigned int ranked_count = 0;
    unsigned int rank_index;
    int ranked[3] = { -1, -1, -1 };

    const char *selected_name;

    if (ssl == NULL || owned == NULL ||
        pqc_ssl_ex_index < 0) {
        if (alert != NULL)
            *alert = SSL_AD_INTERNAL_ERROR;
        return SSL_CLIENT_HELLO_ERROR;
    }

    state = (struct pqc_tls_connection_state *)
        SSL_get_ex_data(ssl, pqc_ssl_ex_index);

    if (state == NULL) {
        state = calloc(1, sizeof(*state));

        if (state == NULL) {
            if (alert != NULL)
                *alert = SSL_AD_INTERNAL_ERROR;
            return SSL_CLIENT_HELLO_ERROR;
        }

        state->selected_config = -1;
        state->alternative_from[0] = -1;
        state->alternative_from[1] = -1;
        state->alternative_to[0] = -1;
        state->alternative_to[1] = -1;

        if (SSL_set_ex_data(
                ssl, pqc_ssl_ex_index, state) != 1) {
            free(state);
            if (alert != NULL)
                *alert = SSL_AD_INTERNAL_ERROR;
            return SSL_CLIENT_HELLO_ERROR;
        }
    }

    /*
     * Snapshot the context configuration exactly once, on the first
     * ClientHello. HRR callbacks must retain this same snapshot.
     */
    if (!state->config_snapshot_valid) {
        if (state->callback_count != 0)
            return pqc_fail(state, alert, SSL_AD_INTERNAL_ERROR);

        if (CRYPTO_THREAD_read_lock(owned->lock) != 1)
            return pqc_fail(state, alert, SSL_AD_INTERNAL_ERROR);

        state->config_snapshot = owned->config;
        if (owned->config.n_segments != NULL) {
            memcpy(state->n_segments_snapshot, owned->n_segments,
                   sizeof(state->n_segments_snapshot));
            state->config_snapshot.n_segments =
                state->n_segments_snapshot;
        } else {
            state->config_snapshot.n_segments = NULL;
        }

        (void)CRYPTO_THREAD_unlock(owned->lock);
        state->config_snapshot_valid = 1;
    }

    config = &state->config_snapshot;

    if (state->failed)
        return pqc_fail(state, alert, SSL_AD_INTERNAL_ERROR);

    state->callback_count++;

    fprintf(stderr, "ADAPTER_CALLBACK_ENTER count=%d\n",
            state->callback_count);
    fflush(stderr);

    /* Only the initial ClientHello and one HRR retry are expected. */
    if (state->callback_count > 2)
        return pqc_fail(state, alert, SSL_AD_HANDSHAKE_FAILURE);

    if (!pqc_parse_client_hello(
            ssl,
            &supported_groups,
            &key_shares,
            &parse_status)) {

        if (state->callback_count == 1) state->first_parse_status = parse_status;
        fprintf(stderr, "ADAPTER_PARSE_FAILED status=%s\n",
                pqc_parse_status_name(parse_status));
        fflush(stderr);

        int alert_value =
            (parse_status == PQC_PARSE_MISSING_REQUIRED)
            ? SSL_AD_MISSING_EXTENSION
            : (parse_status == PQC_PARSE_NO_MEMORY)
                ? SSL_AD_INTERNAL_ERROR
                : SSL_AD_DECODE_ERROR;

        pqc_group_list_free(&supported_groups);
        pqc_key_share_list_free(&key_shares);

        return pqc_fail(state, alert, alert_value);
    }

    if (state->callback_count == 1 &&
        !pqc_record_metadata(state, &supported_groups, &key_shares)) {
        pqc_group_list_free(&supported_groups);
        pqc_key_share_list_free(&key_shares);
        return pqc_fail(state, alert, SSL_AD_INTERNAL_ERROR);
    }

    pqc_derive_config_masks(
        &supported_groups,
        &key_shares,
        &supported_mask,
        &immediate_mask
    );

    pqc_group_list_free(&supported_groups);
    pqc_key_share_list_free(&key_shares);

    /*
     * HRR path:
     * Do not run the selector again.
     * The original selected configuration must remain supported.
     */
    if (state->callback_count == 2) {
        state->second_client_hello_seen = 1;
        state->supported_second = supported_mask;

        if (state->selected_config < 0 ||
            state->selected_config > PQC_C3 ||
            (supported_mask &
             (pqc_mask_t)(1u << state->selected_config)) == 0) {
            return pqc_fail(
                state, alert, SSL_AD_HANDSHAKE_FAILURE
            );
        }

        return SSL_CLIENT_HELLO_SUCCESS;
    }

    /* First ClientHello: compute the hard authorization intersection. */
    state->first_parse_status = PQC_PARSE_OK;
    state->immediate_raw_first = immediate_mask;
    state->supported_first = supported_mask;
    state->immediate_first = immediate_mask;

    selector_status = pqc_compute_valid(
        supported_mask,
        config->policy,
        config->migration,
        &valid_mask
    );

    state->valid_first = valid_mask;

    fprintf(stderr,
            "ADAPTER_MASKS supported=0x%02x immediate=0x%02x "
            "selector_status=%s valid=0x%02x\n",
            supported_mask, immediate_mask,
            pqc_status_name(selector_status), valid_mask);
    fflush(stderr);

    if (selector_status != PQC_STATUS_OK) {
        return pqc_fail(
            state, alert, SSL_AD_HANDSHAKE_FAILURE
        );
    }

    /*
     * The selector requires immediate to be a subset of valid.
     * A supported but unauthorized key share must not influence ranking.
     */
    immediate_mask = (pqc_mask_t)(immediate_mask & valid_mask);
    state->immediate_first = immediate_mask;

    selector_status = pqc_rank_candidates(
        valid_mask,
        immediate_mask,
        config->mode,
        config->loss_probability,
        config->n_segments,
        ranked,
        &ranked_count
    );

    fprintf(stderr,
            "ADAPTER_RANKING status=%s count=%u list=",
            pqc_status_name(selector_status), ranked_count);
    for (rank_index = 0; rank_index < ranked_count; ++rank_index)
        fprintf(stderr, "%s%s", rank_index == 0 ? "" : ",",
                pqc_config_name((enum pqc_config)ranked[rank_index]));
    fputc('\n', stderr);
    fflush(stderr);

    if (selector_status != PQC_STATUS_OK || ranked_count == 0 ||
        ranked_count > 3) {
        return pqc_fail(
            state, alert, SSL_AD_HANDSHAKE_FAILURE
        );
    }

    memcpy(state->ranked_candidates, ranked,
           ranked_count * sizeof(ranked[0]));
    state->ranked_count = ranked_count;

    for (rank_index = 0; rank_index < ranked_count; ++rank_index) {
        int candidate = ranked[rank_index];

#ifdef PQC_ENABLE_TEST_FAULT_INJECTION
        pqc_mask_t candidate_bit = (pqc_mask_t)(1u << candidate);
        if ((config->test_unavailable_mask & candidate_bit) != 0) {
            fprintf(stderr,
                    "F4_TEST_CANDIDATE_UNAVAILABLE rank=%u candidate=%s\n",
                    rank_index,
                    pqc_config_name((enum pqc_config)candidate));
            fflush(stderr);

            if (rank_index + 1 < ranked_count &&
                state->alternative_count < 2) {
                unsigned int event = state->alternative_count++;
                state->alternative_occurred = 1;
                state->alternative_from[event] = candidate;
                state->alternative_to[event] = ranked[rank_index + 1];
                state->alternative_cause[event] =
                    PQC_ALTERNATIVE_CAUSE_TEST_INJECTED_UNAVAILABLE;
                fprintf(stderr,
                        "F4_ALTERNATIVE from=%s to=%s cause=TEST_INJECTED_UNAVAILABLE\n",
                        pqc_config_name((enum pqc_config)candidate),
                        pqc_config_name((enum pqc_config)ranked[rank_index + 1]));
                fflush(stderr);
            }
            continue;
        }
#endif

        state->selected_config = candidate;
        selected_name = pqc_openssl_group_name(candidate);

        if (selected_name == NULL) {
            fprintf(stderr, "ADAPTER_SELECTED_NAME_NULL\n");
            return pqc_fail(
                state, alert, SSL_AD_INTERNAL_ERROR
            );
        }

        {
            int set_result = SSL_set1_groups_list(ssl, selected_name);

            fprintf(stderr,
                    "ADAPTER_SET_GROUP selected_name=%s result=%d\n",
                    selected_name, set_result);
            fflush(stderr);

            /* A real OpenSSL API failure remains F2; never fall through. */
            if (set_result != 1) {
                ERR_print_errors_fp(stderr);
                return pqc_fail(
                    state, alert, SSL_AD_INTERNAL_ERROR
                );
            }
        }

        fprintf(stderr,
                "ADAPTER_SELECTION_FINAL selected=%s rank=%u\n",
                pqc_config_name((enum pqc_config)candidate), rank_index);
        fflush(stderr);
        if (pqc_seal_first(state, SSL_CLIENT_HELLO_SUCCESS) != SSL_CLIENT_HELLO_SUCCESS) {
            state->failed = 1;
            state->failure_alert = SSL_AD_INTERNAL_ERROR;
            if (alert != NULL) *alert = SSL_AD_INTERNAL_ERROR;
            return SSL_CLIENT_HELLO_ERROR;
        }
        return SSL_CLIENT_HELLO_SUCCESS;
    }

#ifdef PQC_ENABLE_TEST_FAULT_INJECTION
    if (config->test_unavailable_mask != 0) {
        state->alternative_exhausted = 1;
        state->selected_config = -1;
        fprintf(stderr,
                "F4_ALTERNATIVES_EXHAUSTED ranked_count=%u\n",
                ranked_count);
        fflush(stderr);
    }
#endif

    return pqc_fail(state, alert, SSL_AD_HANDSHAKE_FAILURE);
}

int pqc_tls_adapter_update_config(
    SSL_CTX *ctx,
    const struct pqc_tls_adapter_config *config)
{
    struct pqc_adapter_context_config *owned;

    if (ctx == NULL || config == NULL || pqc_ctx_ex_index < 0)
        return 0;

    owned = SSL_CTX_get_ex_data(ctx, pqc_ctx_ex_index);
    if (owned == NULL || owned->lock == NULL)
        return 0;

    if (CRYPTO_THREAD_write_lock(owned->lock) != 1)
        return 0;

    pqc_copy_context_config(owned, config);

    return CRYPTO_THREAD_unlock(owned->lock) == 1;
}

int pqc_tls_adapter_install(
    SSL_CTX *ctx,
    const struct pqc_tls_adapter_config *config)
{
    struct pqc_adapter_context_config *owned;

    if (ctx == NULL || config == NULL ||
        pqc_ssl_ex_index < 0 || pqc_ctx_ex_index < 0)
        return 0;

    /* Re-installation on the same context is a configuration update. */
    owned = SSL_CTX_get_ex_data(ctx, pqc_ctx_ex_index);
    if (owned != NULL)
        return pqc_tls_adapter_update_config(ctx, config);

    owned = calloc(1, sizeof(*owned));
    if (owned == NULL)
        return 0;

    owned->lock = CRYPTO_THREAD_lock_new();
    if (owned->lock == NULL) {
        free(owned);
        return 0;
    }

    pqc_copy_context_config(owned, config);

    if (SSL_CTX_set_ex_data(ctx, pqc_ctx_ex_index, owned) != 1) {
        CRYPTO_THREAD_lock_free(owned->lock);
        free(owned);
        return 0;
    }

    SSL_CTX_set_client_hello_cb(
        ctx, pqc_client_hello_callback, owned
    );

    return 1;
}

int pqc_tls_adapter_verify_negotiated(
    SSL *ssl,
    long *negotiated_nid)
{
    const struct pqc_tls_connection_state *state;
    const char *expected_name;
    const char *reported_name;
    const char *converted_name;
    long nid;

    if (ssl == NULL)
        return 0;

    state = pqc_tls_adapter_get_state(ssl);

    if (state == NULL || state->failed ||
        state->callback_count < 1 ||
        state->selected_config < PQC_C1 ||
        state->selected_config > PQC_C3)
        return 0;

    expected_name =
        pqc_openssl_group_name(state->selected_config);

    if (expected_name == NULL)
        return 0;

    /*
     * These getters are used only after a successful handshake.
     * SSL_get_negotiated_group returns an OpenSSL NID.
     */
    reported_name = SSL_get0_group_name(ssl);
    nid = SSL_get_negotiated_group(ssl);

    if (nid <= 0 || nid > INT_MAX)
        return 0;

    converted_name = SSL_group_to_name(ssl, (int)nid);

    if (reported_name == NULL || converted_name == NULL)
        return 0;

    if (strcasecmp(reported_name, expected_name) != 0 ||
        strcasecmp(converted_name, expected_name) != 0)
        return 0;

    if (negotiated_nid != NULL)
        *negotiated_nid = nid;

    return 1;
}
