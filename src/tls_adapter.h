#ifndef PQC_TLS_ADAPTER_H
#define PQC_TLS_ADAPTER_H

#include <openssl/ssl.h>

#include "selector.h"

struct pqc_tls_connection_state;
typedef void (*pqc_decision_observer)(const struct pqc_tls_connection_state *);

struct pqc_tls_adapter_config {
    enum pqc_policy policy;
    enum pqc_migration migration;
    enum pqc_mode mode;
    double loss_probability;
    const unsigned int *n_segments;
    pqc_decision_observer decision_observer;
#ifdef PQC_ENABLE_TEST_FAULT_INJECTION
    /* Test builds only: candidates marked here are skipped before OpenSSL. */
    pqc_mask_t test_unavailable_mask;
#endif
};

/* Call once during single-threaded startup, before creating SSL objects. */
int pqc_tls_adapter_init(void);

/* Install the ClientHello callback on a server SSL_CTX. */
int pqc_tls_adapter_install(
    SSL_CTX *ctx,
    const struct pqc_tls_adapter_config *config
);

/*
 * Replace the context configuration for connections whose first
 * ClientHello callback occurs after this update.
 * Existing connections retain their first-ClientHello snapshot.
 */
int pqc_tls_adapter_update_config(
    SSL_CTX *ctx,
    const struct pqc_tls_adapter_config *config
);

enum pqc_alternative_cause {
    PQC_ALTERNATIVE_CAUSE_NONE = 0,
    PQC_ALTERNATIVE_CAUSE_TEST_INJECTED_UNAVAILABLE = 1
};

struct pqc_tls_connection_state {
    struct pqc_tls_adapter_config config_snapshot;
    unsigned int n_segments_snapshot[3];
    int config_snapshot_valid;

    int callback_count;
    int selected_config;
    int failed;
    int failure_alert;

    int ranked_candidates[3];
    unsigned int ranked_count;
    int alternative_occurred;
    unsigned int alternative_count;
    int alternative_from[2];
    int alternative_to[2];
    int alternative_cause[2];
    int alternative_exhausted;

    pqc_mask_t supported_first;
    pqc_mask_t immediate_first;
    pqc_mask_t valid_first;

    pqc_mask_t supported_second;
    int second_client_hello_seen;

    /* First callback audit metadata, separate from later HRR state. */
    pqc_mask_t immediate_raw_first;
    int first_parse_status;
    int first_callback_result;
    int first_decision_sealed;
    unsigned char first_decision_sha256[32];
    char *first_decision_json;
    char *first_metadata_json;
};

/* Borrowed pointer; valid until the SSL object is freed. */
const struct pqc_tls_connection_state *
pqc_tls_adapter_get_state(const SSL *ssl);

/*
 * Call only after a successful TLS handshake.
 * Checks both OpenSSL negotiated-group reporting interfaces.
 * negotiated_nid receives an OpenSSL NID, NOT a TLS NamedGroup ID.
 */
int pqc_tls_adapter_verify_negotiated(
    SSL *ssl,
    long *negotiated_nid
);

#endif
