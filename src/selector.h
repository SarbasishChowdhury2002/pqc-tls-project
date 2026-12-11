#ifndef PQC_SELECTOR_H
#define PQC_SELECTOR_H

#include <stdint.h>

typedef uint8_t pqc_mask_t;

enum pqc_config {
    PQC_C1 = 0,
    PQC_C2 = 1,
    PQC_C3 = 2
};

#define PQC_C1_BIT ((pqc_mask_t)(1u << PQC_C1))
#define PQC_C2_BIT ((pqc_mask_t)(1u << PQC_C2))
#define PQC_C3_BIT ((pqc_mask_t)(1u << PQC_C3))
#define PQC_ALL_CONFIGS \
    ((pqc_mask_t)(PQC_C1_BIT | PQC_C2_BIT | PQC_C3_BIT))

enum pqc_policy {
    PQC_P0 = 0,
    PQC_P1,
    PQC_P2
};

enum pqc_migration {
    PQC_M0 = 0,
    PQC_M1,
    PQC_M2
};

enum pqc_mode {
    PQC_B1A = 0, /* Static C1 */
    PQC_B1B,     /* Static C2 */
    PQC_B1C,     /* Static C3 */
    PQC_B2,      /* Immediate-share, then C3 > C2 > C1 */
    PQC_B3       /* Minimum exposure, then B2 tie-break */
};

enum pqc_status {
    PQC_STATUS_OK = 0,
    PQC_STATUS_EMPTY_VALID_SET,
    PQC_STATUS_STATIC_TARGET_INADMISSIBLE,
    PQC_STATUS_INVALID_ARGUMENT
};

struct pqc_selection {
    enum pqc_status status;
    pqc_mask_t valid;
    int selected_config; /* -1 when no configuration is selected */
};

/*
 * Ordered admissible candidates for adaptive modes. Static B1 modes
 * deliberately return exactly one fixed target.
 */
enum pqc_status pqc_rank_candidates(
    pqc_mask_t valid,
    pqc_mask_t immediate,
    enum pqc_mode mode,
    double loss_probability,
    const unsigned int n_segments[3],
    int ranked[3],
    unsigned int *ranked_count
);

/*
 * Authorization only.
 * Deliberately has no loss, RTT, bandwidth, or key_share argument.
 */
enum pqc_status pqc_compute_valid(
    pqc_mask_t supported,
    enum pqc_policy policy,
    enum pqc_migration migration,
    pqc_mask_t *valid_out
);

/*
 * Selection only, over an already-authorized set.
 * immediate must be a subset of valid.
 * n_segments is required for B3 with loss > 0; each entry must be > 0.
 * loss_probability must satisfy 0 <= p < 1.
 */
struct pqc_selection pqc_select(
    pqc_mask_t valid,
    pqc_mask_t immediate,
    enum pqc_mode mode,
    double loss_probability,
    const unsigned int n_segments[3]
);

const char *pqc_config_name(enum pqc_config config);
const char *pqc_status_name(enum pqc_status status);

#endif
