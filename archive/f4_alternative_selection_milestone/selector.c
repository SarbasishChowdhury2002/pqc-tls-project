#include "selector.h"

#include <stddef.h>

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

/* Fixed priority: C3 > C2 > C1. */
static const enum pqc_config priority_order[] = {
    PQC_C3, PQC_C2, PQC_C1
};

enum pqc_status pqc_compute_valid(
    pqc_mask_t supported,
    enum pqc_policy policy,
    enum pqc_migration migration,
    pqc_mask_t *valid_out)
{
    pqc_mask_t valid;

    if (valid_out == 0 ||
        (supported & (pqc_mask_t)~PQC_ALL_CONFIGS) != 0 ||
        policy < PQC_P0 || policy > PQC_P2 ||
        migration < PQC_M0 || migration > PQC_M2) {
        return PQC_STATUS_INVALID_ARGUMENT;
    }

    valid = (pqc_mask_t)(
        supported &
        policy_masks[policy] &
        migration_masks[migration]
    );

    *valid_out = valid;

    if (valid == 0)
        return PQC_STATUS_EMPTY_VALID_SET;

    return PQC_STATUS_OK;
}

static int first_by_b2_order(
    pqc_mask_t candidates,
    pqc_mask_t immediate)
{
    unsigned int i;

    /* First prefer candidates with an immediate key share. */
    for (i = 0; i < sizeof(priority_order) / sizeof(priority_order[0]); ++i) {
        enum pqc_config c = priority_order[i];
        pqc_mask_t bit = (pqc_mask_t)(1u << c);

        if ((candidates & bit) != 0 && (immediate & bit) != 0)
            return (int)c;
    }

    /* Then apply the fixed PQ priority to the remaining candidates. */
    for (i = 0; i < sizeof(priority_order) / sizeof(priority_order[0]); ++i) {
        enum pqc_config c = priority_order[i];
        pqc_mask_t bit = (pqc_mask_t)(1u << c);

        if ((candidates & bit) != 0)
            return (int)c;
    }

    return -1;
}

enum pqc_status pqc_rank_candidates(
    pqc_mask_t valid,
    pqc_mask_t immediate,
    enum pqc_mode mode,
    double loss_probability,
    const unsigned int n_segments[3],
    int ranked[3],
    unsigned int *ranked_count)
{
    int static_target = -1;
    unsigned int count = 0;
    pqc_mask_t remaining;

    if (ranked_count == NULL || ranked == NULL)
        return PQC_STATUS_INVALID_ARGUMENT;

    *ranked_count = 0;
    ranked[0] = -1;
    ranked[1] = -1;
    ranked[2] = -1;

    if ((valid & (pqc_mask_t)~PQC_ALL_CONFIGS) != 0 ||
        (immediate & (pqc_mask_t)~PQC_ALL_CONFIGS) != 0 ||
        (immediate & (pqc_mask_t)~valid) != 0 ||
        mode < PQC_B1A || mode > PQC_B3 ||
        !(loss_probability >= 0.0 && loss_probability < 1.0))
        return PQC_STATUS_INVALID_ARGUMENT;

    if (valid == 0)
        return PQC_STATUS_EMPTY_VALID_SET;

    if (mode == PQC_B1A)
        static_target = PQC_C1;
    else if (mode == PQC_B1B)
        static_target = PQC_C2;
    else if (mode == PQC_B1C)
        static_target = PQC_C3;

    if (static_target >= 0) {
        pqc_mask_t bit = (pqc_mask_t)(1u << static_target);
        if ((valid & bit) == 0)
            return PQC_STATUS_STATIC_TARGET_INADMISSIBLE;
        ranked[0] = static_target;
        *ranked_count = 1;
        return PQC_STATUS_OK;
    }

    if (mode == PQC_B3 && loss_probability > 0.0) {
        unsigned int i;
        if (n_segments == NULL)
            return PQC_STATUS_INVALID_ARGUMENT;
        for (i = 0; i < 3; ++i) {
            pqc_mask_t bit = (pqc_mask_t)(1u << i);
            if ((valid & bit) != 0 && n_segments[i] == 0)
                return PQC_STATUS_INVALID_ARGUMENT;
        }
    }

    remaining = valid;
    while (remaining != 0) {
        if (mode == PQC_B3 && loss_probability > 0.0) {
            unsigned int minimum_n = 0;
            pqc_mask_t tied = 0;
            unsigned int i;

            for (i = 0; i < 3; ++i) {
                pqc_mask_t bit = (pqc_mask_t)(1u << i);
                if ((remaining & bit) == 0)
                    continue;
                if (tied == 0 || n_segments[i] < minimum_n) {
                    minimum_n = n_segments[i];
                    tied = bit;
                } else if (n_segments[i] == minimum_n) {
                    tied = (pqc_mask_t)(tied | bit);
                }
            }

            while (tied != 0) {
                int candidate = first_by_b2_order(tied, immediate);
                pqc_mask_t bit;
                if (candidate < 0)
                    return PQC_STATUS_INVALID_ARGUMENT;
                bit = (pqc_mask_t)(1u << candidate);
                ranked[count++] = candidate;
                tied = (pqc_mask_t)(tied & (pqc_mask_t)~bit);
                remaining = (pqc_mask_t)(remaining & (pqc_mask_t)~bit);
            }
        } else {
            int candidate = first_by_b2_order(remaining, immediate);
            pqc_mask_t bit;
            if (candidate < 0)
                return PQC_STATUS_INVALID_ARGUMENT;
            bit = (pqc_mask_t)(1u << candidate);
            ranked[count++] = candidate;
            remaining = (pqc_mask_t)(remaining & (pqc_mask_t)~bit);
        }
    }

    *ranked_count = count;
    return PQC_STATUS_OK;
}

struct pqc_selection pqc_select(
    pqc_mask_t valid,
    pqc_mask_t immediate,
    enum pqc_mode mode,
    double loss_probability,
    const unsigned int n_segments[3])
{
    struct pqc_selection result;
    int ranked[3] = { -1, -1, -1 };
    unsigned int ranked_count = 0;
    enum pqc_status status = pqc_rank_candidates(
        valid, immediate, mode, loss_probability, n_segments,
        ranked, &ranked_count);

    result.status = status;
    result.valid = valid;
    result.selected_config =
        (status == PQC_STATUS_OK && ranked_count > 0) ? ranked[0] : -1;
    return result;
}

const char *pqc_config_name(enum pqc_config config)
{
    switch (config) {
    case PQC_C1: return "C1";
    case PQC_C2: return "C2";
    case PQC_C3: return "C3";
    default:     return "INVALID";
    }
}

const char *pqc_status_name(enum pqc_status status)
{
    switch (status) {
    case PQC_STATUS_OK: return "OK";
    case PQC_STATUS_EMPTY_VALID_SET: return "F1a";
    case PQC_STATUS_STATIC_TARGET_INADMISSIBLE: return "F1b";
    case PQC_STATUS_INVALID_ARGUMENT: return "INVALID_ARGUMENT";
    default: return "UNKNOWN_STATUS";
    }
}
