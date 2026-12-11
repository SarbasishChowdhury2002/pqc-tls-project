#include "selector.h"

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

static struct pqc_selection make_result(
    enum pqc_status status,
    pqc_mask_t valid,
    int selected)
{
    struct pqc_selection result;

    result.status = status;
    result.valid = valid;
    result.selected_config = selected;
    return result;
}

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

struct pqc_selection pqc_select(
    pqc_mask_t valid,
    pqc_mask_t immediate,
    enum pqc_mode mode,
    double loss_probability,
    const unsigned int n_segments[3])
{
    int target;

    if ((valid & (pqc_mask_t)~PQC_ALL_CONFIGS) != 0 ||
        (immediate & (pqc_mask_t)~PQC_ALL_CONFIGS) != 0 ||
        (immediate & (pqc_mask_t)~valid) != 0 ||
        mode < PQC_B1A || mode > PQC_B3 ||
        !(loss_probability >= 0.0 && loss_probability < 1.0)) {
        return make_result(PQC_STATUS_INVALID_ARGUMENT, valid, -1);
    }

    if (valid == 0)
        return make_result(PQC_STATUS_EMPTY_VALID_SET, valid, -1);

    /* Three fixed static references. */
    if (mode == PQC_B1A)
        target = PQC_C1;
    else if (mode == PQC_B1B)
        target = PQC_C2;
    else if (mode == PQC_B1C)
        target = PQC_C3;
    else
        target = -1;

    if (target >= 0) {
        pqc_mask_t target_bit = (pqc_mask_t)(1u << target);

        if ((valid & target_bit) == 0)
            return make_result(
                PQC_STATUS_STATIC_TARGET_INADMISSIBLE, valid, -1);

        return make_result(PQC_STATUS_OK, valid, target);
    }

    /* B2, and B3 when p == 0, use the same ordering. */
    if (mode == PQC_B2 || loss_probability == 0.0) {
        target = first_by_b2_order(valid, immediate);
        if (target < 0)
            return make_result(PQC_STATUS_INVALID_ARGUMENT, valid, -1);

        return make_result(PQC_STATUS_OK, valid, target);
    }

    /*
     * B3 when p > 0:
     * exposure is strictly increasing in n for 0 < p < 1.
     * Therefore minimizing exposure is equivalent to minimizing n.
     * Exact n ties use the B2 tie-break.
     */
    if (n_segments == 0)
        return make_result(PQC_STATUS_INVALID_ARGUMENT, valid, -1);

    {
        unsigned int minimum_n = 0;
        pqc_mask_t minimum_mask = 0;
        unsigned int i;

        for (i = 0; i < 3; ++i) {
            pqc_mask_t bit = (pqc_mask_t)(1u << i);

            if ((valid & bit) == 0)
                continue;

            if (n_segments[i] == 0)
                return make_result(
                    PQC_STATUS_INVALID_ARGUMENT, valid, -1);

            if (minimum_mask == 0 || n_segments[i] < minimum_n) {
                minimum_n = n_segments[i];
                minimum_mask = bit;
            } else if (n_segments[i] == minimum_n) {
                minimum_mask = (pqc_mask_t)(minimum_mask | bit);
            }
        }

        target = first_by_b2_order(minimum_mask, immediate);
    }

    if (target < 0)
        return make_result(PQC_STATUS_INVALID_ARGUMENT, valid, -1);

    return make_result(PQC_STATUS_OK, valid, target);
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
