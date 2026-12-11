#include "client_hello_parser.h"

#include <stdint.h>
#include <stdlib.h>

static uint16_t read_u16(const unsigned char *p)
{
    return (uint16_t)(((uint16_t)p[0] << 8) | (uint16_t)p[1]);
}

static int group_exists(const uint16_t *ids, size_t count, uint16_t id)
{
    size_t i;

    for (i = 0; i < count; ++i) {
        if (ids[i] == id)
            return 1;
    }

    return 0;
}

static int share_group_exists(
    const struct pqc_key_share_entry *entries,
    size_t count,
    uint16_t id)
{
    size_t i;

    for (i = 0; i < count; ++i) {
        if (entries[i].group_id == id)
            return 1;
    }

    return 0;
}

void pqc_group_list_free(struct pqc_group_list *list)
{
    if (list == NULL)
        return;

    free(list->ids);
    list->ids = NULL;
    list->count = 0;
}

void pqc_key_share_list_free(struct pqc_key_share_list *list)
{
    if (list == NULL)
        return;

    free(list->entries);
    list->entries = NULL;
    list->count = 0;
}

enum pqc_parse_status pqc_parse_supported_groups(
    int present,
    const unsigned char *ext,
    size_t ext_len,
    struct pqc_group_list *out)
{
    size_t vector_len;
    size_t count;
    size_t i;
    uint16_t *ids;

    if (out == NULL)
        return PQC_PARSE_MALFORMED;

    out->ids = NULL;
    out->count = 0;

    if (!present)
        return PQC_PARSE_MISSING_REQUIRED;

    if (ext == NULL || ext_len < 4)
        return PQC_PARSE_MALFORMED;

    vector_len = read_u16(ext);

    if (vector_len == 0 || (vector_len & 1U) != 0)
        return PQC_PARSE_MALFORMED;

    if (vector_len != ext_len - 2)
        return PQC_PARSE_MALFORMED;

    count = vector_len / 2;

    if (count > SIZE_MAX / sizeof(*ids))
        return PQC_PARSE_MALFORMED;

    ids = malloc(count * sizeof(*ids));
    if (ids == NULL)
        return PQC_PARSE_NO_MEMORY;

    for (i = 0; i < count; ++i) {
        uint16_t id = read_u16(ext + 2 + (2 * i));

        if (group_exists(ids, i, id)) {
            free(ids);
            return PQC_PARSE_DUPLICATE_GROUP;
        }

        ids[i] = id;
    }

    out->ids = ids;
    out->count = count;
    return PQC_PARSE_OK;
}

enum pqc_parse_status pqc_parse_client_key_share(
    int present,
    const unsigned char *ext,
    size_t ext_len,
    struct pqc_key_share_list *out)
{
    size_t vector_len;
    size_t offset;
    size_t count = 0;
    size_t i;
    struct pqc_key_share_entry *entries;

    if (out == NULL)
        return PQC_PARSE_MALFORMED;

    out->entries = NULL;
    out->count = 0;

    /*
     * The caller treats an absent extension as no immediate shares.
     * This is not a supported_groups capability failure.
     */
    if (!present)
        return PQC_PARSE_OK;

    if (ext == NULL || ext_len < 2)
        return PQC_PARSE_MALFORMED;

    vector_len = read_u16(ext);

    if (vector_len != ext_len - 2)
        return PQC_PARSE_MALFORMED;

    /* An empty client_shares vector is a valid empty list. */
    if (vector_len == 0)
        return PQC_PARSE_OK;

    offset = 2;

    /* First pass: validate every entry and count it. */
    while (offset < ext_len) {
        size_t key_len;

        if (ext_len - offset < 4)
            return PQC_PARSE_MALFORMED;

        key_len = read_u16(ext + offset + 2);

        if (key_len == 0 || key_len > ext_len - offset - 4)
            return PQC_PARSE_MALFORMED;

        offset += 4 + key_len;
        ++count;
    }

    if (offset != ext_len || count == 0 ||
        count > SIZE_MAX / sizeof(*entries))
        return PQC_PARSE_MALFORMED;

    entries = calloc(count, sizeof(*entries));
    if (entries == NULL)
        return PQC_PARSE_NO_MEMORY;

    /* Second pass: retain group IDs and key-exchange lengths only. */
    offset = 2;

    for (i = 0; i < count; ++i) {
        uint16_t group_id = read_u16(ext + offset);
        uint16_t key_len = read_u16(ext + offset + 2);

        if (share_group_exists(entries, i, group_id)) {
            free(entries);
            return PQC_PARSE_DUPLICATE_GROUP;
        }

        entries[i].group_id = group_id;
        entries[i].key_exchange_len = key_len;

        offset += 4 + (size_t)key_len;
    }

    out->entries = entries;
    out->count = count;
    return PQC_PARSE_OK;
}

static int group_to_config(uint16_t group_id)
{
    switch (group_id) {
    case PQC_GROUP_X25519:
        return PQC_C1;
    case PQC_GROUP_X25519MLKEM768:
        return PQC_C2;
    case PQC_GROUP_MLKEM768:
        return PQC_C3;
    default:
        return -1;
    }
}

void pqc_derive_config_masks(
    const struct pqc_group_list *supported_groups,
    const struct pqc_key_share_list *key_shares,
    pqc_mask_t *supported,
    pqc_mask_t *immediate)
{
    size_t i;
    pqc_mask_t supported_mask = 0;
    pqc_mask_t immediate_mask = 0;

    if (supported != NULL && supported_groups != NULL) {
        for (i = 0; i < supported_groups->count; ++i) {
            int config = group_to_config(supported_groups->ids[i]);

            if (config >= 0)
                supported_mask = (pqc_mask_t)(
                    supported_mask | (pqc_mask_t)(1u << config)
                );
        }
    }

    if (key_shares != NULL && supported_groups != NULL) {
        for (i = 0; i < key_shares->count; ++i) {
            int config = group_to_config(key_shares->entries[i].group_id);

            if (config >= 0 &&
                (supported_mask & (pqc_mask_t)(1u << config)) != 0 &&
                group_exists(supported_groups->ids,
                             supported_groups->count,
                             key_shares->entries[i].group_id)) {
                immediate_mask = (pqc_mask_t)(
                    immediate_mask | (pqc_mask_t)(1u << config)
                );
            }
        }
    }

    if (supported != NULL)
        *supported = supported_mask;

    if (immediate != NULL)
        *immediate = (pqc_mask_t)(immediate_mask & supported_mask);
}

const char *pqc_parse_status_name(enum pqc_parse_status status)
{
    switch (status) {
    case PQC_PARSE_OK: return "OK";
    case PQC_PARSE_MISSING_REQUIRED: return "MISSING_REQUIRED";
    case PQC_PARSE_MALFORMED: return "MALFORMED";
    case PQC_PARSE_DUPLICATE_GROUP: return "DUPLICATE_GROUP";
    case PQC_PARSE_NO_MEMORY: return "NO_MEMORY";
    default: return "UNKNOWN";
    }
}
