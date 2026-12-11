#ifndef PQC_CLIENT_HELLO_PARSER_H
#define PQC_CLIENT_HELLO_PARSER_H

#include <stddef.h>
#include <stdint.h>

#include "selector.h"

/* TLS NamedGroup IDs confirmed by the T-3 packet capture and T-7. */
#define PQC_GROUP_X25519          UINT16_C(0x001d)
#define PQC_GROUP_MLKEM768        UINT16_C(0x0201)
#define PQC_GROUP_X25519MLKEM768  UINT16_C(0x11ec)

enum pqc_parse_status {
    PQC_PARSE_OK = 0,
    PQC_PARSE_MISSING_REQUIRED,
    PQC_PARSE_MALFORMED,
    PQC_PARSE_DUPLICATE_GROUP,
    PQC_PARSE_NO_MEMORY
};

struct pqc_group_list {
    uint16_t *ids;
    size_t count;
};

struct pqc_key_share_entry {
    uint16_t group_id;
    uint16_t key_exchange_len;
};

struct pqc_key_share_list {
    struct pqc_key_share_entry *entries;
    size_t count;
};

/*
 * ext points to the extension body, excluding the TLS extension
 * type and extension-length fields.
 *
 * supported_groups is required. Unknown NamedGroup IDs are retained.
 */
enum pqc_parse_status pqc_parse_supported_groups(
    int present,
    const unsigned char *ext,
    size_t ext_len,
    struct pqc_group_list *out
);

/*
 * A missing key_share extension or an empty client_shares vector
 * produces a valid empty list: no immediately available key shares.
 *
 * This is deliberately distinct from malformed extension data.
 */
enum pqc_parse_status pqc_parse_client_key_share(
    int present,
    const unsigned char *ext,
    size_t ext_len,
    struct pqc_key_share_list *out
);

void pqc_group_list_free(struct pqc_group_list *list);
void pqc_key_share_list_free(struct pqc_key_share_list *list);

/*
 * Map recognized TLS groups into the three project configurations.
 * Unknown group IDs are ignored for configuration selection.
 *
 * immediate is intersected with supported, so it is always a subset
 * of supported.
 */
void pqc_derive_config_masks(
    const struct pqc_group_list *supported_groups,
    const struct pqc_key_share_list *key_shares,
    pqc_mask_t *supported,
    pqc_mask_t *immediate
);

const char *pqc_parse_status_name(enum pqc_parse_status status);

#endif
