/* Copyright 2026 NXP
   SPDX-License-Identifier: Apache-2.0 */

#include "provider.h"
#include "internal.h"

static void *p11prov_hmac_new(void *provctx)
{
    P11PROV_debug("hmac keymgmt new");

    return p11prov_kmgmt_new(provctx, CKK_GENERIC_SECRET);
}

static const char *p11prov_hmac_query_operation_name(int operation_id)
{
    switch (operation_id) {
    case OSSL_OP_SIGNATURE:
        return P11PROV_NAMES_HMAC;
    }
    return NULL;
}

static int p11prov_hmac_has(const void *kdfdata, int selection)
{
    P11PROV_debug("hmac keymgmt has");

    return RET_OSSL_ERR;
}

static const OSSL_PARAM *p11prov_hmac_import_types(int selection)
{
    static const OSSL_PARAM p11prov_hmac_imp_key_types[] = {
        OSSL_PARAM_octet_string(OSSL_PKEY_PARAM_PRIV_KEY, NULL, 0),
        OSSL_PARAM_END,
    };

    P11PROV_debug("hmac import types");

    if (selection & OSSL_KEYMGMT_SELECT_KEYPAIR) {
        return p11prov_hmac_imp_key_types;
    }

    return NULL;
}

static int p11prov_hmac_import(void *keydata, int selection,
                               const OSSL_PARAM params[])
{
    P11PROV_debug("hmac keymgmt import");
    P11PROV_OBJ *obj = (P11PROV_OBJ *)keydata;
    P11PROV_SLOTS_CTX *slots = NULL;
    CK_SLOT_ID slot = CK_UNAVAILABLE_INFORMATION;
    P11PROV_SESSION *session = NULL;
    CK_RV rv;

    slots = p11prov_ctx_get_slots(p11prov_obj_get_prov_ctx(obj));
    if (!slots) {
        return RET_OSSL_ERR;
    }

    slot = p11prov_get_default_slot(slots);
    if (slot == CK_UNAVAILABLE_INFORMATION) {
        return RET_OSSL_ERR;
    }

    rv = p11prov_get_session(p11prov_obj_get_prov_ctx(obj), &slot, NULL,
                             p11prov_obj_get_refresh_uri(obj),
                             CK_UNAVAILABLE_INFORMATION, NULL, NULL, false,
                             true, &session);
    if (rv != CKR_OK) {
        return RET_OSSL_ERR;
    }

    const OSSL_PARAM *p =
        OSSL_PARAM_locate_const(params, OSSL_PKEY_PARAM_PRIV_KEY);

    P11PROV_OBJ *secretkey = NULL;
    rv = p11prov_obj_from_handle(p11prov_obj_get_prov_ctx(obj), session,
                                 smw_get_handle(p->data), &secretkey);
    if (rv != CKR_OK) {
        p11prov_return_session(session);
        return RET_OSSL_ERR;
    }

    rv = p11prov_obj_copy_key_data(obj, secretkey);
    p11prov_obj_free(secretkey);

    if (rv != CKR_OK) {
        p11prov_return_session(session);
        return RET_OSSL_ERR;
    }

    p11prov_obj_set_session_ref(obj, session);

    return RET_OSSL_OK;
}

const OSSL_DISPATCH p11prov_hmac_keymgmt_functions[] = {
    DISPATCH_KEYMGMT_ELEM(hmac, NEW, new),
    DISPATCH_KEYMGMT_ELEM(kmgmt, FREE, free),
    DISPATCH_KEYMGMT_ELEM(hmac, QUERY_OPERATION_NAME, query_operation_name),
    DISPATCH_KEYMGMT_ELEM(hmac, HAS, has),
    DISPATCH_KEYMGMT_ELEM(hmac, IMPORT_TYPES, import_types),
    DISPATCH_KEYMGMT_ELEM(hmac, IMPORT, import),
    { 0, NULL },
};
