// SPDX-License-Identifier: Apache-2.0
/*
 * Copyright 2025 NXP
 */

#include "provider.h"
#include <string.h>

/**
 * provctx : Global PKCS#11 provider context.
 * key  : Handle to the PKCS#11 key object used for
 *        encryption/decryption.
 * session : Active session handle used for
 *           cryptographic operations with the
 *           PKCS#11 module.
 * mech : PKCS#11 mechanism specifying HMAC algorithm
 *        (e.g, CKM_SHA_1_HMAC).
 * hash_mech : PKCS#11 mechanism specifying corresponding
 *             digest algorithm (e.g, CKM_SHA_1).
 * data : Temporary BIO that holds the data to be MAC'd
 */
struct p11prov_mac_ctx {
    P11PROV_CTX *provctx;

    P11PROV_OBJ *key;
    P11PROV_SESSION *session;

    CK_MECHANISM_TYPE mech;
    CK_MECHANISM_TYPE hash_mech;

    BIO *data;
};

typedef struct p11prov_mac_ctx P11PROV_MAC_CTX;

#define MAC_MECHANISM(hash_mech) \
    { \
        .hash = CKM_##hash_mech, .mech = CKM_##hash_mech##_HMAC \
    }

static const struct {
    CK_MECHANISM_TYPE mech;
    CK_MECHANISM_TYPE hash;
} mac_mechanisms[] = { MAC_MECHANISM(SHA_1),
                       MAC_MECHANISM(SHA224),
                       MAC_MECHANISM(SHA256),
                       MAC_MECHANISM(SHA384),
                       MAC_MECHANISM(SHA512),
                       MAC_MECHANISM(SHA3_224),
                       MAC_MECHANISM(SHA3_256),
                       MAC_MECHANISM(SHA3_384),
                       MAC_MECHANISM(SHA3_512),
                       { .hash = CK_UNAVAILABLE_INFORMATION,
                         .mech = CK_UNAVAILABLE_INFORMATION } };

static void *p11prov_mac_newctx(void *provctx)
{
    P11PROV_CTX *ctx = (P11PROV_CTX *)provctx;
    P11PROV_MAC_CTX *macctx;
    CK_RV rv;

    P11PROV_debug("mac newctx");

    rv = p11prov_ctx_status(ctx);
    if (rv != CKR_OK) {
        return NULL;
    }

    macctx = OPENSSL_zalloc(sizeof(*macctx));
    if (macctx == NULL) {
        return NULL;
    }

    macctx->data = BIO_new(BIO_s_mem());
    if (!macctx->data) {
        OPENSSL_free(macctx);
        return NULL;
    }

    macctx->provctx = ctx;

    /* default mechanism */
    macctx->mech = CKM_SHA_1_HMAC;
    macctx->hash_mech = CKM_SHA_1;

    return macctx;
}

static void p11prov_mac_freectx(void *ctx)
{
    P11PROV_MAC_CTX *macctx = (P11PROV_MAC_CTX *)ctx;
    CK_SLOT_ID slotid = 0;
    P11PROV_SESSION *rwsession = NULL;
    CK_OBJECT_HANDLE keyhandle = CK_INVALID_HANDLE;

    P11PROV_debug("mac freectx (ctx:%p)", ctx);

    (void) p11prov_get_session(macctx->provctx, &slotid, NULL, NULL,
        CK_UNAVAILABLE_INFORMATION, NULL, NULL, false, true,
        &rwsession);
    if (!rwsession)
        return;

    keyhandle = p11prov_obj_get_handle(macctx->key);
    if (!keyhandle)
        return;

    p11prov_DestroyObject(macctx->provctx, p11prov_session_handle(rwsession), keyhandle);
    p11prov_return_session(rwsession);

    p11prov_obj_free(macctx->key);

    if (macctx->session) {
        p11prov_return_session(macctx->session);
    }

    if (macctx->data) {
        BIO_free(macctx->data);
    }

    OPENSSL_clear_free(macctx, sizeof(*macctx));
}

static int p11prov_hmac_get_ctx_params(void *ctx, OSSL_PARAM params[])
{
    P11PROV_MAC_CTX *macctx = (P11PROV_MAC_CTX *)ctx;
    OSSL_PARAM *p;
    CK_RV rv;
    size_t digest_size = 0;
    size_t block_size = 0;

    P11PROV_debug("mac get ctx params (ctx=%p, params=%p)", macctx, params);

    if (params == NULL) {
        return RET_OSSL_OK;
    }

    p = OSSL_PARAM_locate(params, OSSL_MAC_PARAM_SIZE);
    if (p) {
        rv = p11prov_digest_get_digest_size(macctx->hash_mech, &digest_size);
        if (rv != CKR_OK || digest_size == 0) {
            ERR_raise(ERR_LIB_PROV, PROV_R_INVALID_DIGEST);
            return RET_OSSL_ERR;
        }

        if (!OSSL_PARAM_set_size_t(p, digest_size))
            return RET_OSSL_ERR;
    }

    p = OSSL_PARAM_locate(params, OSSL_MAC_PARAM_BLOCK_SIZE);
    if (p) {
        rv = p11prov_digest_get_block_size(macctx->hash_mech, &block_size);
        if (rv != CKR_OK || block_size == 0) {
            ERR_raise(ERR_LIB_PROV, PROV_R_INVALID_DIGEST);
            return RET_OSSL_ERR;
        }

        if (!OSSL_PARAM_set_size_t(p, block_size))
            return RET_OSSL_ERR;
    }

    return RET_OSSL_OK;
}

static const OSSL_PARAM *p11prov_hmac_gettable_ctx_params(void *ctx,
                                                          void *provctx)
{
    static const OSSL_PARAM known_gettable_ctx_params[] = {
        OSSL_PARAM_size_t(OSSL_MAC_PARAM_SIZE, NULL),
        OSSL_PARAM_size_t(OSSL_MAC_PARAM_BLOCK_SIZE, NULL), OSSL_PARAM_END
    };
    return known_gettable_ctx_params;
}

static CK_RV inner_mac_key(P11PROV_MAC_CTX *macctx, const uint8_t *key,
                           size_t keylen, P11PROV_OBJ **keyobj)
{
    CK_SLOT_ID slotid = CK_UNAVAILABLE_INFORMATION;
    CK_RV rv;

    if (macctx->session == NULL) {
        rv = p11prov_get_session(macctx->provctx, &slotid, NULL, NULL,
                                 macctx->mech, NULL, NULL, false, false,
                                 &macctx->session);
        if (rv != CKR_OK) {
            return rv;
        }
    }

    *keyobj = p11prov_create_hmac_secret_key(
        macctx->provctx, macctx->session, true, (unsigned char *)key, keylen);
    if (*keyobj == NULL) {
        return CKR_KEY_HANDLE_INVALID;
    }

    return CKR_OK;
}

static int p11prov_hmac_set_ctx_params(void *ctx, const OSSL_PARAM params[])
{
    P11PROV_MAC_CTX *macctx = (P11PROV_MAC_CTX *)ctx;
    const OSSL_PARAM *p;
    int ret;

    P11PROV_debug("mac set ctx params (ctx=%p, params=%p)", macctx, params);

    p = OSSL_PARAM_locate_const(params, OSSL_MAC_PARAM_DIGEST);
    if (p) {
        const char *digest = NULL;
        CK_RV rv;

        ret = OSSL_PARAM_get_utf8_string_ptr(p, &digest);
        if (ret != RET_OSSL_OK) {
            return ret;
        }

        rv = p11prov_digest_get_by_name(digest, &macctx->hash_mech);
        if (rv != CKR_OK) {
            ERR_raise(ERR_LIB_PROV, PROV_R_INVALID_DIGEST);
            return RET_OSSL_ERR;
        }
        P11PROV_debug("set digest to %lx", macctx->hash_mech);

        macctx->mech = CK_UNAVAILABLE_INFORMATION;
        for (int i = 0; mac_mechanisms[i].hash != CK_UNAVAILABLE_INFORMATION;
             i++) {
            if (macctx->hash_mech == mac_mechanisms[i].hash) {
                macctx->mech = mac_mechanisms[i].mech;
                break;
            }
        }

        if (macctx->mech == CK_UNAVAILABLE_INFORMATION) {
            P11PROV_debug("No associated MAC mechanism");
            ERR_raise(ERR_LIB_PROV, PROV_R_INVALID_DIGEST);
            return RET_OSSL_ERR;
        }

        P11PROV_debug("set MAC to %lx", macctx->mech);
    }

    p = OSSL_PARAM_locate_const(params, OSSL_MAC_PARAM_KEY);
    if (p) {
        const unsigned char *key = NULL;
        size_t key_len;
        uint32_t tag = OBJ_HANDLE_MAGIC_NUM;
        CK_OBJECT_HANDLE handle = 0;
        CK_OBJECT_HANDLE parent = 0;

        ret = OSSL_PARAM_get_octet_string_ptr(p, (const void**)&key, &key_len);
        if (ret != RET_OSSL_OK) {
            return ret;
        }

        /* Create Session and key from key material */
        p11prov_obj_free(macctx->key);
        if (!memcmp(key, &tag, sizeof(tag))) {
            memcpy(&handle, key + sizeof(tag), sizeof(handle));
            memcpy(&parent, key + sizeof(tag) + sizeof(handle), sizeof(parent));
            P11PROV_debug("Object handle = %lx tag = 0x%x", handle, tag);

            /*
             * Slot ID is hardcoded to 0.
             */
            macctx->key = p11prov_obj_new(macctx->provctx, 0, handle,
                                          CKO_SECRET_KEY);
            if (!macctx->key) {
                return RET_OSSL_ERR;
            }
            p11prov_ctx_key_node_add(macctx->provctx, parent, handle, "mac key");
        }
        else {
             ret = inner_mac_key(macctx, key, key_len, &macctx->key);
             if (ret != CKR_OK) {
                return RET_OSSL_ERR;
            }
        }
        P11PROV_debug("set key (len:%lu)", key_len);
    }

    return RET_OSSL_OK;
}

static const OSSL_PARAM *p11prov_hmac_settable_ctx_params(void *ctx,
                                                          void *provctx)
{
    static const OSSL_PARAM known_settable_ctx_params[] = {
        OSSL_PARAM_utf8_string(OSSL_MAC_PARAM_DIGEST, NULL, 0),
        OSSL_PARAM_utf8_string(OSSL_MAC_PARAM_PROPERTIES, NULL, 0),
        OSSL_PARAM_octet_string(OSSL_MAC_PARAM_KEY, NULL, 0),
        OSSL_PARAM_size_t(OSSL_MAC_PARAM_TLS_DATA_SIZE, NULL), OSSL_PARAM_END
    };
    return known_settable_ctx_params;
}

static int p11prov_hmac_init(void *ctx, const unsigned char *key, size_t keylen,
                             const OSSL_PARAM params[])
{
    P11PROV_MAC_CTX *macctx = (P11PROV_MAC_CTX *)ctx;
    CK_RV rv = CKR_OK;
    CK_OBJECT_HANDLE pkey_handle = CK_INVALID_HANDLE;
    CK_MECHANISM mech = { 0 };
    uint32_t tag = OBJ_HANDLE_MAGIC_NUM;
    CK_OBJECT_HANDLE handle = 0;
    CK_OBJECT_HANDLE parent = 0;
    CK_SLOT_ID slotid;
    int ret = 0;

    P11PROV_debug("hmac init (ctx:%p, key:%p[%zu], params:%p)", ctx, key,
                  keylen, params);

    ret = p11prov_hmac_set_ctx_params(ctx, params);
    if (ret != RET_OSSL_OK) {
        P11PROV_raise(macctx->provctx, rv, "Invalid params");
        return RET_OSSL_ERR;
    }

    if (key) {
        p11prov_obj_free(macctx->key);
        if (!memcmp(key, &tag, sizeof(tag))) {
            memcpy(&handle, key + sizeof(tag), sizeof(handle));
            memcpy(&parent, key + sizeof(tag) + sizeof(handle), sizeof(parent));
            P11PROV_debug("Object handle = %lx tag = 0x%x", handle, tag);

            /*
             * Slot ID is hardcoded to 0.
             */
             macctx->key = p11prov_obj_new(macctx->provctx, 0, handle,
                                           CKO_SECRET_KEY);
             if (!macctx->key) {
                return RET_OSSL_ERR;
             }
             p11prov_ctx_key_node_add(macctx->provctx, parent, handle, "mac key");
        } else {
            rv = inner_mac_key(macctx, key, keylen, &macctx->key);
            if (rv != CKR_OK) {
                 return RET_OSSL_ERR;
            }
        }

        P11PROV_debug("set key (len:%lu)", keylen);
    }

    if (macctx->key == NULL) {
        ERR_raise(ERR_LIB_PROV, PROV_R_MISSING_KEY);
        return RET_OSSL_ERR;
    }

    pkey_handle = p11prov_obj_get_handle(macctx->key);
    if (pkey_handle == CK_INVALID_HANDLE) {
        P11PROV_raise(ctx, CKR_KEY_HANDLE_INVALID, "Invalid key handle");
        return RET_OSSL_ERR;
    }

    if (macctx->session == NULL) {
        slotid = p11prov_obj_get_slotid(macctx->key);
        if (slotid == CK_UNAVAILABLE_INFORMATION) {
            P11PROV_raise(macctx->provctx, CKR_SLOT_ID_INVALID,
                          "Provided key has invalid slot");
            return RET_OSSL_ERR;
        }
        rv = p11prov_get_session(macctx->provctx, &slotid, NULL, NULL,
                                 macctx->mech, NULL, NULL, false, false,
                                 &macctx->session);
        if (rv != CKR_OK) {
            P11PROV_raise(macctx->provctx, rv,
                          "Failed to open session on slot %lu", slotid);
            return RET_OSSL_ERR;
        }
    }

    P11PROV_debug("macctx Session  = %p key handle = %lu",
                   macctx->session, pkey_handle);
    mech.mechanism = macctx->mech;
    mech.pParameter = NULL;
    mech.ulParameterLen = 0;

    rv = p11prov_SignInit(macctx->provctx,
                          p11prov_session_handle(macctx->session), &mech,
                          pkey_handle);
    if (rv != CKR_OK) {
        return RET_OSSL_ERR;
    }

    return RET_OSSL_OK;
}

static int p11prov_hmac_update(void *ctx, const unsigned char *in, size_t inl)
{
    P11PROV_MAC_CTX *macctx = (P11PROV_MAC_CTX *)ctx;
    int written = 0;

    if (!macctx->data) {
        P11PROV_raise(ctx, CKR_FUNCTION_FAILED, "Invalid data BIO");
        return RET_OSSL_ERR;
    }

    written = BIO_write(macctx->data, in, inl);
    if (written <= 0)
        return RET_OSSL_ERR;

    if ((size_t)written != inl) {
        P11PROV_raise(ctx, CKR_HOST_MEMORY, "Not enough memory");
        return RET_OSSL_ERR;
    }

    return RET_OSSL_OK;
}

static int p11prov_hmac_final(void *ctx, unsigned char *out, size_t *outl,
                              size_t outsize)
{
    P11PROV_MAC_CTX *macctx = (P11PROV_MAC_CTX *)ctx;
    CK_RV rv = CKR_OK;
    CK_BYTE_PTR data = NULL;
    long datalen = 0;
    CK_ULONG siglen = 0;

    datalen = BIO_get_mem_data(macctx->data, &data);
    if (datalen <= 0)
        return RET_OSSL_ERR;

    siglen = outsize;

    rv = p11prov_Sign(macctx->provctx, p11prov_session_handle(macctx->session),
                      data, (CK_ULONG)datalen, out, &siglen);
    if (rv != CKR_OK) {
        return RET_OSSL_ERR;
    }

    *outl = siglen;

    return RET_OSSL_OK;
}

const OSSL_DISPATCH p11prov_hmac_mac_functions[] = {
    DISPATCH_MAC_ELEM(mac, NEWCTX, newctx),
    DISPATCH_MAC_ELEM(mac, FREECTX, freectx),
    DISPATCH_MAC_ELEM(hmac, GET_CTX_PARAMS, get_ctx_params),
    DISPATCH_MAC_ELEM(hmac, GETTABLE_CTX_PARAMS, gettable_ctx_params),
    DISPATCH_MAC_ELEM(hmac, SET_CTX_PARAMS, set_ctx_params),
    DISPATCH_MAC_ELEM(hmac, SETTABLE_CTX_PARAMS, settable_ctx_params),
    DISPATCH_MAC_ELEM(hmac, INIT, init),
    DISPATCH_MAC_ELEM(hmac, UPDATE, update),
    DISPATCH_MAC_ELEM(hmac, FINAL, final),
    { 0, NULL },
};
