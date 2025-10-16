/* Copyright (C) 2022 Simo Sorce <simo@redhat.com>
   SPDX-License-Identifier: Apache-2.0
   Copyright 2025 NXP
*/

#include "provider.h"
#include "platform/endian.h"
#include <string.h>
#include <openssl/kdf.h>
#include <openssl/tls1.h>
#include <openssl/ssl3.h>

#define CKATTR_TEMP_ASSIGN(x, _a, _b, _c, _d) \
    ({ \
        x.type = (_a), \
        x.pValue = (void *)(_b), \
        x.ulValueLen = (_c); \
        __builtin_add_overflow(_d, 1, &_d); \
    })

struct p11prov_kdf_ctx {
    P11PROV_CTX *provctx;

    P11PROV_OBJ *key;

    CK_MECHANISM_TYPE mechtype;

    int mode;
    CK_MECHANISM_TYPE hash_mech;
    CK_ULONG salt_type;
    uint8_t *salt;
    size_t saltlen;
    uint8_t *info;
    size_t infolen;
    uint8_t *prefix;
    uint8_t *label;
    uint8_t *data;
    size_t prefixlen;
    size_t labellen;
    size_t datalen;

    P11PROV_SESSION *session;

    bool is_tls13_kdf;
};
typedef struct p11prov_kdf_ctx P11PROV_KDF_CTX;

#define CIPHER_ELEM_MAC(type, mode, keybits, macbits, ivbits) \
    { \
        .keytype = CKK_##type, .cipher = CKM_##type##_##mode, \
        .maclen = (macbits) / 8, .keylen = (keybits) / 8, \
        .ivlen = (ivbits) / 8 \
    }
#define CIPHER_ELEM_AAD(type, mode, keybits, ivbits) \
    { \
        .keytype = CKK_##type, .cipher = CKM_##type##_##mode, .maclen = 0, \
        .keylen = (keybits) / 8, .ivlen = (ivbits) / 8 \
    }

static struct {
    CK_MECHANISM_TYPE cipher;
    CK_ULONG keytype;
    /* All the following lengths are in bytes */
    CK_ULONG maclen;
    CK_ULONG keylen;
    CK_ULONG ivlen;
} cipher_map[] = {
    CIPHER_ELEM_MAC(AES, CBC, 128, 256, 128),
    CIPHER_ELEM_MAC(AES, CBC, 256, 384, 128),
    CIPHER_ELEM_AAD(AES, GCM, 128, 32),
    CIPHER_ELEM_AAD(AES, GCM, 256, 32),
    CIPHER_ELEM_AAD(CHACHA20, POLY1305, 256, 96),
    { CK_UNAVAILABLE_INFORMATION, 0, 0, 0, 0 },
};

DISPATCH_HKDF_FN(newctx);
DISPATCH_HKDF_FN(freectx);
DISPATCH_HKDF_FN(reset);
DISPATCH_HKDF_FN(derive);
DISPATCH_HKDF_FN(set_ctx_params);
DISPATCH_HKDF_FN(settable_ctx_params);
DISPATCH_HKDF_FN(get_ctx_params);
DISPATCH_HKDF_FN(gettable_ctx_params);

static void *p11prov_hkdf_newctx(void *provctx)
{
    P11PROV_CTX *ctx = (P11PROV_CTX *)provctx;
    P11PROV_KDF_CTX *hkdfctx;
    CK_RV ret;

    P11PROV_debug("hkdf newctx");

    ret = p11prov_ctx_status(ctx);
    if (ret != CKR_OK) {
        return RET_OSSL_ERR;
    }

    hkdfctx = OPENSSL_zalloc(sizeof(P11PROV_KDF_CTX));
    if (hkdfctx == NULL) {
        return NULL;
    }

    hkdfctx->provctx = ctx;

    /*
     * Default mechanism is set to be CKM_HKDF_DERIVE
     * as we want to derive actual keys from handles.
     */
    hkdfctx->mechtype = CKM_HKDF_DERIVE;

    return hkdfctx;
}

static void p11prov_hkdf_freectx(void *ctx)
{
    P11PROV_debug("hkdf freectx (ctx:%p)", ctx);

    p11prov_hkdf_reset(ctx);
    OPENSSL_free(ctx);
}

static void p11prov_hkdf_reset(void *ctx)
{
    P11PROV_KDF_CTX *hkdfctx = (P11PROV_KDF_CTX *)ctx;
    /* save provider context */
    void *provctx = hkdfctx->provctx;

    P11PROV_debug("hkdf reset (ctx:%p)", ctx);

    /* free all allocated resources */
    p11prov_obj_free(hkdfctx->key);
    if (hkdfctx->session) {
        p11prov_return_session(hkdfctx->session);
        hkdfctx->session = NULL;
    }

    OPENSSL_clear_free(hkdfctx->salt, hkdfctx->saltlen);
    OPENSSL_clear_free(hkdfctx->info, hkdfctx->infolen);
    OPENSSL_clear_free(hkdfctx->prefix, hkdfctx->prefixlen);
    OPENSSL_clear_free(hkdfctx->label, hkdfctx->labellen);
    OPENSSL_clear_free(hkdfctx->data, hkdfctx->datalen);

    /* zero all */
    memset(hkdfctx, 0, sizeof(*hkdfctx));

    /* restore defaults */
    hkdfctx->provctx = provctx;
    hkdfctx->mechtype = CKM_HKDF_DERIVE;
}

static CK_RV inner_pkcs11_key(P11PROV_KDF_CTX *hkdfctx, const uint8_t *key,
                              size_t keylen, P11PROV_OBJ **keyobj)
{
    CK_SLOT_ID slotid = CK_UNAVAILABLE_INFORMATION;
    CK_RV ret;

    if (hkdfctx->session == NULL) {
        ret = p11prov_get_session(hkdfctx->provctx, &slotid, NULL, NULL,
                                  hkdfctx->mechtype, NULL, NULL, false, true,
                                  &hkdfctx->session);
        if (ret != CKR_OK) {
            return ret;
        }
    }
    if (hkdfctx->session == NULL) {
        return CKR_SESSION_HANDLE_INVALID;
    }

    *keyobj = p11prov_create_hkdf_secret_key(hkdfctx->provctx, hkdfctx->session,
                                             true, (void *)key, keylen);
    if (*keyobj == NULL) {
        return CKR_KEY_HANDLE_INVALID;
    }
    return CKR_OK;
}

static int inner_extract_key_value(P11PROV_CTX *ctx, P11PROV_SESSION *session,
                                   CK_OBJECT_HANDLE dkey_handle,
                                   unsigned char *key, size_t keylen)
{
    CK_ULONG key_size;
    struct fetch_attrs attrs[1];
    int num = 0;
    CK_RV ret;

    P11PROV_debug("HKDF derived key handle: %lu", dkey_handle);
    FA_SET_BUF_VAL(attrs, num, CKA_VALUE, key, keylen, true);
    ret = p11prov_fetch_attributes(ctx, session, dkey_handle, attrs, num);
    if (ret != CKR_OK) {
        P11PROV_raise(ctx, ret, "Failed to retrieve derived key");
        return ret;
    }
    FA_GET_LEN(attrs, 0, key_size);
    if (key_size != keylen) {
        ret = CKR_GENERAL_ERROR;
        P11PROV_raise(ctx, ret, "Expected derived key of len %zu, but got %lu",
                      keylen, key_size);
        return ret;
    }

    return CKR_OK;
}

const CK_BBOOL true_val = CK_TRUE;
const CK_BBOOL false_val = CK_FALSE;

static CK_RV p11prov_create_secret_key_template(CK_ATTRIBUTE *key_template, size_t *template_size,
                                               CK_OBJECT_CLASS *class, CK_KEY_TYPE *key_type,
                                               CK_BBOOL derive, CK_BBOOL include_sign)
{
    size_t index = *template_size;

    if (CKATTR_TEMP_ASSIGN(key_template[index], CKA_CLASS, class, sizeof(CK_OBJECT_CLASS), index) ||
        CKATTR_TEMP_ASSIGN(key_template[index], CKA_KEY_TYPE, key_type, sizeof(CK_KEY_TYPE), index) ||
        CKATTR_TEMP_ASSIGN(key_template[index], CKA_EXTRACTABLE, &false_val, sizeof(false_val), index) ||
        CKATTR_TEMP_ASSIGN(key_template[index], CKA_SENSITIVE, &true_val, sizeof(true_val), index))
        return CKR_GENERAL_ERROR;

    if (include_sign) {
        if (CKATTR_TEMP_ASSIGN(key_template[index], CKA_SIGN, &true_val, sizeof(true_val), index))
            return CKR_GENERAL_ERROR;
    } else if (!derive) {
        if (CKATTR_TEMP_ASSIGN(key_template[index], CKA_ENCRYPT, &true_val, sizeof(true_val), index) ||
            CKATTR_TEMP_ASSIGN(key_template[index], CKA_DECRYPT, &true_val, sizeof(true_val), index))
            return CKR_GENERAL_ERROR;
    }
    if (*key_type == CKK_GENERIC_SECRET) {
        if (CKATTR_TEMP_ASSIGN(key_template[index], CKA_DERIVE, &true_val, sizeof(true_val), index))
            return CKR_GENERAL_ERROR;
    }

    *template_size = index;

    return CKR_OK;
}

static CK_RV p11prov_create_data_template(CK_ATTRIBUTE *key_template, size_t *template_size,
                                         CK_OBJECT_CLASS *class, CK_KEY_TYPE *key_type)
{
    size_t index = *template_size;

    if (CKATTR_TEMP_ASSIGN(key_template[index], CKA_CLASS, class, sizeof(CK_OBJECT_CLASS), index) ||
        CKATTR_TEMP_ASSIGN(key_template[index], CKA_KEY_TYPE, key_type, sizeof(CK_KEY_TYPE), index) ||
        CKATTR_TEMP_ASSIGN(key_template[index], CKA_EXTRACTABLE, &true_val, sizeof(true_val), index))
        return CKR_GENERAL_ERROR;

    *template_size = index;

    return CKR_OK;
}

#define TLS13_HS_KEY_LABEL "key"
#define TLS13_HS_IV_LABEL "iv"
#define TLS13_HS_FINISHED_LABEL "finished"
#define TLS13_LABEL_EXP_MASTER "exp master"
#define TLS13_LABEL_C_AP_TRAFFIC "c ap traffic"
#define TLS13_LABEL_S_AP_TRAFFIC "s ap traffic"
#define SHA256_KEY_SIZE 32
#define SHA384_KEY_SIZE 48
#define SHA512_KEY_SIZE 64

static int inner_derive_key(P11PROV_CTX *ctx, P11PROV_OBJ *key,
                            P11PROV_SESSION **session, CK_MECHANISM *mechanism,
                            size_t keylen, CK_OBJECT_HANDLE *dkey_handle, uint8_t *label, size_t labellen)
{
    CK_OBJECT_CLASS class = CKO_SECRET_KEY;
    CK_BBOOL include_sign = CK_FALSE;
    CK_ULONG key_size = keylen;
    CK_MECHANISM_TYPE derived_key_allowed_mech = CKM_HKDF_DERIVE;
    CK_MECHANISM_TYPE all_aead_mech[] = { CKM_AES_GCM, CKM_CHACHA20_POLY1305 };
    CK_MECHANISM_TYPE_PTR allowed_mech = NULL;
    CK_ULONG allowed_mech_len = 0;
    CK_KEY_TYPE key_type = CKK_GENERIC_SECRET;
    CK_BBOOL derive = CK_TRUE;
    CK_OBJECT_HANDLE pkey_handle;
    CK_SLOT_ID slotid;
    CK_RV ret;
    CK_INFO info = { };

    info = p11prov_ctx_get_ck_info(ctx);

#define MAX_KEY_TEMPLATE_SIZE 11
    CK_ATTRIBUTE key_template[MAX_KEY_TEMPLATE_SIZE] = {0};
    size_t key_template_size = 0;

    if (CKATTR_TEMP_ASSIGN(key_template[0], CKA_TOKEN, &true_val, sizeof(true_val), key_template_size) ||
        CKATTR_TEMP_ASSIGN(key_template[1], CKA_VALUE_LEN, &key_size, sizeof(key_size), key_template_size))
        return CKR_GENERAL_ERROR;

    allowed_mech = &derived_key_allowed_mech;
    allowed_mech_len = sizeof(derived_key_allowed_mech);
    if (!strncmp((const char *)label, TLS13_HS_KEY_LABEL, strlen(TLS13_HS_KEY_LABEL))) {
       key_type = CKK_AES;
       allowed_mech = all_aead_mech;
       allowed_mech_len = sizeof(all_aead_mech);
       derive = CK_FALSE;
    } else if (!strncmp((const char *)label, TLS13_HS_FINISHED_LABEL, strlen(TLS13_HS_FINISHED_LABEL))) {
       if (key_size == SHA256_KEY_SIZE) {
           key_type = CKK_SHA256_HMAC;
           derived_key_allowed_mech = CKM_SHA256_HMAC;
        } else if (key_size == SHA384_KEY_SIZE) {
           key_type = CKK_SHA384_HMAC;
           derived_key_allowed_mech = CKM_SHA384_HMAC;
        }
        include_sign = CK_TRUE;
    } else if (!strncmp((const char *)label, TLS13_LABEL_EXP_MASTER,
                        strlen(TLS13_LABEL_EXP_MASTER))) {
        /* Don't derive it, openssl requests but never free it */
        return CKR_OK;
    } else {
        key_type = CKK_GENERIC_SECRET;
    }

    if (!strncmp((const char *)info.libraryDescription, SMW_LIBRARY_DESCRIPTION,
                 strlen(SMW_LIBRARY_DESCRIPTION))) {
        if (CKATTR_TEMP_ASSIGN(key_template[2], CKA_ALLOWED_MECHANISMS,
                           allowed_mech, allowed_mech_len, key_template_size))
            return CKR_GENERAL_ERROR;
    }

    if (strncmp((const char *)label, TLS13_HS_IV_LABEL, strlen(TLS13_HS_IV_LABEL))) {
        if (p11prov_create_secret_key_template(key_template, &key_template_size,
                                           &class, &key_type, derive, include_sign) != CKR_OK)
            return CKR_GENERAL_ERROR;
    } else {
        if (p11prov_create_data_template(key_template, &key_template_size, &class, &key_type) != CKR_OK)
            return CKR_GENERAL_ERROR;
    }

    pkey_handle = p11prov_obj_get_handle(key);
    if (pkey_handle == CK_INVALID_HANDLE) {
        ret = CKR_KEY_HANDLE_INVALID;
        P11PROV_raise(ctx, ret, "Invalid key handle");
        return ret;
    }

    slotid = p11prov_obj_get_slotid(key);
    if (slotid == CK_UNAVAILABLE_INFORMATION) {
        ret = CKR_SLOT_ID_INVALID;
        P11PROV_raise(ctx, ret, "Invalid key slotid");
        return ret;
    }

    ret = p11prov_derive_key(ctx, slotid, mechanism, pkey_handle,
                             key_template, key_template_size, session, dkey_handle);

    if (ret == CKR_OK) {
        p11prov_ctx_key_node_add(ctx, pkey_handle, dkey_handle[0],
                                 strndup((const char *)label, labellen));

        P11PROV_debug("inner_derive_key exit with base key handle = %lx "
                      "derived key handle = %lx",
                      pkey_handle, *dkey_handle);
        dkey_handle[1] = pkey_handle;
    }
    return ret;
}

static int inner_derive_master_secret(P11PROV_CTX *ctx, P11PROV_OBJ *key,
                                      P11PROV_SESSION **session,
                                      CK_MECHANISM *mechanism, size_t keylen,
                                      CK_OBJECT_HANDLE *dkey_handle,
                                      uint8_t *label, size_t labellen)
{
    CK_OBJECT_CLASS class = CKO_SECRET_KEY;
    CK_BBOOL val_false = CK_FALSE;
    CK_BBOOL val_true = CK_TRUE;
    CK_ULONG key_size = keylen;
    CK_KEY_TYPE key_type = CKK_GENERIC_SECRET;
    CK_ATTRIBUTE key_template[8] = {
        { CKA_CLASS, &class, sizeof(class) },
        { CKA_TOKEN, &val_true, sizeof(val_true) },
        { CKA_KEY_TYPE, &key_type, sizeof(key_type) },
        { CKA_VALUE_LEN, &key_size, sizeof(key_size) },
        { CKA_SIGN, &val_true, sizeof(val_true) },
        { CKA_SENSITIVE, &val_false, sizeof(val_false) },
        { CKA_EXTRACTABLE, &val_true, sizeof(val_true) },
        { CKA_DERIVE, &val_true, sizeof(val_true) }
    };
    CK_OBJECT_HANDLE pkey_handle;
    CK_SLOT_ID slotid;
    CK_RV ret;

    pkey_handle = p11prov_obj_get_handle(key);
    if (pkey_handle == CK_INVALID_HANDLE) {
        ret = CKR_KEY_HANDLE_INVALID;
        P11PROV_raise(ctx, ret, "Invalid key handle");
        return ret;
    }

    slotid = p11prov_obj_get_slotid(key);
    if (slotid == CK_UNAVAILABLE_INFORMATION) {
        ret = CKR_SLOT_ID_INVALID;
        P11PROV_raise(ctx, ret, "Invalid key slotid");
        return ret;
    }

    ret = p11prov_derive_key(ctx, slotid, mechanism, pkey_handle, key_template,
                             8, session, dkey_handle);
    if (ret == CKR_OK) {
        P11PROV_KEY_NODE *node =
            p11prov_ctx_key_node_add(ctx, pkey_handle, dkey_handle[0],
                                     strndup((const char *)label, labellen));
        if (!node) return CKR_HOST_MEMORY;

        P11PROV_debug(
            "inner_derive_master_secret exit with base key handle = %lx "
            "derived key handle = %lx",
            pkey_handle, *dkey_handle);

        p11prov_key_node_set_cleanup(node, true);
        dkey_handle[1] = pkey_handle;
    }

    return ret;
}

static CK_RV inner_derive_key_expansion(P11PROV_CTX *ctx, P11PROV_OBJ *key,
                                      P11PROV_SESSION **session,
                                      CK_MECHANISM *mechanism,
                                      CK_MECHANISM_TYPE allowed_mech,
                                      CK_KEY_TYPE key_type, size_t keylen,
                                      CK_OBJECT_HANDLE *dkey_handle)
{
    CK_OBJECT_CLASS class = CKO_SECRET_KEY;
    CK_BBOOL val_false = CK_FALSE;
    CK_BBOOL val_true = CK_TRUE;
    CK_ULONG key_size = keylen;
    CK_OBJECT_HANDLE pkey_handle;
    CK_SLOT_ID slotid;
    CK_RV ret;
    CK_INFO info = {};
    CK_ATTRIBUTE allowed_mech_attr = {};

    info = p11prov_ctx_get_ck_info(ctx);

#define KEY_EXP_TMPL_SIZE 7
    CK_ATTRIBUTE key_template[KEY_EXP_TMPL_SIZE] = {
        { CKA_CLASS, &class, sizeof(class) },
        { CKA_TOKEN, &val_false, sizeof(val_false) },
        { CKA_VALUE_LEN, &key_size, sizeof(key_size) },
        { CKA_KEY_TYPE, &key_type, sizeof(key_type) },
        { CKA_ENCRYPT, &val_true, sizeof(val_true) },
        { CKA_DECRYPT, &val_true, sizeof(val_true) },
    };
    int key_exp_tmpl_size = KEY_EXP_TMPL_SIZE;

    if (!strncmp((const char *)info.libraryDescription, SMW_LIBRARY_DESCRIPTION,
                 strlen(SMW_LIBRARY_DESCRIPTION))) {
        allowed_mech_attr.type = CKA_ALLOWED_MECHANISMS;
        allowed_mech_attr.pValue = &allowed_mech;
        allowed_mech_attr.ulValueLen = sizeof(allowed_mech);
        key_template[KEY_EXP_TMPL_SIZE - 1] = allowed_mech_attr;
    } else {
        key_exp_tmpl_size = key_exp_tmpl_size - 1;
    }

    pkey_handle = p11prov_obj_get_handle(key);
    if (pkey_handle == CK_INVALID_HANDLE) {
        ret = CKR_KEY_HANDLE_INVALID;
        P11PROV_raise(ctx, ret, "Invalid key handle");
        return ret;
    }

    slotid = p11prov_obj_get_slotid(key);
    if (slotid == CK_UNAVAILABLE_INFORMATION) {
        ret = CKR_SLOT_ID_INVALID;
        P11PROV_raise(ctx, ret, "Invalid key slotid");
        return ret;
    }

    return p11prov_derive_key(ctx, slotid, mechanism, pkey_handle, key_template,
                              key_exp_tmpl_size, session, dkey_handle);
}

static CK_RV inner_tls_sign(P11PROV_KDF_CTX *tlsprfctx, CK_MECHANISM *mechanism,
                            CK_OBJECT_HANDLE key, CK_BYTE_PTR data,
                            CK_ULONG datalen, CK_BYTE_PTR sig, CK_ULONG siglen)
{
    CK_SLOT_ID slotid = CK_UNAVAILABLE_INFORMATION;
    CK_RV ret;

    if (tlsprfctx->session == NULL) {
        ret = p11prov_get_session(tlsprfctx->provctx, &slotid, NULL, NULL,
                                  tlsprfctx->mechtype, NULL, NULL, false, false,
                                  &tlsprfctx->session);
        if (ret != CKR_OK) {
            return ret;
        }
    }
    if (tlsprfctx->session == NULL) {
        return CKR_SESSION_HANDLE_INVALID;
    }

    ret = p11prov_SignInit(tlsprfctx->provctx,
                           p11prov_session_handle(tlsprfctx->session),
                           mechanism, key);
    if (ret != CKR_OK) {
        return ret;
    }

    return p11prov_Sign(tlsprfctx->provctx,
                        p11prov_session_handle(tlsprfctx->session), data,
                        datalen, sig, &siglen);
}

static int p11prov_hkdf_derive(void *ctx, unsigned char *key, size_t keylen,
                               const OSSL_PARAM params[])
{
    P11PROV_KDF_CTX *hkdfctx = (P11PROV_KDF_CTX *)ctx;
    CK_HKDF_PARAMS ck_params = {
        .bExtract = (hkdfctx->mode == EVP_KDF_HKDF_MODE_EXTRACT_AND_EXPAND
                     || hkdfctx->mode == EVP_KDF_HKDF_MODE_EXTRACT_ONLY)
                        ? CK_TRUE
                        : CK_FALSE,
        .bExpand = (hkdfctx->mode == EVP_KDF_HKDF_MODE_EXTRACT_AND_EXPAND
                    || hkdfctx->mode == EVP_KDF_HKDF_MODE_EXPAND_ONLY)
                       ? CK_TRUE
                       : CK_FALSE,
        .prfHashMechanism = hkdfctx->hash_mech,
        .ulSaltType = hkdfctx->salt_type,
        .pSalt = hkdfctx->salt,
        .ulSaltLen = hkdfctx->saltlen,
        .hSaltKey = CK_INVALID_HANDLE,
        .pInfo = hkdfctx->info,
        .ulInfoLen = hkdfctx->infolen,
    };
    CK_MECHANISM mechanism = {
        .mechanism = hkdfctx->mechtype,
        .pParameter = &ck_params,
        .ulParameterLen = sizeof(ck_params),
    };

    CK_OBJECT_HANDLE dkey_handle[2] = { 0 };
    CK_RV ret;

    P11PROV_debug("hkdf derive (ctx:%p, key:%p[%zu], params:%p)", ctx, key,
                  keylen, params);

    ret = p11prov_hkdf_set_ctx_params(ctx, params);
    if (ret != RET_OSSL_OK) {
        P11PROV_raise(hkdfctx->provctx, ret, "Invalid params");
        return RET_OSSL_ERR;
    }

    if (hkdfctx->key == NULL || key == NULL) {
        ERR_raise(ERR_LIB_PROV, PROV_R_MISSING_KEY);
        return RET_OSSL_ERR;
    }

    if (keylen == 0) {
        ERR_raise(ERR_LIB_PROV, PROV_R_INVALID_KEY_LENGTH);
        return RET_OSSL_ERR;
    }

    /* no salt ? */
    if (hkdfctx->salt_type == 0) {
        ck_params.ulSaltType = CKF_HKDF_SALT_NULL;
    }

    ret = inner_derive_key(hkdfctx->provctx, hkdfctx->key, &hkdfctx->session,
                           &mechanism, keylen, dkey_handle, hkdfctx->label, hkdfctx->labellen);
    if (ret != CKR_OK) {
        return RET_OSSL_ERR;
    }

    ret = inner_extract_key_value(hkdfctx->provctx, hkdfctx->session,
                                  dkey_handle[0], key, keylen);
    if (ret != CKR_OK) {
        return RET_OSSL_ERR;
    }

    return RET_OSSL_OK;
}

/* ref: RFC 8446 - 7.1 Key Schedule
 * Citation:
 *   HKDF-Expand-Label(Secret, Label, Context, Length) =
            HKDF-Expand(Secret, HkdfLabel, Length)
 *
 *   Where HkdfLabel is specified as:
 *
 *     struct {
 *         uint16 length = Length;
 *         opaque label<7..255> = "tls13 " + Label;
 *         opaque context<0..255> = Context;
 *     } HkdfLabel;
 */
#define TLS13_HL_KEY_SIZE 2
#define TLS13_HL_KEY_MAX_LENGTH 65535
#define TLS13_HL_LABEL_SIZE 1
#define TLS13_HL_LABEL_MAX_LENGTH 255
#define TLS13_HL_CONTEXT_SIZE 1
#define TLS13_HL_CONTEXT_MAX_LENGTH 255
#define TLS13_HKDF_LABEL_MAX_SIZE \
    (TLS13_HL_KEY_SIZE + TLS13_HL_LABEL_SIZE + TLS13_HL_LABEL_MAX_LENGTH \
     + TLS13_HL_CONTEXT_SIZE + TLS13_HL_CONTEXT_MAX_LENGTH)

static CK_RV p11prov_tls13_expand_label(P11PROV_KDF_CTX *hkdfctx,
                                        P11PROV_OBJ *keyobj, uint8_t *prefix,
                                        size_t prefixlen, uint8_t *label,
                                        size_t labellen, uint8_t *data,
                                        size_t datalen, size_t keylen,
                                        CK_OBJECT_HANDLE *dkey_handle)
{
    CK_HKDF_PARAMS params = {
        .bExtract = CK_FALSE,
        .bExpand = CK_TRUE,
        .prfHashMechanism = hkdfctx->hash_mech,
        .ulSaltType = 0,
        .pSalt = NULL,
        .ulSaltLen = 0,
        .hSaltKey = CK_INVALID_HANDLE,
    };
    CK_MECHANISM mechanism = {
        .mechanism = hkdfctx->mechtype,
        .pParameter = &params,
        .ulParameterLen = sizeof(params),
    };
    uint8_t info[TLS13_HKDF_LABEL_MAX_SIZE];
    size_t i;
    uint16_t keysize;
    CK_RV ret;

    P11PROV_debug(
        "p11prov_tls13_expand_label entry (prefix:%p[%zu], label:%p[%zu], data:%p[%zu] keylen:%zu)",
         prefix, prefixlen, label, labellen, data, datalen, keylen);

    if (prefix == NULL || prefixlen == 0 || label == NULL || labellen == 0
        || (prefixlen + labellen > TLS13_HL_LABEL_MAX_LENGTH)
        || (datalen > 0 && data == NULL) || (datalen == 0 && data != NULL)
        || (datalen > TLS13_HL_CONTEXT_MAX_LENGTH)
        || (keylen > TLS13_HL_KEY_MAX_LENGTH)) {
        return CKR_ARGUMENTS_BAD;
    }

    params.pInfo = info;
    params.ulInfoLen = 2 + 1 + prefixlen + labellen + 1 + datalen;
    if (params.ulInfoLen > TLS13_HKDF_LABEL_MAX_SIZE) {
        return CKR_ARGUMENTS_BAD;
    }
    i = 0;
    keysize = htobe16(keylen);
    memcpy(&info[i], &keysize, sizeof(keysize));
    i += sizeof(keysize);
    info[i] = prefixlen + labellen;
    i += 1;
    memcpy(&info[i], prefix, prefixlen);
    i += prefixlen;
    memcpy(&info[i], label, labellen);
    i += labellen;
    info[i] = datalen;
    i += 1;
    if (datalen > 0) {
        memcpy(&info[i], data, datalen);
        i += datalen;
    }
    if (params.ulInfoLen != i) {
        OPENSSL_cleanse(params.pInfo, TLS13_HKDF_LABEL_MAX_SIZE);
        return CKR_HOST_MEMORY;
    }

    ret = inner_derive_key(hkdfctx->provctx, keyobj, &hkdfctx->session,
                           &mechanism, keylen, dkey_handle, hkdfctx->label, hkdfctx->labellen);

    OPENSSL_cleanse(params.pInfo, params.ulInfoLen);
    return ret;
}

static CK_RV p11prov_tls13_derive_secret(P11PROV_KDF_CTX *hkdfctx,
                                         P11PROV_OBJ *keyobj, size_t keylen,
                                         CK_OBJECT_HANDLE *dkey_handle)
{
    P11PROV_OBJ *zerokey = NULL;
    CK_HKDF_PARAMS params = {
        .bExtract = CK_TRUE,
        .bExpand = CK_FALSE,
        .prfHashMechanism = hkdfctx->hash_mech,
        .ulSaltType = CKF_HKDF_SALT_DATA,
        .hSaltKey = CK_INVALID_HANDLE,
        .pInfo = NULL,
        .ulInfoLen = 0,
    };
    CK_MECHANISM mechanism = {
        .mechanism = CKM_HKDF_DERIVE,
        .pParameter = &params,
        .ulParameterLen = sizeof(params),
    };
    uint8_t saltbuf[EVP_MAX_MD_SIZE] = { 0 };
    uint8_t zerobuf[EVP_MAX_MD_SIZE] = { 0 };
    size_t hashlen;
    CK_RV ret;

    ret = p11prov_digest_get_digest_size(hkdfctx->hash_mech, &hashlen);
    if (ret != CKR_OK) {
        return ret;
    }

    if (hkdfctx->salt) {
        unsigned char info[hashlen];
        const char *mdname;
        data_buffer digest_data[1] = { 0 }; /* intentionally empty */
        data_buffer digest = { .data = info, .length = hashlen };
        CK_OBJECT_HANDLE skey_handle[2] = { 0 };

        /* OpenSSL special cases this in an odd way and regenerates a hash as
         * if an empty message was received. */
        ret = p11prov_digest_get_name(hkdfctx->hash_mech, &mdname);
        if (ret != CKR_OK) {
            return ret;
        }

        ret = p11prov_digest_util(hkdfctx->provctx, mdname, NULL, digest_data,
                                  &digest);
        if (ret != CKR_OK) {
            return ret;
        }

        ret = p11prov_tls13_expand_label(
            hkdfctx, (P11PROV_OBJ *)hkdfctx->salt, hkdfctx->prefix, hkdfctx->prefixlen, hkdfctx->label,
            hkdfctx->labellen, info, hashlen, hashlen, skey_handle);
        if (ret != CKR_OK) {
            return ret;
        }

        params.hSaltKey = skey_handle[0];
        params.ulSaltType = CKF_HKDF_SALT_KEY;
    }

    params.pSalt = saltbuf;
    params.ulSaltLen = hashlen;

    if (!keyobj) {
        ret = inner_pkcs11_key(hkdfctx, zerobuf, hashlen, &zerokey);
        if (ret != CKR_OK) {
            return ret;
        }
        keyobj = zerokey;

        P11PROV_KEY_NODE *last = p11prov_ctx_key_node_last_toplevel(hkdfctx->provctx);
        if (last)
            p11prov_ctx_key_node_add_to(last, p11prov_obj_get_handle(keyobj), "zero key");
    }

    ret = inner_derive_key(hkdfctx->provctx, keyobj, &hkdfctx->session,
                           &mechanism, keylen, dkey_handle, hkdfctx->label, hkdfctx->labellen);

    p11prov_obj_free(zerokey);
    return ret;
}

static int p11prov_tls13_kdf_derive(void *ctx, unsigned char *key,
                                    size_t keylen, const OSSL_PARAM params[])
{
    P11PROV_KDF_CTX *hkdfctx = (P11PROV_KDF_CTX *)ctx;
    CK_OBJECT_HANDLE dkey_handle[2] = { 0 };
    CK_RV ret;
    uint32_t tag = OBJ_HANDLE_MAGIC_NUM;

    P11PROV_debug("p11prov_tls13_kdf_derive (ctx:%p, key:%p[%zu], params:%p)", ctx,
                   key, keylen, params);

    ret = p11prov_hkdf_set_ctx_params(ctx, params);
    if (ret != RET_OSSL_OK) {
        P11PROV_raise(hkdfctx->provctx, ret, "Invalid params");
        return RET_OSSL_ERR;
    }

    if (key == NULL) {
        ERR_raise(ERR_LIB_PROV, PROV_R_MISSING_KEY);
        return RET_OSSL_ERR;
    }

    if (keylen == 0) {
        ERR_raise(ERR_LIB_PROV, PROV_R_INVALID_KEY_LENGTH);
        return RET_OSSL_ERR;
    }

    switch (hkdfctx->mode) {
    case EVP_KDF_HKDF_MODE_EXPAND_ONLY:
        if (hkdfctx->key == NULL) {
            ERR_raise(ERR_LIB_PROV, PROV_R_MISSING_KEY);
            return RET_OSSL_ERR;
        }
        ret = p11prov_tls13_expand_label(
            hkdfctx, hkdfctx->key, hkdfctx->prefix, hkdfctx->prefixlen,
            hkdfctx->label, hkdfctx->labellen, hkdfctx->data, hkdfctx->datalen,
            keylen, dkey_handle);
        if (ret != CKR_OK) {
            return RET_OSSL_ERR;
        }
        break;
    case EVP_KDF_HKDF_MODE_EXTRACT_ONLY:
        /* key can be null here */
        ret = p11prov_tls13_derive_secret(hkdfctx, hkdfctx->key, keylen,
                                          dkey_handle);
        if (ret != CKR_OK) {
            return RET_OSSL_ERR;
        }
        break;
    default:
        return RET_OSSL_ERR;
    }

    P11PROV_debug("label = %p, IV_label = %s, key_label = %s, labellen = %lu",
                   hkdfctx->label, TLS13_HS_IV_LABEL, TLS13_HS_KEY_LABEL, hkdfctx->labellen);
    if (strncmp((const char*)hkdfctx->label, TLS13_HS_IV_LABEL, strlen(TLS13_HS_IV_LABEL))) {
        P11PROV_KEY_NODE* node = p11prov_ctx_key_node_add(hkdfctx->provctx, dkey_handle[1], dkey_handle[0], strndup((const char*)hkdfctx->label, hkdfctx->labellen));

        if (node) {
            if (!strncmp((const char*)hkdfctx->label, TLS13_LABEL_C_AP_TRAFFIC, hkdfctx->labellen) ||
                !strncmp((const char*)hkdfctx->label, TLS13_LABEL_S_AP_TRAFFIC, hkdfctx->labellen)) {
                p11prov_key_node_set_cleanup(node, true);
            }
        }

         memset(key, 0, keylen);
         memcpy(key, &tag,  sizeof(unsigned int));
         memcpy(key + sizeof(unsigned int), &dkey_handle,  sizeof(dkey_handle));
         memcpy(key + sizeof(unsigned int) + sizeof(dkey_handle[0]), &dkey_handle[1], sizeof(dkey_handle[1]));

         P11PROV_debug("Returning dkey handle: %lx to OpenSSL", dkey_handle[0]);
    } else {
         P11PROV_debug("Returning actual data to OpenSSL for label = %p", hkdfctx->label);
         ret = inner_extract_key_value(hkdfctx->provctx, hkdfctx->session,
                                  dkey_handle[0], key, keylen);
        if (ret != CKR_OK) {
            return RET_OSSL_ERR;
        }
    }

    return RET_OSSL_OK;
}

static int p11prov_hkdf_set_ctx_params(void *ctx, const OSSL_PARAM params[])
{
    P11PROV_KDF_CTX *hkdfctx = (P11PROV_KDF_CTX *)ctx;
    const OSSL_PARAM *p;
    int ret;

    P11PROV_debug("hkdf set ctx params (ctx=%p, params=%p)", hkdfctx, params);

    if (params == NULL) {
        return RET_OSSL_OK;
    }

    /* params common to HKDF and TLS13_KDF first */

    p = OSSL_PARAM_locate_const(params, OSSL_KDF_PARAM_DIGEST);
    if (p) {
        const char *digest = NULL;
        CK_RV rv;

        ret = OSSL_PARAM_get_utf8_string_ptr(p, &digest);
        if (ret != RET_OSSL_OK) {
            return ret;
        }

        rv = p11prov_digest_get_by_name(digest, &hkdfctx->hash_mech);
        if (rv != CKR_OK) {
            ERR_raise(ERR_LIB_PROV, PROV_R_INVALID_DIGEST);
            return RET_OSSL_ERR;
        }
        P11PROV_debug("set digest to %lu", hkdfctx->hash_mech);
    }

    p = OSSL_PARAM_locate_const(params, OSSL_KDF_PARAM_MODE);
    if (p) {
        if (p->data_type == OSSL_PARAM_UTF8_STRING) {
            if (OPENSSL_strcasecmp(p->data, "EXTRACT_AND_EXPAND") == 0) {
                hkdfctx->mode = EVP_KDF_HKDF_MODE_EXTRACT_AND_EXPAND;
            } else if (OPENSSL_strcasecmp(p->data, "EXTRACT_ONLY") == 0) {
                hkdfctx->mode = EVP_KDF_HKDF_MODE_EXTRACT_ONLY;
            } else if (OPENSSL_strcasecmp(p->data, "EXPAND_ONLY") == 0) {
                hkdfctx->mode = EVP_KDF_HKDF_MODE_EXPAND_ONLY;
            } else {
                ERR_raise(ERR_LIB_PROV, PROV_R_INVALID_MODE);
                return RET_OSSL_ERR;
            }
        } else {
            ret = OSSL_PARAM_get_int(p, &hkdfctx->mode);
            if (ret != RET_OSSL_OK) {
                return ret;
            }
        }

        switch (hkdfctx->mode) {
        case EVP_KDF_HKDF_MODE_EXTRACT_AND_EXPAND:
            break;
        case EVP_KDF_HKDF_MODE_EXTRACT_ONLY:
            break;
        case EVP_KDF_HKDF_MODE_EXPAND_ONLY:
            break;
        default:
            ERR_raise(ERR_LIB_PROV, PROV_R_INVALID_MODE);
            return RET_OSSL_ERR;
        }
        P11PROV_debug("set mode to mode:%d", hkdfctx->mode);
    }

    p = OSSL_PARAM_locate_const(params, OSSL_KDF_PARAM_KEY);
    if (p) {
        const unsigned char *secret = NULL;
        size_t secret_len;
        CK_OBJECT_HANDLE object_handle = 0;
        CK_OBJECT_HANDLE parent = 0;
        uint32_t tag = OBJ_HANDLE_MAGIC_NUM;

        ret = OSSL_PARAM_get_octet_string_ptr(p, (const void**)&secret, &secret_len);
        if (ret != RET_OSSL_OK) {
            return ret;
        }

        if (!memcmp(secret, &tag, sizeof(tag))) {
            memcpy(&object_handle, secret + sizeof(tag), sizeof(object_handle));
            memcpy(&parent, secret + sizeof(tag) + sizeof(object_handle), sizeof(parent));
            P11PROV_debug("Creating a dummy P11PROVOBJ with Object handle = %lx, tag = 0x%x",
                           object_handle, tag);
            p11prov_obj_free(hkdfctx->key);

            /*
             * Slot ID is hardcoded as 0 here.
             */
            hkdfctx->key = p11prov_obj_new(hkdfctx->provctx, 0, object_handle,
                                           CKO_SECRET_KEY);
            if (!hkdfctx->key) {
                return RET_OSSL_ERR;
            }
            p11prov_ctx_key_node_add(hkdfctx->provctx, parent, object_handle, "????");
        } else {
            /* Create Session and key from key material */
            p11prov_obj_free(hkdfctx->key);
            ret = inner_pkcs11_key(hkdfctx, secret, secret_len, &hkdfctx->key);
            if (ret != CKR_OK) {
                return RET_OSSL_ERR;
            }
        }
    }

    p = OSSL_PARAM_locate_const(params, OSSL_KDF_PARAM_SALT);
    if (p) {
        CK_OBJECT_HANDLE object_handle = 0;
        CK_OBJECT_HANDLE parent = 0;
        uint32_t tag = OBJ_HANDLE_MAGIC_NUM;

        OPENSSL_clear_free(hkdfctx->salt, hkdfctx->saltlen);
        hkdfctx->salt = NULL;
        ret = OSSL_PARAM_get_octet_string(p, (void **)&hkdfctx->salt, 0,
                                          &hkdfctx->saltlen);
        if (ret != RET_OSSL_OK) {
            return ret;
        }

        if (!memcmp(hkdfctx->salt, &tag, sizeof(tag))) {
            memcpy(&object_handle, hkdfctx->salt + sizeof(tag), sizeof(object_handle));
            memcpy(&parent, hkdfctx->salt + sizeof(tag) + sizeof(object_handle), sizeof(parent));
            P11PROV_debug("Creating a dummy P11PROVOBJ with Object handle = %lx, parent handle = %lx, tag = 0x%x",
                object_handle, parent, tag);
            OPENSSL_clear_free(hkdfctx->salt, hkdfctx->saltlen);
            hkdfctx->salt = NULL;
            hkdfctx->salt = (uint8_t *)p11prov_obj_new(hkdfctx->provctx, 0, object_handle,
                                                       CKO_SECRET_KEY);
            if (!hkdfctx->salt) {
                return RET_OSSL_ERR;
            }
            p11prov_ctx_key_node_add(hkdfctx->provctx, parent, object_handle, "????");
            hkdfctx->salt_type = CKF_HKDF_SALT_KEY;
        } else {
            hkdfctx->salt_type = CKF_HKDF_SALT_DATA;
            P11PROV_debug("set salt (len:%lu)", hkdfctx->saltlen);
        }
    }

    if (hkdfctx->is_tls13_kdf) {

        if (hkdfctx->mode == EVP_KDF_HKDF_MODE_EXTRACT_AND_EXPAND) {
            ERR_raise(ERR_LIB_PROV, PROV_R_INVALID_MODE);
            return RET_OSSL_ERR;
        }

        OPENSSL_clear_free(hkdfctx->info, hkdfctx->infolen);
        hkdfctx->info = NULL;
        hkdfctx->infolen = 0;

        p = OSSL_PARAM_locate_const(params, OSSL_KDF_PARAM_PREFIX);
        if (p) {
            OPENSSL_clear_free(hkdfctx->prefix, hkdfctx->prefixlen);
            hkdfctx->prefix = NULL;
            hkdfctx->prefixlen = 0;
            ret = OSSL_PARAM_get_octet_string(p, (void **)&hkdfctx->prefix, 0,
                                              &hkdfctx->prefixlen);
            if (ret != RET_OSSL_OK) {
                return ret;
            }
        }

        p = OSSL_PARAM_locate_const(params, OSSL_KDF_PARAM_LABEL);
        if (p) {
            OPENSSL_clear_free(hkdfctx->label, hkdfctx->labellen);
            hkdfctx->label = NULL;
            hkdfctx->labellen = 0;
            ret = OSSL_PARAM_get_octet_string(p, (void **)&hkdfctx->label, 0,
                                              &hkdfctx->labellen);
            if (ret != RET_OSSL_OK) {
                return ret;
            }
        }

        p = OSSL_PARAM_locate_const(params, OSSL_KDF_PARAM_DATA);
        if (p) {
            OPENSSL_clear_free(hkdfctx->data, hkdfctx->datalen);
            hkdfctx->data = NULL;
            hkdfctx->datalen = 0;
            ret = OSSL_PARAM_get_octet_string(p, (void **)&hkdfctx->data, 0,
                                              &hkdfctx->datalen);
            if (ret != RET_OSSL_OK) {
                return ret;
            }
        }

        return RET_OSSL_OK;
    }

    p = OSSL_PARAM_locate_const(params, OSSL_KDF_PARAM_INFO);
    if (p) {
        OPENSSL_clear_free(hkdfctx->info, hkdfctx->infolen);
        hkdfctx->info = NULL;
        hkdfctx->infolen = 0;
    }
    /* can be multiple parameters, which will be all concatenated */
    for (; p; p = OSSL_PARAM_locate_const(p + 1, OSSL_KDF_PARAM_INFO)) {
        uint8_t *ptr;
        size_t len;

        if (p->data_size == 0 || p->data == NULL) {
            return RET_OSSL_ERR;
        }

        len = hkdfctx->infolen + p->data_size;
        ptr = OPENSSL_realloc(hkdfctx->info, len);
        if (ptr == NULL) {
            OPENSSL_clear_free(hkdfctx->info, hkdfctx->infolen);
            hkdfctx->info = NULL;
            hkdfctx->infolen = 0;
            return RET_OSSL_ERR;
        }
        memcpy(ptr + hkdfctx->infolen, p->data, p->data_size);
        hkdfctx->info = ptr;
        hkdfctx->infolen = len;
        P11PROV_debug("set info (len:%lu)", hkdfctx->infolen);
    }

    return RET_OSSL_OK;
}

static const OSSL_PARAM *p11prov_hkdf_settable_ctx_params(void *ctx, void *prov)
{
    static const OSSL_PARAM params[] = {
        OSSL_PARAM_utf8_string(OSSL_KDF_PARAM_MODE, NULL, 0),
        OSSL_PARAM_int(OSSL_KDF_PARAM_MODE, NULL),
        OSSL_PARAM_utf8_string(OSSL_KDF_PARAM_PROPERTIES, NULL, 0),
        OSSL_PARAM_utf8_string(OSSL_KDF_PARAM_DIGEST, NULL, 0),
        OSSL_PARAM_octet_string(OSSL_KDF_PARAM_KEY, NULL, 0),
        OSSL_PARAM_octet_string(OSSL_KDF_PARAM_SALT, NULL, 0),
        OSSL_PARAM_octet_string(OSSL_KDF_PARAM_INFO, NULL, 0),
        OSSL_PARAM_END,
    };
    return params;
}

static int p11prov_hkdf_get_ctx_params(void *ctx, OSSL_PARAM *params)
{
    P11PROV_KDF_CTX *hkdfctx = (P11PROV_KDF_CTX *)ctx;
    OSSL_PARAM *p;

    P11PROV_debug("hkdf get ctx params (ctx=%p, params=%p)", hkdfctx, params);

    if (params == NULL) {
        return RET_OSSL_OK;
    }

    p = OSSL_PARAM_locate(params, OSSL_KDF_PARAM_SIZE);
    if (p) {
        size_t ret_size = 0;
        if (hkdfctx->mode != EVP_KDF_HKDF_MODE_EXTRACT_ONLY) {
            ret_size = SIZE_MAX;
        } else {
            CK_RV rv;

            rv = p11prov_digest_get_digest_size(hkdfctx->hash_mech, &ret_size);
            if (rv != CKR_OK) {
                ERR_raise(ERR_LIB_PROV, PROV_R_INVALID_DIGEST);
                return RET_OSSL_ERR;
            }
        }
        if (ret_size != 0) {
            return OSSL_PARAM_set_size_t(p, ret_size);
        }
        ERR_raise(ERR_LIB_PROV, PROV_R_MISSING_MESSAGE_DIGEST);
        return RET_OSSL_ERR;
    }

    return RET_OSSL_OK;
}

static const OSSL_PARAM *p11prov_hkdf_gettable_ctx_params(void *ctx, void *prov)
{
    static const OSSL_PARAM params[] = {
        OSSL_PARAM_size_t(OSSL_KDF_PARAM_SIZE, NULL),
        OSSL_PARAM_END,
    };
    return params;
}

const OSSL_DISPATCH p11prov_hkdf_kdf_functions[] = {
    DISPATCH_HKDF_ELEM(hkdf, NEWCTX, newctx),
    DISPATCH_HKDF_ELEM(hkdf, FREECTX, freectx),
    DISPATCH_HKDF_ELEM(hkdf, RESET, reset),
    DISPATCH_HKDF_ELEM(hkdf, DERIVE, derive),
    DISPATCH_HKDF_ELEM(hkdf, SET_CTX_PARAMS, set_ctx_params),
    DISPATCH_HKDF_ELEM(hkdf, SETTABLE_CTX_PARAMS, settable_ctx_params),
    DISPATCH_HKDF_ELEM(hkdf, GET_CTX_PARAMS, get_ctx_params),
    DISPATCH_HKDF_ELEM(hkdf, GETTABLE_CTX_PARAMS, gettable_ctx_params),
    { 0, NULL },
};

static void *p11prov_tls13_kdf_newctx(void *provctx)
{
    P11PROV_KDF_CTX *ctx = (P11PROV_KDF_CTX *)p11prov_hkdf_newctx(provctx);
    ctx->is_tls13_kdf = true;
    return ctx;
}

static void *p11prov_tls1_prf_kdf_newctx(void *provctx)
{
    P11PROV_KDF_CTX *ctx = (P11PROV_KDF_CTX *)p11prov_hkdf_newctx(provctx);
    return ctx;
}

static const OSSL_PARAM *p11prov_tls1_prf_kdf_settable_ctx_params(void *ctx,
                                                                  void *prov)
{
    static const OSSL_PARAM params[] = {
        OSSL_PARAM_utf8_string(OSSL_KDF_PARAM_DIGEST, NULL, 0),
        OSSL_PARAM_octet_string(OSSL_KDF_PARAM_SECRET, NULL, 0),
        OSSL_PARAM_octet_string(OSSL_KDF_PARAM_SEED, NULL, 0),
        OSSL_PARAM_END,
    };
    return params;
}

static int p11prov_tls1_prf_kdf_set_ctx_params(void *ctx,
                                               const OSSL_PARAM params[])
{
    P11PROV_KDF_CTX *kdfctx = (P11PROV_KDF_CTX *)ctx;
    const OSSL_PARAM *p;
    int ret;

    P11PROV_debug("tls1-prf set ctx params (ctx=%p, params=%p)", kdfctx,
                  params);

    p = OSSL_PARAM_locate_const(params, OSSL_KDF_PARAM_DIGEST);
    if (p) {
        const char *digest = NULL;
        CK_RV rv;

        ret = OSSL_PARAM_get_utf8_string_ptr(p, &digest);
        if (ret != RET_OSSL_OK) {
            return ret;
        }

        rv = p11prov_digest_get_by_name(digest, &kdfctx->hash_mech);
        if (rv != CKR_OK) {
            ERR_raise(ERR_LIB_PROV, PROV_R_INVALID_DIGEST);
            return RET_OSSL_ERR;
        }
        P11PROV_debug("set digest to %lu", kdfctx->hash_mech);
    }

    p = OSSL_PARAM_locate_const(params, OSSL_KDF_PARAM_SECRET);
    if (p) {
        const void *secret = NULL;
        size_t secret_len;
        CK_OBJECT_HANDLE object_handle = 0;
        uint32_t *tag = NULL;

        ret = OSSL_PARAM_get_octet_string_ptr(p, &secret, &secret_len);
        if (ret != RET_OSSL_OK) {
            return ret;
        }

        tag = (uint32_t*)secret;
        if (tag[0] == OBJ_HANDLE_MAGIC_NUM) {
            object_handle = *(CK_OBJECT_HANDLE_PTR)(tag + 1);
            P11PROV_debug("Creating a dummy P11PROVOBJ with Object handle = "
                          "%lx, tag = 0x%x",
                          object_handle, tag[0]);
            p11prov_obj_free(kdfctx->key);

            /*
             * Slot ID is hardcoded as 0 here.
             */
            kdfctx->key = p11prov_obj_new(kdfctx->provctx, 0, object_handle,
                                          CKO_SECRET_KEY);
            if (!kdfctx->key) {
                return RET_OSSL_ERR;
            }
        } else {
            /* Create Session and key from key material */
            p11prov_obj_free(kdfctx->key);
            ret = inner_pkcs11_key(kdfctx, secret, secret_len, &kdfctx->key);
            if (ret != CKR_OK) {
                return RET_OSSL_ERR;
            }
            P11PROV_debug("set secret (len:%lu)", secret_len);
        }
    }

    p = OSSL_PARAM_locate_const(params, OSSL_KDF_PARAM_SEED);
    if (p) {
        OPENSSL_clear_free(kdfctx->data, kdfctx->datalen);
        kdfctx->data = NULL;
        kdfctx->datalen = 0;
    }

    /* can be multiple parameters, which will be all concatenated */
    for (; p; p = OSSL_PARAM_locate_const(p + 1, OSSL_KDF_PARAM_SEED)) {
        uint8_t *ptr;
        size_t len;

        if (p->data_size == 0 || p->data == NULL) {
            continue;
        }

        if (ADD_OVERFLOW(kdfctx->datalen, p->data_size, &len)) {
            OPENSSL_clear_free(kdfctx->data, kdfctx->datalen);
            kdfctx->data = NULL;
            kdfctx->datalen = 0;
            return RET_OSSL_ERR;
        }

        ptr = OPENSSL_realloc(kdfctx->data, len);
        if (ptr == NULL) {
            kdfctx->data = NULL;
            kdfctx->datalen = 0;
            return RET_OSSL_ERR;
        }
        memcpy(ptr + kdfctx->datalen, p->data, p->data_size);
        kdfctx->data = ptr;
        kdfctx->datalen = len;
        P11PROV_debug("set seed (len:%lu)", kdfctx->datalen);
    }

    return RET_OSSL_OK;
}

static int p11prov_derive_master_secret(void *ctx, unsigned char *key,
                                        size_t keylen)
{
    P11PROV_KDF_CTX *tlsprfctx = (P11PROV_KDF_CTX *)ctx;
    CK_RV ret = CKR_OK;
    uint32_t tag = OBJ_HANDLE_MAGIC_NUM;

    CK_TLS12_MASTER_KEY_DERIVE_PARAMS mechparams = { 0 };

    mechparams.prfHashMechanism = tlsprfctx->hash_mech;
    mechparams.RandomInfo.ulClientRandomLen =
        mechparams.RandomInfo.ulServerRandomLen = SSL3_RANDOM_SIZE;
    mechparams.RandomInfo.pClientRandom =
        tlsprfctx->data + TLS_MD_MASTER_SECRET_CONST_SIZE;
    mechparams.RandomInfo.pServerRandom =
        mechparams.RandomInfo.pClientRandom
        + mechparams.RandomInfo.ulClientRandomLen;

    CK_MECHANISM mech;
    mech.mechanism = CKM_TLS12_MASTER_KEY_DERIVE_DH;
    mech.pParameter = &mechparams;
    mech.ulParameterLen = sizeof(mechparams);

    CK_OBJECT_HANDLE dkey_handle[2] = { CK_INVALID_HANDLE };
    ret = inner_derive_master_secret(tlsprfctx->provctx, tlsprfctx->key,
                                     &tlsprfctx->session, &mech,
                                     SSL3_MASTER_SECRET_SIZE, dkey_handle,
                                     tlsprfctx->label, tlsprfctx->labellen);
    if (ret != CKR_OK) return RET_OSSL_ERR;

    memcpy(key, &tag, sizeof(unsigned int));
    memcpy(key + sizeof(unsigned int), &dkey_handle, sizeof(dkey_handle));
    memcpy(key + sizeof(unsigned int) + sizeof(dkey_handle[0]), &dkey_handle[1],
           sizeof(dkey_handle[1]));
    P11PROV_debug("Returning dkey handles: %lx,%lx to OpenSSL", dkey_handle[0], dkey_handle[1]);

    return RET_OSSL_OK;
}

static int p11prov_derive_extended_master_secret(void *ctx, unsigned char *key,
                                                 size_t keylen)
{
    P11PROV_KDF_CTX *tlsprfctx = (P11PROV_KDF_CTX *)ctx;
    CK_RV ret = CKR_OK;
    uint32_t tag = OBJ_HANDLE_MAGIC_NUM;

    CK_TLS12_EXTENDED_MASTER_KEY_DERIVE_PARAMS mechparams = { 0 };

    mechparams.prfHashMechanism = tlsprfctx->hash_mech;
    mechparams.pSessionHash =
        tlsprfctx->data + TLS_MD_EXTENDED_MASTER_SECRET_CONST_SIZE;
    if (SUB_OVERFLOW(tlsprfctx->datalen, TLS_MD_EXTENDED_MASTER_SECRET_CONST_SIZE, &mechparams.ulSessionHashLen))
        return RET_OSSL_ERR;

    CK_MECHANISM mech;
    mech.mechanism = CKM_TLS12_EXTENDED_MASTER_KEY_DERIVE_DH;
    mech.pParameter = &mechparams;
    mech.ulParameterLen = sizeof(mechparams);

    CK_OBJECT_HANDLE dkey_handle[2] = { CK_INVALID_HANDLE };
    ret = inner_derive_master_secret(tlsprfctx->provctx, tlsprfctx->key,
                                     &tlsprfctx->session, &mech,
                                     SSL3_MASTER_SECRET_SIZE, dkey_handle,
                                     tlsprfctx->label, tlsprfctx->labellen);
    if (ret != CKR_OK) return RET_OSSL_ERR;

    memcpy(key, &tag, sizeof(unsigned int));
    memcpy(key + sizeof(unsigned int), &dkey_handle, sizeof(dkey_handle));
    memcpy(key + sizeof(unsigned int) + sizeof(dkey_handle[0]), &dkey_handle[1],
           sizeof(dkey_handle[1]));
    P11PROV_debug("Returning dkey handles: %lx,%lx to OpenSSL", dkey_handle[0], dkey_handle[1]);

    return RET_OSSL_OK;
}

static int p11prov_derive_key_expansion(void *ctx, unsigned char *key,
                                        size_t keylen)
{
    P11PROV_KDF_CTX *tlsprfctx = (P11PROV_KDF_CTX *)ctx;
    CK_RV ret = CKR_OK;

    CK_SSL3_KEY_MAT_OUT key_material = { 0 };
    CK_TLS12_KEY_MAT_PARAMS mechparams = { 0 };
    mechparams.prfHashMechanism = tlsprfctx->hash_mech;
    mechparams.bIsExport = CK_FALSE;
    mechparams.RandomInfo.ulClientRandomLen =
        mechparams.RandomInfo.ulServerRandomLen = SSL3_RANDOM_SIZE;
    mechparams.RandomInfo.pServerRandom =
        tlsprfctx->data + TLS_MD_KEY_EXPANSION_CONST_SIZE;
    mechparams.RandomInfo.pClientRandom =
        mechparams.RandomInfo.pServerRandom
        + mechparams.RandomInfo.ulClientRandomLen;

    CK_ULONG macsz = 0, keysz = 0, ivsz = 0;
    CK_ULONG keytype = CKK_AES;
    CK_MECHANISM_TYPE allowed_mech = CKM_AES_CBC;
    CK_INFO info = {};
    bool opaque_key = false;
    uint32_t tag = OBJ_HANDLE_MAGIC_NUM;
    uint8_t *label = tlsprfctx->label;
    size_t labellen = tlsprfctx->labellen;

    info = p11prov_ctx_get_ck_info(tlsprfctx->provctx);

    CK_OBJECT_HANDLE pkey_handle = p11prov_obj_get_handle(tlsprfctx->key);
    if (pkey_handle == CK_INVALID_HANDLE) {
        ret = CKR_KEY_HANDLE_INVALID;
        P11PROV_raise(ctx, ret, "Invalid key handle");
        return ret;
    }

    /*
     * Try to guess the lengths of keys/IVs from the length of the requested
     * key block. There are only 2 ciphers with the same length and they are
     * of the same "family" (AES-CCM and AES-GCM).
     */
    for (int i = 0; cipher_map[i].cipher != CK_UNAVAILABLE_INFORMATION; i++) {
        CK_ULONG keyblocklen =
            cipher_map[i].maclen + cipher_map[i].keylen + cipher_map[i].ivlen;
        keyblocklen *= 2;

        if (keyblocklen == keylen) {
            keytype = cipher_map[i].keytype;
            allowed_mech = cipher_map[i].cipher;
            macsz = cipher_map[i].maclen;
            keysz = cipher_map[i].keylen;
            ivsz = cipher_map[i].ivlen;
            break;
        }
    }

    /* Couldn't find a corresponding cipher for this length */
    if (!keysz || !ivsz) {
        return RET_OSSL_ERR;
    }

    unsigned char *mackey = NULL_PTR;
    unsigned char *tlskey = NULL_PTR;
    CK_BYTE *iv = NULL_PTR;

    do {
        mechparams.ulMacSizeInBits = macsz * 8;
        mechparams.ulKeySizeInBits = keysz * 8;
        mechparams.ulIVSizeInBits = ivsz * 8;

        iv = malloc(2 * ivsz);

        key_material.pIVClient = iv;
        key_material.pIVServer = iv + ivsz;
        mechparams.pReturnedKeyMaterial = &key_material;

        CK_MECHANISM mech;
        mech.mechanism = CKM_TLS12_KEY_AND_MAC_DERIVE;
        mech.pParameter = &mechparams;
        mech.ulParameterLen = sizeof(mechparams);

        ret = inner_derive_key_expansion(
            tlsprfctx->provctx, tlsprfctx->key, &tlsprfctx->session, &mech,
            allowed_mech, keytype, keysz, NULL_PTR);
        if (ret != CKR_OK) break;

        if (!strncmp((const char *)info.libraryDescription,
                     SMW_LIBRARY_DESCRIPTION, strlen(SMW_LIBRARY_DESCRIPTION)))
            opaque_key = true;

        /* ref: RFC 5246 - 6.3 Key Calculation
        *
        * The key_block is partitioned as follows:
        *
        * client_write_MAC_key[SecurityParameters.mac_key_length]
        * server_write_MAC_key[SecurityParameters.mac_key_length]
        * client_write_key[SecurityParameters.enc_key_length]
        * server_write_key[SecurityParameters.enc_key_length]
        * client_write_IV[SecurityParameters.fixed_iv_length]
        * server_write_IV[SecurityParameters.fixed_iv_length]
        */
        mackey = mechparams.ulMacSizeInBits ? malloc(macsz) : NULL_PTR;
        tlskey = malloc(keysz);
        if (!tlskey) break;

        unsigned int offset = 0;

        if (mackey) {
            if (opaque_key) {
                memcpy(mackey, &tag, sizeof(unsigned int));
                memcpy(
                    mackey + sizeof(unsigned int),
                    &mechparams.pReturnedKeyMaterial->hClientMacSecret,
                    sizeof(mechparams.pReturnedKeyMaterial->hClientMacSecret));
                memcpy(mackey + sizeof(unsigned int) + sizeof(CK_OBJECT_HANDLE),
                       &pkey_handle, sizeof(pkey_handle));

                p11prov_ctx_key_node_add(
                    tlsprfctx->provctx, pkey_handle,
                    mechparams.pReturnedKeyMaterial->hClientMacSecret,
                    strndup((const char *)label, labellen));
                P11PROV_debug(
                    "Returning key handle: %lx to OpenSSL",
                    mechparams.pReturnedKeyMaterial->hClientMacSecret);
            } else {
                ret = inner_extract_key_value(
                    tlsprfctx->provctx, tlsprfctx->session,
                    mechparams.pReturnedKeyMaterial->hClientMacSecret, mackey,
                    macsz);
                if (ret != CKR_OK) break;
            }

            memcpy(key + offset, mackey, macsz);
            offset += macsz;

            if (opaque_key) {
                memcpy(mackey, &tag, sizeof(unsigned int));
                memcpy(
                    mackey + sizeof(unsigned int),
                    &mechparams.pReturnedKeyMaterial->hServerMacSecret,
                    sizeof(mechparams.pReturnedKeyMaterial->hServerMacSecret));
                memcpy(mackey + sizeof(unsigned int) + sizeof(CK_OBJECT_HANDLE),
                       &pkey_handle, sizeof(pkey_handle));

                p11prov_ctx_key_node_add(
                    tlsprfctx->provctx, pkey_handle,
                    mechparams.pReturnedKeyMaterial->hServerMacSecret,
                    strndup((const char *)label, labellen));
                P11PROV_debug(
                    "Returning key handle: %lx to OpenSSL",
                    mechparams.pReturnedKeyMaterial->hServerMacSecret);
            } else {
                ret = inner_extract_key_value(
                    tlsprfctx->provctx, tlsprfctx->session,
                    mechparams.pReturnedKeyMaterial->hServerMacSecret, mackey,
                    macsz);
                if (ret != CKR_OK) break;
            }

            memcpy(key + offset, mackey, macsz);
            offset += macsz;
        }

        if (opaque_key) {
            memcpy(tlskey, &tag, sizeof(unsigned int));
            memcpy(tlskey + sizeof(unsigned int),
                   &mechparams.pReturnedKeyMaterial->hClientKey,
                   sizeof(mechparams.pReturnedKeyMaterial->hClientKey));
            memcpy(tlskey + sizeof(unsigned int) + sizeof(CK_OBJECT_HANDLE),
                   &pkey_handle, sizeof(pkey_handle));

            p11prov_ctx_key_node_add(
                tlsprfctx->provctx, pkey_handle,
                mechparams.pReturnedKeyMaterial->hClientKey,
                strndup((const char *)label, labellen));
            P11PROV_debug("Returning key handle: %lx to OpenSSL",
                          mechparams.pReturnedKeyMaterial->hClientKey);
        } else {
            ret = inner_extract_key_value(
                tlsprfctx->provctx, tlsprfctx->session,
                mechparams.pReturnedKeyMaterial->hClientKey, tlskey, keysz);
            if (ret != CKR_OK) break;
        }

        memcpy(key + offset, tlskey, keysz);
        offset += keysz;

        if (opaque_key) {
            memcpy(tlskey, &tag, sizeof(unsigned int));
            memcpy(tlskey + sizeof(unsigned int),
                   &mechparams.pReturnedKeyMaterial->hServerKey,
                   sizeof(mechparams.pReturnedKeyMaterial->hServerKey));
            memcpy(tlskey + sizeof(unsigned int) + sizeof(CK_OBJECT_HANDLE),
                   &pkey_handle, sizeof(pkey_handle));

            p11prov_ctx_key_node_add(
                tlsprfctx->provctx, pkey_handle,
                mechparams.pReturnedKeyMaterial->hServerKey,
                strndup((const char *)label, labellen));
            P11PROV_debug("Returning key handle: %lx to OpenSSL",
                          mechparams.pReturnedKeyMaterial->hServerKey);
        } else {
            ret = inner_extract_key_value(
                tlsprfctx->provctx, tlsprfctx->session,
                mechparams.pReturnedKeyMaterial->hServerKey, tlskey, keysz);
            if (ret != CKR_OK) break;
        }

        memcpy(key + offset, tlskey, keysz);
        offset += keysz;

        memcpy(key + offset, mechparams.pReturnedKeyMaterial->pIVClient, ivsz);
        offset += ivsz;

        memcpy(key + offset, mechparams.pReturnedKeyMaterial->pIVServer, ivsz);
        offset += ivsz;
    } while (0);

    if (mackey) free(mackey);
    if (tlskey) free(tlskey);
    if (iv) free(iv);

    return RET_OSSL_OK;
}

static int p11prov_derive_finished(void *ctx, unsigned char *key, size_t keylen)
{
    P11PROV_KDF_CTX *tlsprfctx = (P11PROV_KDF_CTX *)ctx;
    CK_RV ret = CKR_OK;

    CK_TLS_MAC_PARAMS mechparams;
    mechparams.prfHashMechanism = tlsprfctx->hash_mech;
    mechparams.ulMacLength = keylen;
    mechparams.ulServerOrClient =
        (!CRYPTO_memcmp(tlsprfctx->data, TLS_MD_SERVER_FINISH_CONST,
                        TLS_MD_SERVER_FINISH_CONST_SIZE))
            ? 1 /* server */
            : 2 /* client */;
    CK_MECHANISM mech;
    mech.mechanism = CKM_TLS_MAC;
    mech.pParameter = &mechparams;
    mech.ulParameterLen = sizeof(mechparams);

    CK_OBJECT_HANDLE pkey_handle = p11prov_obj_get_handle(tlsprfctx->key);
    if (pkey_handle == CK_INVALID_HANDLE) {
        ret = CKR_KEY_HANDLE_INVALID;
        P11PROV_raise(ctx, ret, "Invalid key handle");
        return ret;
    }

    /*
     * OpenSSL provides a buffer that already contains the TLS1.2 label, but
     * we need to pass a buffer without the label to PKCS11.
     * Skip over the first 15 bytes.
     *
     * TLS_MD_CLIENT_FINISH_CONST_SIZE and TLS_MD_SERVER_FINISH_CONST_SIZE are
     * both 15, either of them can be used here.
     */
    CK_ULONG dataoff = TLS_MD_CLIENT_FINISH_CONST_SIZE;
    CK_BYTE_PTR data = tlsprfctx->data + dataoff;
    CK_ULONG datalen = 0;
    if (SUB_OVERFLOW(tlsprfctx->datalen, dataoff, &datalen))
        return RET_OSSL_ERR;

    ret = inner_tls_sign(tlsprfctx, &mech, pkey_handle, data, datalen, key,
                         keylen);
    if (ret != CKR_OK) {
        return RET_OSSL_ERR;
    }

    return RET_OSSL_OK;
}

static int p11prov_tls1_prf_kdf_derive(void *ctx, unsigned char *key,
                                       size_t keylen, const OSSL_PARAM params[])
{
    P11PROV_KDF_CTX *hkdfctx = (P11PROV_KDF_CTX *)ctx;
    CK_RV rv = CKR_OK;
    int ret = 0;

    P11PROV_debug("tls1-prf derive (ctx:%p, key:%p[%zu], params:%p)", ctx, key,
                  keylen, params);

    ret = p11prov_tls1_prf_kdf_set_ctx_params(ctx, params);
    if (ret != RET_OSSL_OK) {
        P11PROV_raise(hkdfctx->provctx, rv, "Invalid params");
        return RET_OSSL_ERR;
    }

    if (hkdfctx->key == NULL || key == NULL) {
        ERR_raise(ERR_LIB_PROV, PROV_R_MISSING_KEY);
        return RET_OSSL_ERR;
    }

    if (keylen == 0) {
        ERR_raise(ERR_LIB_PROV, PROV_R_INVALID_KEY_LENGTH);
        return RET_OSSL_ERR;
    }

    /*
     * PKCS11 unfortunately does not define any mechanism for the
     * Extended Master Secret TLS1.2 extension
     */

    if (!CRYPTO_memcmp(hkdfctx->data, TLS_MD_MASTER_SECRET_CONST,
                       TLS_MD_MASTER_SECRET_CONST_SIZE)) {
        return p11prov_derive_master_secret(ctx, key, keylen);
    } else if (!CRYPTO_memcmp(hkdfctx->data,
                              TLS_MD_EXTENDED_MASTER_SECRET_CONST,
                              TLS_MD_EXTENDED_MASTER_SECRET_CONST_SIZE)) {
        return p11prov_derive_extended_master_secret(ctx, key, keylen);
    } else if (!CRYPTO_memcmp(hkdfctx->data, TLS_MD_KEY_EXPANSION_CONST,
                              TLS_MD_KEY_EXPANSION_CONST_SIZE)) {
        return p11prov_derive_key_expansion(ctx, key, keylen);
    } else if (!CRYPTO_memcmp(hkdfctx->data, TLS_MD_CLIENT_FINISH_CONST,
                              TLS_MD_CLIENT_FINISH_CONST_SIZE)
               || !CRYPTO_memcmp(hkdfctx->data, TLS_MD_SERVER_FINISH_CONST,
                                 TLS_MD_SERVER_FINISH_CONST_SIZE)) {
        return p11prov_derive_finished(ctx, key, keylen);
    }

    return RET_OSSL_ERR;
}

static const OSSL_PARAM *p11prov_tls13_kdf_settable_ctx_params(void *ctx,
                                                               void *prov)
{
    static const OSSL_PARAM params[] = {
        OSSL_PARAM_utf8_string(OSSL_KDF_PARAM_MODE, NULL, 0),
        OSSL_PARAM_int(OSSL_KDF_PARAM_MODE, NULL),
        OSSL_PARAM_utf8_string(OSSL_KDF_PARAM_PROPERTIES, NULL, 0),
        OSSL_PARAM_utf8_string(OSSL_KDF_PARAM_DIGEST, NULL, 0),
        OSSL_PARAM_octet_string(OSSL_KDF_PARAM_KEY, NULL, 0),
        OSSL_PARAM_octet_string(OSSL_KDF_PARAM_SALT, NULL, 0),
        OSSL_PARAM_octet_string(OSSL_KDF_PARAM_PREFIX, NULL, 0),
        OSSL_PARAM_octet_string(OSSL_KDF_PARAM_LABEL, NULL, 0),
        OSSL_PARAM_octet_string(OSSL_KDF_PARAM_DATA, NULL, 0),
        OSSL_PARAM_END,
    };
    return params;
}

const OSSL_DISPATCH p11prov_tls1_prf_kdf_functions[] = {
    DISPATCH_HKDF_ELEM(tls1_prf_kdf, NEWCTX, newctx),
    DISPATCH_HKDF_ELEM(hkdf, FREECTX, freectx),
    DISPATCH_HKDF_ELEM(hkdf, RESET, reset),
    DISPATCH_HKDF_ELEM(tls1_prf_kdf, DERIVE, derive),
    DISPATCH_HKDF_ELEM(tls1_prf_kdf, SET_CTX_PARAMS, set_ctx_params),
    DISPATCH_HKDF_ELEM(tls1_prf_kdf, SETTABLE_CTX_PARAMS, settable_ctx_params),
    { 0, NULL },
};

const OSSL_DISPATCH p11prov_tls13_kdf_functions[] = {
    DISPATCH_HKDF_ELEM(tls13_kdf, NEWCTX, newctx),
    DISPATCH_HKDF_ELEM(hkdf, FREECTX, freectx),
    DISPATCH_HKDF_ELEM(hkdf, RESET, reset),
    DISPATCH_HKDF_ELEM(tls13_kdf, DERIVE, derive),
    DISPATCH_HKDF_ELEM(hkdf, SET_CTX_PARAMS, set_ctx_params),
    DISPATCH_HKDF_ELEM(tls13_kdf, SETTABLE_CTX_PARAMS, settable_ctx_params),
    DISPATCH_HKDF_ELEM(hkdf, GET_CTX_PARAMS, get_ctx_params),
    DISPATCH_HKDF_ELEM(hkdf, GETTABLE_CTX_PARAMS, gettable_ctx_params),
    { 0, NULL },
};
