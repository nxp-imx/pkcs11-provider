// SPDX-License-Identifier: Apache-2.0
/*
 * Copyright 2025 NXP
 */

#include "provider.h"
#include "cipher.h"
#include <string.h>

#define IV_SIZE 12
#define TAG_SIZE 16
#define AES_BLOCK_SIZE 1
#define ENCRYPT_OP 1
#define DECRYPT_OP 0

/*
 * provctx : Global PKCS#11 provider context.
 * session : Active session handle used for
 *           cryptographic operations with the
 *           PKCS#11 module.
 * mech : PKCS#11 mechanism structure specifying
 *        algorithm (e.g, CKM_AES_GCM) & parameters.
 * key  : Handle to the PKCS#11 key object used for
 *        encryption/decryption.
 * keylen : Length (in bytes) of the AES key being used
 *           (e.g., 16, 24, or 32).
 * keyflag : Flag indicating whether a key has been set
 *           in the context.
 * iv : Initialization Vector (IV)
 * iv_flag : Flag indicating whether a key has been set
 *           in the context.
 * ivlen : Length of the IV (typically 12 bytes for AES-GCM).
 * aad : Additional Authenticated Data (AAD) for AEAD encryption.
 * aadlen : AAD length
 * aad_flag : Flag indicating whether valid AAD has been set.
 * tag : Authentication tag (used in AES-GCM for integrity
 *        verification)
 * taglen : Length of the tag (16 bytes for AES-GCM).
 * operation : Current operation mode: encryption or decryption.
 */
typedef struct p11prov_aes_ctx {
    P11PROV_CTX *provctx;

    P11PROV_SESSION *session;

    CK_MECHANISM_TYPE mech;

    P11PROV_OBJ *key;
    size_t keylen;
    bool key_flag;

    unsigned char *iv;
    bool iv_flag;
    size_t ivlen;
    size_t fixed_ivlen;

    unsigned char *aad;
    size_t aadlen;
    size_t tls_aad_pad_sz;
    bool aad_flag;

    unsigned char *tag;
    size_t taglen;

    int operation;

    bool init_done;
} P11PROV_AES_CTX;

DISPATCH_CIPHER_FN(aes, freectx);
DISPATCH_CIPHER_FN(aes, dupctx);
DISPATCH_CIPHER_FN(aes, encrypt_init);
DISPATCH_CIPHER_FN(aes, decrypt_init);
DISPATCH_CIPHER_FN(aes, update);
DISPATCH_CIPHER_FN(aes, final);
DISPATCH_CIPHER_FN(aes, cipher);
DISPATCH_CIPHER_FN(aes, get_ctx_params);
DISPATCH_CIPHER_FN(aes, set_ctx_params);
DISPATCH_CIPHER_FN(aes, gettable_ctx_params);
DISPATCH_CIPHER_FN(aes, settable_ctx_params);

static void *p11prov_aes_newctx(void *provctx, int size, CK_MECHANISM_TYPE mechanism)
{
    P11PROV_CTX *ctx = (P11PROV_CTX *)provctx;
    P11PROV_AES_CTX *aesctx;

    if (size <= 0)
        return NULL;

    aesctx = OPENSSL_zalloc(sizeof(P11PROV_AES_CTX));
    if (aesctx == NULL) {
        return NULL;
    }
    P11PROV_debug("AES(%d) new context %p for mechanism %lx",
                   size, aesctx, mechanism);

    aesctx->provctx = ctx;
    aesctx->mech = mechanism;

     /* Saving key length in bytes */
    aesctx->keylen = (size_t)(size / 8);
    aesctx->ivlen = IV_SIZE;
    aesctx->fixed_ivlen = 0;
    aesctx->taglen = TAG_SIZE;
    aesctx->tls_aad_pad_sz = 0;
    aesctx->init_done = false;

    aesctx->iv = OPENSSL_zalloc(aesctx->ivlen);
    if (!aesctx->iv) {
        OPENSSL_free(aesctx);
        return NULL;
    }
    aesctx->tag = OPENSSL_zalloc(aesctx->taglen);
    if (!aesctx->tag) {
        OPENSSL_free(aesctx->iv);
        OPENSSL_free(aesctx);
        return NULL;
    }
    /* Note:- AAD will be allocated later, based on its actual size */

    return aesctx;
}

static int p11prov_cipher_get_params(OSSL_PARAM params[], int kbits,
                                     int flags, int mode)
{
    OSSL_PARAM *p;

    if (kbits <= 0)
        return RET_OSSL_ERR;

    if ((p = OSSL_PARAM_locate(params, OSSL_CIPHER_PARAM_MODE)) != NULL) {
        if (!OSSL_PARAM_set_int(p, mode)) {
            ERR_raise(ERR_LIB_PROV, PROV_R_FAILED_TO_SET_PARAMETER);
            return RET_OSSL_ERR;
        }
    }

    /*
     * OSSL_CIPHER_PARAM_AEAD is checked for AEAD ciphers like
     * AES-GCM & AES-CCM algorithms.
     */
     if ((p = OSSL_PARAM_locate(params, OSSL_CIPHER_PARAM_AEAD)) != NULL) {
         if (!OSSL_PARAM_set_int(p, (flags & MODE_flag_aead))) {
             ERR_raise(ERR_LIB_PROV, PROV_R_FAILED_TO_SET_PARAMETER);
             return RET_OSSL_ERR;
         }
     }

    if ((p = OSSL_PARAM_locate(params, OSSL_CIPHER_PARAM_BLOCK_SIZE)) != NULL) {
        if (!OSSL_PARAM_set_size_t(p, AES_BLOCK_SIZE)) {
            ERR_raise(ERR_LIB_PROV, PROV_R_FAILED_TO_SET_PARAMETER);
            return RET_OSSL_ERR;
        }
    }

    /*
     * OpenSSL calls EVP_CIPHER_CTX_ctrl function for getting OSSL_PARAM_IVLEN
     * & OSSL_CIPHER_PARAM_KEYLEN params.
     */
    if ((p = OSSL_PARAM_locate(params, OSSL_CIPHER_PARAM_IVLEN)) != NULL) {
        if (!OSSL_PARAM_set_size_t(p, IV_SIZE)) {
            ERR_raise(ERR_LIB_PROV, PROV_R_FAILED_TO_SET_PARAMETER);
            return RET_OSSL_ERR;
        }
    }

    if ((p = OSSL_PARAM_locate(params, OSSL_CIPHER_PARAM_KEYLEN)) != NULL) {
        if (!OSSL_PARAM_set_size_t(p, (size_t)(kbits / 8))) {
            ERR_raise(ERR_LIB_PROV, PROV_R_FAILED_TO_SET_PARAMETER);
            return RET_OSSL_ERR;
        }
    }
    return RET_OSSL_OK;
}

static int p11prov_aes_get_params(OSSL_PARAM params[], int size, int mode,
                                  CK_ULONG mechanism)
{
    (void)mechanism;

    int ciph_mode = 0;
    int flags = (MODE_flag_aead | MODE_flag_custom_iv);

    switch (mode & MODE_modes_mask) {
    case MODE_poly1305:
        ciph_mode = EVP_CIPH_STREAM_CIPHER;
        break;
    case MODE_gcm:
        ciph_mode = EVP_CIPH_GCM_MODE;
        break;
    default:
        ERR_raise(ERR_LIB_PROV, PROV_R_FAILED_TO_SET_PARAMETER);
        return RET_OSSL_ERR;
    }

    return p11prov_cipher_get_params(params, size, flags,
                                     ciph_mode);
};

static const OSSL_PARAM *p11prov_aes_gettable_params(void *provctx, int size,
                                                     CK_ULONG mechanism)
{
    static const OSSL_PARAM params[] = {
        OSSL_PARAM_int(OSSL_CIPHER_PARAM_AEAD, NULL),
        OSSL_PARAM_uint(OSSL_CIPHER_PARAM_MODE, NULL),
        OSSL_PARAM_size_t(OSSL_CIPHER_PARAM_KEYLEN, NULL),
        OSSL_PARAM_size_t(OSSL_CIPHER_PARAM_IVLEN, NULL),
        OSSL_PARAM_size_t(OSSL_CIPHER_PARAM_BLOCK_SIZE, NULL),
        OSSL_PARAM_END
    };
    return params;
}

static void p11prov_aes_freectx(void *ctx)
{
    struct p11prov_aes_ctx *aesctx = (struct p11prov_aes_ctx *)ctx;
    CK_SLOT_ID slotid = 0;
    P11PROV_SESSION *rwsession = NULL;
    CK_OBJECT_HANDLE keyhandle = CK_INVALID_HANDLE;

    P11PROV_debug("Free context = %p", aesctx);
    if (aesctx == NULL)
        return;

    (void) p11prov_get_session(aesctx->provctx, &slotid, NULL, NULL,
        CK_UNAVAILABLE_INFORMATION, NULL, NULL, false, true,
        &rwsession);
    if (!rwsession)
        return;

    keyhandle = p11prov_obj_get_handle(aesctx->key);
    if (keyhandle == CK_INVALID_HANDLE)
        return;

    P11PROV_KEY_NODE *node = p11prov_key_node_find(p11prov_ctx_key_node_get_root(aesctx->provctx), keyhandle);
    if (p11prov_key_node_get_cleanup(p11prov_key_node_get_parent(node))) {
        while (node) {
            P11PROV_KEY_NODE *parent = p11prov_key_node_get_parent(node);
            if (parent == p11prov_ctx_key_node_get_root(aesctx->provctx))
                break;

            node = parent;
        }

        p11prov_ctx_key_node_free(aesctx->provctx, p11prov_session_handle(rwsession), node);
    }

    p11prov_return_session(rwsession);
    rwsession = NULL;

    p11prov_obj_free(aesctx->key);
    p11prov_return_session(aesctx->session);
    aesctx->session = NULL;
    aesctx->key = NULL;
    OPENSSL_clear_free(aesctx->aad, aesctx->aadlen);
    OPENSSL_clear_free(aesctx->iv, aesctx->ivlen);
    OPENSSL_clear_free(aesctx->tag, aesctx->taglen);
    OPENSSL_clear_free(aesctx, sizeof(P11PROV_AES_CTX));
}

static void *p11prov_aes_dupctx(void *ctx)
{
    P11PROV_debug("Context duplicate function is not available");
    return NULL;
}

static CK_RV inner_aes_pkcs11_key(P11PROV_AES_CTX *aesctx, const unsigned char *key,
                                  size_t keylen, P11PROV_OBJ **keyobj)
{
    CK_SLOT_ID slotid = CK_UNAVAILABLE_INFORMATION;
    CK_RV ret;

    if (aesctx->session == NULL) {
        ret = p11prov_get_session(aesctx->provctx, &slotid, NULL, NULL,
                                  aesctx->mech, NULL, NULL, false, false,
                                  &aesctx->session);
        if (ret != CKR_OK) {
            P11PROV_raise(aesctx->provctx, ret,
                          "Failed to open session on slot %lu", slotid);
            return ret;
        }
    }

    *keyobj = p11prov_create_cipher_secret_key(aesctx->provctx, aesctx->session,
                                               true, (void *)key, keylen);
    if (*keyobj == NULL) {
        return CKR_KEY_HANDLE_INVALID;
    }
    return CKR_OK;
}

/*
 * p11prov_enc_dec_init API gets called by p11prov_aes_encrypt_init &
 * p11prov_aes_decrypt_init, when iv_flag, key_flag & aad_flag are already set.
 * key_flag & iv_flag gets set after calls to p11prov_encrypt_init
 * & p11prov_decrypt_init, whereas aad_flag gets set in two cases:-
 * 1. When OpenSSL calls EVP_CIPHER_CTX_ctrl to set OSSL_CIPHER_PARAM_AEAD_TLS1_AAD
 *    param.
 * 2. When EVP_CipherUpdate calls provider with out buffer as NULL.
 */
static int p11prov_enc_dec_init(P11PROV_AES_CTX *aesctx)
{
    CK_RV ret;
    CK_SESSION_HANDLE sess;
    CK_SLOT_ID slotid;
    CK_OBJECT_HANDLE handle;
    CK_GCM_PARAMS gcm_params = { 0 };
    CK_SALSA20_CHACHA20_POLY1305_PARAMS chacha_params = { 0 };
    CK_MECHANISM mech = {
        .mechanism = aesctx->mech
    };

    if (aesctx->mech == CKM_AES_GCM) {
        gcm_params.pIv = aesctx->iv;
        gcm_params.ulIvLen = aesctx->fixed_ivlen;
        gcm_params.pAAD = aesctx->aad;
        gcm_params.ulAADLen = aesctx->aadlen;
        gcm_params.ulTagBits = aesctx->taglen * 8;

        /* Always use full IV when doing decryption */
        if (!aesctx->operation) gcm_params.ulIvLen = aesctx->ivlen;

        mech.pParameter = &gcm_params;
        mech.ulParameterLen = sizeof(gcm_params);
    } else if (aesctx->mech == CKM_CHACHA20_POLY1305) {
        chacha_params.pNonce = aesctx->iv;
        chacha_params.ulNonceLen = aesctx->fixed_ivlen;
        chacha_params.pAAD = aesctx->aad;
        chacha_params.ulAADLen = aesctx->aadlen;

        mech.pParameter = &chacha_params;
        mech.ulParameterLen = sizeof(chacha_params);
    }

    handle = p11prov_obj_get_handle(aesctx->key);
    if (handle == CK_INVALID_HANDLE) {
        P11PROV_raise(aesctx->provctx, CKR_KEY_HANDLE_INVALID,
                      "Provided key has invalid handle");
        return RET_OSSL_ERR;
    }

    if (aesctx->session == NULL) {
        slotid = p11prov_obj_get_slotid(aesctx->key);
        if (slotid == CK_UNAVAILABLE_INFORMATION) {
            P11PROV_raise(aesctx->provctx, CKR_SLOT_ID_INVALID,
                          "Provided key has invalid slot");
            return RET_OSSL_ERR;
        }
        ret = p11prov_get_session(aesctx->provctx, &slotid, NULL, NULL,
                                  aesctx->mech, NULL, NULL, false,
                                  false, &aesctx->session);

        if (ret != CKR_OK) {
            P11PROV_raise(aesctx->provctx, ret,
                          "Failed to open session on slot %lu", slotid);
            return RET_OSSL_ERR;
        }
    }

    sess = p11prov_session_handle(aesctx->session);
    P11PROV_debug("Operation = %d Aesctx Session  = %p  session handle = %lu",
                    aesctx->operation, aesctx->session, sess);
    if (aesctx->operation) {
        ret = p11prov_EncryptInit(aesctx->provctx, sess, &mech, handle);
    } else {
        ret = p11prov_DecryptInit(aesctx->provctx, sess, &mech, handle);
    }
    if (ret != CKR_OK) {
        P11PROV_debug("Error returned by C_EncryptInit/C_DecryptInit = %lx", ret);
        return RET_OSSL_ERR;
    }

    aesctx->init_done = true;

    return RET_OSSL_OK;
}

static int p11prov_aes_encrypt_init(void *ctx,
                                    const unsigned char *key,
                                    size_t keylen,
                                    const unsigned char *iv,
                                    size_t ivlen,
                                    const OSSL_PARAM params[])
{
    P11PROV_AES_CTX *aesctx = (P11PROV_AES_CTX *)ctx;
    CK_RV ret;
    CK_OBJECT_HANDLE handle = 0;
    CK_OBJECT_HANDLE parent = 0;
    uint32_t tag = OBJ_HANDLE_MAGIC_NUM;
    int result = RET_OSSL_ERR;

    ret = p11prov_ctx_status(aesctx->provctx);
    if (ret != CKR_OK) {
        return RET_OSSL_ERR;
    }

    P11PROV_debug("aesctx = %p", aesctx);
    aesctx->operation = ENCRYPT_OP;   /* For encryption */

    if (iv != NULL) {
        if (ivlen != aesctx->ivlen || !aesctx->iv) {
            ERR_raise(ERR_LIB_PROV, PROV_R_INVALID_IV_LENGTH);
            return RET_OSSL_ERR;
        }
        memcpy(aesctx->iv, iv, aesctx->ivlen);
        aesctx->fixed_ivlen = ivlen;
        aesctx->iv_flag = 1;
    }

    if (key != NULL) {
        if (!memcmp(key, &tag, sizeof(tag))) {
            memcpy(&handle, key + sizeof(tag), sizeof(handle));
            memcpy(&parent, key + sizeof(tag) + sizeof(handle), sizeof(parent));
            P11PROV_debug("Object handle = %lx tag = 0x%x", handle, tag);
            p11prov_obj_free(aesctx->key);

            /*
             * Slot ID is hardcoded to 0.
             */
            aesctx->key = p11prov_obj_new(aesctx->provctx, 0, handle,
                                          CKO_SECRET_KEY);
            if (!aesctx->key) {
                return RET_OSSL_ERR;
            }
            p11prov_ctx_key_node_add(aesctx->provctx, parent, handle, "aes key");
        } else {
            ret = inner_aes_pkcs11_key(aesctx, key, keylen, &aesctx->key);
             if (ret != CKR_OK) {
                return RET_OSSL_ERR;
             }
        }

        aesctx->key_flag = 1;
    }

    result = p11prov_aes_set_ctx_params(aesctx, params);
    if (result != RET_OSSL_OK) {
        return result;
    }

    P11PROV_debug("aesctx->key_flag = %d aesctx->iv_flag =%d aesctx->aad_flag = %d",
                   aesctx->key_flag, aesctx->iv_flag, aesctx->aad_flag);

    /* Call C_EncryptInit, only if we we have Key, IV & AAD ready */
    if (aesctx->key_flag && aesctx->iv_flag && aesctx->aad_flag) {
        result = p11prov_enc_dec_init(aesctx);
        if (result != RET_OSSL_OK) {
            return result;
        }
    }

    return RET_OSSL_OK;
}

static int p11prov_aes_decrypt_init(void *ctx,
                                    const unsigned char *key,
                                    size_t keylen,
                                    const unsigned char *iv,
                                    size_t ivlen,
                                    const OSSL_PARAM params[])
{

    P11PROV_AES_CTX *aesctx = (P11PROV_AES_CTX *)ctx;
    CK_RV ret;
    CK_OBJECT_HANDLE handle = 0;
    CK_OBJECT_HANDLE parent = 0;
    uint32_t tag = OBJ_HANDLE_MAGIC_NUM;
    int result = RET_OSSL_ERR;

    ret = p11prov_ctx_status(aesctx->provctx);
    if (ret != CKR_OK) {
        return RET_OSSL_ERR;
    }
    aesctx->operation = DECRYPT_OP;   /* For decryption */
    P11PROV_debug("aesctx = %p", aesctx);

    if (iv != NULL) {
        if (ivlen != aesctx->ivlen || !aesctx->iv) {
            ERR_raise(ERR_LIB_PROV, PROV_R_INVALID_IV_LENGTH);
            return RET_OSSL_ERR;
        }
        memcpy(aesctx->iv, iv, aesctx->ivlen);
        aesctx->fixed_ivlen = ivlen;
        aesctx->iv_flag = 1;
    }

    if (key != NULL) {
        if (!memcmp(key, &tag, sizeof(tag))) {
            memcpy(&handle, key + sizeof(tag), sizeof(handle));
            memcpy(&parent, key + sizeof(tag) + sizeof(handle), sizeof(parent));
            P11PROV_debug("Object handle = %lx tag = 0x%x", handle, tag);
            p11prov_obj_free(aesctx->key);

            /*
             * Slot ID is hardcoded to 0.
             */
            aesctx->key = p11prov_obj_new(aesctx->provctx, 0, handle,
                                          CKO_SECRET_KEY);
            if (!aesctx->key) {
               return RET_OSSL_ERR;
            }
            p11prov_ctx_key_node_add(aesctx->provctx, parent, handle, "aes key");
        } else {
            ret = inner_aes_pkcs11_key(aesctx, key, keylen, &aesctx->key);
             if (ret != CKR_OK) {
                return RET_OSSL_ERR;
             }
        }

        aesctx->key_flag = 1;
    }

    result = p11prov_aes_set_ctx_params(aesctx, params);
    if (result != RET_OSSL_OK) {
        return result;
    }

    P11PROV_debug("aesctx->key_flag = %d aesctx->iv_flag =%d aesctx->aad_flag = %d",
                   aesctx->key_flag, aesctx->iv_flag, aesctx->aad_flag);

     /* Call C_DecryptInit, only if we we have Key, IV & AAD ready */
    if (aesctx->key_flag && aesctx->iv_flag && aesctx->aad_flag) {
        result = p11prov_enc_dec_init(aesctx);
        if (result != RET_OSSL_OK) {
            return ret;
        }
    }

    return RET_OSSL_OK;
}

static int p11prov_aes_update(void *ctx, unsigned char *out, size_t *outl,
                              size_t outsize, const unsigned char *in, size_t inl)
{
    P11PROV_AES_CTX *aesctx = (P11PROV_AES_CTX *)ctx;
    CK_SESSION_HANDLE sess;
    CK_SLOT_ID slotid;
    CK_ULONG out_size = (CK_ULONG)outsize;
    int result = RET_OSSL_ERR;
    CK_RV ret;
    *outl = 0;     /* Initializing outlength */

    /*
     *  Case for adding AAD for GCM/CCM
     *  First EVP_CipherUpdate() call contains AAD,
     *  which is identified by out buffer as NULL.
     */

    if (out == NULL) {
        if (in == NULL || inl == 0) {
            return RET_OSSL_ERR;
        }

        aesctx->aad = OPENSSL_zalloc(inl);
        if (!aesctx->aad) {
            return RET_OSSL_ERR;
        }

        memcpy(aesctx->aad, in, inl);
        aesctx->aadlen = inl;
        aesctx->aad_flag = 1;

        P11PROV_debug("aesctx->key_flag = %d aesctx->iv_flag =%d aesctx->aad_flag = %d",
                       aesctx->key_flag, aesctx->iv_flag, aesctx->aad_flag);
        ret = p11prov_enc_dec_init(aesctx);
        if (ret != RET_OSSL_OK) {
            return ret;
        }
        *outl = inl;

        return RET_OSSL_OK;
    }

    if (aesctx->aad_flag && aesctx->tls_aad_pad_sz) {
        if (aesctx->operation) {
            /* Remove the Tag */
            if (SUB_OVERFLOW(inl, aesctx->taglen, &inl))
                return RET_OSSL_ERR;
        } else if (aesctx->fixed_ivlen == EVP_GCM_TLS_FIXED_IV_LEN) {
            if (!aesctx->iv)
                return RET_OSSL_ERR;

            /* Get explicit IV from TLS record */
            memcpy(aesctx->iv + EVP_GCM_TLS_FIXED_IV_LEN, in,
                   EVP_GCM_TLS_EXPLICIT_IV_LEN);

            /* Output buffer keep the explicit IV */
            out = out + EVP_GCM_TLS_EXPLICIT_IV_LEN;
        }

        if (aesctx->fixed_ivlen == EVP_GCM_TLS_FIXED_IV_LEN) {
            /* Skip input buffer explicit IV */
            in = in + EVP_GCM_TLS_EXPLICIT_IV_LEN;
            if (SUB_OVERFLOW(inl, EVP_GCM_TLS_EXPLICIT_IV_LEN, &inl))
                return RET_OSSL_ERR;
        }
    } else {
        if (!aesctx->operation) {
            /* Add the Tag */
            if (ADD_OVERFLOW(inl, aesctx->taglen, &inl))
                return RET_OSSL_ERR;
        }
    }

    if (!aesctx->init_done) {
        ret = p11prov_enc_dec_init(aesctx);
        if (ret != RET_OSSL_OK) {
            return ret;
        }
    }

    if (aesctx->session == NULL) {
        slotid = p11prov_obj_get_slotid(aesctx->key);
        if (slotid == CK_UNAVAILABLE_INFORMATION) {
            P11PROV_raise(aesctx->provctx, CKR_SLOT_ID_INVALID,
                          "Provided key has invalid slot");
            return RET_OSSL_ERR;
        }
        ret = p11prov_get_session(aesctx->provctx, &slotid, NULL, NULL,
                                  aesctx->mech, NULL, NULL, false, false,
                                  &aesctx->session);
        if (ret != CKR_OK) {
            P11PROV_raise(aesctx->provctx, ret,
                          "Failed to open session on slot %lu", slotid);
            return RET_OSSL_ERR;
        }
    }

    sess = p11prov_session_handle(aesctx->session);
    P11PROV_debug("Operation = %d Aesctx Session  = %p  session handle = %lu",
                   aesctx->operation, aesctx->session, sess);
    if (aesctx->operation) {
        ret =  p11prov_EncryptUpdate(aesctx->provctx, sess, (void *)in, inl, NULL, &out_size);
        if (ret != CKR_OK) {
            P11PROV_raise(aesctx->provctx, ret,
                          "Failed to get out_size(%lu) from C_EncryptUpdate call", out_size);
            goto endsess;
        }
        P11PROV_debug("outl = %lu outsize = %lu out_size = %lu inl = %lu",
                       *outl, outsize, out_size, inl);
        ret =  p11prov_EncryptUpdate(aesctx->provctx, sess, (void *)in, inl, out, &out_size);
    } else {
        ret = p11prov_DecryptUpdate(aesctx->provctx, sess, (void *)in, inl,
                                    NULL, &out_size);
        if (ret != CKR_OK) {
            P11PROV_raise(
                aesctx->provctx, ret,
                "Failed to get out_size(%lu) from C_DecryptUpdate call",
                out_size);
            goto endsess;
        }

        P11PROV_debug("out_size = %lu inl = %lu", out_size, inl);
        ret = p11prov_DecryptUpdate(aesctx->provctx, sess, (void *)in, inl, out,
                                    &out_size);
    }
    if (ret != CKR_OK) {
       goto endsess;
    }

    *outl = out_size;

    /* TLS 1.2 : Call final operation */
    if (aesctx->aad_flag && aesctx->tls_aad_pad_sz) {
        out_size = 0;
        /* Rewind output buffer if needed */
        if (!aesctx->operation
            && aesctx->fixed_ivlen == EVP_GCM_TLS_FIXED_IV_LEN)
            out = out - EVP_GCM_TLS_EXPLICIT_IV_LEN;

        result = p11prov_aes_final(ctx, out + *outl, &out_size, 0);
        if (result != RET_OSSL_OK) {
            goto endsess;
        }

        /* Add final bytes to output length */
        if (ADD_OVERFLOW(*outl, out_size, outl))
            goto endsess;
    }

    result = RET_OSSL_OK;

endsess:
    return result;
}

static int p11prov_aes_final(void *ctx, unsigned char *out,
                             size_t *outl, size_t outsize)
{
    P11PROV_AES_CTX *aesctx = (P11PROV_AES_CTX *)ctx;
    CK_SESSION_HANDLE sess;
    CK_ULONG out_size = (CK_ULONG)outsize;
    int result = RET_OSSL_ERR;
    CK_RV ret;

    if (aesctx->session == NULL) {
        return RET_OSSL_ERR;
    }

    sess = p11prov_session_handle(aesctx->session);
    P11PROV_debug("Operation = %d Aesctx Session  = %p  session handle = %lu",
                   aesctx->operation, aesctx->session, sess);
    if (aesctx->operation) {
        ret = p11prov_EncryptFinal(aesctx->provctx, sess, NULL, &out_size);
        if (ret != CKR_OK) {
            P11PROV_raise(aesctx->provctx, ret,
                          "Failed to get out_size(%lu) from C_EncryptFinal call", out_size);
            goto endsess;
        }
        P11PROV_debug("outl = %lu out_size = %lu", *outl, out_size);
        ret = p11prov_EncryptFinal(aesctx->provctx, sess, out , &out_size);
        if (ret != CKR_OK) {
            goto endsess;
        }

        /* Get TAG value */
        if (aesctx->fixed_ivlen == EVP_GCM_TLS_FIXED_IV_LEN) {
            if (!aesctx->tag)
                goto endsess;
            memcpy(aesctx->tag, out + EVP_GCM_TLS_EXPLICIT_IV_LEN,
                   aesctx->taglen);
            if (SUB_OVERFLOW(out_size, EVP_GCM_TLS_FIXED_IV_LEN, &out_size)) {
                goto endsess;
            }
        } else {
            if (!aesctx->tag)
                goto endsess;
            memcpy(aesctx->tag, out, aesctx->taglen);
            out_size = 0; /* At this point, no further encryption is needed */
        }
    } else {
        /*
         * DecryptFinal is called two times.
         * First to fetch out_size value.
         * Second time to do the actual operation.
         */
        out_size = 0;
        if (aesctx->aad_flag && aesctx->tls_aad_pad_sz
            && (aesctx->fixed_ivlen == EVP_GCM_TLS_FIXED_IV_LEN))
            out = out + EVP_GCM_TLS_EXPLICIT_IV_LEN;

        ret = p11prov_DecryptFinal(aesctx->provctx, sess, NULL, &out_size);
        if (ret != CKR_OK) {
            P11PROV_raise(aesctx->provctx, ret,
                          "Failed to get out_size(%lu) from C_DecryptFinal call", out_size);
            goto endsess;
        }
        P11PROV_debug("Decrypted length = %lu",  out_size);
        ret = p11prov_DecryptFinal(aesctx->provctx, sess, out, &out_size);
        if (ret != CKR_OK) {
            goto endsess;
        }
    }
    *outl = out_size;
    /* Reinitialize aad_flag & iv_flag for next record */
    aesctx->iv_flag = 0;
    aesctx->aad_flag = 0;
    aesctx->init_done = 0;
    aesctx->tls_aad_pad_sz = 0;

    result = RET_OSSL_OK;

endsess:
    p11prov_return_session(aesctx->session);
    aesctx->session = NULL;
    return result;
}

static int p11prov_aes_cipher(void *ctx, unsigned char *out,
                              size_t *outl, size_t outsize,
                              const unsigned char *in, size_t inl)
{
    P11PROV_debug("Cipher function not supported yet");
    return RET_OSSL_ERR;
}

static int p11prov_aes_get_ctx_params(void *vctx, OSSL_PARAM params[])
{

    P11PROV_AES_CTX *ctx = (P11PROV_AES_CTX *)vctx;
    OSSL_PARAM *p;

    /* If no params are requested by userspace application, that's also fine */
    if (params == NULL) {
        return RET_OSSL_OK;
    }

    p = OSSL_PARAM_locate(params, OSSL_CIPHER_PARAM_AEAD_TAG);
    if (p != NULL && p->data_type == OSSL_PARAM_OCTET_STRING) {
        if (!ctx->operation || p->data_size != ctx->taglen
                || !OSSL_PARAM_set_octet_string(p, ctx->tag, ctx->taglen)) {
            ERR_raise(ERR_LIB_PROV, PROV_R_FAILED_TO_SET_PARAMETER);
            return RET_OSSL_ERR;
        }
    }

    p = OSSL_PARAM_locate(params, OSSL_CIPHER_PARAM_AEAD_TAGLEN);
    if (p != NULL && !OSSL_PARAM_set_size_t(p, ctx->taglen)) {
        ERR_raise(ERR_LIB_PROV, PROV_R_FAILED_TO_SET_PARAMETER);
        return RET_OSSL_ERR;
    }

    p = OSSL_PARAM_locate(params, OSSL_CIPHER_PARAM_KEYLEN);
    if (p != NULL && !OSSL_PARAM_set_size_t(p, ctx->keylen)) {
        ERR_raise(ERR_LIB_PROV, PROV_R_FAILED_TO_SET_PARAMETER);
        return RET_OSSL_ERR;
    }

    p = OSSL_PARAM_locate(params, OSSL_CIPHER_PARAM_AEAD_TLS1_AAD_PAD);
    if (p != NULL && !OSSL_PARAM_set_size_t(p, ctx->tls_aad_pad_sz)) {
        ERR_raise(ERR_LIB_PROV, PROV_R_FAILED_TO_SET_PARAMETER);
        return RET_OSSL_ERR;
    }

    p = OSSL_PARAM_locate(params, OSSL_CIPHER_PARAM_IV);
    if (p != NULL) {
        if (!OSSL_PARAM_set_octet_string(p, ctx->iv, p->data_size)
            && !OSSL_PARAM_set_octet_ptr(p, &ctx->iv, p->data_size)) {
            ERR_raise(ERR_LIB_PROV, PROV_R_FAILED_TO_SET_PARAMETER);
            return RET_OSSL_ERR;
        }
    }

    return RET_OSSL_OK;
}

static int p11prov_aes_set_ctx_params(void *vctx, const OSSL_PARAM params[])
{
    P11PROV_AES_CTX *ctx = (P11PROV_AES_CTX *)vctx;
    const OSSL_PARAM *p;

    if (params == NULL) {
        return RET_OSSL_OK;
    }

    p = OSSL_PARAM_locate_const(params, OSSL_CIPHER_PARAM_AEAD_TAG);
    if (p != NULL) {
        if (p->data_type != OSSL_PARAM_OCTET_STRING
                || p->data_size != ctx->taglen
                || !p->data) {
            ERR_raise(ERR_LIB_PROV, PROV_R_FAILED_TO_GET_PARAMETER);
            return RET_OSSL_ERR;
        }
        if (!ctx->operation) {
            ctx->tag = OPENSSL_zalloc(p->data_size);
            if (!ctx->tag) {
                return RET_OSSL_ERR;
            }
            memcpy(ctx->tag, p->data, ctx->taglen);
        }
    }

    p = OSSL_PARAM_locate_const(params, OSSL_CIPHER_PARAM_KEYLEN);
    if (p != NULL) {
        size_t key_len;

        if (!OSSL_PARAM_get_size_t(p, &key_len)) {
            ERR_raise(ERR_LIB_PROV, PROV_R_FAILED_TO_GET_PARAMETER);
            return RET_OSSL_ERR;
        }
        /* The key length can not be modified */
        if (key_len != ctx->keylen) {
            ERR_raise(ERR_LIB_PROV, PROV_R_INVALID_KEY_LENGTH);
            return RET_OSSL_ERR;
        }
    }

    p = OSSL_PARAM_locate_const(params, OSSL_CIPHER_PARAM_IVLEN);
    if (p != NULL) {
        size_t iv_len;

        if (!OSSL_PARAM_get_size_t(p, &iv_len)) {
            ERR_raise(ERR_LIB_PROV, PROV_R_FAILED_TO_GET_PARAMETER);
            return RET_OSSL_ERR;
        }
        if (iv_len != ctx->ivlen) {
            ERR_raise(ERR_LIB_PROV, PROV_R_INVALID_IV_LENGTH);
            return RET_OSSL_ERR;
        }
    }

    p = OSSL_PARAM_locate_const(params, OSSL_CIPHER_PARAM_AEAD_TLS1_IV_FIXED);
    if (p && p->data) {
        if (p->data_type != OSSL_PARAM_OCTET_STRING) {
            ERR_raise(ERR_LIB_PROV, PROV_R_FAILED_TO_GET_PARAMETER);
            return RET_OSSL_ERR;
        }

        /* Special case: -1 length restores whole IV */
        if (p->data_size == SIZE_MAX) {
            if (!ctx->iv)
                return RET_OSSL_ERR;

            memcpy(ctx->iv, p->data, ctx->ivlen);
            ctx->fixed_ivlen = ctx->ivlen;
            ctx->iv_flag = true;
        } else if ((p->data_size < EVP_GCM_TLS_FIXED_IV_LEN)
                   || (ctx->ivlen < EVP_GCM_TLS_FIXED_IV_LEN + EVP_GCM_TLS_EXPLICIT_IV_LEN)) {
            /* Fixed field must be at least 4 bytes and invocation field at least 8 */
            ERR_raise(ERR_LIB_PROV, PROV_R_INVALID_IV_LENGTH);
            return RET_OSSL_ERR;
        }
        else {
            if (!ctx->iv)
                return RET_OSSL_ERR;

            memcpy(ctx->iv, p->data, p->data_size);
            ctx->fixed_ivlen = p->data_size;
            ctx->iv_flag = true;
        }
    }

    p = OSSL_PARAM_locate_const(params, OSSL_CIPHER_PARAM_AEAD_TLS1_AAD);
    if (p && p->data) {
        int ilen = 0;
        size_t record_len;

        if (p->data_size != EVP_AEAD_TLS1_AAD_LEN) return RET_OSSL_ERR;
        if (ctx->aad) OPENSSL_clear_free(ctx->aad, ctx->aadlen);

        ctx->aad = OPENSSL_zalloc(p->data_size);
        if (!ctx->aad)
            return RET_OSSL_ERR;

        memcpy(ctx->aad, p->data, p->data_size);
        ctx->aadlen = p->data_size;
        ctx->aad_flag = 1;
        ctx->tls_aad_pad_sz = EVP_GCM_TLS_TAG_LEN;

        ilen = ctx->aad[ctx->aadlen - 2] << 8 | ctx->aad[ctx->aadlen - 1];
        if (ilen <= 0)
            return RET_OSSL_ERR;

        record_len = (size_t)ilen;
        /* Correct length for explicit iv. */
        if (record_len < EVP_GCM_TLS_EXPLICIT_IV_LEN) return RET_OSSL_ERR;

        record_len -= EVP_GCM_TLS_EXPLICIT_IV_LEN;

        /* If decrypting correct for tag. */
        if (!ctx->operation) {
            if (record_len < EVP_GCM_TLS_TAG_LEN) return RET_OSSL_ERR;
            record_len -= EVP_GCM_TLS_TAG_LEN;
        }

        ctx->aad[ctx->aadlen - 2] = (unsigned char)((record_len >> 8) & 0xff);
        ctx->aad[ctx->aadlen - 1] = (unsigned char)(record_len & 0xff);
    }

    return RET_OSSL_OK;
}

static const OSSL_PARAM *p11prov_aes_gettable_ctx_params(void *ctx, void *provctx)
{
    static const OSSL_PARAM params[] = {
        OSSL_PARAM_size_t(OSSL_CIPHER_PARAM_KEYLEN, NULL),
        OSSL_PARAM_size_t(OSSL_CIPHER_PARAM_AEAD_TAGLEN, NULL),
        OSSL_PARAM_size_t(OSSL_CIPHER_PARAM_AEAD_TLS1_AAD_PAD, NULL),
        OSSL_PARAM_octet_string(OSSL_CIPHER_PARAM_AEAD_TAG, NULL, 0),
        OSSL_PARAM_END
    };
    return params;
}

static const OSSL_PARAM *p11prov_aes_settable_ctx_params(void *ctx, void *provctx)
{
    static const OSSL_PARAM params[] = {
        OSSL_PARAM_size_t(OSSL_CIPHER_PARAM_KEYLEN, NULL),
        OSSL_PARAM_size_t(OSSL_CIPHER_PARAM_IVLEN, NULL),
        OSSL_PARAM_octet_string(OSSL_CIPHER_PARAM_AEAD_TAG, NULL, 0),
        OSSL_PARAM_octet_string(OSSL_CIPHER_PARAM_AEAD_TLS1_AAD, NULL, 0),
        OSSL_PARAM_octet_string(OSSL_CIPHER_PARAM_AEAD_TLS1_IV_FIXED, NULL, 0),
        OSSL_PARAM_END
    };
    return params;
}
DISPATCH_TABLE_CIPHER_FN(aes, 256, gcm, CKM_AES_GCM);
DISPATCH_TABLE_CIPHER_FN(aes, 128, gcm, CKM_AES_GCM);
DISPATCH_TABLE_CIPHER_FN(aes, 256, poly1305, CKM_CHACHA20_POLY1305);