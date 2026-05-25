/* Copyright 2026 NXP
   SPDX-License-Identifier: Apache-2.0 */

#include "provider.h"
#include "sig/internal.h"
#include <string.h>
#include "openssl/evp.h"
#include "openssl/err.h"

DISPATCH_HMAC_SIG_FN(newctx);
DISPATCH_HMAC_SIG_FN(freectx);
DISPATCH_HMAC_SIG_FN(dupctx);
DISPATCH_HMAC_SIG_FN(sign_init);
DISPATCH_HMAC_SIG_FN(sign);
DISPATCH_HMAC_SIG_FN(verify_init);
DISPATCH_HMAC_SIG_FN(verify);
DISPATCH_HMAC_SIG_FN(digest_sign_init);
DISPATCH_HMAC_SIG_FN(digest_sign_update);
DISPATCH_HMAC_SIG_FN(digest_sign_final);
DISPATCH_HMAC_SIG_FN(digest_verify_init);
DISPATCH_HMAC_SIG_FN(digest_verify_update);
DISPATCH_HMAC_SIG_FN(digest_verify_final);
#if defined(OSSL_FUNC_SIGNATURE_SIGN_MESSAGE_INIT)
DISPATCH_HMAC_SIG_FN(sign_message_update);
DISPATCH_HMAC_SIG_FN(sign_message_final);
DISPATCH_HMAC_SIG_FN(verify_message_update);
DISPATCH_HMAC_SIG_FN(verify_message_final);
DISPATCH_HMAC_SIG_FN(query_key_types);
#endif /* OSSL_FUNC_SIGNATURE_SIGN_MESSAGE_INIT */
DISPATCH_HMAC_SIG_FN(get_ctx_params);
DISPATCH_HMAC_SIG_FN(set_ctx_params);
DISPATCH_HMAC_SIG_FN(gettable_ctx_params);
DISPATCH_HMAC_SIG_FN(settable_ctx_params);

struct p11prov_hmac_sig_ctx {
    P11PROV_SIG_CTX *sigctx;
    BIO *data;
};
typedef struct p11prov_hmac_sig_ctx P11PROV_HMAC_SIG_CTX;

static CK_RV p11prov_hmac_set_mechanism(P11PROV_SIG_CTX *sigctx)
{
    sigctx->mechanism.mechanism = sigctx->mechtype;
    sigctx->mechanism.pParameter = NULL;
    sigctx->mechanism.ulParameterLen = 0;

    return CKR_OK;
}

static void *p11prov_hmac_newctx(void *provctx, const char *properties)
{
    P11PROV_CTX *ctx = (P11PROV_CTX *)provctx;
    P11PROV_HMAC_SIG_CTX *macctx;

    macctx = OPENSSL_zalloc(sizeof(*macctx));
    if (!macctx) return NULL;

    macctx->data = BIO_new(BIO_s_mem());
    if (!macctx->data) {
        OPENSSL_free(macctx);
        return NULL;
    }

    macctx->sigctx = p11prov_sig_newctx(ctx, CKM_SHA256_HMAC, properties);
    if (!macctx->sigctx) {
        OPENSSL_free(macctx);
        return NULL;
    }

    /* In case we need to fall back */
    macctx->sigctx->fallback_operate = NULL;

    return macctx;
}

void p11prov_hmac_freectx(void *ctx)
{
    P11PROV_HMAC_SIG_CTX *macctx = (P11PROV_HMAC_SIG_CTX *)ctx;

    p11prov_sig_freectx(macctx->sigctx);
    BIO_free(macctx->data);
    OPENSSL_clear_free(macctx, sizeof(*macctx));
}

void *p11prov_hmac_dupctx(void *ctx)
{
    P11PROV_HMAC_SIG_CTX *macctx = (P11PROV_HMAC_SIG_CTX *)ctx;
    P11PROV_HMAC_SIG_CTX *newctx;

    newctx = OPENSSL_zalloc(sizeof(*newctx));
    if (!newctx) return NULL;

    newctx->data = BIO_new(BIO_s_mem());
    if (!newctx->data) {
        OPENSSL_free(newctx);
        return NULL;
    }

    CK_BYTE_PTR data;
    long datalen = BIO_get_mem_data(macctx->data, &data);
    if (datalen < 0 || datalen >= INT_MAX) {
        BIO_free(newctx->data);
        OPENSSL_free(newctx);
        return NULL;
    }

    BIO_write(newctx->data, data, datalen);

    newctx->sigctx = p11prov_sig_dupctx(macctx->sigctx);
    if (!newctx->sigctx) {
        BIO_free(newctx->data);
        OPENSSL_free(newctx);
        return NULL;
    }

    return newctx;
}

static int p11prov_hmac_sign_init(void *ctx, void *provkey,
                                  const OSSL_PARAM params[])
{
    P11PROV_HMAC_SIG_CTX *macctx = (P11PROV_HMAC_SIG_CTX *)ctx;
    CK_RV ret;

    if (!macctx || !macctx->sigctx) return RET_OSSL_ERR;

    P11PROV_debug("hmac sign init (ctx=%p, key=%p, params=%p)", ctx, provkey,
                  params);

    ret = p11prov_sig_op_init(macctx->sigctx, provkey, CKF_SIGN, NULL);
    if (ret != CKR_OK) {
        return RET_OSSL_ERR;
    }

    return p11prov_hmac_set_ctx_params(ctx, params);
}

static int p11prov_hmac_sign(void *ctx, unsigned char *sig, size_t *siglen,
                             size_t sigsize, const unsigned char *tbs,
                             size_t tbslen)
{
    return RET_OSSL_ERR;
}

static int p11prov_hmac_verify_init(void *ctx, void *provkey,
                                    const OSSL_PARAM params[])
{
    return RET_OSSL_ERR;
}

static int p11prov_hmac_verify(void *ctx, const unsigned char *sig,
                               size_t siglen, const unsigned char *tbs,
                               size_t tbslen)
{
    return RET_OSSL_ERR;
}

static int p11prov_hmac_digest_sign_init(void *ctx, const char *digest,
                                         void *provkey,
                                         const OSSL_PARAM params[])
{
    P11PROV_HMAC_SIG_CTX *macctx = (P11PROV_HMAC_SIG_CTX *)ctx;
    CK_RV ret;

    if (!macctx || !macctx->sigctx) return RET_OSSL_ERR;

    P11PROV_debug(
        "hmac digest sign init (ctx=%p, digest=%s, key=%p, params=%p)", ctx,
        digest ? digest : "<NULL>", provkey, params);

    /* use a default of sha2 256 if not provided */
    if (!digest) {
        digest = "sha256";
    }

    ret = p11prov_sig_op_init(macctx->sigctx, provkey, CKF_SIGN, digest);
    if (ret != CKR_OK) {
        return RET_OSSL_ERR;
    }

    switch (macctx->sigctx->digest) {
    case CKM_SHA256:
        p11prov_sig_set_mechanism_type(macctx->sigctx, CKM_SHA256_HMAC);
        break;
    case CKM_SHA384:
        p11prov_sig_set_mechanism_type(macctx->sigctx, CKM_SHA384_HMAC);
        break;
    default:
        return RET_OSSL_ERR;
    }

    macctx->sigctx->digest_op = true;

    return p11prov_hmac_set_ctx_params(ctx, params);
}

static int p11prov_hmac_digest_sign_update(void *ctx, const unsigned char *data,
                                           size_t datalen)
{
    P11PROV_HMAC_SIG_CTX *macctx = (P11PROV_HMAC_SIG_CTX *)ctx;
    if (!macctx || !macctx->sigctx) return RET_OSSL_ERR;
    if (datalen >= INT_MAX) return RET_OSSL_ERR;

    P11PROV_debug("hmac digest sign update (ctx=%p, data=%p, datalen=%zu)", ctx,
                  data, datalen);

    BIO_write(macctx->data, data, (int)datalen);
    return RET_OSSL_OK;
}

static int p11prov_hmac_digest_sign_final(void *ctx, unsigned char *sig,
                                          size_t *siglen, size_t sigsize)
{
    P11PROV_HMAC_SIG_CTX *macctx = (P11PROV_HMAC_SIG_CTX *)ctx;
    CK_RV rv;
    if (!macctx || !macctx->sigctx) return RET_OSSL_ERR;

    CK_BYTE_PTR data;
    long datalen = BIO_get_mem_data(macctx->data, &data);
    if (datalen <= 0) return RET_OSSL_ERR;

    if (macctx->sigctx->mechanism.mechanism == CK_UNAVAILABLE_INFORMATION) {
        rv = p11prov_hmac_set_mechanism(macctx->sigctx);
        if (rv != CKR_OK) return RET_OSSL_ERR;
    }

    rv = p11prov_sig_operate(macctx->sigctx, sig, siglen, sigsize, data,
                             datalen);
    if (rv != CKR_OK) return RET_OSSL_ERR;

    return RET_OSSL_OK;
}

static int p11prov_hmac_digest_verify_init(void *ctx, const char *digest,
                                           void *provkey,
                                           const OSSL_PARAM params[])
{
    return RET_OSSL_ERR;
}

static int p11prov_hmac_digest_verify_update(void *ctx,
                                             const unsigned char *data,
                                             size_t datalen)
{
    return RET_OSSL_ERR;
}

static int p11prov_hmac_digest_verify_final(void *ctx, const unsigned char *sig,
                                            size_t siglen)
{
    return RET_OSSL_ERR;
}

#if defined(OSSL_FUNC_SIGNATURE_SIGN_MESSAGE_INIT)
static const char **p11prov_hmac_query_key_types(void)
{
    static const char *keytypes[] = { "HMAC", NULL };

    return keytypes;
}

static int p11prov_hmac_sign_message_update(void *ctx,
                                            const unsigned char *data,
                                            size_t datalen)
{
    return p11prov_hmac_digest_sign_update(ctx, data, datalen);
}

static int p11prov_hmac_sign_message_final(void *ctx, unsigned char *sig,
                                           size_t *siglen, size_t sigsize)
{
    return p11prov_hmac_digest_sign_final(ctx, sig, siglen, sigsize);
}

static int p11prov_hmac_verify_message_update(void *ctx,
                                              const unsigned char *data,
                                              size_t datalen)
{
    return p11prov_hmac_digest_verify_update(ctx, data, datalen);
}

static int p11prov_hmac_verify_message_final(void *ctx)
{
    P11PROV_SIG_CTX *sigctx = (P11PROV_SIG_CTX *)ctx;

    P11PROV_debug("hmac message verify final (ctx=%p)", ctx);

    if (!sigctx) {
        return RET_OSSL_ERR;
    }
    if (sigctx->signature == NULL) {
        P11PROV_raise(sigctx->provctx, CKR_ARGUMENTS_BAD,
                      "Signature not available on context");
        return RET_OSSL_ERR;
    }

    return p11prov_hmac_digest_verify_final(sigctx, sigctx->signature,
                                            sigctx->signature_len);
}
#endif /* OSSL_FUNC_SIGNATURE_SIGN_MESSAGE_INIT */

static int p11prov_hmac_get_ctx_params(void *ctx, OSSL_PARAM *params)
{
    return RET_OSSL_ERR;
}

static int p11prov_hmac_set_ctx_params(void *ctx, const OSSL_PARAM params[])
{
    return RET_OSSL_OK;
}

static const OSSL_PARAM *p11prov_hmac_gettable_ctx_params(void *ctx, void *prov)
{
    static const OSSL_PARAM params[] = {
        OSSL_PARAM_octet_string(OSSL_SIGNATURE_PARAM_ALGORITHM_ID, NULL, 0),
        OSSL_PARAM_size_t(OSSL_SIGNATURE_PARAM_DIGEST_SIZE, NULL),
        OSSL_PARAM_utf8_string(OSSL_SIGNATURE_PARAM_DIGEST, NULL, 0),
        OSSL_PARAM_END,
    };
    return params;
}

static const OSSL_PARAM *p11prov_hmac_settable_ctx_params(void *ctx, void *prov)
{
    static const OSSL_PARAM params[] = {
        OSSL_PARAM_utf8_string(OSSL_SIGNATURE_PARAM_DIGEST, NULL, 0),
#if defined(OSSL_SIGNATURE_PARAM_SIGNATURE)
        OSSL_PARAM_octet_string(OSSL_SIGNATURE_PARAM_SIGNATURE, NULL, 0),
#endif
        OSSL_PARAM_END,
    };
    return params;
}

const OSSL_DISPATCH p11prov_hmac_signature_functions[] = {
    DISPATCH_SIG_ELEM(hmac, NEWCTX, newctx),
    DISPATCH_SIG_ELEM(hmac, FREECTX, freectx),
    DISPATCH_SIG_ELEM(hmac, DUPCTX, dupctx),
    DISPATCH_SIG_ELEM(hmac, SIGN_INIT, sign_init),
    DISPATCH_SIG_ELEM(hmac, SIGN, sign),
    DISPATCH_SIG_ELEM(hmac, VERIFY_INIT, verify_init),
    DISPATCH_SIG_ELEM(hmac, VERIFY, verify),
    DISPATCH_SIG_ELEM(hmac, DIGEST_SIGN_INIT, digest_sign_init),
    DISPATCH_SIG_ELEM(hmac, DIGEST_SIGN_UPDATE, digest_sign_update),
    DISPATCH_SIG_ELEM(hmac, DIGEST_SIGN_FINAL, digest_sign_final),
    DISPATCH_SIG_ELEM(hmac, DIGEST_VERIFY_INIT, digest_verify_init),
    DISPATCH_SIG_ELEM(hmac, DIGEST_VERIFY_UPDATE, digest_verify_update),
    DISPATCH_SIG_ELEM(hmac, DIGEST_VERIFY_FINAL, digest_verify_final),
    DISPATCH_SIG_ELEM(hmac, GET_CTX_PARAMS, get_ctx_params),
    DISPATCH_SIG_ELEM(hmac, GETTABLE_CTX_PARAMS, gettable_ctx_params),
    DISPATCH_SIG_ELEM(hmac, SET_CTX_PARAMS, set_ctx_params),
    DISPATCH_SIG_ELEM(hmac, SETTABLE_CTX_PARAMS, settable_ctx_params),
    { 0, NULL },
};

#if defined(OSSL_FUNC_SIGNATURE_SIGN_MESSAGE_INIT)
#define DEFINE_HMAC_SHA_SIG(alg, digest) \
    static int p11prov_hmac_##alg##_sign_message_init( \
        void *ctx, void *provkey, const OSSL_PARAM params[]) \
    { \
        return p11prov_hmac_digest_sign_init(ctx, digest, provkey, params); \
    } \
    static int p11prov_hmac_##alg##_verify_message_init( \
        void *ctx, void *provkey, const OSSL_PARAM params[]) \
    { \
        return p11prov_hmac_digest_verify_init(ctx, digest, provkey, params); \
    } \
    const OSSL_DISPATCH p11prov_hmac_##alg##_signature_functions[] = { \
        DISPATCH_SIG_ELEM(hmac, NEWCTX, newctx), \
        DISPATCH_SIG_ELEM(hmac, FREECTX, freectx), \
        DISPATCH_SIG_ELEM(hmac, DUPCTX, dupctx), \
        DISPATCH_SIG_ELEM(hmac, SIGN_INIT, sign_init), \
        DISPATCH_SIG_ELEM(hmac, SIGN, sign), \
        DISPATCH_SIG_ELEM(hmac, VERIFY_INIT, verify_init), \
        DISPATCH_SIG_ELEM(hmac, VERIFY, verify), \
        DISPATCH_SIG_ELEM(hmac, DIGEST_SIGN_INIT, digest_sign_init), \
        DISPATCH_SIG_ELEM(hmac, DIGEST_SIGN_UPDATE, digest_sign_update), \
        DISPATCH_SIG_ELEM(hmac, DIGEST_SIGN_FINAL, digest_sign_final), \
        DISPATCH_SIG_ELEM(hmac, DIGEST_VERIFY_INIT, digest_verify_init), \
        DISPATCH_SIG_ELEM(hmac, DIGEST_VERIFY_UPDATE, digest_verify_update), \
        DISPATCH_SIG_ELEM(hmac, DIGEST_VERIFY_FINAL, digest_verify_final), \
        { OSSL_FUNC_SIGNATURE_SIGN_MESSAGE_INIT, \
          (void (*)(void))p11prov_hmac_##alg##_sign_message_init }, \
        DISPATCH_SIG_ELEM(hmac, SIGN_MESSAGE_UPDATE, sign_message_update), \
        DISPATCH_SIG_ELEM(hmac, SIGN_MESSAGE_FINAL, sign_message_final), \
        { OSSL_FUNC_SIGNATURE_VERIFY_MESSAGE_INIT, \
          (void (*)(void))p11prov_hmac_##alg##_verify_message_init }, \
        DISPATCH_SIG_ELEM(hmac, VERIFY_MESSAGE_UPDATE, verify_message_update), \
        DISPATCH_SIG_ELEM(hmac, VERIFY_MESSAGE_FINAL, verify_message_final), \
        DISPATCH_SIG_ELEM(hmac, QUERY_KEY_TYPES, query_key_types), \
        DISPATCH_SIG_ELEM(hmac, GET_CTX_PARAMS, get_ctx_params), \
        DISPATCH_SIG_ELEM(hmac, GETTABLE_CTX_PARAMS, gettable_ctx_params), \
        DISPATCH_SIG_ELEM(hmac, SET_CTX_PARAMS, set_ctx_params), \
        DISPATCH_SIG_ELEM(hmac, SETTABLE_CTX_PARAMS, settable_ctx_params), \
        { 0, NULL }, \
    }

DEFINE_HMAC_SHA_SIG(sha256, "SHA256");
DEFINE_HMAC_SHA_SIG(sha384, "SHA384");
#endif /* OSSL_FUNC_SIGNATURE_SIGN_MESSAGE_INIT */
