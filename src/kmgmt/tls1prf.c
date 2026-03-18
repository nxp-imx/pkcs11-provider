/* Copyright 2026 NXP
   SPDX-License-Identifier: Apache-2.0 */

#include "provider.h"

const void *p11prov_tls1_prf_static_ctx = NULL;

static void *p11prov_tls1_prf_new(void *provctx)
{
    P11PROV_CTX *ctx = (P11PROV_CTX *)provctx;
    CK_RV ret = CKR_OK;

    P11PROV_debug("tls1-prf keymgmt new");

    ret = p11prov_ctx_status(ctx);
    if (ret != CKR_OK) return NULL;

    return (void *)&p11prov_tls1_prf_static_ctx;
}

static void p11prov_tls1_prf_free(void *kdfdata)
{
    P11PROV_debug("tls1-prf keymgmt free %p", kdfdata);

    if (kdfdata != &p11prov_tls1_prf_static_ctx) {
        P11PROV_debug("Invalid tls1-prf keymgmt context: %p != %p", kdfdata,
                      &p11prov_tls1_prf_static_ctx);
    }
}

static int p11prov_tls1_prf_has(const void *kdfdata, int selection)
{
    P11PROV_debug("tls1-prf keymgmt has");
    if (kdfdata != &p11prov_tls1_prf_static_ctx) {
        P11PROV_debug("Invalid tls1-prf keymgmt context: %p != %p", kdfdata,
                      &p11prov_tls1_prf_static_ctx);
        return RET_OSSL_ERR;
    }

    return RET_OSSL_OK;
}

const OSSL_DISPATCH p11prov_tls1_prf_keymgmt_functions[] = {
    DISPATCH_KEYMGMT_ELEM(tls1_prf, NEW, new),
    DISPATCH_KEYMGMT_ELEM(tls1_prf, FREE, free),
    DISPATCH_KEYMGMT_ELEM(tls1_prf, HAS, has),
    { 0, NULL },
};
