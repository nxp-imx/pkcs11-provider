// SPDX-License-Identifier: Apache-2.0
/*
 * Copyright 2025 NXP
 */

#ifndef _CIPHER_H
#define _CIPHER_H

#define MODE_gcm 0x6
#define MODE_poly1305 0x0
#define MODE_modes_mask 0x00FF
#define MODE_flag_aead 0x0001
#define MODE_flag_custom_iv 0x0002

#define DISPATCH_CIPHER_FN(alg, name) \
    DECL_DISPATCH_FUNC(cipher, p11prov_##alg, name)

#define DISPATCH_TABLE_CIPHER_FN(cipher, size, mode, mechanism) \
static void *p11prov_##cipher##size##mode##_newctx(void *provctx) \
{ \
    return p11prov_aes_newctx(provctx, size, mechanism); \
} \
static int p11prov_##cipher##size##mode##_get_params(OSSL_PARAM params[]) \
{ \
    return p11prov_aes_get_params(params, size, MODE_##mode, mechanism); \
} \
static const OSSL_PARAM *p11prov_##cipher##size##mode##_gettable_params(\
    void *provctx) \
{ \
    return p11prov_aes_gettable_params(provctx, size, mechanism); \
} \
const OSSL_DISPATCH p11prov_##cipher##size##mode##_functions[] = { \
    { OSSL_FUNC_CIPHER_NEWCTX, \
      (void (*)(void)) p11prov_##cipher##size##mode##_newctx }, \
    { OSSL_FUNC_CIPHER_FREECTX, (void (*)(void)) p11prov_##cipher##_freectx }, \
    { OSSL_FUNC_CIPHER_DUPCTX, (void (*)(void)) p11prov_##cipher##_dupctx }, \
    { OSSL_FUNC_CIPHER_ENCRYPT_INIT, \
      (void (*)(void))p11prov_##cipher##_encrypt_init }, \
    { OSSL_FUNC_CIPHER_DECRYPT_INIT, \
      (void (*)(void))p11prov_##cipher##_decrypt_init }, \
    { OSSL_FUNC_CIPHER_UPDATE, (void (*)(void))p11prov_##cipher##_update }, \
    { OSSL_FUNC_CIPHER_FINAL, (void (*)(void))p11prov_##cipher##_final }, \
    { OSSL_FUNC_CIPHER_CIPHER, (void (*)(void))p11prov_##cipher##_cipher }, \
    { OSSL_FUNC_CIPHER_GET_PARAMS, \
      (void (*)(void)) p11prov_##cipher##size##mode##_get_params }, \
    { OSSL_FUNC_CIPHER_GET_CTX_PARAMS, \
      (void (*)(void))p11prov_##cipher##_get_ctx_params }, \
    { OSSL_FUNC_CIPHER_SET_CTX_PARAMS, \
      (void (*)(void))p11prov_##cipher##_set_ctx_params }, \
    { OSSL_FUNC_CIPHER_GETTABLE_PARAMS, \
      (void (*)(void))p11prov_##cipher##size##mode##_gettable_params }, \
    { OSSL_FUNC_CIPHER_GETTABLE_CTX_PARAMS, \
      (void (*)(void))p11prov_##cipher##_gettable_ctx_params }, \
    { OSSL_FUNC_CIPHER_SETTABLE_CTX_PARAMS, \
     (void (*)(void))p11prov_##cipher##_settable_ctx_params }, \
    OSSL_DISPATCH_END \
};

extern const OSSL_DISPATCH p11prov_aes256gcm_functions[];
extern const OSSL_DISPATCH p11prov_aes128gcm_functions[];
extern const OSSL_DISPATCH p11prov_aes256poly1305_functions[];
#endif /* _CIPHER_H */
