/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include "tpm.h"
#include "pin.h"

#include <errno.h>
#include <stdbool.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/pidfd.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

#include <openssl/core_names.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <openssl/x509.h>
#include <tss2/tss2_mu.h>

#define SRK_HANDLE UINT32_C(0x81000001)
#define COMMON_ATTRIBUTES (TPMA_OBJECT_FIXEDTPM | TPMA_OBJECT_FIXEDPARENT | TPMA_OBJECT_USERWITHAUTH)
#define SRK_ATTRIBUTES (COMMON_ATTRIBUTES | TPMA_OBJECT_SENSITIVEDATAORIGIN | TPMA_OBJECT_NODA | \
                        TPMA_OBJECT_RESTRICTED | TPMA_OBJECT_DECRYPT)
#define SIGN_ATTRIBUTES (COMMON_ATTRIBUTES | TPMA_OBJECT_SENSITIVEDATAORIGIN | TPMA_OBJECT_SIGN_ENCRYPT)

static const TPM2B_PUBLIC signing_template = {
        .publicArea = {
                .type = TPM2_ALG_ECC,
                .nameAlg = TPM2_ALG_SHA256,
                .objectAttributes = SIGN_ATTRIBUTES,
                .parameters.eccDetail = {
                        .symmetric.algorithm = TPM2_ALG_NULL,
                        .scheme = {
                                .scheme = TPM2_ALG_ECDSA,
                                .details.ecdsa.hashAlg = TPM2_ALG_SHA256,
                        },
                        .curveID = TPM2_ECC_NIST_P256,
                        .kdf.scheme = TPM2_ALG_NULL,
                },
        },
};

static const TPM2B_PUBLIC check_template = {
        .publicArea = {
                .type = TPM2_ALG_KEYEDHASH,
                .nameAlg = TPM2_ALG_SHA256,
                .objectAttributes = COMMON_ATTRIBUTES,
                .parameters.keyedHashDetail.scheme.scheme = TPM2_ALG_NULL,
        },
};

typedef struct Operation {
        ESYS_CONTEXT *ctx;
        ESYS_TR srk, session, child;
        TPM2B_NAME parent;
        TPM2B_PUBLIC parent_public;
        TPM2B_SENSITIVE_CREATE *sensitive;
} Operation;

static void sensitive_free(TPM2B_SENSITIVE_CREATE *sensitive) {
        if (!sensitive)
                return;

        explicit_bzero(sensitive, sizeof *sensitive);
        munmap(sensitive, sizeof *sensitive);
}

static int operation_done(Operation *op, int r) {
        sensitive_free(op->sensitive);
        if (op->child != ESYS_TR_NONE) {
                if (Esys_TR_SetAuth(op->ctx, op->child, &(TPM2B_AUTH) { .size = 32 }) != TSS2_RC_SUCCESS)
                        r = -EIO;
                if (Esys_FlushContext(op->ctx, op->child) != TSS2_RC_SUCCESS)
                        r = -EIO;
        }
        if (op->session != ESYS_TR_NONE && Esys_FlushContext(op->ctx, op->session) != TSS2_RC_SUCCESS)
                r = -EIO;
        if (op->srk != ESYS_TR_NONE && Esys_TR_Close(op->ctx, &op->srk) != TSS2_RC_SUCCESS)
                r = -EIO;

        return r;
}

static bool name_equal(const TPM2B_NAME *a, const TPM2B_NAME *b) {
        return a->size == 34 && b->size == 34 && memcmp(a->name, b->name, a->size) == 0;
}

static int name_verify(const TPMT_PUBLIC *pub, const TPM2B_NAME *name) {
        uint8_t buf[sizeof(TPMT_PUBLIC)];
        size_t n = 0;
        TPM2B_NAME expected = { .size = 34, .name = { 0, TPM2_ALG_SHA256 } };

        if (pub->nameAlg != TPM2_ALG_SHA256 ||
            Tss2_MU_TPMT_PUBLIC_Marshal(pub, buf, sizeof(buf), &n) != TSS2_RC_SUCCESS)
                return -EBADMSG;
        if (EVP_Digest(buf, n, expected.name + 2, NULL, EVP_sha256(), NULL) != 1)
                return -EIO;
        return name_equal(&expected, name) ? 0 : -EBADMSG;
}

static bool srk_valid(const TPMT_PUBLIC *pub) {
        const TPMT_SYM_DEF_OBJECT *symmetric;

        if (pub->nameAlg != TPM2_ALG_SHA256 || pub->objectAttributes != SRK_ATTRIBUTES || pub->authPolicy.size != 0)
                return false;

        switch (pub->type) {
        case TPM2_ALG_ECC: {
                const TPMS_ECC_PARMS *p = &pub->parameters.eccDetail;

                if (p->curveID != TPM2_ECC_NIST_P256 || p->scheme.scheme != TPM2_ALG_NULL ||
                    p->kdf.scheme != TPM2_ALG_NULL)
                        return false;
                symmetric = &p->symmetric;
                break;
        }
        case TPM2_ALG_RSA: {
                const TPMS_RSA_PARMS *p = &pub->parameters.rsaDetail;

                if (p->keyBits != 2048 || p->exponent != 0 || p->scheme.scheme != TPM2_ALG_NULL ||
                    pub->unique.rsa.size != 256)
                        return false;
                symmetric = &p->symmetric;
                break;
        }
        default:
                return false;
        }

        return symmetric->algorithm == TPM2_ALG_AES && symmetric->keyBits.aes == 128 &&
               symmetric->mode.aes == TPM2_ALG_CFB;
}

static bool public_equal(const TPM2B_PUBLIC *a, const TPM2B_PUBLIC *b) {
        uint8_t x[sizeof *a], y[sizeof *b];
        size_t nx = 0, ny = 0;

        return Tss2_MU_TPM2B_PUBLIC_Marshal(a, x, sizeof x, &nx) == TSS2_RC_SUCCESS &&
               Tss2_MU_TPM2B_PUBLIC_Marshal(b, y, sizeof y, &ny) == TSS2_RC_SUCCESS &&
               nx == ny && memcmp(x, y, nx) == 0;
}

static int read_parent(Operation *op, ESYS_CONTEXT *ctx, const TpmKey *expected) {
        TPM2B_PUBLIC *public = NULL;
        TPM2B_NAME *name = NULL, *object_name = NULL;
        TSS2_RC rc;
        int r;

        *op = (Operation) { .ctx = ctx, .srk = ESYS_TR_NONE, .session = ESYS_TR_NONE, .child = ESYS_TR_NONE };
        rc = Esys_TR_FromTPMPublic(ctx, SRK_HANDLE, ESYS_TR_NONE, ESYS_TR_NONE, ESYS_TR_NONE, &op->srk);
        if (rc != TSS2_RC_SUCCESS)
                return (rc & ~TPM2_RC_N_MASK) == TPM2_RC_HANDLE ? -ENXIO : -EIO;
        if (Esys_ReadPublic(ctx, op->srk, ESYS_TR_NONE, ESYS_TR_NONE, ESYS_TR_NONE,
                            &public, &name, NULL) != TSS2_RC_SUCCESS)
                return -EIO;

        r = name_verify(&public->publicArea, name);
        if (r == -EBADMSG)
                r = -ENOKEY;
        if (r >= 0 && Esys_TR_GetName(ctx, op->srk, &object_name) != TSS2_RC_SUCCESS)
                r = -EIO;
        if (r >= 0 && (!srk_valid(&public->publicArea) || !name_equal(object_name, name) ||
                       (expected && (!name_equal(object_name, &expected->parent) ||
                                     !public_equal(public, &expected->parent_public)))))
                r = -ENOKEY;
        if (r >= 0) {
                op->parent = *object_name;
                op->parent_public = *public;
        }
        Esys_Free(object_name);
        Esys_Free(name);
        Esys_Free(public);
        return r;
}

static int start_session(Operation *op) {
        const TPMT_SYM_DEF symmetric = {
                .algorithm = TPM2_ALG_AES,
                .keyBits.aes = 128,
                .mode.aes = TPM2_ALG_CFB,
        };

        if (Esys_StartAuthSession(op->ctx, op->srk, ESYS_TR_NONE, ESYS_TR_NONE, ESYS_TR_NONE, ESYS_TR_NONE,
                                  NULL, TPM2_SE_HMAC, &symmetric, TPM2_ALG_SHA256, &op->session) != TSS2_RC_SUCCESS)
                return -EIO;

        return 0;
}

static int operation_start(Operation *op, ESYS_CONTEXT *ctx, const TpmKey *expected) {
        int r = read_parent(op, ctx, expected);

        return r < 0 ? r : start_session(op);
}

int tpm_start_salted_session(ESYS_CONTEXT *ctx, const TPM2B_NAME *parent, ESYS_TR *ret) {
        Operation op;
        int r;

        r = read_parent(&op, ctx, NULL);
        if (r >= 0 && !name_equal(&op.parent, parent))
                r = -EXDEV;
        if (r >= 0)
                r = start_session(&op);
        if (r >= 0 && Esys_TR_Close(ctx, &op.srk) != TSS2_RC_SUCCESS)
                r = -EIO;
        if (r < 0)
                return operation_done(&op, r);

        *ret = op.session;
        return 0;
}

static int protect_parameters(Operation *op, TPMA_SESSION direction) {
        TPMA_SESSION mask = TPMA_SESSION_CONTINUESESSION | TPMA_SESSION_DECRYPT | TPMA_SESSION_ENCRYPT;

        return Esys_TRSess_SetAttributes(op->ctx, op->session, TPMA_SESSION_CONTINUESESSION | direction, mask) ==
               TSS2_RC_SUCCESS ? 0 : -EIO;
}

bool tpm_pin_valid(const char *pin) {
        return pin_valid(pin);
}

static bool derivation_valid(const TpmKey *key) {
        return key->kdf == TPM_KDF_PBKDF2_SHA256 && key->iterations >= TPM_ITERATIONS_MIN &&
               key->iterations <= TPM_ITERATIONS_MAX;
}

/* Reserve EACCES for refusal of the PIN by the TPM. */
static int local_error(int r) {
        return r == -EACCES ? -EIO : r;
}

static int derive_auth(Operation *op, const TpmKey *key, const char *pin) {
        TPM2B_AUTH *auth;

        if (!tpm_pin_valid(pin) || !derivation_valid(key))
                return -EINVAL;

        if (!op->sensitive) {
                op->sensitive = mmap(NULL, sizeof(*op->sensitive), PROT_READ | PROT_WRITE,
                                     MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
                if (op->sensitive == MAP_FAILED) {
                        op->sensitive = NULL;
                        return local_error(-errno);
                }
                if (mlock(op->sensitive, sizeof(*op->sensitive)) < 0 ||
                    madvise(op->sensitive, sizeof(*op->sensitive), MADV_DONTDUMP) < 0)
                        return local_error(-errno);
        } else
                explicit_bzero(op->sensitive, sizeof(*op->sensitive));

        auth = &op->sensitive->sensitive.userAuth;
        auth->size = 32;
        if (PKCS5_PBKDF2_HMAC(pin, (int) strlen(pin), key->salt, sizeof(key->salt), key->iterations,
                              EVP_sha256(), auth->size, auth->buffer) != 1)
                return -EIO;
        return 0;
}

static int public_key(const TPMT_PUBLIC *pub, uint8_t der[128], size_t *ret_size) {
        const TPM2B_ECC_PARAMETER *x = &pub->unique.ecc.x, *y = &pub->unique.ecc.y;
        uint8_t point[65] = { 4 };
        char curve[] = "prime256v1";
        OSSL_PARAM params[] = {
                OSSL_PARAM_utf8_string(OSSL_PKEY_PARAM_GROUP_NAME, curve, 0),
                OSSL_PARAM_octet_string(OSSL_PKEY_PARAM_PUB_KEY, point, sizeof(point)),
                OSSL_PARAM_END,
        };
        EVP_PKEY_CTX *from, *check = NULL;
        EVP_PKEY *pk = NULL;
        int n, r = -EIO;

        if (x->size == 0 || x->size > 32 || y->size == 0 || y->size > 32)
                return -EBADMSG;
        memcpy(point + 33 - x->size, x->buffer, x->size);
        memcpy(point + 65 - y->size, y->buffer, y->size);

        from = EVP_PKEY_CTX_new_from_name(NULL, "EC", NULL);
        if (!from || EVP_PKEY_fromdata_init(from) <= 0 ||
            EVP_PKEY_fromdata(from, &pk, EVP_PKEY_PUBLIC_KEY, params) <= 0)
                goto finish;

        check = EVP_PKEY_CTX_new(pk, NULL);
        if (!check || EVP_PKEY_public_check(check) != 1)
                goto finish;

        n = i2d_PUBKEY(pk, NULL);
        if (n <= 0 || n > 128 || i2d_PUBKEY(pk, &der) != n)
                goto finish;
        *ret_size = (size_t) n;
        r = 0;
finish:
        EVP_PKEY_CTX_free(check);
        EVP_PKEY_free(pk);
        EVP_PKEY_CTX_free(from);
        return r;
}

static bool child_valid(const TPMT_PUBLIC *pub, bool check) {
        const TPMS_ECC_PARMS *p = &pub->parameters.eccDetail;

        if (pub->authPolicy.size != 0 || pub->nameAlg != TPM2_ALG_SHA256)
                return false;
        if (check)
                return pub->type == TPM2_ALG_KEYEDHASH && pub->objectAttributes == COMMON_ATTRIBUTES &&
                       pub->parameters.keyedHashDetail.scheme.scheme == TPM2_ALG_NULL;

        return pub->type == TPM2_ALG_ECC && pub->objectAttributes == SIGN_ATTRIBUTES &&
               p->symmetric.algorithm == TPM2_ALG_NULL && p->curveID == TPM2_ECC_NIST_P256 &&
               p->kdf.scheme == TPM2_ALG_NULL && p->scheme.scheme == TPM2_ALG_ECDSA &&
               p->scheme.details.ecdsa.hashAlg == TPM2_ALG_SHA256;
}

int tpm_key_validate(TpmKey *key, bool check) {
        int r;

        if (!derivation_valid(key) || key->wrapped.size == 0 || key->wrapped.size > sizeof(key->wrapped.buffer) ||
            !srk_valid(&key->parent_public.publicArea) ||
            !child_valid(&key->public.publicArea, check))
                return -EBADMSG;
        r = name_verify(&key->parent_public.publicArea, &key->parent);
        if (r < 0)
                return r;
        r = name_verify(&key->public.publicArea, &key->name);
        if (r < 0)
                return r;

        key->der_size = 0;
        if (check)
                return 0;
        return public_key(&key->public.publicArea, key->der, &key->der_size);
}

static int load_child(Operation *op, const TpmKey *key, TPM2B_NAME *ret_name) {
        TPM2B_PUBLIC *public = NULL;
        TPM2B_NAME *name = NULL;
        TSS2_RC rc;
        int r;

        r = protect_parameters(op, 0);
        if (r < 0)
                return r;
        rc = Esys_Load(op->ctx, op->srk, op->session, ESYS_TR_NONE, ESYS_TR_NONE,
                       &key->wrapped, &key->public, &op->child);
        if (rc == (TPM2_RC_INTEGRITY | TPM2_RC_P | TPM2_RC_1))
                return -EXDEV;
        if (rc != TSS2_RC_SUCCESS)
                return -EIO;

        if (Esys_ReadPublic(op->ctx, op->child, ESYS_TR_NONE, ESYS_TR_NONE, ESYS_TR_NONE,
                            &public, &name, NULL) != TSS2_RC_SUCCESS)
                return -EIO;
        r = name_verify(&public->publicArea, name);
        if (r >= 0)
                r = name_verify(&key->public.publicArea, name);
        if (r >= 0 && !ret_name && !name_equal(name, &key->name))
                r = -EBADMSG;
        else if (r >= 0 && ret_name)
                *ret_name = *name;
        Esys_Free(name);
        Esys_Free(public);
        return r;
}

static int authorization_result(TSS2_RC rc) {
        if (rc == TSS2_RC_SUCCESS)
                return 0;
        if (rc == TPM2_RC_LOCKOUT)
                return -ENOLCK;
        if (rc == (TPM2_RC_AUTH_FAIL | TPM2_RC_S | TPM2_RC_1) ||
            rc == (TPM2_RC_BAD_AUTH | TPM2_RC_S | TPM2_RC_1))
                return -EACCES;
        return -EIO;
}

static int check_authorization(Operation *op) {
        TPM2B_SENSITIVE_DATA *data = NULL;
        int r;

        if (Esys_TR_SetAuth(op->ctx, op->child, &op->sensitive->sensitive.userAuth) != TSS2_RC_SUCCESS)
                return -EIO;
        r = protect_parameters(op, TPMA_SESSION_ENCRYPT);
        if (r < 0)
                return r;
        r = authorization_result(Esys_Unseal(op->ctx, op->child, op->session, ESYS_TR_NONE, ESYS_TR_NONE, &data));
        if (r < 0)
                return r;
        r = data->size == 32 ? 0 : -EBADMSG;
        explicit_bzero(data, sizeof(*data));
        Esys_Free(data);
        return r;
}

static int new_auth(Operation *op, TpmKey *key, const char *pin) {
        key->kdf = TPM_KDF_PBKDF2_SHA256;
        key->iterations = TPM_ITERATIONS_DEFAULT;
        if (RAND_bytes(key->salt, sizeof key->salt) != 1)
                return -EIO;
        return derive_auth(op, key, pin);
}

static int make_child(Operation *op, bool check, const char *pin, TpmKey *key) {
        TPM2B_PRIVATE *wrapped = NULL;
        TPM2B_PUBLIC *public = NULL;
        int r;

        key->parent = op->parent;
        key->parent_public = op->parent_public;
        r = new_auth(op, key, pin);
        if (r < 0)
                return r;
        if (check) {
                TPM2B_SENSITIVE_DATA *data = &op->sensitive->sensitive.data;

                data->size = 32;
                if (RAND_priv_bytes(data->buffer, data->size) != 1)
                        return -EIO;
        }

        r = protect_parameters(op, TPMA_SESSION_DECRYPT);
        if (r < 0)
                return r;

        if (Esys_Create(op->ctx, op->srk, op->session, ESYS_TR_NONE, ESYS_TR_NONE,
                        op->sensitive, check ? &check_template : &signing_template,
                        &(TPM2B_DATA) {}, &(TPML_PCR_SELECTION) {},
                        &wrapped, &public, NULL, NULL, NULL) != TSS2_RC_SUCCESS)
                return -EIO;
        key->wrapped = *wrapped;
        key->public = *public;
        explicit_bzero(wrapped, sizeof(*wrapped));
        Esys_Free(wrapped);
        Esys_Free(public);

        if (!child_valid(&key->public.publicArea, check))
                return -EBADMSG;
        r = load_child(op, key, &key->name);
        if (r < 0)
                return r;
        if (check)
                return check_authorization(op);
        return public_key(&key->public.publicArea, key->der, &key->der_size);
}

int tpm_get_property(ESYS_CONTEXT *ctx, TPM2_PT property, uint32_t *ret) {
        TPMS_CAPABILITY_DATA *cap = NULL;
        TPML_TAGGED_TPM_PROPERTY *p;
        int r = -EIO;

        if (Esys_GetCapability(ctx, ESYS_TR_NONE, ESYS_TR_NONE, ESYS_TR_NONE, TPM2_CAP_TPM_PROPERTIES,
                               property, 1, NULL, &cap) != TSS2_RC_SUCCESS)
                return -EIO;
        p = &cap->data.tpmProperties;
        if (cap->capability == TPM2_CAP_TPM_PROPERTIES && p->count == 1 && p->tpmProperty[0].property == property) {
                *ret = p->tpmProperty[0].value;
                r = 0;
        }
        Esys_Free(cap);
        return r;
}

int tpm_read_parent(ESYS_CONTEXT *ctx, TPM2B_NAME *ret) {
        Operation op;
        int r;

        r = read_parent(&op, ctx, NULL);
        if (r >= 0)
                *ret = op.parent;
        return operation_done(&op, r);
}

int tpm_read_protection(ESYS_CONTEXT *ctx, TpmPolicy *ret, uint32_t *ret_flags) {
        if (tpm_get_property(ctx, TPM2_PT_PERMANENT, ret_flags) < 0 ||
            tpm_get_property(ctx, TPM2_PT_MAX_AUTH_FAIL, &ret->maximum) < 0 ||
            tpm_get_property(ctx, TPM2_PT_LOCKOUT_INTERVAL, &ret->interval) < 0 ||
            tpm_get_property(ctx, TPM2_PT_LOCKOUT_RECOVERY, &ret->recovery) < 0)
                return -EIO;
        return 0;
}

bool tpm_parameters_valid(const TpmPolicy *current) {
        return current->maximum >= 1 && current->maximum <= 32 &&
               current->interval >= 300 && current->interval <= 86400 &&
               current->recovery >= 300 && current->recovery <= 86400;
}

int tpm_check_protection(const TpmPolicy *current, uint32_t flags) {
        if (flags & TPMA_PERMANENT_INLOCKOUT)
                return -ENOLCK;
        if (!(flags & TPMA_PERMANENT_LOCKOUTAUTHSET) || !tpm_parameters_valid(current))
                return -EOPNOTSUPP;
        return 0;
}

static int check_protection(ESYS_CONTEXT *ctx, const TpmPolicy *policy) {
        TpmPolicy current = {};
        uint32_t flags;
        int r;

        r = tpm_read_protection(ctx, &current, &flags);
        if (r < 0)
                return r;
        r = tpm_check_protection(&current, flags);
        if (r < 0)
                return r;
        if (policy && (policy->maximum != current.maximum ||
                       policy->interval != current.interval || policy->recovery != current.recovery))
                return -EOPNOTSUPP;
        return 0;
}

static int check_device(ESYS_CONTEXT *ctx, TpmDevice *device, const TpmKey *expected, TpmKey *ret) {
        TpmPolicy policy = {};
        Operation op;
        int r;

        r = read_parent(&op, ctx, expected);
        if (r == -ENOKEY)
                r = -EXDEV;
        if (r >= 0)
                r = device->policy(&policy);
        if (r >= 0 && !name_equal(&op.parent, &policy.parent))
                r = -EXDEV;
        if (r >= 0)
                r = check_protection(ctx, &policy);
        if (r >= 0) {
                ret->parent = op.parent;
                ret->parent_public = op.parent_public;
        }
        return operation_done(&op, r);
}

static int create_object(ESYS_CONTEXT *ctx, const TpmKey *parent, bool check, const char *pin, TpmKey *ret) {
        TpmKey key = {};
        Operation op;
        int r;

        if (!parent) {
                r = check_protection(ctx, NULL);
                if (r < 0)
                        return r;
        }
        r = operation_start(&op, ctx, parent);
        if (r >= 0)
                r = make_child(&op, check, pin, &key);
        r = operation_done(&op, r);
        if (r >= 0)
                *ret = key;
        explicit_bzero(&key, sizeof(key));
        return r;
}

static int create_key(ESYS_CONTEXT *ctx, const TpmKey *check, const char *pin, TpmKey *ret_key) {
        Operation op;
        int r;

        if (!child_valid(&check->public.publicArea, true))
                return -EBADMSG;
        r = operation_start(&op, ctx, check);
        if (r >= 0)
                r = load_child(&op, check, NULL);
        if (r >= 0)
                r = derive_auth(&op, check, pin);
        if (r >= 0)
                r = check_authorization(&op);
        r = operation_done(&op, r);
        if (r < 0)
                return r;

        return create_object(ctx, check, false, pin, ret_key);
}

static int change_auth(Operation *op, TPM2B_PRIVATE *ret) {
        TPM2B_PRIVATE *wrapped = NULL;
        int r;

        r = protect_parameters(op, TPMA_SESSION_DECRYPT | TPMA_SESSION_ENCRYPT);
        if (r < 0)
                return r;
        r = authorization_result(Esys_ObjectChangeAuth(op->ctx, op->child, op->srk, op->session,
                                                       ESYS_TR_NONE, ESYS_TR_NONE,
                                                       &op->sensitive->sensitive.userAuth, &wrapped));
        if (r < 0)
                return r;
        if (ret)
                *ret = *wrapped;
        explicit_bzero(wrapped, sizeof *wrapped);
        Esys_Free(wrapped);
        return 0;
}

static int change_object(ESYS_CONTEXT *ctx, TpmKey *key, bool check, const char *old_pin, const char *new_pin) {
        TPM2B_SENSITIVE_CREATE *sensitive;
        Operation op;
        int r;

        r = tpm_key_validate(key, check);
        if (r < 0)
                return r;
        r = operation_start(&op, ctx, key);
        if (r >= 0)
                r = load_child(&op, key, NULL);
        if (r >= 0)
                r = derive_auth(&op, key, old_pin);
        if (r >= 0 && Esys_TR_SetAuth(ctx, op.child, &op.sensitive->sensitive.userAuth) != TSS2_RC_SUCCESS)
                r = -EIO;
        if (r >= 0)
                r = new_auth(&op, key, new_pin);
        if (r >= 0)
                r = change_auth(&op, &key->wrapped);
        if (r < 0)
                return operation_done(&op, check ? r : local_error(r));

        /* Keep the new authorization in its locked mapping across the reload. */
        sensitive = op.sensitive;
        op.sensitive = NULL;
        r = operation_done(&op, r);
        if (r < 0) {
                sensitive_free(sensitive);
                return r;
        }

        r = operation_start(&op, ctx, key);
        op.sensitive = sensitive;
        if (r >= 0)
                r = load_child(&op, key, NULL);
        if (r >= 0 && check)
                r = check_authorization(&op);
        else if (r >= 0) {
                /* Check the replacement authorization without producing a signature.
                 * ObjectChangeAuth returns a new blob and does not alter the loaded object. */
                if (Esys_TR_SetAuth(ctx, op.child, &op.sensitive->sensitive.userAuth) != TSS2_RC_SUCCESS)
                        r = -EIO;
                else
                        r = change_auth(&op, NULL);
        }
        return operation_done(&op, local_error(r));
}

static int change_keys(ESYS_CONTEXT *ctx, TpmKey *keys, size_t n_keys, const char *old_pin, const char *new_pin) {
        int r;

        r = check_protection(ctx, NULL);
        if (r < 0)
                return r;

        /* Changing the check object first authorizes the old PIN exactly once. */
        for (size_t i = 0; i < n_keys; i++) {
                r = change_object(ctx, keys + i, i == 0, old_pin, new_pin);
                if (r < 0)
                        return r;
        }
        return 0;
}

static int encode_signature(const TpmKey *key, const uint8_t digest[32], const TPMT_SIGNATURE *signature,
                            uint8_t sig[80], size_t *ret_size) {
        const TPMS_SIGNATURE_ECDSA *ecdsa = &signature->signature.ecdsa;
        const uint8_t *p = key->der;
        uint8_t buf[80], *q = buf;
        EVP_PKEY_CTX *verify = NULL;
        EVP_PKEY *pub = NULL;
        ECDSA_SIG *s = NULL;
        BIGNUM *x, *y;
        int n, r = -EIO;

        if (signature->sigAlg != TPM2_ALG_ECDSA || ecdsa->hash != TPM2_ALG_SHA256 ||
            ecdsa->signatureR.size > 32 || ecdsa->signatureS.size > 32 ||
            key->der_size == 0 || key->der_size > sizeof(key->der))
                return -EBADMSG;

        s = ECDSA_SIG_new();
        if (!s)
                return -ENOMEM;
        x = BN_bin2bn(ecdsa->signatureR.buffer, ecdsa->signatureR.size, NULL);
        y = BN_bin2bn(ecdsa->signatureS.buffer, ecdsa->signatureS.size, NULL);
        if (!x || !y || ECDSA_SIG_set0(s, x, y) != 1) {
                BN_free(x);
                BN_free(y);
                goto finish;
        }

        n = i2d_ECDSA_SIG(s, NULL);
        if (n <= 0 || (size_t) n > sizeof(buf) || i2d_ECDSA_SIG(s, &q) != n)
                goto finish;
        pub = d2i_PUBKEY(NULL, &p, (long) key->der_size);
        if (!pub || p != key->der + key->der_size)
                goto finish;
        verify = EVP_PKEY_CTX_new(pub, NULL);
        if (!verify || EVP_PKEY_verify_init(verify) <= 0 ||
            EVP_PKEY_CTX_set_signature_md(verify, EVP_sha256()) <= 0 ||
            EVP_PKEY_verify(verify, buf, n, digest, 32) != 1)
                goto finish;
        memcpy(sig, buf, n);
        *ret_size = n;
        r = 0;
finish:
        EVP_PKEY_CTX_free(verify);
        EVP_PKEY_free(pub);
        ECDSA_SIG_free(s);
        return r;
}

static int sign_digest(ESYS_CONTEXT *ctx, const TpmKey *key, const char *pin, const uint8_t digest[32],
                       uint8_t sig[80], size_t *ret_size) {
        const TPMT_TK_HASHCHECK validation = { .tag = TPM2_ST_HASHCHECK, .hierarchy = TPM2_RH_NULL };
        const TPMT_SIG_SCHEME scheme = { .scheme = TPM2_ALG_NULL };
        TPM2B_DIGEST hash = { .size = 32 };
        TPMT_SIGNATURE *signature = NULL;
        Operation op;
        int r;

        *ret_size = 0;
        if (!child_valid(&key->public.publicArea, false))
                return -EBADMSG;
        memcpy(hash.buffer, digest, hash.size);

        r = operation_start(&op, ctx, key);
        if (r >= 0)
                r = load_child(&op, key, NULL);
        if (r >= 0)
                r = derive_auth(&op, key, pin);
        if (r >= 0 && Esys_TR_SetAuth(ctx, op.child, &op.sensitive->sensitive.userAuth) != TSS2_RC_SUCCESS)
                r = -EIO;
        if (r >= 0)
                r = protect_parameters(&op, TPMA_SESSION_DECRYPT);
        if (r >= 0)
                r = authorization_result(Esys_Sign(ctx, op.child, op.session, ESYS_TR_NONE, ESYS_TR_NONE,
                                                   &hash, &scheme, &validation, &signature));
        r = operation_done(&op, r);
        if (r >= 0)
                r = encode_signature(key, digest, signature, sig, ret_size);
        Esys_Free(signature);
        return r;
}

struct TpmWorker {
        TpmDevice *device;
        TpmResult *result;
        TpmKey *keys;
        size_t n_keys;
        void (*done)(const TpmResult*, void*);
        void *userdata;
        int pidfd;
        pid_t pid;
        sd_event_source *watch, *fallback;
        bool sign, cancelled;
};

static size_t result_size(const TpmWorker *w) {
        return sizeof *w->result + w->n_keys * sizeof *w->keys;
}

static TpmKey *replacement_keys(TpmWorker *w) {
        return (TpmKey*) (w->result + 1);
}

static void worker_free(TpmWorker *w) {
        sd_event_source_unref(w->watch);
        sd_event_source_unref(w->fallback);
        if (w->pidfd >= 0)
                close(w->pidfd);
        explicit_bzero(w->result, result_size(w));
        munmap(w->result, result_size(w));
        free(w);
}

static void worker_done(void *userdata) {
        TpmWorker *w = userdata;

        if (w->result->error >= 0 && w->sign &&
            (w->result->size == 0 || w->result->size > sizeof w->result->signature))
                w->result->error = -EBADMSG;
        if (w->cancelled || w->result->error < 0) {
                int error = w->cancelled ? -ECANCELED : w->result->error;

                explicit_bzero(w->result, result_size(w));
                w->result->error = error;
        } else if (w->n_keys > 0)
                memcpy(w->keys, replacement_keys(w), w->n_keys * sizeof *w->keys);
        w->done(w->result, w->userdata);
        worker_free(w);
}

void tpm_worker_cancel(TpmWorker *w) {
        w->cancelled = true;
        if (w->pidfd >= 0)
                (void) pidfd_send_signal(w->pidfd, SIGKILL, NULL, 0);
}

static int on_worker_exit(sd_event_source *s, int fd, uint32_t events, void *userdata) {
        TpmWorker *w = userdata;
        siginfo_t si = {};
        int r;

        do
                r = waitid(P_PIDFD, fd, &si, WEXITED | WNOHANG);
        while (r < 0 && errno == EINTR);
        if (r >= 0 && si.si_pid == 0)
                return 0;

        w->watch = sd_event_source_unref(w->watch);
        close(w->pidfd);
        w->pidfd = -1;
        if (r < 0 || si.si_code != CLD_EXITED || si.si_status != EXIT_SUCCESS)
                w->result->error = -EIO;
        if (w->device->drain)
                w->device->drain(w->device, &si, worker_done, w);
        else
                worker_done(w);
        return 0;
}

/* If pidfd setup fails, the child cannot pass the start barrier. Retain
 * the slot until it has exited, even when no more fds are available. */
static int on_start_failure(sd_event_source *s, uint64_t usec, void *userdata) {
        TpmWorker *w = userdata;
        siginfo_t si = {};
        int r;

        do
                r = waitid(P_PID, w->pid, &si, WEXITED | WNOHANG);
        while (r < 0 && errno == EINTR);
        if (r >= 0 && si.si_pid == 0) {
                r = sd_event_source_set_time_relative(s, 50000);
                if (r < 0)
                        return r;
                return sd_event_source_set_enabled(s, SD_EVENT_ONESHOT);
        }

        worker_done(w);
        return 0;
}

/* ESAPI retains the object authorization in the HMAC session value.
 * A separate process limits its lifetime to one operation. */
static void run_worker(TpmWorker *w, int keep, int gate, pid_t parent, const TpmKey *key,
                       const char *pin, const uint8_t *digest, const char *new_pin) {
        TpmDevice *device = w->device;
        TpmResult *result = w->result;
        TSS2_TCTI_CONTEXT *tcti = NULL;
        ESYS_CONTEXT *ctx = NULL;
        char c;

        if (prctl(PR_SET_PDEATHSIG, SIGKILL) < 0 || getppid() != parent ||
            recv(gate, &c, 1, 0) != 1)
                _exit(EXIT_FAILURE);

        close(gate);
        if ((keep > 3 && close_range(3, keep - 1, 0) < 0) ||
            close_range(keep >= 3 ? (unsigned) keep + 1 : 3, ~0U, 0) < 0)
                _exit(EXIT_FAILURE);

        if ((pin && mlock(pin, strlen(pin) + 1) < 0) || (new_pin && mlock(new_pin, strlen(new_pin) + 1) < 0) ||
            device->open(device, &tcti) < 0 || !tcti ||
            Esys_Initialize(&ctx, tcti, NULL) != TSS2_RC_SUCCESS)
                _exit(EXIT_FAILURE);
        TpmKey approved_parent = {};

        if (device->policy) {
                result->error = check_device(ctx, device, w->n_keys > 0 ? replacement_keys(w) : key, &approved_parent);
                if (result->error < 0)
                        goto finish;
        }
        if (!pin) {
                result->error = device->policy ? 0 : check_protection(ctx, NULL);
                result->key = approved_parent;
        } else if (w->n_keys > 0)
                result->error = change_keys(ctx, replacement_keys(w), w->n_keys, pin, new_pin);
        else if (digest)
                result->error = sign_digest(ctx, key, pin, digest, result->signature, &result->size);
        else if (key)
                result->error = create_key(ctx, key, pin, &result->key);
        else
                result->error = create_object(ctx, device->policy ? &approved_parent : NULL, true, pin, &result->key);
finish:
        Esys_Finalize(&ctx);
        Tss2_Tcti_Finalize(tcti);
        free(tcti);
        _exit(EXIT_SUCCESS);
}

static int worker_start(sd_event *event, TpmDevice *device, const TpmKey *key, const char *pin, const uint8_t *digest,
                        TpmKey *keys, size_t n_keys, const char *new_pin,
                        void (*done)(const TpmResult*, void*), void *userdata, TpmWorker **ret) {
        int gate[2], keep = -1, r;
        pid_t parent = getpid();
        TpmWorker *w;

        if (!device || !device->open || (pin && !tpm_pin_valid(pin)) || !done || !ret)
                return -EINVAL;

        w = calloc(1, sizeof *w);
        if (!w)
                return -ENOMEM;
        *w = (TpmWorker) {
                .device = device,
                .keys = keys,
                .n_keys = n_keys,
                .done = done,
                .userdata = userdata,
                .pidfd = -1,
                .sign = digest != NULL,
        };

        w->result = mmap(NULL, result_size(w), PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
        if (w->result == MAP_FAILED) {
                r = -errno;
                free(w);
                return local_error(r);
        }
        w->result->error = -EIO;
        if (mlock(w->result, result_size(w)) < 0 ||
            madvise(w->result, result_size(w), MADV_DONTDUMP) < 0) {
                r = -errno;
                goto fail;
        }
        if (n_keys > 0)
                memcpy(replacement_keys(w), keys, n_keys * sizeof *keys);
        r = sd_event_add_time_relative(event, &w->fallback, CLOCK_BOOTTIME, 0, 1, on_start_failure, w);
        if (r < 0)
                goto fail;
        if (socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, gate) < 0) {
                r = -errno;
                goto fail;
        }
        if (device->prepare) {
                r = device->prepare(device, &keep);
                if (r < 0) {
                        close(gate[0]);
                        close(gate[1]);
                        goto fail;
                }
        }

        w->pid = fork();
        if (w->pid == 0) {
                close(gate[0]);
                run_worker(w, keep, gate[1], parent, key, pin, digest, new_pin);
        }
        r = -errno;
        close(gate[1]);
        if (w->pid < 0) {
                close(gate[0]);
                if (device->release)
                        device->release(device, event, -1);
                goto fail;
        }

        w->pidfd = pidfd_open(w->pid, 0);
        if (w->pidfd >= 0 &&
            sd_event_add_io(event, &w->watch, w->pidfd, EPOLLIN, on_worker_exit, w) >= 0) {
                w->fallback = sd_event_source_unref(w->fallback);
                if (device->release)
                        device->release(device, event, w->pid);
                if (send(gate[0], "1", 1, MSG_NOSIGNAL) != 1)
                        tpm_worker_cancel(w);
        } else if (device->release)
                device->release(device, event, -1);
        close(gate[0]);
        *ret = w;
        return 0;

fail:
        worker_free(w);
        return local_error(r);
}

int tpm_worker_start(sd_event *event, TpmDevice *device, const TpmKey *key, const char *pin, const uint8_t *digest,
                     void (*done)(const TpmResult*, void*), void *userdata, TpmWorker **ret) {
        if (!key || !pin)
                return -EINVAL;
        return worker_start(event, device, key, pin, digest, NULL, 0, NULL, done, userdata, ret);
}

int tpm_check_start(sd_event *event, TpmDevice *device,
                    void (*done)(const TpmResult*, void*), void *userdata, TpmWorker **ret) {
        return worker_start(event, device, NULL, NULL, NULL, NULL, 0, NULL, done, userdata, ret);
}

int tpm_enroll_start(sd_event *event, TpmDevice *device, const char *pin,
                     void (*done)(const TpmResult*, void*), void *userdata, TpmWorker **ret) {
        if (!pin)
                return -EINVAL;
        return worker_start(event, device, NULL, pin, NULL, NULL, 0, NULL, done, userdata, ret);
}

int tpm_change_start(sd_event *event, TpmDevice *device, TpmKey *keys, size_t n_keys,
                     const char *old_pin, const char *new_pin,
                     void (*done)(const TpmResult*, void*), void *userdata, TpmWorker **ret) {
        if (!keys || n_keys == 0 || n_keys > 257 || !old_pin || !tpm_pin_valid(new_pin))
                return -EINVAL;
        return worker_start(event, device, NULL, old_pin, NULL, keys, n_keys, new_pin, done, userdata, ret);
}
