/* SPDX-License-Identifier: LGPL-2.1-or-later */

#undef NDEBUG
#include <assert.h>
#include <errno.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

#include <openssl/evp.h>
#include <tss2/tss2_mu.h>
#include <tss2/tss2_tcti_swtpm.h>

#include "test-tpm.h"

static ESYS_CONTEXT *public_source;
static bool change_point;
static ESYS_TR authorized = ESYS_TR_NONE;

TSS2_RC __real_Esys_ReadPublic(ESYS_CONTEXT *ctx, ESYS_TR handle, ESYS_TR s1, ESYS_TR s2, ESYS_TR s3,
                                TPM2B_PUBLIC **public, TPM2B_NAME **name, TPM2B_NAME **qualified);
TSS2_RC __real_Esys_TR_SetAuth(ESYS_CONTEXT *ctx, ESYS_TR handle, const TPM2B_AUTH *auth);
TSS2_RC __real_Esys_FlushContext(ESYS_CONTEXT *ctx, ESYS_TR handle);

static void change_unique(TPMT_PUBLIC *p) {
        if (p->type == TPM2_ALG_RSA)
                p->unique.rsa.buffer[0] ^= 1;
        else {
                assert(p->type == TPM2_ALG_ECC);
                p->unique.ecc.x.buffer[0] ^= 1;
        }
}

TSS2_RC __wrap_Esys_ReadPublic(ESYS_CONTEXT *ctx, ESYS_TR handle, ESYS_TR s1, ESYS_TR s2, ESYS_TR s3,
                               TPM2B_PUBLIC **public, TPM2B_NAME **name, TPM2B_NAME **qualified) {
        ESYS_TR srk;
        TSS2_RC rc;

        if (!public_source) {
                rc = __real_Esys_ReadPublic(ctx, handle, s1, s2, s3, public, name, qualified);
                if (rc == TSS2_RC_SUCCESS && change_point)
                        change_unique(&(*public)->publicArea);
                return rc;
        }

        /* Return the enrolled public area without changing the ESYS object used for salting. */
        assert(Esys_TR_FromTPMPublic(public_source, 0x81000001, ESYS_TR_NONE, ESYS_TR_NONE,
                                     ESYS_TR_NONE, &srk) == TSS2_RC_SUCCESS);
        rc = __real_Esys_ReadPublic(public_source, srk, s1, s2, s3, public, name, qualified);
        assert(Esys_TR_Close(public_source, &srk) == TSS2_RC_SUCCESS);
        return rc;
}

TSS2_RC __wrap_Esys_TR_SetAuth(ESYS_CONTEXT *ctx, ESYS_TR handle, const TPM2B_AUTH *auth) {
        TSS2_RC rc = __real_Esys_TR_SetAuth(ctx, handle, auth);

        if (rc == TSS2_RC_SUCCESS && handle != ESYS_TR_RH_LOCKOUT && auth && auth->size == 32)
                authorized = memcmp(auth->buffer, (uint8_t[32]) {}, 32) == 0 ? ESYS_TR_NONE : handle;
        return rc;
}

TSS2_RC __wrap_Esys_FlushContext(ESYS_CONTEXT *ctx, ESYS_TR handle) {
        assert(authorized != handle);
        return __real_Esys_FlushContext(ctx, handle);
}

void test_tpm_parent(TestTpm *enrolled, TestTpm *other, const TpmKey *check, const char *pin) {
        TpmKey key;

        assert(tpm_create(&other->device, check, pin, &key) == -ENOKEY);
        assert(test_tpm_idle(other) == 0);
        public_source = enrolled->ctx;
        assert(tpm_enroll(&other->device, pin, &key) == -ENOKEY);
        assert(tpm_create(&other->device, check, pin, &key) == -ENOKEY);
        public_source = NULL;
        change_point = true;
        assert(tpm_enroll(&other->device, pin, &key) == -ENOKEY);
        change_point = false;
        assert(test_tpm_idle(other) == 0);
        assert(test_tpm_idle(enrolled) == 0);
}

void test_tpm_isolation(TestTpm *tpm, const TpmKey *key, const char *pin) {
        const TPMT_SYM_DEF symmetric = { .algorithm = TPM2_ALG_NULL };
        ESYS_TR srk, session, child;
        uint8_t signature[80];
        size_t size;

        assert(Esys_TR_FromTPMPublic(tpm->ctx, 0x81000001, ESYS_TR_NONE, ESYS_TR_NONE,
                                     ESYS_TR_NONE, &srk) == TSS2_RC_SUCCESS);
        assert(Esys_Load(tpm->ctx, srk, ESYS_TR_PASSWORD, ESYS_TR_NONE, ESYS_TR_NONE,
                         &key->wrapped, &key->public, &child) == TSS2_RC_SUCCESS);
        assert(Esys_TR_Close(tpm->ctx, &srk) == TSS2_RC_SUCCESS);
        assert(Esys_StartAuthSession(tpm->ctx, ESYS_TR_NONE, ESYS_TR_NONE, ESYS_TR_NONE, ESYS_TR_NONE,
                                     ESYS_TR_NONE, NULL, TPM2_SE_HMAC, &symmetric, TPM2_ALG_SHA256,
                                     &session) == TSS2_RC_SUCCESS);

        test_tpm_fail_worker(tpm, BEFORE_LOAD_REPLY, true);
        assert(tpm_sign(&tpm->device, key, pin, (uint8_t[32]) {}, signature, &size) == -EIO);
        assert(size == 0);

        assert(Esys_FlushContext(tpm->ctx, child) == TSS2_RC_SUCCESS);
        assert(Esys_FlushContext(tpm->ctx, session) == TSS2_RC_SUCCESS);
        assert(test_tpm_idle(tpm) == 0);
}

static int create_srk(ESYS_CONTEXT *ctx, TPMI_ALG_PUBLIC type, bool changed, bool supported) {
        const TPMT_SYM_DEF_OBJECT symmetric = {
                .algorithm = TPM2_ALG_AES,
                .keyBits.aes = 128,
                .mode.aes = TPM2_ALG_CFB,
        };
        TPM2B_PUBLIC template = {
                .publicArea = {
                        .type = type,
                        .nameAlg = TPM2_ALG_SHA256,
                        .objectAttributes = TPMA_OBJECT_FIXEDTPM | TPMA_OBJECT_FIXEDPARENT |
                                            TPMA_OBJECT_SENSITIVEDATAORIGIN | TPMA_OBJECT_USERWITHAUTH |
                                            TPMA_OBJECT_NODA | TPMA_OBJECT_DECRYPT | TPMA_OBJECT_RESTRICTED,
                },
        };
        ESYS_TR transient, persistent;
        TSS2_RC rc;
        int r;

        if (type == TPM2_ALG_RSA) {
                template.publicArea.parameters.rsaDetail = (TPMS_RSA_PARMS) {
                        .symmetric = symmetric,
                        .scheme.scheme = TPM2_ALG_NULL,
                        .keyBits = 2048,
                };
                if (changed) {
                        template.publicArea.unique.rsa.size = 256;
                        template.publicArea.unique.rsa.buffer[0] = 1;
                }
        } else {
                assert(type == TPM2_ALG_ECC);
                template.publicArea.parameters.eccDetail = (TPMS_ECC_PARMS) {
                        .symmetric = symmetric,
                        .scheme.scheme = TPM2_ALG_NULL,
                        .curveID = TPM2_ECC_NIST_P256,
                        .kdf.scheme = TPM2_ALG_NULL,
                };
                if (changed) {
                        template.publicArea.unique.ecc.x.size = 32;
                        template.publicArea.unique.ecc.y.size = 32;
                        template.publicArea.unique.ecc.x.buffer[0] = 1;
                }
        }
        if (!supported)
                template.publicArea.objectAttributes &= ~TPMA_OBJECT_NODA;
        rc = Esys_CreatePrimary(ctx, ESYS_TR_RH_OWNER, ESYS_TR_PASSWORD, ESYS_TR_NONE, ESYS_TR_NONE,
                                &(TPM2B_SENSITIVE_CREATE) {}, &template, &(TPM2B_DATA) {},
                                &(TPML_PCR_SELECTION) {}, &transient, NULL, NULL, NULL, NULL);
        if (rc != TSS2_RC_SUCCESS)
                return -EIO;

        rc = Esys_EvictControl(ctx, ESYS_TR_RH_OWNER, transient, ESYS_TR_PASSWORD, ESYS_TR_NONE, ESYS_TR_NONE,
                               0x81000001, &persistent);
        r = rc == TSS2_RC_SUCCESS && Esys_TR_Close(ctx, &persistent) == TSS2_RC_SUCCESS ? 0 : -EIO;
        if (Esys_FlushContext(ctx, transient) != TSS2_RC_SUCCESS)
                return -EIO;
        return r;
}

static int check_property(ESYS_CONTEXT *ctx, TPM2_PT property, uint32_t mask, uint32_t expected) {
        TPMS_CAPABILITY_DATA *cap = NULL;
        TPML_TAGGED_TPM_PROPERTY *p;
        bool ok;

        if (Esys_GetCapability(ctx, ESYS_TR_NONE, ESYS_TR_NONE, ESYS_TR_NONE, TPM2_CAP_TPM_PROPERTIES,
                               property, 1, NULL, &cap) != TSS2_RC_SUCCESS)
                return -EIO;

        p = &cap->data.tpmProperties;
        ok = cap->capability == TPM2_CAP_TPM_PROPERTIES && p->count == 1 &&
             p->tpmProperty[0].property == property && (p->tpmProperty[0].value & mask) == expected;
        Esys_Free(cap);
        return ok ? 0 : -ENODEV;
}

int test_tpm_failures(TestTpm *tpm, uint32_t expected) {
        return check_property(tpm->ctx, TPM2_PT_LOCKOUT_COUNTER, UINT32_MAX, expected);
}

TPMI_ALG_PUBLIC test_tpm_parent_type(void) {
        const char *parent = getenv("TEST_KEY_PARENT");

        assert(parent && (strcmp(parent, "ecc") == 0 || strcmp(parent, "rsa") == 0));
        return strcmp(parent, "rsa") == 0 ? TPM2_ALG_RSA : TPM2_ALG_ECC;
}

static int provision(ESYS_CONTEXT *ctx) {
        TPM2B_AUTH auth = { .size = 32 };
        int r;

        if (check_property(ctx, TPM2_PT_PERMANENT, TPMA_PERMANENT_LOCKOUTAUTHSET, 0) < 0)
                return -ENODEV;
        r = create_srk(ctx, test_tpm_parent_type(), false, true);
        if (r < 0)
                return r;

        r = -EIO;
        if (getentropy(auth.buffer, auth.size) == 0 &&
            Esys_HierarchyChangeAuth(ctx, ESYS_TR_RH_LOCKOUT, ESYS_TR_PASSWORD, ESYS_TR_NONE, ESYS_TR_NONE,
                                     &auth) == TSS2_RC_SUCCESS &&
            Esys_TR_SetAuth(ctx, ESYS_TR_RH_LOCKOUT, &auth) == TSS2_RC_SUCCESS &&
            Esys_DictionaryAttackParameters(ctx, ESYS_TR_RH_LOCKOUT, ESYS_TR_PASSWORD, ESYS_TR_NONE,
                                            ESYS_TR_NONE, 8, 300, 300) == TSS2_RC_SUCCESS)
                r = 0;
        explicit_bzero(&auth, sizeof(auth));
        if (r < 0)
                return r;

        if (check_property(ctx, TPM2_PT_PERMANENT, TPMA_PERMANENT_LOCKOUTAUTHSET, TPMA_PERMANENT_LOCKOUTAUTHSET) < 0 ||
            check_property(ctx, TPM2_PT_LOCKOUT_COUNTER, UINT32_MAX, 0) < 0 ||
            check_property(ctx, TPM2_PT_MAX_AUTH_FAIL, UINT32_MAX, 8) < 0 ||
            check_property(ctx, TPM2_PT_LOCKOUT_INTERVAL, UINT32_MAX, 300) < 0 ||
            check_property(ctx, TPM2_PT_LOCKOUT_RECOVERY, UINT32_MAX, 300) < 0)
                return -ENODEV;
        return 0;
}

int test_tpm_idle(TestTpm *tpm) {
        static const TPM2_HANDLE ranges[] = {
                TPM2_TRANSIENT_FIRST,
                TPM2_LOADED_SESSION_FIRST,
                TPM2_ACTIVE_SESSION_FIRST,
        };

        for (size_t i = 0; i < sizeof(ranges) / sizeof(ranges[0]); i++) {
                TPMS_CAPABILITY_DATA *cap = NULL;
                bool empty;

                if (Esys_GetCapability(tpm->ctx, ESYS_TR_NONE, ESYS_TR_NONE, ESYS_TR_NONE,
                                       TPM2_CAP_HANDLES, ranges[i], 1, NULL, &cap) != TSS2_RC_SUCCESS)
                        return -EIO;

                empty = cap->capability == TPM2_CAP_HANDLES && cap->data.handles.count == 0;
                Esys_Free(cap);
                if (!empty)
                        return -EBUSY;
        }

        return 0;
}

void test_tpm_stop(TestTpm *tpm) {
        Esys_Finalize(&tpm->ctx);
        if (tpm->tcti) {
                Tss2_Tcti_Finalize(tpm->tcti);
                free(tpm->tcti);
                tpm->tcti = NULL;
        }
}

static int start_tpm(TestTpm *tpm, const char *path, bool setup) {
        char conf[sizeof("path=") + sizeof(((struct sockaddr_un*) NULL)->sun_path)];
        struct stat st;
        size_t size;
        int r = -EIO;

        *tpm = (TestTpm) {};
        test_tpm_init_device(tpm);
        if (!path || path[0] != '/' || strchr(path, ',') ||
            strlen(path) >= sizeof(((struct sockaddr_un*) NULL)->sun_path) ||
            lstat(path, &st) < 0 || !S_ISSOCK(st.st_mode) || st.st_uid != getuid())
                return -EINVAL;

        snprintf(conf, sizeof(conf), "path=%s", path);
        if (Tss2_Tcti_Swtpm_Init(NULL, &size, conf) != TSS2_RC_SUCCESS)
                return -EIO;
        tpm->tcti = calloc(1, size);
        if (!tpm->tcti)
                return -ENOMEM;
        if (Tss2_Tcti_Swtpm_Init(tpm->tcti, &size, conf) != TSS2_RC_SUCCESS) {
                free(tpm->tcti);
                tpm->tcti = NULL;
                return -EIO;
        }

        if (Esys_Initialize(&tpm->ctx, tpm->tcti, NULL) != TSS2_RC_SUCCESS)
                goto fail;
        r = setup ? provision(tpm->ctx) :
                check_property(tpm->ctx, TPM2_PT_PERMANENT, TPMA_PERMANENT_LOCKOUTAUTHSET, TPMA_PERMANENT_LOCKOUTAUTHSET);
        if (r < 0)
                goto fail;

        /* The provisioning context holds the lockout authorization. */
        Esys_Finalize(&tpm->ctx);
        if (Esys_Initialize(&tpm->ctx, tpm->tcti, NULL) != TSS2_RC_SUCCESS) {
                r = -EIO;
                goto fail;
        }
        r = test_tpm_idle(tpm);
        if (r >= 0)
                return 0;

fail:
        test_tpm_stop(tpm);
        return r;
}

int test_tpm_start(TestTpm *tpm, const char *path) {
        return start_tpm(tpm, path, true);
}

int test_tpm_reopen(TestTpm *tpm, const char *path) {
        return start_tpm(tpm, path, false);
}

static void worker_done(const TpmResult *result, void *userdata) {
        TpmResult *ret = userdata;

        *ret = *result;
}

static int run_worker(TpmDevice *device, const TpmKey *key, const char *pin, const uint8_t *digest,
                      TpmKey *ret_key, uint8_t *sig, size_t *ret_size) {
        TpmResult result = { .error = -EINPROGRESS };
        TpmWorker *worker;
        sd_event *event;
        int r;

        assert(sd_event_new(&event) >= 0);
        if (key)
                r = tpm_worker_start(event, device, key, pin, digest, worker_done, &result, &worker);
        else
                r = tpm_enroll_start(event, device, pin, worker_done, &result, &worker);
        if (r >= 0) {
                while (result.error == -EINPROGRESS)
                        assert(sd_event_run(event, 5000000) > 0);
                r = result.error;
        }
        if (r >= 0) {
                if (ret_key)
                        *ret_key = result.key;
                else {
                        assert(result.size > 0 && result.size <= sizeof result.signature);
                        memcpy(sig, result.signature, result.size);
                        *ret_size = result.size;
                }
        }
        explicit_bzero(&result, sizeof result);
        sd_event_unref(event);
        return r;
}

int tpm_enroll(TpmDevice *device, const char *pin, TpmKey *ret_check) {
        return run_worker(device, NULL, pin, NULL, ret_check, NULL, NULL);
}

int tpm_create(TpmDevice *device, const TpmKey *check, const char *pin, TpmKey *ret_key) {
        assert(check);
        return run_worker(device, check, pin, NULL, ret_key, NULL, NULL);
}

int tpm_sign(TpmDevice *device, const TpmKey *key, const char *pin, const uint8_t digest[32],
             uint8_t sig[80], size_t *ret_size) {
        assert(key && digest);
        *ret_size = 0;
        return run_worker(device, key, pin, digest, NULL, sig, ret_size);
}

int tpm_load(ESYS_CONTEXT *ctx, const TpmKey *key) {
        ESYS_TR parent, child;
        TSS2_RC rc;

        assert(Esys_TR_FromTPMPublic(ctx, 0x81000001, ESYS_TR_NONE, ESYS_TR_NONE, ESYS_TR_NONE,
                                     &parent) == TSS2_RC_SUCCESS);
        rc = Esys_Load(ctx, parent, ESYS_TR_PASSWORD, ESYS_TR_NONE, ESYS_TR_NONE,
                       &key->wrapped, &key->public, &child);
        assert(Esys_TR_Close(ctx, &parent) == TSS2_RC_SUCCESS);
        if (rc == (TPM2_RC_INTEGRITY | TPM2_RC_P | TPM2_RC_1))
                return -EXDEV;
        if (rc != TSS2_RC_SUCCESS)
                return -EIO;
        assert(Esys_FlushContext(ctx, child) == TSS2_RC_SUCCESS);
        return 0;
}

static void remove_srk(ESYS_CONTEXT *ctx) {
        ESYS_TR parent, removed;

        assert(Esys_TR_FromTPMPublic(ctx, 0x81000001, ESYS_TR_NONE, ESYS_TR_NONE, ESYS_TR_NONE,
                                     &parent) == TSS2_RC_SUCCESS);
        assert(Esys_EvictControl(ctx, ESYS_TR_RH_OWNER, parent, ESYS_TR_PASSWORD, ESYS_TR_NONE, ESYS_TR_NONE,
                                 0x81000001, &removed) == TSS2_RC_SUCCESS);
}

static void test_refused(TestTpm *tpm, const TpmKey *check, const TpmKey *key, const char *pin, int error) {
        TpmKey keys[] = { *check, *key };
        TpmKey created = {};
        uint8_t signature[80];
        size_t size;

        assert(tpm_create(&tpm->device, check, pin, &created) == error);
        assert(created.wrapped.size == 0);
        assert(tpm_sign(&tpm->device, key, pin, (uint8_t[32]) {}, signature, &size) == error);
        assert(size == 0 && test_tpm_idle(tpm) == 0);
        if (tpm_key_validate(keys, true) >= 0)
                assert(test_tpm_change(tpm, keys, 2, pin, pin) == error);
}

static void assert_invalid_parent(const TpmKey *check, const TPMT_PUBLIC *parent) {
        TpmKey other = *check;
        uint8_t buf[sizeof *parent];
        size_t n = 0;

        /* Keep the Name consistent with the modified public area. */
        assert(Tss2_MU_TPMT_PUBLIC_Marshal(parent, buf, sizeof buf, &n) == TSS2_RC_SUCCESS);
        other.parent_public.publicArea = *parent;
        other.parent_public.size = n;
        assert(EVP_Digest(buf, n, other.parent.name + 2, NULL, EVP_sha256(), NULL) == 1);
        assert(tpm_key_validate(&other, true) == -EBADMSG);
}

static void test_rsa_parent(TpmKey *check) {
        const TPMT_PUBLIC *parent = &check->parent_public.publicArea;
        TPMT_PUBLIC p = *parent;

        assert(parent->type == TPM2_ALG_RSA);
        assert(parent->parameters.rsaDetail.exponent == 0);
        assert(tpm_key_validate(check, true) == 0);

        p.parameters.rsaDetail.keyBits = 3072;
        assert_invalid_parent(check, &p);
        p = *parent;
        p.unique.rsa.size--;
        assert_invalid_parent(check, &p);
        p = *parent;
        p.parameters.rsaDetail.exponent = 65537;
        assert_invalid_parent(check, &p);
        p.parameters.rsaDetail.exponent = 3;
        assert_invalid_parent(check, &p);
        p = *parent;
        p.parameters.rsaDetail.scheme.scheme = TPM2_ALG_OAEP;
        p.parameters.rsaDetail.scheme.details.oaep.hashAlg = TPM2_ALG_SHA256;
        assert_invalid_parent(check, &p);
        p = *parent;
        p.objectAttributes ^= TPMA_OBJECT_NODA;
        assert_invalid_parent(check, &p);
        p = *parent;
        p.authPolicy.size = 32;
        assert_invalid_parent(check, &p);
        p = *parent;
        p.parameters.rsaDetail.symmetric.algorithm = TPM2_ALG_NULL;
        assert_invalid_parent(check, &p);
        p = *parent;
        p.parameters.rsaDetail.symmetric.keyBits.aes = 256;
        assert_invalid_parent(check, &p);
        p = *parent;
        p.parameters.rsaDetail.symmetric.mode.aes = TPM2_ALG_CBC;
        assert_invalid_parent(check, &p);
}

void test_tpm_changed_parent(TestTpm *tpm, const TpmKey *check, const TpmKey *key, const char *pin) {
        TpmKey wrong_check = *check, wrong_key = *key, enrollment = {};
        TPMI_ALG_PUBLIC type = check->parent_public.publicArea.type;

        wrong_key.name.name[2] ^= 1;
        assert(tpm_key_validate(&wrong_key, false) == -EBADMSG);
        wrong_key = *key;
        wrong_key.wrapped.size = 0;
        assert(tpm_key_validate(&wrong_key, false) == -EBADMSG);
        wrong_key = *key;
        assert(tpm_key_validate(&wrong_key, true) == -EBADMSG);
        assert(tpm_key_validate(&wrong_check, false) == -EBADMSG);
        change_unique(&wrong_check.parent_public.publicArea);
        change_unique(&wrong_key.parent_public.publicArea);
        assert(tpm_key_validate(&wrong_key, false) == -EBADMSG);
        test_refused(tpm, &wrong_check, &wrong_key, pin, -ENOKEY);
        wrong_check = *check;
        wrong_key = *key;
        wrong_check.parent.name[2] ^= 1;
        wrong_key.parent.name[2] ^= 1;
        test_refused(tpm, &wrong_check, &wrong_key, pin, -ENOKEY);

        remove_srk(tpm->ctx);
        test_refused(tpm, check, key, pin, -ENXIO);
        assert(create_srk(tpm->ctx, type, true, true) == 0);
        test_refused(tpm, check, key, pin, -ENOKEY);
        remove_srk(tpm->ctx);
        assert(create_srk(tpm->ctx, type, false, false) == 0);
        assert(tpm_enroll(&tpm->device, pin, &enrollment) == -ENOKEY);
        test_refused(tpm, check, key, pin, -ENOKEY);

        remove_srk(tpm->ctx);
        type = type == TPM2_ALG_ECC ? TPM2_ALG_RSA : TPM2_ALG_ECC;
        assert(create_srk(tpm->ctx, type, false, true) == 0);
        assert(tpm_enroll(&tpm->device, pin, &enrollment) == 0);
        assert(enrollment.parent_public.publicArea.type == type);
        if (type == TPM2_ALG_RSA)
                test_rsa_parent(&enrollment);
        test_refused(tpm, check, key, pin, -ENOKEY);
}
