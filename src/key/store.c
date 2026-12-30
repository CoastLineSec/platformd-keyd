/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include "store.h"

#include <dirent.h>
#include <endian.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

#include <openssl/evp.h>
#include <openssl/rand.h>
#include <tss2/tss2_mu.h>

#define KEY_MAX 256U
#define ACCOUNT_BYTES_MAX (8U * 1024 * 1024)
#define STORE_BYTES_MAX (256U * 1024 * 1024)
#define ORPHAN_COST 4096U
#define RECORD_MAX 4096U
#define DIRECTORY_FLAGS (O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW)

struct StoreRoot {
        unsigned n_ref;
        int fd;
        uint8_t *credential;
        bool uncertain;
        StoreChange *change;
};

typedef struct Entry {
        uint8_t id[32], digest[32];
} Entry;

struct Store {
        StoreRoot *root;
        int fd;
        uid_t uid;
        uint64_t account;
        StoreIdentity identity;
        TpmKey check;
        uint8_t manifest_digest[32];
        size_t n_entries;
        Entry entries[1 + KEY_MAX];
};

struct StoreChange {
        Store *source;
        Store stage;
        char name[32];
        bool prepared, committed;
};

typedef struct __attribute__((packed)) RecordHeader {
        uint8_t class, algorithm, protection, label_size, kdf;
        uint32_t iterations;
        uint8_t salt[16];
} RecordHeader;

typedef struct __attribute__((packed)) Header {
        uint8_t format[4];
        uint32_t uid;
        uint64_t account;
        uint8_t id[32], iv[12];
} Header;

typedef struct __attribute__((packed)) IdentityRecord {
        uint8_t format[4];
        uint32_t uid;
        uint64_t generation;
        uint8_t owner[32];
        uint8_t empty;
        uint8_t checksum[32];
} IdentityRecord;

typedef struct Blob {
        Header header;
        uint8_t tag[16];
        uint8_t data[sizeof(Entry) * (1 + KEY_MAX)];
} Blob;

#define OVERHEAD offsetof(Blob, data)

static const uint8_t check_id[32] = {};

static void record_filename(const uint8_t id[32], char name[69]) {
        static const char hex[] = "0123456789abcdef";

        for (size_t i = 0; i < 32; i++) {
                name[2 * i] = hex[id[i] >> 4];
                name[2 * i + 1] = hex[id[i] & 0xf];
        }
        memcpy(name + 64, ".key", 5);
}

static bool digest(const Blob *blob, size_t size, uint8_t ret[32]) {
        return EVP_Digest(blob, size, ret, NULL, EVP_sha256(), NULL) == 1;
}

static Header header_make(Store *s, const uint8_t *id) {
        Header h = {
                .uid = htobe32(s->uid),
                .account = htobe64(s->account),
        };

        memcpy(h.format, id ? "KDR\2" : "KDM\2", sizeof h.format);
        if (id)
                memcpy(h.id, id, sizeof h.id);
        return h;
}

static int seal(Store *s, const uint8_t *id, const void *data, size_t size, Blob *blob) {
        EVP_CIPHER_CTX *ctx;
        int n, m, r = -EIO;

        if (size > sizeof blob->data)
                return -E2BIG;

        blob->header = header_make(s, id);
        if (RAND_bytes(blob->header.iv, sizeof blob->header.iv) != 1)
                return -EIO;

        ctx = EVP_CIPHER_CTX_new();
        if (!ctx)
                return -ENOMEM;
        if (EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, s->root->credential, blob->header.iv) == 1 &&
            EVP_EncryptUpdate(ctx, NULL, &n, (const uint8_t*) &blob->header, sizeof blob->header) == 1 &&
            (!s->identity.generation ||
             EVP_EncryptUpdate(ctx, NULL, &n, s->identity.owner, sizeof s->identity.owner) == 1) &&
            EVP_EncryptUpdate(ctx, blob->data, &n, data, size) == 1 &&
            EVP_EncryptFinal_ex(ctx, blob->data + n, &m) == 1 && n + m == (int) size &&
            EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, sizeof blob->tag, blob->tag) == 1)
                r = 0;
        EVP_CIPHER_CTX_free(ctx);
        return r;
}

static int unseal(Store *s, const uint8_t *id, Blob *blob, size_t size, void *ret) {
        Header expected = header_make(s, id);
        EVP_CIPHER_CTX *ctx;
        int n, m, r = -EIO;

        if (memcmp(&expected, &blob->header, offsetof(Header, iv)) != 0)
                return -EBADMSG;
        ctx = EVP_CIPHER_CTX_new();
        if (!ctx)
                return -ENOMEM;
        if (EVP_DecryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, s->root->credential, blob->header.iv) == 1 &&
            EVP_DecryptUpdate(ctx, NULL, &n, (const uint8_t*) &blob->header, sizeof blob->header) == 1 &&
            (!s->identity.generation ||
             EVP_DecryptUpdate(ctx, NULL, &n, s->identity.owner, sizeof s->identity.owner) == 1) &&
            EVP_DecryptUpdate(ctx, ret, &n, blob->data, size) == 1 &&
            EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, sizeof blob->tag, blob->tag) == 1)
                r = EVP_DecryptFinal_ex(ctx, (uint8_t*) ret + n, &m) == 1 && n + m == (int) size ? 0 : -EBADMSG;
        EVP_CIPHER_CTX_free(ctx);
        return r;
}

static int directory_open(int dir_fd, const char *name) {
        struct stat st;
        int fd, r;

        fd = openat(dir_fd, name, DIRECTORY_FLAGS);
        if (fd < 0)
                return -errno;
        if (fstat(fd, &st) < 0)
                r = -errno;
        else if (st.st_uid != geteuid() || (st.st_mode & 07777) != 0700)
                r = -EPERM;
        else
                return fd;
        close(fd);
        return r;
}

static bool blob_stat_valid(const struct stat *st) {
        return S_ISREG(st->st_mode) && st->st_uid == geteuid() && st->st_nlink == 1 &&
               (st->st_mode & 07777) == 0600 && st->st_size > (off_t) OVERHEAD && st->st_size <= (off_t) sizeof(Blob);
}

static int read_blob(Store *s, const char *name, Blob *ret) {
        struct stat st;
        int fd, r;
        ssize_t n;

        fd = openat(s->fd, name, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
        if (fd < 0) {
                if (errno == EACCES || errno == ENXIO) {
                        if (fstatat(s->fd, name, &st, AT_SYMLINK_NOFOLLOW) == 0 && !blob_stat_valid(&st))
                                return -EBADMSG;
                        return -EIO;
                }
                return -errno;
        }
        if (fstat(fd, &st) < 0)
                r = -errno;
        else if (!blob_stat_valid(&st))
                r = -EBADMSG;
        else {
                n = read(fd, ret, sizeof *ret);
                r = n < 0 ? -errno : n == st.st_size ? (int) n : -EIO;
        }
        close(fd);
        return r == -EACCES || r == -ENXIO ? -EIO : r;
}

static int read_record_blob(Store *s, const Entry *entry, Blob *blob) {
        uint8_t hash[32];
        char name[69];
        int n;

        record_filename(entry->id, name);
        n = read_blob(s, name, blob);
        if (n < 0)
                return n == -ENOENT || n == -ELOOP || n == -EBADMSG ? -ENOKEY : n;
        if (!digest(blob, n, hash))
                return -EIO;
        return memcmp(hash, entry->digest, sizeof hash) == 0 ? n : -ENOKEY;
}

static int read_record(Store *s, const Entry *entry, TpmKey *ret, char label[97]) {
        bool check = entry == s->entries;
        RecordHeader h;
        uint8_t data[RECORD_MAX];
        TpmKey key = {};
        Blob blob;
        size_t n, size;
        int r;

        r = read_record_blob(s, entry, &blob);
        if (r < 0)
                return r;

        size = (size_t) r - OVERHEAD;
        if (size > sizeof data || size < sizeof h)
                return -ENOKEY;
        r = unseal(s, entry->id, &blob, size, data);
        if (r < 0)
                goto finish;
        r = -EBADMSG;
        memcpy(&h, data, sizeof h);
        if (h.class != (check ? 2 : 1) || h.algorithm != (check ? 0 : 1) || h.protection != 1 ||
            h.label_size > 96 || (h.label_size == 0) != check || size < sizeof h + h.label_size ||
            memchr(data + sizeof h, 0, h.label_size))
                goto finish;

        key.kdf = h.kdf;
        key.iterations = be32toh(h.iterations);
        n = sizeof h + h.label_size;
        memcpy(key.salt, h.salt, sizeof key.salt);
        if (Tss2_MU_TPM2B_PUBLIC_Unmarshal(data, size, &n, &key.parent_public) != TSS2_RC_SUCCESS ||
            Tss2_MU_TPM2B_NAME_Unmarshal(data, size, &n, &key.parent) != TSS2_RC_SUCCESS ||
            Tss2_MU_TPM2B_PUBLIC_Unmarshal(data, size, &n, &key.public) != TSS2_RC_SUCCESS ||
            Tss2_MU_TPM2B_NAME_Unmarshal(data, size, &n, &key.name) != TSS2_RC_SUCCESS ||
            Tss2_MU_TPM2B_PRIVATE_Unmarshal(data, size, &n, &key.wrapped) != TSS2_RC_SUCCESS ||
            n != size ||
            (!check && (key.parent.size != s->check.parent.size ||
                        memcmp(key.parent.name, s->check.parent.name, key.parent.size) != 0)))
                goto finish;
        r = tpm_key_validate(&key, check);
        if (r < 0)
                goto finish;
        if (label) {
                memcpy(label, data + sizeof h, h.label_size);
                label[h.label_size] = 0;
        }
        *ret = key;
        r = 0;
finish:
        explicit_bzero(data, sizeof data);
        explicit_bzero(&key, sizeof key);
        return r == -EBADMSG ? -ENOKEY : r;
}

static int make_record(Store *s, const uint8_t id[32], const TpmKey *key, const char *label, Blob *blob) {
        RecordHeader h = {
                .class = label ? 1 : 2,
                .algorithm = label ? 1 : 0,
                .protection = 1,
                .kdf = key->kdf,
                .iterations = htobe32(key->iterations),
        };
        size_t len = label ? strlen(label) : 0, n;
        uint8_t data[RECORD_MAX];
        int r = -EBADMSG;

        if (len > 96 || (label && len == 0))
                return -EINVAL;
        h.label_size = len;
        memcpy(h.salt, key->salt, sizeof h.salt);
        memcpy(data, &h, sizeof h);
        if (label)
                memcpy(data + sizeof h, label, len);
        n = sizeof h + len;
        if (Tss2_MU_TPM2B_PUBLIC_Marshal(&key->parent_public, data, sizeof data, &n) != TSS2_RC_SUCCESS ||
            Tss2_MU_TPM2B_NAME_Marshal(&key->parent, data, sizeof data, &n) != TSS2_RC_SUCCESS ||
            Tss2_MU_TPM2B_PUBLIC_Marshal(&key->public, data, sizeof data, &n) != TSS2_RC_SUCCESS ||
            Tss2_MU_TPM2B_NAME_Marshal(&key->name, data, sizeof data, &n) != TSS2_RC_SUCCESS ||
            Tss2_MU_TPM2B_PRIVATE_Marshal(&key->wrapped, data, sizeof data, &n) != TSS2_RC_SUCCESS)
                goto finish;
        r = seal(s, id, data, n, blob);
        if (r >= 0)
                r = (int) (n + OVERHEAD);
finish:
        explicit_bzero(data, sizeof data);
        return r;
}

static bool orphan_name(const char *name) {
        return strncmp(name, ".orphan-", 8) == 0 && strlen(name + 8) == 16 &&
               strspn(name + 8, "0123456789abcdef") == 16;
}

static int directory_usage(int fd, bool root, uint64_t *ret) {
        DIR *d;
        int copy, r = 0;

        copy = openat(fd, ".", DIRECTORY_FLAGS);
        if (copy < 0)
                return -errno;
        d = fdopendir(copy);
        if (!d) {
                r = -errno;
                close(copy);
                return r;
        }

        for (;;) {
                struct dirent *de;
                struct stat st;

                errno = 0;
                de = readdir(d);
                if (!de) {
                        r = -errno;
                        break;
                }
                if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0)
                        continue;
                if (fstatat(fd, de->d_name, &st, AT_SYMLINK_NOFOLLOW) < 0) {
                        r = -errno;
                        break;
                }

                bool orphan = root && orphan_name(de->d_name);
                if (orphan) {
                        /* Charge a minimum even for an empty directory or an unexpected file type. */
                        if (*ret > STORE_BYTES_MAX - ORPHAN_COST) {
                                r = -EDQUOT;
                                break;
                        }
                        *ret += ORPHAN_COST;
                        if (S_ISDIR(st.st_mode) && (st.st_uid != geteuid() || (st.st_mode & 07777) != 0700))
                                continue;
                }
                if (S_ISREG(st.st_mode)) {
                        if ((uint64_t) st.st_size > STORE_BYTES_MAX - *ret) {
                                r = -EDQUOT;
                                break;
                        }
                        *ret += st.st_size;
                } else if (root && S_ISDIR(st.st_mode)) {
                        int child = directory_open(fd, de->d_name);

                        if (child < 0) {
                                r = child;
                                break;
                        }
                        r = directory_usage(child, false, ret);
                        close(child);
                        if (r < 0)
                                break;
                } else if (root && !orphan) {
                        r = -EBADMSG;
                        break;
                }
        }
        closedir(d);
        return r;
}

static int check_quota(Store *s, size_t extra) {
        uint64_t account = 0, total = 0;
        int r;

        r = directory_usage(s->fd, false, &account);
        if (r < 0)
                return r;
        if (s->root->change && &s->root->change->stage == s) {
                r = directory_usage(s->root->change->source->fd, false, &account);
                if (r < 0)
                        return r;
        }
        if (account + extra > ACCOUNT_BYTES_MAX)
                return -EDQUOT;
        r = directory_usage(s->root->fd, true, &total);
        if (r < 0)
                return r;
        return total + extra > STORE_BYTES_MAX ? -EDQUOT : 0;
}

static int replace_blob(Store *s, const char *name, const void *blob, size_t size, bool replace) {
        Blob buf;
        int fd, r;
        ssize_t n;

        fd = openat(s->fd, ".new", O_WRONLY | O_CLOEXEC | O_CREAT | O_EXCL | O_NOFOLLOW, 0600);
        if (fd < 0)
                return -errno;
        n = write(fd, blob, size);
        r = n < 0 ? -errno : (size_t) n != size ? -EIO : 0;
        if (r >= 0 && fsync(fd) < 0)
                r = -errno;
        if (close(fd) < 0 && r >= 0)
                r = -errno;
        if (r < 0)
                goto fail;
        r = read_blob(s, ".new", &buf);
        if (r < 0)
                goto fail;
        if ((size_t) r != size || memcmp(blob, &buf, size) != 0) {
                r = -EBADMSG;
                goto fail;
        }

        if (replace ? renameat(s->fd, ".new", s->fd, name) < 0 :
                      renameat2(s->fd, ".new", s->fd, name, RENAME_NOREPLACE) < 0) {
                /* On EIO the new manifest may already reference the record. */
                if (replace && errno == EIO) {
                        s->root->uncertain = true;
                        return -EUCLEAN;
                }
                r = -errno;
                goto fail;
        }
        if (fsync(s->fd) < 0) {
                if (!replace)
                        return -errno;
                s->root->uncertain = true;
                return -EUCLEAN;
        }
        return 0;

fail:
        (void) unlinkat(s->fd, ".new", 0);
        return r;
}

static int identity_record(Store *s, IdentityRecord *ret) {
        *ret = (IdentityRecord) {
                .format = { 'K', 'D', 'U', 1 },
                .uid = htobe32(s->uid),
                .generation = htobe64(s->identity.generation),
                .empty = s->identity.empty,
        };
        memcpy(ret->owner, s->identity.owner, sizeof ret->owner);
        return EVP_Digest(ret, offsetof(IdentityRecord, checksum), ret->checksum, NULL, EVP_sha256(), NULL) == 1 ? 0 : -EIO;
}

static int identity_write(Store *s) {
        IdentityRecord record;
        int r;

        r = identity_record(s, &record);
        if (r < 0)
                return r;
        r = check_quota(s, sizeof record);
        if (r < 0)
                return r;
        return replace_blob(s, "account", &record, sizeof record, false);
}

static int identity_verify(Store *s) {
        IdentityRecord expected;
        Blob blob;
        int r;

        if (!s->identity.generation)
                return 0;
        r = identity_record(s, &expected);
        if (r < 0)
                return r;
        r = read_blob(s, "account", &blob);
        if (r < 0)
                return r;
        return (size_t) r == sizeof expected && memcmp(&blob, &expected, sizeof expected) == 0 ? 0 : -EBADMSG;
}

/* A reset publishes an empty account. Only this record may be replaced by enrollment. */
static int check_empty(int fd) {
        DIR *d;
        int r;

        fd = openat(fd, ".", DIRECTORY_FLAGS);
        if (fd < 0)
                return -errno;
        d = fdopendir(fd);
        if (!d) {
                r = -errno;
                close(fd);
                return r;
        }
        for (;;) {
                struct dirent *de;

                errno = 0;
                de = readdir(d);
                if (!de) {
                        r = -errno;
                        break;
                }
                if (strcmp(de->d_name, ".") && strcmp(de->d_name, "..") && strcmp(de->d_name, "account")) {
                        r = -EBADMSG;
                        break;
                }
        }
        closedir(d);
        return r;
}

int store_identity_read(StoreRoot *root, uid_t uid, StoreIdentity *ret) {
        uint8_t checksum[32];
        IdentityRecord record;
        char name[32];
        Blob blob;
        int fd, r;

        if (uid == (uid_t) -1)
                return -EINVAL;
        if (root->uncertain)
                return -EUCLEAN;
        snprintf(name, sizeof name, "uid-%u", uid);
        fd = directory_open(root->fd, name);
        if (fd < 0)
                return fd == -ENOENT ? -ENODATA : fd;
        r = read_blob(&(Store) { .fd = fd }, "account", &blob);
        if (r < 0) {
                if (r == -ENOENT)
                        r = -EBADMSG;
                goto finish;
        }
        if ((size_t) r != sizeof record) {
                r = -EBADMSG;
                goto finish;
        }
        memcpy(&record, &blob, sizeof record);
        if (EVP_Digest(&record, offsetof(IdentityRecord, checksum), checksum, NULL, EVP_sha256(), NULL) != 1) {
                r = -EIO;
                goto finish;
        }
        if (memcmp(record.format, "KDU\1", sizeof record.format) || be32toh(record.uid) != uid ||
            !record.generation || record.empty > 1 || memcmp(record.checksum, checksum, sizeof checksum)) {
                r = -EBADMSG;
                goto finish;
        }
        r = record.empty ? check_empty(fd) : 0;
        if (r >= 0) {
                ret->generation = be64toh(record.generation);
                memcpy(ret->owner, record.owner, sizeof ret->owner);
                ret->empty = record.empty;
        }
finish:
        close(fd);
        return r;
}

static int identity_check(StoreRoot *root, uid_t uid, const StoreIdentity *expected) {
        StoreIdentity current;
        int r;

        r = store_identity_read(root, uid, &current);
        if (r < 0)
                return r;
        if (current.generation != expected->generation || current.empty != expected->empty ||
            memcmp(current.owner, expected->owner, sizeof current.owner))
                return -ESTALE;
        return 0;
}

static int append_record(Store *s, const uint8_t id[32], const TpmKey *key, const char *label) {
        Entry *entry = s->entries + s->n_entries;
        size_t size = (s->n_entries + 1) * sizeof(Entry);
        TpmKey copy = *key;
        uint8_t hash[32];
        Blob record, manifest;
        char name[69];
        int n, r;

        r = tpm_key_validate(&copy, !label);
        explicit_bzero(&copy, sizeof copy);
        if (r < 0)
                return r;
        if (label && (key->parent.size != s->check.parent.size ||
                      memcmp(key->parent.name, s->check.parent.name, key->parent.size) != 0))
                return -ENOKEY;

        n = make_record(s, id, key, label, &record);
        if (n < 0)
                return n;
        r = check_quota(s, n + OVERHEAD + size);
        if (r < 0)
                return r;

        memcpy(entry->id, id, sizeof entry->id);
        if (!digest(&record, n, entry->digest))
                return -EIO;
        r = seal(s, NULL, s->entries, size, &manifest);
        if (r < 0)
                return r;
        if (!digest(&manifest, OVERHEAD + size, hash))
                return -EIO;

        record_filename(id, name);
        r = replace_blob(s, name, &record, n, false);
        if (r < 0)
                return r;

        /* Only the manifest makes the new record visible. */
        r = replace_blob(s, "manifest", &manifest, OVERHEAD + size, true);
        if (r < 0) {
                if (!s->root->uncertain)
                        (void) unlinkat(s->fd, name, 0);
                return r;
        }

        memcpy(s->manifest_digest, hash, sizeof hash);
        s->n_entries++;
        return 0;
}

static int manifest_read(Store *s) {
        Blob blob;
        size_t size;
        int n, r;

        n = read_blob(s, "manifest", &blob);
        if (n < 0)
                return n;
        size = (size_t) n - OVERHEAD;
        if (size % sizeof(Entry) != 0 || size > sizeof s->entries)
                return -EBADMSG;
        if (!digest(&blob, n, s->manifest_digest))
                return -EIO;
        r = unseal(s, NULL, &blob, size, s->entries);
        if (r < 0)
                return r;

        s->n_entries = size / sizeof(Entry);
        if (memcmp(s->entries[0].id, check_id, sizeof check_id) != 0)
                return -EBADMSG;
        for (size_t i = 1; i < s->n_entries; i++)
                for (size_t j = 0; j < i; j++)
                        if (memcmp(s->entries[i].id, s->entries[j].id, sizeof check_id) == 0)
                                return -EBADMSG;

        return read_record(s, s->entries, &s->check, NULL);
}

static int directory_current(Store *s, const char *name) {
        struct stat active, opened;

        if (fstatat(s->root->fd, name, &active, AT_SYMLINK_NOFOLLOW) < 0)
                return errno == ENOENT ? -ESTALE : -errno;
        if (fstat(s->fd, &opened) < 0)
                return -errno;
        if (active.st_dev != opened.st_dev || active.st_ino != opened.st_ino)
                return -ESTALE;
        return 0;
}

int store_current(Store *s) {
        char name[32];
        uint8_t hash[32];
        Blob blob;
        int n;

        if (s->root->uncertain)
                return -EUCLEAN;

        snprintf(name, sizeof name, "uid-%u", s->uid);
        n = directory_current(s, name);
        if (n < 0)
                return n;
        n = identity_verify(s);
        if (n < 0)
                return n;
        n = read_blob(s, "manifest", &blob);
        if (n < 0)
                return n;
        if (!digest(&blob, n, hash))
                return -EIO;
        if (memcmp(s->manifest_digest, hash, sizeof hash) != 0)
                return -ESTALE;
        return 0;
}

bool store_matches(Store *s, uid_t uid, uint64_t account) {
        return s && s->uid == uid && s->account == account;
}

const TpmKey *store_check(Store *s) {
        return &s->check;
}

int store_get_entry(Store *s, const uint8_t id[32], TpmKey *ret, char label[97]) {
        int r;

        r = store_current(s);
        if (r < 0)
                return r;

        for (size_t i = 1; i < s->n_entries; i++)
                if (memcmp(id, s->entries[i].id, sizeof check_id) == 0)
                        return read_record(s, s->entries + i, ret, label);

        return -ENXIO;
}

int store_get(Store *s, const uint8_t id[32], TpmKey *ret, char label[97]) {
        int r;

        r = store_get_entry(s, id, ret, label);
        return r == -ENXIO ? -ENOKEY : r;
}

int store_snapshot(Store *s, uint8_t ret_digest[32], size_t *ret_n_keys) {
        int r;

        r = store_current(s);
        if (r < 0)
                return r;
        if (ret_digest)
                memcpy(ret_digest, s->manifest_digest, sizeof s->manifest_digest);
        if (ret_n_keys)
                *ret_n_keys = s->n_entries - 1;
        return 0;
}

int store_entry(Store *s, size_t index, uint8_t ret_id[32], TpmKey *ret, char label[97]) {
        int r;

        r = store_current(s);
        if (r < 0)
                return r;
        if (index >= s->n_entries - 1)
                return -ERANGE;
        if (ret_id)
                memcpy(ret_id, s->entries[index + 1].id, sizeof check_id);
        return read_record(s, &s->entries[index + 1], ret, label);
}

int store_can_create(Store *s) {
        int r;

        if (s->root->change)
                return -EBUSY;
        r = store_current(s);
        if (r < 0)
                return r;
        if (s->n_entries >= 1 + KEY_MAX)
                return -EDQUOT;
        return check_quota(s, RECORD_MAX + 2 * OVERHEAD + (s->n_entries + 1) * sizeof(Entry));
}

int store_put(Store *s, const uint8_t id[32], const TpmKey *key, const char *label) {
        int r;

        if (!label)
                return -EINVAL;
        if (s->root->change)
                return -EBUSY;
        r = store_current(s);
        if (r < 0)
                return r;
        if (s->n_entries >= 1 + KEY_MAX)
                return -EDQUOT;
        for (size_t i = 0; i < s->n_entries; i++)
                if (memcmp(id, s->entries[i].id, sizeof check_id) == 0)
                        return -EEXIST;
        return append_record(s, id, key, label);
}

static int check_private_file(int fd, const char *name) {
        struct stat st;

        if (fstatat(fd, name, &st, AT_SYMLINK_NOFOLLOW) < 0)
                return -errno;
        if (!S_ISREG(st.st_mode) || st.st_uid != geteuid() || st.st_nlink != 1 || (st.st_mode & 07777) != 0600)
                return -EPERM;
        return 0;
}

static bool record_name(const char *name) {
        return strspn(name, "0123456789abcdef") == 64 && strcmp(name + 64, ".key") == 0;
}

static int clean_directory(StoreRoot *root, const char *temp, bool setup) {
        char check[69];
        int fd, r;
        DIR *d;

        fd = directory_open(root->fd, temp);
        if (fd < 0)
                return fd == -ENOENT ? 0 : fd;
        d = fdopendir(fd);
        if (!d) {
                r = -errno;
                close(fd);
                return r;
        }

        /* A previous exchange may not have been synchronized. Keep both
         * directories intact until the active name is durable. */
        if (!setup && fsync(root->fd) < 0) {
                r = -errno;
                closedir(d);
                return r;
        }

        /* Initial setup writes only the check object and its manifest. */
        record_filename(check_id, check);
        for (;;) {
                struct dirent *de;

                errno = 0;
                de = readdir(d);
                if (!de) {
                        r = -errno;
                        break;
                }
                if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0)
                        continue;
                if (strcmp(de->d_name, ".new") != 0 && strcmp(de->d_name, "manifest") != 0 &&
                    strcmp(de->d_name, "account") != 0 &&
                    (setup ? strcmp(de->d_name, check) != 0 : !record_name(de->d_name))) {
                        r = -EBADMSG;
                        break;
                }
                r = check_private_file(fd, de->d_name);
                if (r < 0)
                        break;
        }
        rewinddir(d);
        while (r >= 0) {
                struct dirent *de;

                errno = 0;
                de = readdir(d);
                if (!de) {
                        r = -errno;
                        break;
                }
                if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0)
                        continue;
                if (unlinkat(fd, de->d_name, 0) < 0)
                        r = -errno;
        }
        closedir(d);
        if (r < 0)
                return r;
        return unlinkat(root->fd, temp, AT_REMOVEDIR) < 0 ? -errno : 0;
}

static int remove_staging(StoreRoot *root, const char *temp, bool setup) {
        uint64_t suffix;
        char name[32];
        int r;

        r = clean_directory(root, temp, setup);
        if (setup || (r != -EBADMSG && r != -EPERM && r != -EACCES && r != -ELOOP &&
                      r != -ENOTDIR && r != -EISDIR && r != -ENOTEMPTY))
                return r;

        /* An unexpected entry must not prevent reuse of a staging name. */
        if (getentropy(&suffix, sizeof suffix) < 0)
                return -errno;
        snprintf(name, sizeof name, ".orphan-%016" PRIx64, suffix);
        if (renameat2(root->fd, temp, root->fd, name, RENAME_NOREPLACE) < 0)
                return -errno;
        fprintf(stderr, "Unexpected files in the key store, retained as %s.\n", name);
        return fsync(root->fd) < 0 ? -errno : 0;
}

static bool unreferenced_record(const Store *s, const char *name) {
        char file[69];

        if (!record_name(name))
                return false;
        for (size_t i = 0; i < s->n_entries; i++) {
                record_filename(s->entries[i].id, file);
                if (strcmp(name, file) == 0)
                        return false;
        }
        return true;
}

static int remove_unreferenced(Store *s) {
        bool synced = false;
        int fd, r;
        DIR *d;

        fd = openat(s->fd, ".", DIRECTORY_FLAGS);
        if (fd < 0)
                return -errno;
        d = fdopendir(fd);
        if (!d) {
                r = -errno;
                close(fd);
                return r;
        }
        for (;;) {
                struct dirent *de;

                errno = 0;
                de = readdir(d);
                if (!de) {
                        r = -errno;
                        break;
                }
                if (strcmp(de->d_name, ".new") != 0 && !unreferenced_record(s, de->d_name))
                        continue;
                r = check_private_file(fd, de->d_name);
                if (r < 0)
                        break;
                /* A previous removal may have stopped between rename and fsync. */
                if (!synced && fsync(fd) < 0) {
                        r = -errno;
                        break;
                }
                synced = true;
                if (unlinkat(fd, de->d_name, 0) < 0) {
                        r = -errno;
                        break;
                }
        }
        closedir(d);
        return r;
}

int store_account_stat(StoreRoot *root, uid_t uid, uint8_t ret_digest[32]) {
        char name[32];
        struct stat dir, manifest = {};
        int fd, r;

        if (uid == (uid_t) -1)
                return -EINVAL;
        if (root->uncertain)
                return -EUCLEAN;
        snprintf(name, sizeof name, "uid-%u", uid);
        fd = directory_open(root->fd, name);
        if (fd < 0)
                return fd;
        if (fstat(fd, &dir) < 0 ||
            (fstatat(fd, "manifest", &manifest, AT_SYMLINK_NOFOLLOW) < 0 && errno != ENOENT)) {
                r = -errno;
                close(fd);
                return r;
        }
        close(fd);

        /* A reset must be bound to the directory even if the manifest is unreadable. */
        const uint64_t identity[] = {
                dir.st_dev, dir.st_ino, dir.st_ctim.tv_sec, dir.st_ctim.tv_nsec,
                manifest.st_dev, manifest.st_ino, manifest.st_ctim.tv_sec, manifest.st_ctim.tv_nsec,
                manifest.st_size,
        };
        return EVP_Digest(identity, sizeof identity, ret_digest, NULL, EVP_sha256(), NULL) == 1 ? 0 : -EIO;
}

static int publish_directory(StoreRoot *root, const char *from, const char *to, unsigned flags) {
        if (renameat2(root->fd, from, root->fd, to, flags) < 0) {
                if (errno != EIO)
                        return -errno;
        } else if (fsync(root->fd) >= 0)
                return 0;

        root->uncertain = true;
        return -EUCLEAN;
}

int store_reset(StoreRoot *root, uid_t uid) {
        char name[32], temp[32];
        int r;

        if (uid == (uid_t) -1)
                return -EINVAL;
        if (root->uncertain)
                return -EUCLEAN;
        if (root->change)
                return -EBUSY;
        snprintf(name, sizeof name, "uid-%u", uid);
        r = directory_open(root->fd, name);
        if (r < 0)
                return r;
        close(r);

        snprintf(temp, sizeof temp, ".retired-%u", uid);
        r = remove_staging(root, temp, false);
        if (r < 0)
                return r;
        r = publish_directory(root, name, temp, RENAME_NOREPLACE);
        if (r < 0)
                return r;
        (void) remove_staging(root, temp, false);
        snprintf(temp, sizeof temp, ".change-%u", uid);
        (void) remove_staging(root, temp, false);
        return 0;
}

static int write_manifest(Store *s, const Entry *entries, size_t n, bool replace) {
        size_t size = n * sizeof(Entry);
        Blob blob;
        uint8_t hash[32];
        int r;

        r = check_quota(s, OVERHEAD + size);
        if (r < 0)
                return r;
        r = seal(s, NULL, entries, size, &blob);
        if (r < 0)
                return r;
        if (!digest(&blob, OVERHEAD + size, hash))
                return -EIO;
        r = replace_blob(s, "manifest", &blob, OVERHEAD + size, replace);
        if (r < 0)
                return r;
        memcpy(s->manifest_digest, hash, sizeof hash);
        return 0;
}

int store_remove(Store *s, const uint8_t id[32]) {
        Entry entries[KEY_MAX];
        char name[69];
        size_t i;
        int r;

        if (s->root->change)
                return -EBUSY;
        r = store_current(s);
        if (r < 0)
                return r;
        for (i = 1; i < s->n_entries; i++)
                if (memcmp(id, s->entries[i].id, sizeof check_id) == 0)
                        break;
        if (i == s->n_entries)
                return -ENOKEY;

        memcpy(entries, s->entries, i * sizeof(Entry));
        memcpy(entries + i, s->entries + i + 1, (s->n_entries - i - 1) * sizeof(Entry));
        r = write_manifest(s, entries, s->n_entries - 1, true);
        if (r < 0)
                return r;

        record_filename(id, name);
        s->n_entries--;
        memcpy(s->entries, entries, s->n_entries * sizeof(Entry));
        (void) unlinkat(s->fd, name, 0);
        return 0;
}

int store_change_begin(Store *s, StoreChange **ret) {
        StoreChange *c;
        int r;

        if (s->root->change)
                return -EBUSY;
        r = store_current(s);
        if (r < 0)
                return r;
        c = calloc(1, sizeof *c);
        if (!c)
                return -ENOMEM;
        c->source = s;
        c->stage = (Store) {
                .fd = -1, .root = s->root, .uid = s->uid, .account = s->account, .identity = s->identity,
        };
        snprintf(c->name, sizeof c->name, ".change-%u", s->uid);
        r = remove_staging(s->root, c->name, false);
        if (r < 0)
                goto fail;
        if (mkdirat(s->root->fd, c->name, 0700) < 0) {
                r = -errno;
                goto fail;
        }
        c->stage.fd = directory_open(s->root->fd, c->name);
        if (c->stage.fd < 0) {
                r = c->stage.fd;
                (void) unlinkat(s->root->fd, c->name, AT_REMOVEDIR);
                goto fail;
        }
        if (s->identity.generation) {
                r = identity_write(&c->stage);
                if (r < 0) {
                        close(c->stage.fd);
                        (void) remove_staging(s->root, c->name, false);
                        goto fail;
                }
        }
        s->root->change = c;
        *ret = c;
        return 0;
fail:
        free(c);
        return r;
}

int store_change_add(StoreChange *c, const TpmKey *key) {
        Store *s = c->source, *stage = &c->stage;
        size_t i = stage->n_entries;
        char name[69], label[97];
        TpmKey old = {}, copy = *key;
        Blob blob;
        int n, r;

        if (c->committed || i >= s->n_entries)
                return -EINVAL;
        r = read_record(s, &s->entries[i], &old, i == 0 ? NULL : label);
        if (r < 0)
                goto finish;
        r = tpm_key_validate(&copy, i == 0);
        if (r < 0)
                goto finish;
        if (old.name.size != key->name.size || memcmp(old.name.name, key->name.name, old.name.size) != 0 ||
            old.parent.size != key->parent.size || memcmp(old.parent.name, key->parent.name, old.parent.size) != 0 ||
            memcmp(old.salt, key->salt, sizeof old.salt) == 0) {
                r = -EBADMSG;
                goto finish;
        }

        Entry *entry = &stage->entries[i];
        memcpy(entry->id, s->entries[i].id, sizeof entry->id);
        n = make_record(stage, entry->id, key, i == 0 ? NULL : label, &blob);
        if (n < 0) {
                r = n;
                goto finish;
        }
        r = check_quota(stage, n);
        if (r < 0)
                goto finish;
        if (!digest(&blob, n, entry->digest)) {
                r = -EIO;
                goto finish;
        }
        record_filename(entry->id, name);
        r = replace_blob(stage, name, &blob, n, false);
        if (r >= 0)
                stage->n_entries++;
finish:
        explicit_bzero(&copy, sizeof copy);
        explicit_bzero(&old, sizeof old);
        return r;
}

int store_change_prepare(StoreChange *c) {
        Store *s = c->source, *stage = &c->stage;
        int r;

        if (c->prepared || stage->n_entries != s->n_entries)
                return -EINVAL;
        r = write_manifest(stage, stage->entries, stage->n_entries, false);
        if (r < 0)
                return r;
        r = manifest_read(stage);
        if (r < 0)
                return r;
        for (size_t i = 1; i < stage->n_entries; i++) {
                Blob blob;

                r = read_record_blob(stage, &stage->entries[i], &blob);
                if (r < 0)
                        return r;
        }
        c->prepared = true;
        return 0;
}

int store_change_commit(StoreChange *c) {
        Store *s = c->source, *stage = &c->stage;
        char name[32];
        int r;

        if (!c->prepared || c->committed)
                return -EINVAL;
        r = directory_current(stage, c->name);
        if (r < 0)
                return r;
        r = identity_verify(stage);
        if (r < 0)
                return r;
        r = store_current(s);
        if (r < 0)
                return r;
        snprintf(name, sizeof name, "uid-%u", s->uid);
        r = publish_directory(s->root, c->name, name, RENAME_EXCHANGE);
        if (r < 0)
                return r;

        close(s->fd);
        *s = *stage;
        stage->fd = -1;
        c->committed = true;
        return 0;
}

void store_change_free(StoreChange *c) {
        if (!c)
                return;
        if (!c->source->root->uncertain && (c->committed || directory_current(&c->stage, c->name) >= 0))
                (void) remove_staging(c->source->root, c->name, false);
        if (c->stage.fd >= 0)
                close(c->stage.fd);
        c->source->root->change = NULL;
        explicit_bzero(c, sizeof *c);
        free(c);
}

static int initialize_account(Store *s, const char *name, const TpmKey *initial_check, const StoreIdentity *previous) {
        bool setup = initial_check != NULL;
        char temp[32];
        int r;

        snprintf(temp, sizeof temp, setup ? ".uid-%u" : ".retired-%u", s->uid);
        if (previous && fsync(s->root->fd) < 0)
                return -errno;
        r = remove_staging(s->root, temp, setup);
        if (r < 0)
                return r;
        if (mkdirat(s->root->fd, temp, 0700) < 0)
                return -errno;
        s->fd = directory_open(s->root->fd, temp);
        if (s->fd < 0) {
                (void) unlinkat(s->root->fd, temp, AT_REMOVEDIR);
                return s->fd;
        }
        if (s->identity.generation) {
                r = identity_write(s);
                if (r < 0)
                        goto fail;
        }
        if (initial_check) {
                r = append_record(s, check_id, initial_check, NULL);
                if (r < 0)
                        goto fail;
                r = manifest_read(s);
                if (r < 0)
                        goto fail;
        }
        r = identity_verify(s);
        if (r < 0)
                goto fail;
        if (previous) {
                r = identity_check(s->root, s->uid, previous);
                if (r < 0)
                        goto fail;
        }
        r = publish_directory(s->root, temp, name, previous ? RENAME_EXCHANGE : RENAME_NOREPLACE);
        if (r >= 0) {
                if (previous)
                        (void) remove_staging(s->root, temp, setup);
                return 0;
        }

fail:
        /* The rename may have completed. Never remove files via the open account descriptor. */
        close(s->fd);
        s->fd = -1;
        if (!previous || !s->root->uncertain)
                (void) remove_staging(s->root, temp, setup);
        return r;
}

void store_root_unref(StoreRoot *root) {
        if (!root || --root->n_ref > 0)
                return;
        if (root->credential) {
                explicit_bzero(root->credential, 32);
                munmap(root->credential, 32);
        }
        if (root->fd >= 0)
                close(root->fd);
        free(root);
}

void store_free(Store *s) {
        if (!s)
                return;
        if (s->fd >= 0)
                close(s->fd);
        store_root_unref(s->root);
        explicit_bzero(&s->check, sizeof s->check);
        free(s);
}

static int account_open(StoreRoot *root, uid_t uid, uint64_t account, const TpmKey *initial_check,
                        const StoreIdentity *identity, bool passive, Store **ret) {
        char name[32], temp[32];
        Store *s;
        int r;

        if (!account || uid == (uid_t) -1)
                return -EINVAL;
        if (root->uncertain)
                return -EUCLEAN;
        if (root->change && root->change->source->uid == uid)
                return -EBUSY;

        if (identity && (!initial_check || identity->empty)) {
                r = identity_check(root, uid, identity);
                if (r < 0)
                        return r;
        }
        if (!passive) {
                snprintf(temp, sizeof temp, ".retired-%u", uid);
                r = remove_staging(root, temp, false);
                if (r < 0)
                        return r;
        }

        s = calloc(1, sizeof *s);
        if (!s)
                return -ENOMEM;
        root->n_ref++;
        s->root = root;
        s->uid = uid;
        s->account = account;
        if (identity) {
                s->identity = *identity;
                s->identity.empty = false;
        }
        snprintf(name, sizeof name, "uid-%u", uid);
        s->fd = directory_open(root->fd, name);
        if (initial_check && identity && identity->empty && s->fd >= 0) {
                close(s->fd);
                s->fd = -1;
                r = initialize_account(s, name, initial_check, identity);
        } else if (s->fd == -ENOENT && initial_check && (!identity || !identity->empty))
                r = initialize_account(s, name, initial_check, NULL);
        else if (s->fd < 0)
                r = s->fd;
        else if (initial_check)
                r = -EEXIST;
        else {
                r = manifest_read(s);
                if (r >= 0 && !passive) {
                        snprintf(temp, sizeof temp, ".change-%u", uid);
                        r = remove_staging(root, temp, false);
                }
                if (r >= 0 && !passive)
                        r = remove_unreferenced(s);
        }
        if (r < 0) {
                store_free(s);
                return r;
        }
        *ret = s;
        return 0;
}

int store_account_open(StoreRoot *root, uid_t uid, uint64_t account, const TpmKey *initial_check, Store **ret) {
        return account_open(root, uid, account, initial_check, NULL, false, ret);
}

int store_identity_open(StoreRoot *root, uid_t uid, const StoreIdentity *identity, bool passive, Store **ret) {
        if (identity->empty)
                return -ENODATA;
        return account_open(root, uid, identity->generation, NULL, identity, passive, ret);
}

int store_identity_enroll(StoreRoot *root, uid_t uid, const StoreIdentity *identity, bool replace_empty,
                          const TpmKey *check, Store **ret) {
        StoreIdentity expected = *identity;

        if (!check)
                return -EINVAL;
        expected.empty = replace_empty;
        return account_open(root, uid, identity->generation, check, &expected, false, ret);
}

int store_identity_reset(StoreRoot *root, uid_t uid, const StoreIdentity *identity, uint64_t next_generation) {
        Store s = { .root = root, .uid = uid, .fd = -1, .account = next_generation, .identity = *identity };
        char name[32];
        int r;

        if (!next_generation || next_generation == identity->generation || identity->empty)
                return -EINVAL;
        if (root->change)
                return -EBUSY;
        r = identity_check(root, uid, identity);
        if (r < 0)
                return r;
        s.identity.generation = next_generation;
        s.identity.empty = true;
        snprintf(name, sizeof name, "uid-%u", uid);
        r = initialize_account(&s, name, NULL, identity);
        if (s.fd >= 0)
                close(s.fd);
        if (r >= 0) {
                snprintf(name, sizeof name, ".change-%u", uid);
                (void) remove_staging(root, name, false);
        }
        return r;
}

int store_identity_retire(int dir_fd, uid_t uid) {
        char name[32], archive[64];
        uint64_t suffix;
        StoreRoot root = {};
        int fd, r;

        if (uid == (uid_t) -1)
                return -EINVAL;
        root.fd = directory_open(dir_fd, ".");
        if (root.fd < 0)
                return root.fd;
        if (flock(root.fd, LOCK_EX | LOCK_NB) < 0 || getentropy(&suffix, sizeof suffix) < 0) {
                r = -errno;
                goto finish;
        }
        snprintf(name, sizeof name, "uid-%u", uid);
        fd = directory_open(root.fd, name);
        if (fd < 0) {
                r = fd;
                goto finish;
        }
        close(fd);
        snprintf(archive, sizeof archive, ".archive-%u-%016" PRIx64, uid, suffix);
        r = publish_directory(&root, name, archive, RENAME_NOREPLACE);
finish:
        close(root.fd);
        return r;
}

int store_open_account(Store *s, uid_t uid, uint64_t account, const TpmKey *initial_check, Store **ret) {
        return store_account_open(s->root, uid, account, initial_check, ret);
}

static int load_credential(StoreRoot *root, int fd) {
        struct stat st;
        uint8_t *p;
        ssize_t n;

        if (fstat(fd, &st) < 0)
                return -errno;
        if (!S_ISREG(st.st_mode) || st.st_size != 32)
                return -ENOKEY;

        p = mmap(NULL, 32, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (p == MAP_FAILED)
                return -errno;
        root->credential = p;
        if (mlock(p, 32) < 0 || madvise(p, 32, MADV_DONTDUMP) < 0 || madvise(p, 32, MADV_DONTFORK) < 0)
                return -errno;
        n = pread(fd, p, 32, 0);
        if (n < 0)
                return -errno;
        return n == 32 ? 0 : -ENOKEY;
}

int store_root_open(int dir_fd, int credential_fd, StoreRoot **ret) {
        StoreRoot *root;
        int r;

        root = calloc(1, sizeof *root);
        if (!root)
                return -ENOMEM;
        root->n_ref = 1;
        root->fd = directory_open(dir_fd, ".");
        if (root->fd < 0) {
                r = root->fd;
                goto finish;
        }
        if (flock(root->fd, LOCK_EX | LOCK_NB) < 0) {
                r = -errno;
                goto finish;
        }
        r = load_credential(root, credential_fd);
        if (r < 0)
                goto finish;
        *ret = root;
        return 0;
finish:
        store_root_unref(root);
        return r;
}

int store_open(int dir_fd, int credential_fd, uid_t uid, uint64_t account, const TpmKey *initial_check, Store **ret) {
        StoreRoot *root;
        int r;

        r = store_root_open(dir_fd, credential_fd, &root);
        if (r < 0)
                return r;
        r = store_account_open(root, uid, account, initial_check, ret);
        store_root_unref(root);
        return r;
}
