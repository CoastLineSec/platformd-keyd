/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include "store.h"

#include <dirent.h>
#include <endian.h>
#include <errno.h>
#include <fcntl.h>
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
#define RECORD_MAX 4096U
#define DIRECTORY_FLAGS (O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW)

typedef struct StoreRoot {
        unsigned n_ref;
        int fd;
        uint8_t *credential;
        bool uncertain;
} StoreRoot;

typedef struct Entry {
        uint8_t id[32], digest[32];
} Entry;

struct Store {
        StoreRoot *root;
        int fd;
        uid_t uid;
        uint64_t account;
        TpmKey check;
        uint8_t manifest_digest[32];
        size_t n_entries;
        Entry entries[1 + KEY_MAX];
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

static int read_blob(Store *s, const char *name, Blob *ret) {
        struct stat st;
        int fd, r;
        ssize_t n;

        fd = openat(s->fd, name, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
        if (fd < 0)
                return -errno;
        if (fstat(fd, &st) < 0)
                r = -errno;
        else if (!S_ISREG(st.st_mode) || st.st_uid != geteuid() || st.st_nlink != 1 ||
                 (st.st_mode & 07777) != 0600 || st.st_size <= (off_t) OVERHEAD || st.st_size > (off_t) sizeof *ret)
                r = -EBADMSG;
        else {
                n = read(fd, ret, sizeof *ret);
                r = n < 0 ? -errno : n == st.st_size ? (int) n : -EIO;
        }
        close(fd);
        return r;
}

static int read_record(Store *s, const Entry *entry, TpmKey *ret, char label[97]) {
        bool check = entry == s->entries;
        RecordHeader h;
        uint8_t data[RECORD_MAX], hash[32];
        char name[69];
        TpmKey key = {};
        Blob blob;
        size_t n, size;
        int r;

        record_filename(entry->id, name);
        r = read_blob(s, name, &blob);
        if (r < 0)
                return r == -ENOENT || r == -ELOOP || r == -EBADMSG ? -ENOKEY : r;
        if (!digest(&blob, r, hash))
                return -EIO;
        if (memcmp(hash, entry->digest, sizeof hash) != 0)
                return -ENOKEY;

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
                } else {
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
        if (account + extra > ACCOUNT_BYTES_MAX)
                return -EDQUOT;
        r = directory_usage(s->root->fd, true, &total);
        if (r < 0)
                return r;
        return total + extra > STORE_BYTES_MAX ? -EDQUOT : 0;
}

static int replace_blob(Store *s, const char *name, const Blob *blob, size_t size, bool replace) {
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

int store_current(Store *s) {
        struct stat active, opened;
        char name[32];
        uint8_t hash[32];
        Blob blob;
        int n;

        if (s->root->uncertain)
                return -EUCLEAN;

        snprintf(name, sizeof name, "uid-%u", s->uid);
        if (fstatat(s->root->fd, name, &active, AT_SYMLINK_NOFOLLOW) < 0)
                return errno == ENOENT ? -ESTALE : -errno;
        if (fstat(s->fd, &opened) < 0)
                return -errno;
        if (active.st_dev != opened.st_dev || active.st_ino != opened.st_ino)
                return -ESTALE;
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

int store_get(Store *s, const uint8_t id[32], TpmKey *ret, char label[97]) {
        int r;

        r = store_current(s);
        if (r < 0)
                return r;

        for (size_t i = 1; i < s->n_entries; i++)
                if (memcmp(id, s->entries[i].id, sizeof check_id) == 0)
                        return read_record(s, s->entries + i, ret, label);

        return -ENOKEY;
}

int store_can_create(Store *s) {
        int r;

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

static int remove_staging(StoreRoot *root, const char *temp) {
        char check[69];
        const char *files[] = { ".new", "manifest", check };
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

        /* Initial setup writes only the check object and its manifest. Check all entries before unlinking any. */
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
                    strcmp(de->d_name, check) != 0) {
                        r = -EBADMSG;
                        break;
                }
                r = check_private_file(fd, de->d_name);
                if (r < 0)
                        break;
        }
        if (r >= 0)
                for (size_t i = 0; i < sizeof files / sizeof files[0]; i++)
                        if (unlinkat(fd, files[i], 0) < 0 && errno != ENOENT) {
                                r = -errno;
                                break;
                        }
        closedir(d);
        if (r < 0)
                return r;
        return unlinkat(root->fd, temp, AT_REMOVEDIR) < 0 ? -errno : 0;
}

static bool unreferenced_record(const Store *s, const char *name) {
        char file[69];

        if (strspn(name, "0123456789abcdef") != 64 || strcmp(name + 64, ".key") != 0)
                return false;
        for (size_t i = 0; i < s->n_entries; i++) {
                record_filename(s->entries[i].id, file);
                if (strcmp(name, file) == 0)
                        return false;
        }
        return true;
}

static int remove_unreferenced(Store *s) {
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
                if (unlinkat(fd, de->d_name, 0) < 0) {
                        r = -errno;
                        break;
                }
        }
        closedir(d);
        return r;
}

static int initialize_account(Store *s, const char *name, const TpmKey *initial_check) {
        char temp[32];
        int r;

        snprintf(temp, sizeof temp, ".uid-%u", s->uid);
        r = remove_staging(s->root, temp);
        if (r < 0)
                return r;
        if (mkdirat(s->root->fd, temp, 0700) < 0)
                return -errno;
        s->fd = directory_open(s->root->fd, temp);
        if (s->fd < 0) {
                (void) unlinkat(s->root->fd, temp, AT_REMOVEDIR);
                return s->fd;
        }
        r = append_record(s, check_id, initial_check, NULL);
        if (r < 0)
                goto fail;
        r = manifest_read(s);
        if (r < 0)
                goto fail;
        if (renameat2(s->root->fd, temp, s->root->fd, name, RENAME_NOREPLACE) < 0) {
                r = -errno;
                if (r != -EIO)
                        goto fail;
                s->root->uncertain = true;
                r = -EUCLEAN;
                goto fail;
        } else if (fsync(s->root->fd) >= 0)
                return 0;

        s->root->uncertain = true;
        return -EUCLEAN;

fail:
        /* The rename may have completed. Never remove files via the open account descriptor. */
        close(s->fd);
        s->fd = -1;
        (void) remove_staging(s->root, temp);
        return r;
}

static void root_unref(StoreRoot *root) {
        if (--root->n_ref > 0)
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
        root_unref(s->root);
        explicit_bzero(&s->check, sizeof s->check);
        free(s);
}

static int account_open(StoreRoot *root, uid_t uid, uint64_t account, const TpmKey *initial_check, Store **ret) {
        char name[32];
        Store *s;
        int r;

        if (!account || uid == (uid_t) -1)
                return -EINVAL;
        if (root->uncertain)
                return -EUCLEAN;

        s = calloc(1, sizeof *s);
        if (!s)
                return -ENOMEM;
        root->n_ref++;
        s->root = root;
        s->uid = uid;
        s->account = account;
        snprintf(name, sizeof name, "uid-%u", uid);
        s->fd = directory_open(root->fd, name);
        if (s->fd == -ENOENT && initial_check)
                r = initialize_account(s, name, initial_check);
        else if (s->fd < 0)
                r = s->fd;
        else if (initial_check)
                r = -EEXIST;
        else {
                r = manifest_read(s);
                if (r >= 0)
                        r = remove_unreferenced(s);
        }
        if (r < 0) {
                store_free(s);
                return r;
        }
        *ret = s;
        return 0;
}

int store_open_account(Store *s, uid_t uid, uint64_t account, const TpmKey *initial_check, Store **ret) {
        return account_open(s->root, uid, account, initial_check, ret);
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

int store_open(int dir_fd, int credential_fd, uid_t uid, uint64_t account, const TpmKey *initial_check, Store **ret) {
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
        r = account_open(root, uid, account, initial_check, ret);
finish:
        root_unref(root);
        return r;
}
