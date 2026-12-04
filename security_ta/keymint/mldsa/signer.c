//
// Copyright (C) 2026 BayLibre
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

#include <openssl/bytestring.h>
#include <openssl/mem.h>
#include <openssl/mldsa.h>

#define JOIN_(a, b) a##b
#define JOIN(a, b) JOIN_(a, b)
#define MLDSA(name) JOIN(JOIN(MLDSA, MLDSA_VARIANT), name)

struct signer {
    struct MLDSA(_private_key) key;
    struct MLDSA(_prehash) hash;
};

static void *create(const uint8_t *seed, uint8_t *encoded_public_key)
{
    struct signer *op = OPENSSL_zalloc(sizeof(*op));
    struct MLDSA(_public_key) *public_key = OPENSSL_malloc(sizeof(*public_key));
    int ok = 0;

    if (!op || !public_key ||
        !MLDSA(_private_key_from_seed)(&op->key, seed, MLDSA_SEED_BYTES) ||
        !MLDSA(_public_from_private)(public_key, &op->key))
        goto out;

    if (encoded_public_key) {
        CBB cbb;
        if (!CBB_init_fixed(&cbb, encoded_public_key, MLDSA(_PUBLIC_KEY_BYTES)))
            goto out;
        ok = MLDSA(_marshal_public_key)(&cbb, public_key) &&
             CBB_len(&cbb) == MLDSA(_PUBLIC_KEY_BYTES);
        CBB_cleanup(&cbb);
    } else {
        ok = MLDSA(_prehash_init)(&op->hash, public_key, NULL, 0);
    }
out:
    OPENSSL_free(public_key);
    if (!ok) {
        OPENSSL_free(op);
        return NULL;
    }
    return op;
}

static void update(void *handle, const uint8_t *data, size_t len)
{
    struct signer *op = handle;
    MLDSA(_prehash_update)(&op->hash, data, len);
}

static int finish(void *handle, uint8_t *signature)
{
    struct signer *op = handle;
    uint8_t mu[MLDSA_MU_BYTES];
    MLDSA(_prehash_finalize)(mu, &op->hash);
    int ok = MLDSA(_sign_message_representative)(signature, &op->key, mu);
    OPENSSL_cleanse(mu, sizeof(mu));
    return ok;
}

const struct km_mldsa_ops {
    size_t public_key_bytes;
    size_t signature_bytes;
    void *(*create)(const uint8_t *, uint8_t *);
    void (*update)(void *, const uint8_t *, size_t);
    int (*finish)(void *, uint8_t *);
    void (*destroy)(void *);
} JOIN(km_mldsa, MLDSA_VARIANT) = {
    MLDSA(_PUBLIC_KEY_BYTES), MLDSA(_SIGNATURE_BYTES), create, update, finish,
    OPENSSL_free
};
