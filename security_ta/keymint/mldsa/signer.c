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

static int public_key(const uint8_t *seed, uint8_t *out)
{
    struct MLDSA(_private_key) *priv = OPENSSL_malloc(sizeof(*priv));
    struct MLDSA(_public_key) *pub = OPENSSL_malloc(sizeof(*pub));
    CBB cbb;
    int ok;

    CBB_zero(&cbb);
    ok = priv && pub &&
         MLDSA(_private_key_from_seed)(priv, seed, MLDSA_SEED_BYTES) &&
         MLDSA(_public_from_private)(pub, priv) &&
         CBB_init_fixed(&cbb, out, MLDSA(_PUBLIC_KEY_BYTES)) &&
         MLDSA(_marshal_public_key)(&cbb, pub) &&
         CBB_len(&cbb) == MLDSA(_PUBLIC_KEY_BYTES);
    CBB_cleanup(&cbb);
    OPENSSL_free(pub);
    OPENSSL_free(priv);
    return ok;
}

static void *begin(const uint8_t *seed)
{
    struct signer *op = OPENSSL_zalloc(sizeof(*op));
    struct MLDSA(_public_key) *pub = OPENSSL_malloc(sizeof(*pub));
    int ok = op && pub &&
             MLDSA(_private_key_from_seed)(&op->key, seed, MLDSA_SEED_BYTES) &&
             MLDSA(_public_from_private)(pub, &op->key) &&
             MLDSA(_prehash_init)(&op->hash, pub, NULL, 0);

    OPENSSL_free(pub);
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

/* Keep in sync with struct Methods in src/crypto/mldsa.rs. */
const struct km_mldsa_ops {
    size_t public_key_bytes;
    size_t signature_bytes;
    int (*public_key)(const uint8_t *, uint8_t *);
    void *(*begin)(const uint8_t *);
    void (*update)(void *, const uint8_t *, size_t);
    int (*finish)(void *, uint8_t *);
    void (*destroy)(void *);
} JOIN(km_mldsa, MLDSA_VARIANT) = {
    .public_key_bytes = MLDSA(_PUBLIC_KEY_BYTES),
    .signature_bytes = MLDSA(_SIGNATURE_BYTES),
    .public_key = public_key,
    .begin = begin,
    .update = update,
    .finish = finish,
    .destroy = OPENSSL_free,
};
