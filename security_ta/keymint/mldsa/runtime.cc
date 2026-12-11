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

#include <openssl/err.h>
#include "crypto/fipsmodule/bcm_interface.h"
extern "C" {
#include <tee_internal_api.h>
#include <trace.h>
}

bssl::bcm_infallible bssl::BCM_rand_bytes(uint8_t *out, size_t len) {
    TEE_GenerateRandom(out, len);
    return bcm_infallible::not_approved;
}

// ML-DSA reports errors to the caller through its return value. Route the
// optional BoringSSL error diagnostics to the TA log without a TLS error queue.
void ERR_put_error(int library, int, int reason, const char *file, unsigned line) {
    EMSG("BoringSSL error %d:%d at %s:%u", library, reason, file, line);
}
