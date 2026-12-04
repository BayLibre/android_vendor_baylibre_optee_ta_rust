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

use alloc::{boxed::Box, vec::Vec};
use core::{
    ffi::{c_int, c_void},
    ptr::NonNull,
};
use kmr_common::{
    crypto::{self, mldsa::Key, AccumulatingOperation, OpaqueOr},
    explicit, km_err, vec_try, Error,
};
use zeroize::Zeroize;

// Keep in sync with struct km_mldsa_ops in mldsa/signer.c.
#[repr(C)]
struct Methods {
    public_key_bytes: usize,
    signature_bytes: usize,
    public_key: unsafe extern "C" fn(*const u8, *mut u8) -> c_int,
    begin: unsafe extern "C" fn(*const u8) -> *mut c_void,
    update: unsafe extern "C" fn(*mut c_void, *const u8, usize),
    finish: unsafe extern "C" fn(*mut c_void, *mut u8) -> c_int,
    destroy: unsafe extern "C" fn(*mut c_void),
}

unsafe extern "C" {
    static km_mldsa65: Methods;
    static km_mldsa87: Methods;
}

fn variant(key: &Key) -> (&'static Methods, &[u8; 32]) {
    // SAFETY: both immutable tables are defined by mldsa/signer.c.
    unsafe {
        match key {
            Key::MlDsa65(seed) => (&km_mldsa65, seed),
            Key::MlDsa87(seed) => (&km_mldsa87, seed),
        }
    }
}

pub struct MlDsa;

impl crypto::MlDsa for MlDsa {
    fn subject_public_key(&self, key: &OpaqueOr<Key>) -> Result<Vec<u8>, Error> {
        let (methods, seed) = variant(explicit!(key)?);
        let mut public = vec_try![0; methods.public_key_bytes]?;
        // SAFETY: the seed has MLDSA_SEED_BYTES bytes and public is sized for
        // this variant. Neither pointer escapes.
        if unsafe { (methods.public_key)(seed.as_ptr(), public.as_mut_ptr()) } != 1 {
            return Err(km_err!(MemoryAllocationFailed, "ML-DSA public key derivation failed"));
        }
        Ok(public)
    }

    fn begin_sign(&self, mut key: OpaqueOr<Key>) -> Result<Box<dyn AccumulatingOperation>, Error> {
        let key = explicit!(&mut key)?;
        let (methods, seed) = variant(key);
        let operation = Operation::new(methods, seed);
        match key {
            Key::MlDsa65(seed) | Key::MlDsa87(seed) => seed.zeroize(),
        }
        Ok(Box::new(operation?))
    }
}

struct Operation {
    methods: &'static Methods,
    handle: NonNull<c_void>,
}

// Each operation exclusively owns its native state. Updates require &mut self.
unsafe impl Send for Operation {}

impl Operation {
    fn new(methods: &'static Methods, seed: &[u8; 32]) -> Result<Self, Error> {
        // SAFETY: the seed has MLDSA_SEED_BYTES bytes and does not escape.
        let handle = unsafe { (methods.begin)(seed.as_ptr()) };
        let handle = NonNull::new(handle)
            .ok_or_else(|| km_err!(MemoryAllocationFailed, "ML-DSA key expansion failed"))?;
        Ok(Self { methods, handle })
    }
}

impl Drop for Operation {
    fn drop(&mut self) {
        // SAFETY: this is the only owner. OPENSSL_free clears the allocation.
        unsafe { (self.methods.destroy)(self.handle.as_ptr()) }
    }
}

impl AccumulatingOperation for Operation {
    fn update(&mut self, data: &[u8]) -> Result<(), Error> {
        // SAFETY: the state and input are valid for this call.
        unsafe { (self.methods.update)(self.handle.as_ptr(), data.as_ptr(), data.len()) }
        Ok(())
    }

    fn finish(self: Box<Self>) -> Result<Vec<u8>, Error> {
        let mut sig = vec_try![0; self.methods.signature_bytes]?;
        // SAFETY: sig is sized for this operation's variant.
        if unsafe { (self.methods.finish)(self.handle.as_ptr(), sig.as_mut_ptr()) } != 1 {
            return Err(km_err!(UnknownError, "ML-DSA signature failed"));
        }
        Ok(sig)
    }
}
