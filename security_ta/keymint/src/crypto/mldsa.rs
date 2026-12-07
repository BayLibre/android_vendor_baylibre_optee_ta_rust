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

use alloc::{
    alloc::{alloc, Layout},
    boxed::Box,
    vec::Vec,
};
use core::{
    ffi::{c_int, c_void},
    ptr::{self, NonNull},
};
use kmr_common::{
    crypto::{self, mldsa::Key, AccumulatingOperation, OpaqueOr},
    explicit, km_err, vec_try, Error,
};
use zeroize::Zeroize;

#[repr(C)]
struct Methods {
    public_key_bytes: usize,
    signature_bytes: usize,
    create: unsafe extern "C" fn(*const u8, *mut u8) -> *mut c_void,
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
        Operation::new(methods, seed, Some(&mut public))?;
        Ok(public)
    }

    fn begin_sign(&self, mut key: OpaqueOr<Key>) -> Result<Box<dyn AccumulatingOperation>, Error> {
        let key = explicit!(&mut key)?;
        let (methods, seed) = variant(key);
        let operation = Operation::new(methods, seed, None);
        match key {
            Key::MlDsa65(seed) | Key::MlDsa87(seed) => seed.zeroize(),
        }
        Ok(operation?.try_box()?)
    }
}

struct Operation {
    methods: &'static Methods,
    handle: NonNull<c_void>,
}

// Each operation exclusively owns its native state. Updates require &mut self.
unsafe impl Send for Operation {}

impl Operation {
    fn try_box(self) -> Result<Box<Self>, Error> {
        // SAFETY: Operation has nonzero size and Box uses the global allocator.
        let ptr = unsafe { alloc(Layout::new::<Self>()) }.cast::<Self>();
        let ptr = NonNull::new(ptr)
            .ok_or_else(|| km_err!(MemoryAllocationFailed, "ML-DSA operation allocation failed"))?;
        // SAFETY: the allocation has the layout of Self and is initialized once.
        unsafe {
            ptr.as_ptr().write(self);
            Ok(Box::from_raw(ptr.as_ptr()))
        }
    }

    fn new(
        methods: &'static Methods,
        seed: &[u8; 32],
        public: Option<&mut [u8]>,
    ) -> Result<Self, Error> {
        let out = match public {
            Some(buf) if buf.len() == methods.public_key_bytes => buf.as_mut_ptr(),
            Some(_) => {
                return Err(km_err!(InvalidInputLength, "Invalid ML-DSA public key buffer size"))
            }
            None => ptr::null_mut(),
        };
        // SAFETY: the seed has MLDSA_SEED_BYTES bytes and the optional output
        // has public_key_bytes bytes for this variant. Neither pointer escapes.
        let handle = unsafe { (methods.create)(seed.as_ptr(), out) };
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
