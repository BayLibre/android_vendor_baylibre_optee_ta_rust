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

use std::{env, path::PathBuf};

fn main() {
    println!("cargo:rerun-if-env-changed=KEYMINT_MLDSA_LIB_DIR");
    let dir = PathBuf::from(env::var_os("KEYMINT_MLDSA_LIB_DIR").expect(
        "KEYMINT_MLDSA_LIB_DIR must point to the directory containing libkm_mldsa.a, \
         the TA Makefile sets it automatically",
    ));
    println!("cargo:rerun-if-changed={}", dir.join("libkm_mldsa.a").display());
    println!("cargo:rustc-link-search=native={}", dir.display());
    println!("cargo:rustc-link-lib=static=km_mldsa");
}
