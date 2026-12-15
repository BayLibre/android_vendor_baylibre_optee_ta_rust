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

//! Boot info, the Root of Trust, from the boot info PTA of OP-TEE, which
//! the bootloader sets after verified boot.
use core::mem::size_of;
use core::sync::atomic::{AtomicBool, Ordering};
use kmr_ta::KeyMintTa;
use kmr_wire::keymint::{BootInfo, VerifiedBootState};
use log::error;
use optee_utee::{Error, ErrorKind, ParamIndex, Result, TaSessionBuilder, TeeParams, Uuid};
use zerocopy::{FromBytes, FromZeros, Immutable, IntoBytes, KnownLayout};

// Boot info PTA (pta_boot_info.h)
const PTA_BOOT_INFO_UUID: &str = "3d7b7b84-e9e4-4e20-b8ce-37538cdc4045";
const PTA_BOOT_INFO_CMD_GET: u32 = 1;
const PTA_BOOT_INFO_VERSION: u32 = 1;
const PTA_BOOT_INFO_FLAG_LOCKED: u32 = 1 << 0;
const PTA_BOOT_INFO_SIZE: usize = 96;

/// struct pta_boot_info, native byte order
#[repr(C)]
#[derive(FromBytes, IntoBytes, KnownLayout, Immutable)]
struct PtaBootInfo {
    version: u32,
    flags: u32,
    verified_boot_state: u32,
    boot_patchlevel: u32,
    reserved: [u32; 4],
    verified_boot_key: [u8; 32],
    verified_boot_hash: [u8; 32],
}
const _: () = assert!(size_of::<PtaBootInfo>() == PTA_BOOT_INFO_SIZE);

/// Pass the boot info from the PTA to kmr-ta, on the first request of the HAL
/// rather than when the TA starts: the Gatekeeper TA can start it earlier, and
/// the first read seals the PTA. Retry on the next request only if the PTA
/// could not answer.
///
/// Return whether the PTA has no boot info: OP-TEE has no boot info PTA, or
/// the bootloader did not set it.
pub fn load(ta: &mut KeyMintTa) -> bool {
    static LOADED: AtomicBool = AtomicBool::new(false);
    static NO_BOOT_INFO: AtomicBool = AtomicBool::new(false);
    if LOADED.load(Ordering::Relaxed) {
        return NO_BOOT_INFO.load(Ordering::Relaxed);
    }
    match get() {
        Ok(info) => {
            LOADED.store(true, Ordering::Relaxed);
            if let Err(e) = ta.set_boot_info(info) {
                error!("failed to set the boot info: {:?}", e);
            }
        }
        Err(e) => {
            let pta_error = matches!(
                e.kind(),
                ErrorKind::ItemNotFound | ErrorKind::AccessDenied | ErrorKind::BadFormat
            );
            LOADED.store(pta_error, Ordering::Relaxed);
            // Not for the other errors: the PTA may hold boot info.
            NO_BOOT_INFO.store(matches!(e.kind(), ErrorKind::ItemNotFound), Ordering::Relaxed);
            error!("no boot info from the boot info PTA: {:?}", e);
        }
    }
    NO_BOOT_INFO.load(Ordering::Relaxed)
}

/// Get the boot info. The first call seals the PTA, empty if the bootloader
/// did not set it.
fn get() -> Result<BootInfo> {
    let mut pta_info = PtaBootInfo::new_zeroed();
    let mut params = TeeParams::new().with_memref_out(ParamIndex::Arg0, pta_info.as_mut_bytes());
    TaSessionBuilder::new(Uuid::parse_str(PTA_BOOT_INFO_UUID)?)
        .build()?
        .invoke_command(PTA_BOOT_INFO_CMD_GET, &mut params)?;
    let written = params[ParamIndex::Arg0].written_slice().unwrap_or_default();
    if written.len() != PTA_BOOT_INFO_SIZE {
        return Err(Error::new(ErrorKind::BadFormat));
    }
    pta_info.to_boot_info()
}

impl PtaBootInfo {
    // The PTA checks the boot info against the KeyMint rules (state, lock and
    // key), so it maps as is.
    fn to_boot_info(&self) -> Result<BootInfo> {
        if self.version != PTA_BOOT_INFO_VERSION {
            return Err(Error::new(ErrorKind::BadFormat));
        }
        // The PTA states are numbered as VerifiedBootState.
        let verified_boot_state = VerifiedBootState::try_from(self.verified_boot_state as i32)
            .map_err(|_| Error::new(ErrorKind::BadFormat))?;
        Ok(BootInfo {
            verified_boot_key: self.verified_boot_key.to_vec(),
            device_boot_locked: self.flags & PTA_BOOT_INFO_FLAG_LOCKED != 0,
            verified_boot_state,
            verified_boot_hash: self.verified_boot_hash.to_vec(),
            boot_patchlevel: self.boot_patchlevel,
        })
    }
}
