//
// Copyright (C) 2022 The Android Open Source Project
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

//! Device traits for `IRemotelyProvisionedComponent`: keys derived from the
//! hardware unique key, DICE chain and leaf key from the DICE PTA.
use alloc::vec::Vec;
use kmr_common::{crypto, rpc_err, Error};
use kmr_ta::device::{
    CsrSigningAlgorithm, DiceInfo, PubDiceArtifacts, RetrieveRpcArtifacts, RpcV2Req,
};
use kmr_wire::{cbor::value::Value, rpc};
use log::warn;
use optee_utee::{ParamIndex, TaSessionBuilder, TeeParams, Uuid};

// DICE PTA (pta_dice.h)
const PTA_DICE_UUID: &str = "1141f412-0814-4776-be17-2a13e88602de";
const PTA_DICE_CMD_GET_CHAIN: u32 = 0x0;
const PTA_DICE_CMD_SIGN: u32 = 0x1;
const PTA_DICE_CMD_GET_LIFECYCLE: u32 = 0x2;
const PTA_DICE_SIGNATURE_SIZE: usize = 64;
const PTA_DICE_CHAIN_MAX_SIZE: usize = 4096;
const PTA_DICE_LCS_PRODUCTION: u32 = 0x1;

fn invoke_dice_pta(cmd: u32, params: &mut TeeParams) -> Result<(), Error> {
    Uuid::parse_str(PTA_DICE_UUID)
        .and_then(|uuid| TaSessionBuilder::new(uuid).build())
        .and_then(|mut session| session.invoke_command(cmd, params))
        .map_err(|e| rpc_err!(Failed, "DICE PTA command {:#x} failed: {:?}", cmd, e))
}

/// The DICE chain of this TA, as GET_CHAIN returns it.
fn get_dice_chain() -> Result<Vec<u8>, Error> {
    let mut chain = vec![0u8; PTA_DICE_CHAIN_MAX_SIZE];
    let mut params = TeeParams::new().with_memref_out(ParamIndex::Arg0, &mut chain);
    invoke_dice_pta(PTA_DICE_CMD_GET_CHAIN, &mut params)?;
    let written = params[ParamIndex::Arg0]
        .written_slice()
        .ok_or_else(|| rpc_err!(Failed, "no DICE chain returned"))?;
    if written.is_empty() {
        return Err(rpc_err!(Failed, "empty DICE chain"));
    }
    Ok(written.to_vec())
}

/// Whether the platform's Life Cycle state is a production one.
/// False if the DICE PTA is not available.
pub fn is_fused() -> bool {
    let mut params = TeeParams::new().with_value_out(ParamIndex::Arg0, 0, 0);
    if let Err(e) = invoke_dice_pta(PTA_DICE_CMD_GET_LIFECYCLE, &mut params) {
        warn!("fused is false: {e:?}");
        return false;
    }
    let Some((flags, _)) = params[ParamIndex::Arg0].output_value() else {
        return false;
    };
    flags & PTA_DICE_LCS_PRODUCTION != 0
}

pub struct RpcArtifacts;

impl RetrieveRpcArtifacts for RpcArtifacts {
    fn derive_bytes_from_hbk(
        &self,
        _hkdf: &dyn crypto::Hkdf,
        context: &[u8],
        output_len: usize,
    ) -> Result<Vec<u8>, Error> {
        let key = crate::crypto::derive_hbk(context, output_len)?;
        Ok(key.0.clone())
    }

    fn get_dice_info<'a>(&self, _test_mode: rpc::TestMode) -> Result<DiceInfo, Error> {
        let dice_cert_chain = get_dice_chain()?;
        // No UDS certificates: an empty UdsCerts map
        let pub_dice_artifacts = PubDiceArtifacts {
            uds_certs: kmr_ta::rkp::serialize_cbor(&Value::Map(Vec::new()))?,
            dice_cert_chain,
        };
        let dice_info = DiceInfo {
            pub_dice_artifacts,
            signing_algorithm: CsrSigningAlgorithm::ES256,
            rpc_v2_test_cdi_priv: None,
        };
        Ok(dice_info)
    }

    fn sign_data(
        &self,
        _ec: &dyn crypto::Ec,
        data: &[u8],
        _rpc_v2: Option<RpcV2Req>,
    ) -> Result<Vec<u8>, Error> {
        // The PTA returns r || s, the format COSE and kmr-ta expect.
        let mut sig = vec![0u8; PTA_DICE_SIGNATURE_SIZE];
        let mut params = TeeParams::new()
            .with_memref_in(ParamIndex::Arg0, data)
            .with_memref_out(ParamIndex::Arg1, &mut sig);
        invoke_dice_pta(PTA_DICE_CMD_SIGN, &mut params)?;
        match params[ParamIndex::Arg1].written_slice() {
            Some(written) if written.len() == PTA_DICE_SIGNATURE_SIZE => Ok(written.to_vec()),
            _ => Err(rpc_err!(Failed, "no DICE signature returned")),
        }
    }
}
