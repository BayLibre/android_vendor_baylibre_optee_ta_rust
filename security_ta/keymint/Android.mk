#
# Copyright (C) 2026 BayLibre
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

LOCAL_PATH := $(call my-dir)

local_module := dba51a17-0563-11e7-93b1-6fa7b0071a51.ta

# Take SetBootInfo from the normal world when the boot info PTA has none: on
# userdebug and eng builds, or as the device sets it with
# $(call soong_config_set,optee_keymint,boot_info_from_properties,true|false).
# The HAL reads the same variable to send the boot info
# (hardware/baylibre/optee_hal_rust/keymint/Android.bp).
keymint_boot_info_from_ree := $(call soong_config_get,optee_keymint,boot_info_from_properties)
ifeq ($(keymint_boot_info_from_ree),)
keymint_boot_info_from_ree := $(if $(filter user,$(TARGET_BUILD_VARIANT)),false,true)
endif
ifeq ($(keymint_boot_info_from_ree),true)
keymint_ta_flags := CFG_KEYMINT_BOOT_INFO_FROM_REE=y
local_optee_extra_ta_flags := $(keymint_ta_flags)
endif

include $(BUILD_OPTEE_MK)

# aosp_optee.mk clears local_optee_extra_ta_flags once it used it. If it is
# still set, aosp_optee.mk does not support it: add the flags to
# OPTEE_EXTRA_TA_FLAGS for this TA only, on TA_TMP_FILE, the file that
# aosp_optee.mk builds for it.
ifneq ($(local_optee_extra_ta_flags),)
$(TA_TMP_FILE): OPTEE_EXTRA_TA_FLAGS += $(keymint_ta_flags)
local_optee_extra_ta_flags :=
endif
