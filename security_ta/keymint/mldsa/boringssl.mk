#
# Copyright (C) 2026 BayLibre
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#      http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

include $(TA_DEV_KIT_DIR)/mk/conf.mk

# The TA uses the AOSP musl and libc++ headers for freestanding C++.
# All linked code runs against the OP-TEE runtime.
BSSL_SRC := $(ANDROID_ROOT)/external/boringssl/src
CLANG_ROOT := $(abspath $(OPTEE_CLANG_COMPILER_PATH)/..)
export KEYMINT_MLDSA_LIB_DIR := $(abspath $(O))/mldsa
ML_OUT := $(KEYMINT_MLDSA_LIB_DIR)
ML_CC := env -u CCC_OVERRIDE_OPTIONS $(OPTEE_CLANG_COMPILER_PATH)clang
ML_CXX := env -u CCC_OVERRIDE_OPTIONS $(OPTEE_CLANG_COMPILER_PATH)clang++
ML_FLAGS := --target=aarch64-unknown-linux-musl --sysroot=$(ANDROID_ROOT)/prebuilts/build-tools/sysroots/aarch64-unknown-linux-musl \
    $(filter -fstack-protector% -fno-stack-protector -mbranch-protection=% -mstrict-align -mno-outline-atomics,$(ta_arm64-platform-cflags)) \
    -Os -fPIC -ffunction-sections -fdata-sections -fvisibility=hidden -MMD -MP \
    -DOPENSSL_NO_ASM -DOPENSSL_STATIC_ARMCAP -DNDEBUG -I$(BSSL_SRC)/include -I$(BSSL_SRC)
ML_CXXFLAGS := $(ML_FLAGS) -std=c++17 -nostdinc++ -fno-exceptions -fno-rtti \
    -isystem $(CLANG_ROOT)/include/aarch64-unknown-linux-musl/c++/v1 -isystem $(CLANG_ROOT)/include/c++/v1
ML_OBJS := $(addprefix $(ML_OUT)/,crypto/mldsa/mldsa.o crypto/fipsmodule/mldsa/mldsa.o \
    crypto/fipsmodule/keccak/keccak.o crypto/bytestring/cbb.o crypto/mem.o runtime.o signer65.o signer87.o)

ta: $(ML_OUT)/libkm_mldsa.a

$(ML_OUT)/libkm_mldsa.a: $(ML_OBJS)
	$(OPTEE_CLANG_COMPILER_PATH)llvm-ar rcs $@ $^

$(ML_OUT)/crypto/%.o: $(BSSL_SRC)/crypto/%.cc
	@mkdir -p $(@D)
	$(ML_CXX) $(ML_CXXFLAGS) -c $< -o $@

$(ML_OUT)/crypto/%.o: $(BSSL_SRC)/crypto/%.cc.inc
	@mkdir -p $(@D)
	$(ML_CXX) $(ML_CXXFLAGS) -x c++ -c $< -o $@

$(ML_OUT)/runtime.o: mldsa/runtime.cc
	@mkdir -p $(@D)
	$(ML_CXX) $(ML_CXXFLAGS) -idirafter $(TA_DEV_KIT_DIR)/include -DTRACE_LEVEL=$(CFG_TEE_TA_LOG_LEVEL) -c $< -o $@

$(ML_OUT)/signer65.o $(ML_OUT)/signer87.o: $(ML_OUT)/signer%.o: mldsa/signer.c
	@mkdir -p $(@D)
	$(ML_CC) $(ML_FLAGS) -DMLDSA_VARIANT=$* -c $< -o $@

$(ML_OBJS): mldsa/boringssl.mk $(TA_DEV_KIT_DIR)/mk/conf.mk
-include $(wildcard $(ML_OBJS:.o=.d))
