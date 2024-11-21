/* SPDX-License-Identifier: (GPL-2.0+ OR MIT) */
/*
 * Copyright (c) 2019 Amlogic, Inc. All rights reserved.
 */

#ifndef __AVB2_FIP_KEY_H__
#include <common.h>
#include <command.h>
#include <environment.h>
#include <malloc.h>
#include <libavb.h>

typedef struct AvbRSAPublicKey {
	uint32_t key_num_bits;
	uint32_t n0inv;
	/* payload contains n and rr separated by modulus length
	 * Since we support rsa2048/4096, the max length = 256
	 */
	uint32_t payload[256];
} AVB_ATTR_PACKED AvbRSAPublicKey;

typedef struct __scs_cmn_hdr {
	uint64_t magic_u64;
	uint16_t version_u16;
	uint16_t flags_u16;
	uint32_t length_u32;
} scs_cmn_hdr_t;

typedef struct __scs_pubrsa_key {
	scs_cmn_hdr_t cmn_hdr;

	struct {
		uint32_t nword32;
		uint32_t e;
		uint8_t rsvd_0008[8];
		uint8_t n[512];
		uint8_t rr[512];
		uint8_t ninv128[16];
	} pubrsa_key;
} scs_pubrsa_key_t;

extern scs_pubrsa_key_t __scs_bl33_devkey;

#endif
