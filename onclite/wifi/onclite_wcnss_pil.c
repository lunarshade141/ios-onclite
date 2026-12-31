/*
 * Phase 1: WCNSS (WCN3680B Pronto) PIL ELF loader & validator for onclite.
 * Standalone logic first (host-testable with clang -Wall -Wextra -Werror);
 * wired into XNU only when Phase 1 is integrated (boot-arg onclite_wifi=1).
 */
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#ifdef KERNEL
#include <libkern/libkern.h>
#else
#include <string.h>
#endif

#include "onclite_wcnss_hw.h"

struct wcnss_elf_phdr {
	uint32_t p_type;
	uint32_t p_offset;
	uint32_t p_vaddr;
	uint32_t p_paddr;
	uint32_t p_filesz;
	uint32_t p_memsz;
	uint32_t p_flags;
	uint32_t p_align;
};

struct wcnss_seg_plan {
	uint8_t  index;
	uint8_t  is_bss;
	uint16_t pad;
	uint32_t dst_off;     /* offset inside WCNSS_FW_PA (7 MiB carveout) */
	uint32_t filesz;
	uint32_t memsz;
};

static uint16_t
rd16le(const uint8_t *p)
{
	return (uint16_t)p[0] | ((uint16_t)p[1] << 8);
}

static uint32_t
rd32le(const uint8_t *p)
{
	return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
	       ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

/*
 * Parse a 32-bit Qualcomm wcnss.mdt ELF header and compute the exact relocation
 * plan inside the 7 MiB carveout at WCNSS_FW_PA (0x8ea00000).
 * Returns segment count (>= 0) on success, or negative error code on invalid MDT.
 */
int
onclite_wcnss_plan_mdt(const uint8_t *mdt, size_t mdt_len,
    struct wcnss_seg_plan *out, size_t max_out, uint32_t *out_span)
{
	uint32_t phoff, min_pa = 0xffffffffu, max_pa = 0;
	uint16_t phentsize, phnum;
	size_t n = 0;

	if (mdt == NULL || mdt_len < 52 || out == NULL || max_out == 0) {
		return -1;
	}
	/* ELF32 little-endian magic */
	if (mdt[0] != 0x7f || mdt[1] != 'E' || mdt[2] != 'L' || mdt[3] != 'F' ||
	    mdt[4] != 1 || mdt[5] != 1) {
		return -2;
	}
	phoff = rd32le(mdt + 28);
	phentsize = rd16le(mdt + 42);
	phnum = rd16le(mdt + 44);
	if (phentsize < 32 || phnum == 0 || phnum > 32) {
		return -3;
	}
	if ((size_t)phoff + (size_t)phnum * phentsize > mdt_len) {
		return -4;
	}

	for (uint16_t i = 0; i < phnum; i++) {
		const uint8_t *ph = mdt + phoff + (size_t)i * phentsize;
		uint32_t type = rd32le(ph + 0);
		uint32_t paddr = rd32le(ph + 12);
		uint32_t memsz = rd32le(ph + 20);
		uint32_t flags = rd32le(ph + 24);
		if (type != 1 || memsz == 0 || (flags & WCNSS_PF_TYPE_MASK) == WCNSS_PF_TYPE_HASH) {
			continue;
		}
		if (paddr + memsz < paddr) {
			return -5;
		}
		if (paddr < min_pa) {
			min_pa = paddr;
		}
		if (paddr + memsz > max_pa) {
			max_pa = paddr + memsz;
		}
	}
	if (min_pa >= max_pa || (max_pa - min_pa) > WCNSS_FW_SIZE) {
		return -6;
	}

	for (uint16_t i = 0; i < phnum; i++) {
		const uint8_t *ph = mdt + phoff + (size_t)i * phentsize;
		uint32_t type = rd32le(ph + 0);
		uint32_t paddr = rd32le(ph + 12);
		uint32_t filesz = rd32le(ph + 16);
		uint32_t memsz = rd32le(ph + 20);
		uint32_t flags = rd32le(ph + 24);
		if (type != 1 || memsz == 0 || (flags & WCNSS_PF_TYPE_MASK) == WCNSS_PF_TYPE_HASH) {
			continue;
		}
		if (filesz > memsz || n >= max_out) {
			return -7;
		}
		out[n].index = (uint8_t)i;
		out[n].is_bss = (filesz == 0) ? 1 : 0;
		out[n].pad = 0;
		out[n].dst_off = paddr - min_pa;
		out[n].filesz = filesz;
		out[n].memsz = memsz;
		n++;
	}

	if (out_span != NULL) {
		*out_span = max_pa - min_pa;
	}
	return (int)n;
}
