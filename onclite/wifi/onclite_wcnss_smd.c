/*
 * XNU kernel transport for Redmi 7 (onclite, SDM632) WCN3680B:
 *   - SMEM v11 TOC lookup (reusing offsets proven in onclite_rpm.c / 0112)
 *   - RPM-SMD power vote helper for PM8953 L5/L7/L9/L19 + RF_CLK2
 *   - SMP2P-wcnss (SMEM 451 out / 431 in, APCS bit 18)
 *   - SMSM apps state (SMEM 85, APCS bit 19) for WLAN TX enable / rings empty
 *   - SMD packet channels (WCNSS_CTRL & WLAN_CTRL, APCS bit 17)
 */
#include <pexpert/arm64/board_config.h>

#if defined(ONCLITE)

#include <sys/param.h>
#include <sys/systm.h>
#include <sys/errno.h>
#include <libkern/libkern.h>
#include <kern/clock.h>
#include <mach/vm_param.h>

#include "onclite_wcnss_hw.h"
#include "onclite_wcnss_smd.h"

extern vm_offset_t ml_io_map(vm_offset_t phys_addr, vm_size_t size);

/* SMD info offsets (word-aligned 88 B vs byte-aligned 40 B) */
#define WOFF_STATE      0x00u
#define WOFF_DSR        0x04u
#define WOFF_CTS        0x08u
#define WOFF_CD         0x0cu
#define WOFF_RI         0x10u
#define WOFF_FHEAD      0x14u
#define WOFF_FTAIL      0x18u
#define WOFF_FSTATE     0x1cu
#define WOFF_BLOCKREAD  0x20u
#define WOFF_TAIL       0x24u
#define WOFF_HEAD       0x28u
#define WOFF_RX_BASE    0x2cu

#define BOFF_STATE      0x00u
#define BOFF_DSR        0x04u
#define BOFF_CTS        0x05u
#define BOFF_CD         0x06u
#define BOFF_RI         0x07u
#define BOFF_FHEAD      0x08u
#define BOFF_FTAIL      0x09u
#define BOFF_FSTATE     0x0au
#define BOFF_BLOCKREAD  0x0bu
#define BOFF_TAIL       0x0cu
#define BOFF_HEAD       0x10u
#define BOFF_RX_BASE    0x14u

#define SMD_CH_CLOSED   0u
#define SMD_CH_OPENING  1u
#define SMD_CH_OPENED   2u
#define SMD_PKT_HDR_SZ  20u

static inline void dmb_osh(void) { __asm__ volatile("dmb osh" ::: "memory"); }
static inline void dsb_osh(void) { __asm__ volatile("dsb osh" ::: "memory"); }

static inline void
ipc_kick(struct wcnss_ipc *ic, uint32_t bit)
{
	dsb_osh();
	*ic->ipc = (1u << bit);
	dsb_osh();
}

static inline uint32_t
smem_rd32(struct wcnss_ipc *ic, uint32_t off)
{
	return ic->smem[off / 4u];
}

struct smem_item_info {
	volatile uint32_t *va;
	uint32_t size;
	bool in_msg_ram;
};

static int
smem_lookup(struct wcnss_ipc *ic, uint32_t item, struct smem_item_info *out)
{
	if (item >= WCNSS_SMEM_TOC_ENTRIES) {
		return EINVAL;
	}
	uint32_t off = WCNSS_SMEM_TOC_OFF + item * WCNSS_SMEM_TOC_ENTRY_SZ;
	uint32_t alloc = smem_rd32(ic, off);
	uint32_t ioff = smem_rd32(ic, off + 4u);
	uint32_t isz = smem_rd32(ic, off + 8u);
	uint32_t aux = smem_rd32(ic, off + 12u) & ~3u;
	if (alloc == 0u || isz == 0u) {
		return ENOENT;
	}
	if (aux == 0u) {
		if (ioff >= WCNSS_SMEM_SIZE || isz > WCNSS_SMEM_SIZE - ioff) {
			return EINVAL;
		}
		out->va = (volatile uint32_t *)((uintptr_t)ic->smem + ioff);
		out->in_msg_ram = false;
	} else if (aux == WCNSS_RPM_MSG_RAM_PA) {
		if (ioff >= WCNSS_RPM_MSG_RAM_SIZE || isz > WCNSS_RPM_MSG_RAM_SIZE - ioff) {
			return EINVAL;
		}
		out->va = (volatile uint32_t *)((uintptr_t)ic->msg_ram + ioff);
		out->in_msg_ram = true;
	} else {
		return EINVAL;
	}
	out->size = isz;
	return 0;
}

/* SMEM v11 private partition structures (drivers/soc/qcom/smem.c) */
#define SMEM_PTABLE_MAGIC_LE    0x434f5424u     /* "$TOC" */
#define SMEM_PART_MAGIC_LE      0x54525024u     /* "$PRT" */
#define SMEM_PRIVATE_CANARY     0xa5a5u

struct smem_ptable_entry_raw {
	uint32_t offset;
	uint32_t size;
	uint32_t flags;
	uint16_t host0;
	uint16_t host1;
	uint32_t cacheline;
	uint32_t reserved[7];
};
_Static_assert(sizeof(struct smem_ptable_entry_raw) == 48u, "ptable entry must be 48B");

struct smem_part_hdr_raw {
	uint32_t magic;
	uint16_t host0;
	uint16_t host1;
	uint32_t size;
	uint32_t offset_free_uncached;
	uint32_t offset_free_cached;
	uint32_t reserved[3];
};
_Static_assert(sizeof(struct smem_part_hdr_raw) == 32u, "part hdr must be 32B");

struct smem_priv_entry_raw {
	uint16_t canary;
	uint16_t item;
	uint32_t size;
	uint16_t padding_data;
	uint16_t padding_hdr;
	uint32_t reserved;
};
_Static_assert(sizeof(struct smem_priv_entry_raw) == 16u, "priv entry must be 16B");

static int
smem_find_priv_part(struct wcnss_ipc *ic, uint16_t host, volatile uint8_t **out_base, uint32_t *out_sz)
{
	volatile uint32_t *pt = (volatile uint32_t *)((uintptr_t)ic->smem + WCNSS_SMEM_SIZE - 4096u);
	if (pt[0] != SMEM_PTABLE_MAGIC_LE) {
		return ENOENT;
	}
	uint32_t np = pt[2];
	if (np > 32u) {
		np = 32u;
	}
	volatile const struct smem_ptable_entry_raw *ent =
	    (volatile const struct smem_ptable_entry_raw *)(pt + 8u);
	for (uint32_t i = 0; i < np; i++) {
		uint16_t h0 = ent[i].host0, h1 = ent[i].host1;
		uint32_t off = ent[i].offset, sz = ent[i].size;
		if (sz == 0u || off >= WCNSS_SMEM_SIZE || sz > WCNSS_SMEM_SIZE - off) {
			continue;
		}
		if ((h0 == WCNSS_LOCAL_PID && h1 == host) || (h0 == host && h1 == WCNSS_LOCAL_PID)) {
			volatile uint8_t *base = (volatile uint8_t *)ic->smem + off;
			volatile struct smem_part_hdr_raw *ph = (volatile struct smem_part_hdr_raw *)base;
			if (ph->magic != SMEM_PART_MAGIC_LE || sz < 32u) {
				continue;
			}
			*out_base = base;
			*out_sz = sz;
			return 0;
		}
	}
	return ENOENT;
}

static int
smem_lookup_priv(struct wcnss_ipc *ic, uint16_t host, uint32_t item, struct smem_item_info *out)
{
	volatile uint8_t *base = NULL;
	uint32_t psz = 0;
	if (smem_find_priv_part(ic, host, &base, &psz) != 0) {
		return ENOENT;
	}
	volatile struct smem_part_hdr_raw *ph = (volatile struct smem_part_hdr_raw *)base;
	uint32_t free_unc = ph->offset_free_uncached;
	if (free_unc < 32u || free_unc > psz) {
		return EINVAL;
	}
	uint32_t cur = 32u;
	while (cur + 16u <= free_unc) {
		volatile struct smem_priv_entry_raw *e = (volatile struct smem_priv_entry_raw *)(base + cur);
		if (e->canary != SMEM_PRIVATE_CANARY) {
			return EINVAL;
		}
		uint32_t esz = e->size;
		uint32_t phdr_pad = e->padding_hdr;
		uint32_t pdata = e->padding_data;
		uint32_t next = cur + 16u + phdr_pad + esz;
		if (next <= cur || next > free_unc) {
			return EINVAL;
		}
		if (e->item == (uint16_t)item) {
			if (pdata >= esz) {
				return EINVAL;
			}
			out->va = (volatile uint32_t *)(base + cur + 16u + phdr_pad);
			out->size = esz - pdata;
			out->in_msg_ram = false;
			return 0;
		}
		cur = next;
	}
	return ENOENT;
}

static int
smem_lookup_host(struct wcnss_ipc *ic, uint16_t host, uint32_t item, struct smem_item_info *out)
{
	if (smem_lookup_priv(ic, host, item, out) == 0) {
		return 0;
	}
	return smem_lookup(ic, item, out);
}

static int
smem_alloc_priv(struct wcnss_ipc *ic, uint16_t host, uint32_t item, uint32_t size,
    struct smem_item_info *out)
{
	volatile uint8_t *base = NULL;
	uint32_t psz = 0;
	if (smem_find_priv_part(ic, host, &base, &psz) != 0) {
		return ENOENT;
	}
	if (smem_lookup_priv(ic, host, item, out) == 0) {
		return 0;
	}
	volatile struct smem_part_hdr_raw *ph = (volatile struct smem_part_hdr_raw *)base;
	uint32_t cur = 32u;
	uint32_t free_unc = ph->offset_free_uncached;
	uint32_t free_cached = ph->offset_free_cached;
	if (free_unc < 32u || free_unc > psz || free_cached > psz) {
		return EINVAL;
	}
	while (cur + 16u <= free_unc) {
		volatile struct smem_priv_entry_raw *e = (volatile struct smem_priv_entry_raw *)(base + cur);
		if (e->canary != SMEM_PRIVATE_CANARY) {
			return EINVAL;
		}
		uint32_t next = cur + 16u + e->padding_hdr + e->size;
		if (next <= cur || next > free_unc) {
			return EINVAL;
		}
		cur = next;
	}
	uint32_t aligned = (size + 7u) & ~7u;
	uint32_t alloc_sz = 16u + aligned;
	if (cur + alloc_sz > free_cached) {
		printf("ONCLITE WIFI: SMEM priv alloc(%u,%u,%u) out of space (cur=%#x cached=%#x)\n",
		    host, item, size, cur, free_cached);
		return ENOMEM;
	}
	volatile uint32_t *payload = (volatile uint32_t *)(base + cur + 16u);
	for (uint32_t i = 0; i < aligned / 4u; i++) {
		payload[i] = 0u;
	}
	volatile struct smem_priv_entry_raw *e = (volatile struct smem_priv_entry_raw *)(base + cur);
	e->canary = SMEM_PRIVATE_CANARY;
	e->item = (uint16_t)item;
	e->size = aligned;
	e->padding_data = (uint16_t)(aligned - size);
	e->padding_hdr = 0u;
	e->reserved = 0u;
	dmb_osh();
	ph->offset_free_uncached = cur + alloc_sz;
	dmb_osh();
	out->va = payload;
	out->size = size;
	out->in_msg_ram = false;
	printf("ONCLITE WIFI: SMEM priv alloc(h=%u, item=%u, %uB) at part_off=%#x\n",
	    host, item, size, cur);
	return 0;
}

/* Allocate in APPS<->host private partition if present, else global SMEM v11 heap. */
static int
smem_alloc_global(struct wcnss_ipc *ic, uint32_t item, uint32_t size, struct smem_item_info *out)
{
	if (item == WCNSS_SMEM_SMP2P_OUT) {
		int prc = smem_alloc_priv(ic, WCNSS_REMOTE_PID, item, size, out);
		if (prc == 0) {
			return 0;
		}
	}
	if (smem_lookup(ic, item, out) == 0) {
		return 0;
	}
	if (item >= WCNSS_SMEM_TOC_ENTRIES) {
		return EINVAL;
	}
	uint32_t sz = (size + 7u) & ~7u;
	uint32_t free_off = ic->smem[0xc4u / 4u];
	uint32_t avail = ic->smem[0xc8u / 4u];
	if (free_off == 0u || avail < sz || free_off + sz > WCNSS_SMEM_SIZE) {
		printf("ONCLITE WIFI: SMEM alloc(%u, %u) failed (free=%#x avail=%#x)\n",
		    item, sz, free_off, avail);
		return ENOMEM;
	}
	uint32_t off = WCNSS_SMEM_TOC_OFF + item * WCNSS_SMEM_TOC_ENTRY_SZ;
	volatile uint32_t *va = (volatile uint32_t *)((uintptr_t)ic->smem + free_off);
	for (uint32_t i = 0; i < sz / 4u; i++) {
		va[i] = 0u;
	}
	dmb_osh();
	ic->smem[(off + 4u) / 4u] = free_off;
	ic->smem[(off + 8u) / 4u] = sz;
	ic->smem[(off + 12u) / 4u] = 0u;
	dmb_osh();
	ic->smem[off / 4u] = 1u;
	ic->smem[0xc4u / 4u] = free_off + sz;
	ic->smem[0xc8u / 4u] = avail - sz;
	dmb_osh();
	out->va = va;
	out->size = sz;
	out->in_msg_ram = false;
	printf("ONCLITE WIFI: SMEM alloc(%u, %u) at off=%#x\n", item, sz, free_off);
	return 0;
}

static inline uint32_t
ch_rd_u32(const struct wcnss_smd_ch *ch, bool rx, uint32_t woff, uint32_t boff)
{
	uintptr_t base = (uintptr_t)ch->info + (rx ? (ch->word_aligned ? WOFF_RX_BASE : BOFF_RX_BASE) : 0u);
	return *(volatile uint32_t *)(base + (ch->word_aligned ? woff : boff));
}

static inline void
ch_wr_u32(struct wcnss_smd_ch *ch, bool rx, uint32_t woff, uint32_t boff, uint32_t v)
{
	uintptr_t base = (uintptr_t)ch->info + (rx ? (ch->word_aligned ? WOFF_RX_BASE : BOFF_RX_BASE) : 0u);
	*(volatile uint32_t *)(base + (ch->word_aligned ? woff : boff)) = v;
}

static inline uint32_t
ch_rd_flag(const struct wcnss_smd_ch *ch, bool rx, uint32_t woff, uint32_t boff)
{
	uintptr_t base = (uintptr_t)ch->info + (rx ? (ch->word_aligned ? WOFF_RX_BASE : BOFF_RX_BASE) : 0u);
	if (ch->word_aligned) {
		return *(volatile uint32_t *)(base + woff);
	}
	return *(volatile uint8_t *)(base + boff);
}

static inline void
ch_wr_flag(struct wcnss_smd_ch *ch, bool rx, uint32_t woff, uint32_t boff, uint32_t v)
{
	uintptr_t base = (uintptr_t)ch->info + (rx ? (ch->word_aligned ? WOFF_RX_BASE : BOFF_RX_BASE) : 0u);
	if (ch->word_aligned) {
		*(volatile uint32_t *)(base + woff) = v;
	} else {
		*(volatile uint8_t *)(base + boff) = (uint8_t)v;
	}
}

static void
fifo_write_bytes(struct wcnss_smd_ch *ch, uint32_t head, const uint8_t *src, size_t len)
{
	if (ch->word_aligned && ((len & 3u) == 0u) && ((head & 3u) == 0u)) {
		for (size_t i = 0; i < len; i += 4u) {
			uint32_t idx = (head + (uint32_t)i) & ch->fifo_mask;
			uint32_t w = (uint32_t)src[i] | ((uint32_t)src[i + 1] << 8) |
			    ((uint32_t)src[i + 2] << 16) | ((uint32_t)src[i + 3] << 24);
			*(volatile uint32_t *)(ch->tx_fifo + idx) = w;
		}
	} else {
		for (size_t i = 0; i < len; i++) {
			ch->tx_fifo[(head + (uint32_t)i) & ch->fifo_mask] = src[i];
		}
	}
}

static void
fifo_read_bytes(const struct wcnss_smd_ch *ch, uint32_t tail, uint8_t *dst, size_t len)
{
	if (ch->word_aligned && ((len & 3u) == 0u) && ((tail & 3u) == 0u)) {
		for (size_t i = 0; i < len; i += 4u) {
			uint32_t idx = (tail + (uint32_t)i) & ch->fifo_mask;
			uint32_t w = *(volatile uint32_t *)(ch->rx_fifo + idx);
			dst[i] = (uint8_t)w;
			dst[i + 1] = (uint8_t)(w >> 8);
			dst[i + 2] = (uint8_t)(w >> 16);
			dst[i + 3] = (uint8_t)(w >> 24);
		}
	} else {
		for (size_t i = 0; i < len; i++) {
			dst[i] = ch->rx_fifo[(tail + (uint32_t)i) & ch->fifo_mask];
		}
	}
}

int
wcnss_ipc_init(struct wcnss_ipc *ic)
{
	bzero(ic, sizeof(*ic));
	ic->smem = (volatile uint32_t *)ml_io_map((vm_offset_t)WCNSS_SMEM_PA, WCNSS_SMEM_SIZE);
	ic->msg_ram = (volatile uint32_t *)ml_io_map((vm_offset_t)WCNSS_RPM_MSG_RAM_PA, WCNSS_RPM_MSG_RAM_SIZE);
	ic->ipc = (volatile uint32_t *)ml_io_map((vm_offset_t)WCNSS_APCS_IPC_PA, PAGE_SIZE);
	if (ic->smem == NULL || ic->msg_ram == NULL || ic->ipc == NULL) {
		printf("ONCLITE WIFI: IPC MMIO map failed\n");
		return ENXIO;
	}
	dmb_osh();
	uint32_t init = smem_rd32(ic, WCNSS_SMEM_INITIALIZED_OFF);
	uint32_t ver = smem_rd32(ic, WCNSS_SMEM_VERSION7_OFF);
	if (init == 0u || ((ver >> 16) != 11u && (ver & 0xffffu) != 11u)) {
		printf("ONCLITE WIFI: unexpected SMEM init=%#x ver=%#x (continuing)\n", init, ver);
	}
	struct smem_item_info smsm;
	if (smem_lookup(ic, WCNSS_SMEM_SMSM_STATE, &smsm) == 0 && smsm.size >= 4u) {
		ic->smsm_apps = smsm.va + WCNSS_SMSM_APPS_ENTRY;
	}
	printf("ONCLITE WIFI: SMEM ready (init=%#x ver=%#x smsm=%d)\n",
	    init, ver, ic->smsm_apps != NULL ? 1 : 0);
	return 0;
}

/* ---- RPM-SMD rail voting for WCN3680B (reuses rpm_requests channel from 0112) ---- */

static int
rpm_send_req(struct wcnss_ipc *ic, struct wcnss_smd_ch *ch,
    uint32_t msg_id, uint32_t res_type, uint32_t res_id,
    const uint32_t *kv_words, uint32_t kv_count)
{
	uint32_t pkt[24];
	uint32_t data_bytes = kv_count * 12u;
	uint32_t req_len = 28u + data_bytes;
	uint32_t total = 20u + req_len;
	uint32_t payload_len = req_len - 8u; /* bytes after "req\0" + len */
	if (total > sizeof(pkt)) {
		return EINVAL;
	}
	bzero(pkt, sizeof(pkt));
	pkt[0] = req_len;
	pkt[5] = 0x00716572u;   /* "req\0" */
	pkt[6] = payload_len;
	pkt[7] = msg_id;
	pkt[8] = 0u;            /* RPM_SET_ACTIVE */
	pkt[9] = res_type;
	pkt[10] = res_id;
	pkt[11] = data_bytes;
	for (uint32_t i = 0; i < kv_count * 3u; i++) {
		pkt[12u + i] = kv_words[i];
	}
	/* Write straight with SMD header already included (RPM expects raw packet) */
	uint32_t head = ch_rd_u32(ch, false, WOFF_HEAD, BOFF_HEAD);
	uint32_t tail = ch_rd_u32(ch, false, WOFF_TAIL, BOFF_TAIL);
	uint32_t used = (head - tail) & ch->fifo_mask;
	if (ch->fifo_mask - used < total) {
		return EBUSY;
	}
	ch_wr_flag(ch, false, WOFF_FTAIL, BOFF_FTAIL, 0);
	fifo_write_bytes(ch, head, (const uint8_t *)pkt, total);
	dmb_osh();
	ch_wr_u32(ch, false, WOFF_HEAD, BOFF_HEAD, (head + total) & ch->fifo_mask);
	ch_wr_flag(ch, false, WOFF_FHEAD, BOFF_FHEAD, 1);
	ipc_kick(ic, WCNSS_APCS_IPC_RPM_BIT);

	uint8_t rsp[256];
	size_t rlen = 0;
	for (uint32_t t = 0; t < 300u; t++) {
		int rc = wcnss_smd_recv(ic, ch, rsp, sizeof(rsp), &rlen);
		if (rc == 0 && rlen >= 20u) {
			uint32_t w4 = (uint32_t)rsp[16] | ((uint32_t)rsp[17] << 8) |
			    ((uint32_t)rsp[18] << 16) | ((uint32_t)rsp[19] << 24);
			if (w4 == msg_id) {
				if (rlen >= 28u) {
					uint32_t k0 = (uint32_t)rsp[20] | ((uint32_t)rsp[21] << 8) |
					    ((uint32_t)rsp[22] << 16) | ((uint32_t)rsp[23] << 24);
					if (k0 == 0x00727265u) { /* "err\0" */
						printf("ONCLITE WIFI: RPM err mid=%#x type=%#x id=%u rlen=%zu\n",
						    msg_id, res_type, res_id, rlen);
						return EIO;
					}
				}
				return 0;
			}
		}
		delay(1000);
	}
	return ETIMEDOUT;
}

static int
smd_find_channel_raw(struct wcnss_ipc *ic, const char *name, struct wcnss_smd_ch *ch)
{
	static const struct { uint32_t tbl, info, fifo; } sets[2] = {
		{ WCNSS_SMEM_SMD_ALLOC_0, WCNSS_SMEM_SMD_INFO_BASE_0, WCNSS_SMEM_SMD_FIFO_BASE_0 },
		{ WCNSS_SMEM_SMD_ALLOC_1, WCNSS_SMEM_SMD_INFO_BASE_1, WCNSS_SMEM_SMD_FIFO_BASE_1 },
	};
	for (unsigned s = 0; s < 2u; s++) {
		struct smem_item_info tbl;
		if (smem_lookup_host(ic, WCNSS_REMOTE_PID, sets[s].tbl, &tbl) != 0) {
			continue;
		}
		uint32_t count = tbl.size / 32u;
		if (count > 64u) {
			count = 64u;
		}
		for (uint32_t i = 0; i < count; i++) {
			volatile const uint8_t *e = (volatile const uint8_t *)tbl.va + i * 32u;
			char ename[21];
			for (int k = 0; k < 20; k++) {
				ename[k] = (char)e[k];
			}
			ename[20] = '\0';
			if (strcmp(ename, name) != 0) {
				continue;
			}
			uint32_t cid = *(volatile const uint32_t *)(e + 20);
			struct smem_item_info ii, fi;
			if (smem_lookup_host(ic, WCNSS_REMOTE_PID, sets[s].info + cid, &ii) != 0 ||
			    smem_lookup_host(ic, WCNSS_REMOTE_PID, sets[s].fifo + cid, &fi) != 0) {
				return ENOENT;
			}
			if (ii.size != 88u && ii.size != 40u) {
				return EINVAL;
			}
			uint32_t half = fi.size / 2u;
			if (half < 128u || (half & (half - 1u)) != 0u) {
				return EINVAL;
			}
			bzero(ch, sizeof(*ch));
			strlcpy(ch->name, name, sizeof(ch->name));
			ch->info = ii.va;
			ch->tx_fifo = (volatile uint8_t *)fi.va;
			ch->rx_fifo = (volatile uint8_t *)fi.va + half;
			ch->fifo_size = half;
			ch->fifo_mask = half - 1u;
			ch->word_aligned = (ii.size == 88u);
			return 0;
		}
	}
	return ENOENT;
}

int
wcnss_rpm_power_wcnss(struct wcnss_ipc *ic, bool on)
{
	struct wcnss_smd_ch ch;
	int rc = smd_find_channel_raw(ic, "rpm_requests", &ch);
	if (rc != 0) {
		printf("ONCLITE WIFI: rpm_requests not found (%d); relying on LK rail state\n", rc);
		return 0;
	}
	/* Open rpm_requests (IPC bit 0) */
	ch_wr_flag(&ch, false, WOFF_DSR, BOFF_DSR, 0);
	ch_wr_flag(&ch, false, WOFF_CTS, BOFF_CTS, 0);
	ch_wr_flag(&ch, false, WOFF_CD, BOFF_CD, 0);
	ch_wr_flag(&ch, false, WOFF_RI, BOFF_RI, 0);
	ch_wr_flag(&ch, false, WOFF_FHEAD, BOFF_FHEAD, 0);
	ch_wr_flag(&ch, false, WOFF_FTAIL, BOFF_FTAIL, 0);
	ch_wr_flag(&ch, false, WOFF_BLOCKREAD, BOFF_BLOCKREAD, 1);
	ch_wr_u32(&ch, false, WOFF_HEAD, BOFF_HEAD, 0);
	ch_wr_u32(&ch, true, WOFF_TAIL, BOFF_TAIL, 0);
	ch_wr_u32(&ch, false, WOFF_STATE, BOFF_STATE, SMD_CH_OPENING);
	ch_wr_flag(&ch, false, WOFF_FSTATE, BOFF_FSTATE, 1);
	ipc_kick(ic, WCNSS_APCS_IPC_RPM_BIT);

	uint32_t rx_st = 0, t;
	for (t = 0; t < 500u; t++) {
		rx_st = ch_rd_u32(&ch, true, WOFF_STATE, BOFF_STATE);
		if (rx_st == SMD_CH_OPENING || rx_st == SMD_CH_OPENED) {
			ch_wr_flag(&ch, true, WOFF_FSTATE, BOFF_FSTATE, 0);
			break;
		}
		delay(1000);
	}
	if (t == 500u) {
		printf("ONCLITE WIFI: rpm_requests open timeout (st=%u)\n", rx_st);
		return 0;
	}
	ch_wr_flag(&ch, false, WOFF_DSR, BOFF_DSR, 1);
	ch_wr_flag(&ch, false, WOFF_CTS, BOFF_CTS, 1);
	ch_wr_flag(&ch, false, WOFF_CD, BOFF_CD, 1);
	ch_wr_u32(&ch, false, WOFF_STATE, BOFF_STATE, SMD_CH_OPENED);
	ch_wr_flag(&ch, false, WOFF_FSTATE, BOFF_FSTATE, 1);
	ipc_kick(ic, WCNSS_APCS_IPC_RPM_BIT);
	for (t = 0; t < 500u; t++) {
		if (ch_rd_u32(&ch, true, WOFF_STATE, BOFF_STATE) == SMD_CH_OPENED) {
			ch_wr_flag(&ch, true, WOFF_FSTATE, BOFF_FSTATE, 0);
			break;
		}
		delay(1000);
	}
	/* PM8953 WCN3680B rails + NPM load currents ("ma" key per qcom_smd-regulator.c) */
	uint32_t en = on ? 1u : 0u;
	uint32_t l5[9]  = { WCNSS_RPM_KEY_SWEN, 4, en, WCNSS_RPM_KEY_UV, 4, 1800000u, 0x0000616du, 4, 10u };
	uint32_t l7[9]  = { WCNSS_RPM_KEY_SWEN, 4, en, WCNSS_RPM_KEY_UV, 4, 1800000u, 0x0000616du, 4, 28u };
	uint32_t l9[9]  = { WCNSS_RPM_KEY_SWEN, 4, en, WCNSS_RPM_KEY_UV, 4, 3300000u, 0x0000616du, 4, 515u };
	uint32_t l19[9] = { WCNSS_RPM_KEY_SWEN, 4, en, WCNSS_RPM_KEY_UV, 4, 1300000u, 0x0000616du, 4, 100u };
	uint32_t clk2[3] = { WCNSS_RPM_KEY_SWEN, 4, en };
	uint32_t mid = 0x6001u;
	int r5  = rpm_send_req(ic, &ch, mid++, WCNSS_RPM_LDOA_TYPE, WCNSS_RPM_LDO_VDDPX_DIG, l5, 3);
	int r7  = rpm_send_req(ic, &ch, mid++, WCNSS_RPM_LDOA_TYPE, WCNSS_RPM_LDO_VDDXO, l7, 3);
	int r9  = rpm_send_req(ic, &ch, mid++, WCNSS_RPM_LDOA_TYPE, WCNSS_RPM_LDO_VDDPA, l9, 3);
	int r19 = rpm_send_req(ic, &ch, mid++, WCNSS_RPM_LDOA_TYPE, WCNSS_RPM_LDO_VDDRFA, l19, 3);
	int rc2 = rpm_send_req(ic, &ch, mid++, WCNSS_RPM_CLKA_TYPE, WCNSS_RPM_RF_CLK2, clk2, 1);
	printf("ONCLITE WIFI: RPM rails %s: L5=%d L7=%d L9=%d L19=%d RF_CLK2=%d\n",
	    on ? "ON" : "OFF", r5, r7, r9, r19, rc2);
	ch_wr_u32(&ch, false, WOFF_STATE, BOFF_STATE, SMD_CH_CLOSED);
	ch_wr_flag(&ch, false, WOFF_FSTATE, BOFF_FSTATE, 1);
	ipc_kick(ic, WCNSS_APCS_IPC_RPM_BIT);
	return 0;
}

/* ---- SMP2P-wcnss (SMEM 451 out / 431 in) ---- */

void
wcnss_smp2p_setup_out(struct wcnss_ipc *ic)
{
	struct smem_item_info out_it;
	if (smem_alloc_global(ic, WCNSS_SMEM_SMP2P_OUT, 344u, &out_it) != 0 || out_it.size < 20u) {
		printf("ONCLITE WIFI: SMP2P OUT item %u alloc/lookup failed\n", WCNSS_SMEM_SMP2P_OUT);
		return;
	}
	volatile uint32_t *hdr = out_it.va;
	if (hdr[0] != WCNSS_SMP2P_MAGIC) {
		hdr[0] = WCNSS_SMP2P_MAGIC;
		hdr[1] = 2u | (WCNSS_SMP2P_FEAT_SSR_ACK << 8);
		hdr[2] = WCNSS_LOCAL_PID | (WCNSS_REMOTE_PID << 16);
		hdr[3] = WCNSS_SMP2P_MAX_ENTRIES | (2u << 16);
		hdr[4] = 0u;
		volatile uint8_t *name0 = (volatile uint8_t *)(hdr + 5);
		static const char nm0[] = "master-kernel";
		for (int i = 0; i < 16; i++) {
			name0[i] = i < (int)sizeof(nm0) ? (uint8_t)nm0[i] : 0;
		}
		hdr[9] = 0u;
		volatile uint8_t *name1 = (volatile uint8_t *)(hdr + 10);
		static const char nm1[] = "smp2p";
		for (int i = 0; i < 16; i++) {
			name1[i] = i < (int)sizeof(nm1) ? (uint8_t)nm1[i] : 0;
		}
		hdr[14] = 0u;
	}
	ic->smp2p_out = hdr;
	printf("ONCLITE WIFI: SMP2P OUT %u ready (magic=%#x valid=%u size=%u)\n",
	    WCNSS_SMEM_SMP2P_OUT, hdr[0], (hdr[3] >> 16) & 0xffffu, out_it.size);
	ipc_kick(ic, WCNSS_APCS_IPC_SMP2P_BIT);
}

uint32_t
wcnss_smp2p_read_in(struct wcnss_ipc *ic)
{
	struct smem_item_info in_it;
	if (ic->smp2p_in == NULL) {
		if (smem_lookup_host(ic, WCNSS_REMOTE_PID, WCNSS_SMEM_SMP2P_IN, &in_it) != 0 || in_it.size < 40u) {
			return 0;
		}
		ic->smp2p_in = in_it.va;
	}
	dmb_osh();
	volatile uint32_t *hdr = ic->smp2p_in;
	if (hdr[0] != WCNSS_SMP2P_MAGIC) {
		return 0;
	}
	uint32_t valid = (hdr[3] >> 16) & 0xffffu;
	if (valid > WCNSS_SMP2P_MAX_ENTRIES) {
		valid = WCNSS_SMP2P_MAX_ENTRIES;
	}
	for (uint32_t i = 0; i < valid; i++) {
		volatile const uint8_t *ent = (volatile const uint8_t *)(hdr + 5) + i * 20u;
		char name[17];
		for (int k = 0; k < 16; k++) {
			name[k] = (char)ent[k];
		}
		name[16] = '\0';
		if (strcmp(name, "slave-kernel") == 0 || strcmp(name, "smp2p") == 0) {
			return *(volatile const uint32_t *)(ent + 16);
		}
	}
	return 0;
}

void
wcnss_smp2p_dump_diag(struct wcnss_ipc *ic)
{
	struct smem_item_info in_it, cr_it;
	int r_in = smem_lookup_host(ic, WCNSS_REMOTE_PID, WCNSS_SMEM_SMP2P_IN, &in_it);
	if (r_in == 0 && in_it.size >= 20u) {
		volatile uint32_t *h = in_it.va;
		printf("ONCLITE WIFI: diag SMP2P IN(%u): sz=%u magic=%#x ver=%#x pids=%#x valid=%u flags=%#x\n",
		    WCNSS_SMEM_SMP2P_IN, in_it.size, h[0], h[1], h[2], (h[3] >> 16) & 0xffffu, h[4]);
	} else {
		printf("ONCLITE WIFI: diag SMP2P IN(%u): rc=%d\n", WCNSS_SMEM_SMP2P_IN, r_in);
	}
	if (smem_lookup_host(ic, WCNSS_REMOTE_PID, WCNSS_SMEM_CRASH_REASON, &cr_it) == 0 && cr_it.size > 0) {
		char msg[96];
		size_t n = cr_it.size < sizeof(msg) - 1 ? cr_it.size : sizeof(msg) - 1;
		volatile const uint8_t *p = (volatile const uint8_t *)cr_it.va;
		for (size_t i = 0; i < n; i++) {
			msg[i] = (p[i] >= 0x20 && p[i] < 0x7f) ? (char)p[i] : ' ';
		}
		msg[n] = '\0';
		printf("ONCLITE WIFI: diag crash(%u): %s\n", WCNSS_SMEM_CRASH_REASON, msg);
	}
	/* Dump SMEM global TOC items 420..511 */
	printf("ONCLITE WIFI: diag TOC 420..511:");
	for (uint32_t id = 420u; id < WCNSS_SMEM_TOC_ENTRIES; id++) {
		struct smem_item_info it;
		if (smem_lookup(ic, id, &it) == 0) {
			printf(" %u(%uB)", id, it.size);
		}
	}
	printf("\n");
	/* Check SMEM private partition table ($TOC at SMEM_SIZE - 4096, 48B entries) */
	volatile uint32_t *pt = (volatile uint32_t *)((uintptr_t)ic->smem + WCNSS_SMEM_SIZE - 4096u);
	printf("ONCLITE WIFI: diag ptable magic=%#x ver=%#x n=%u\n", pt[0], pt[1], pt[2]);
	/* Dump all private partition headers (see if Pronto touched 1<->4 or 2<->4) */
	if (pt[0] == SMEM_PTABLE_MAGIC_LE) {
		uint32_t np = pt[2] < 16u ? pt[2] : 16u;
		volatile const struct smem_ptable_entry_raw *pe =
		    (volatile const struct smem_ptable_entry_raw *)(pt + 8u);
		for (uint32_t i = 0; i < np; i++) {
			if (pe[i].size != 0u && pe[i].offset < WCNSS_SMEM_SIZE && pe[i].size <= WCNSS_SMEM_SIZE - pe[i].offset) {
				volatile struct smem_part_hdr_raw *ph =
				    (volatile struct smem_part_hdr_raw *)((uintptr_t)ic->smem + pe[i].offset);
				printf("ONCLITE WIFI: diag ppart[%u] off=%#x sz=%#x h0=%u h1=%u mag=%#x unc=%#x\n",
				    i, pe[i].offset, pe[i].size, pe[i].host0, pe[i].host1,
				    ph->magic, ph->offset_free_uncached);
			}
		}
	}
	/* Dump items inside APPS<->WCNSS private partition if present */
	volatile uint8_t *pbase = NULL;
	uint32_t psz = 0;
	if (smem_find_priv_part(ic, WCNSS_REMOTE_PID, &pbase, &psz) == 0) {
		volatile struct smem_part_hdr_raw *ph = (volatile struct smem_part_hdr_raw *)pbase;
		printf("ONCLITE WIFI: diag WCNSS priv part sz=%#x unc=%#x cached=%#x:",
		    psz, ph->offset_free_uncached, ph->offset_free_cached);
		uint32_t cur = 32u;
		while (cur + 16u <= ph->offset_free_uncached && ph->offset_free_uncached <= psz) {
			volatile struct smem_priv_entry_raw *e = (volatile struct smem_priv_entry_raw *)(pbase + cur);
			if (e->canary != SMEM_PRIVATE_CANARY) break;
			printf(" %u(%uB)", e->item, e->size);
			uint32_t next = cur + 16u + e->padding_hdr + e->size;
			if (next <= cur) break;
			cur = next;
		}
		printf("\n");
	}
	/* Dump SMD channel names in alloc tables 13 and 266 */
	static const uint32_t tbls[2] = { WCNSS_SMEM_SMD_ALLOC_0, WCNSS_SMEM_SMD_ALLOC_1 };
	for (unsigned s = 0; s < 2u; s++) {
		struct smem_item_info tbl;
		if (smem_lookup_host(ic, WCNSS_REMOTE_PID, tbls[s], &tbl) != 0) {
			printf("ONCLITE WIFI: diag SMD tbl %u: missing\n", tbls[s]);
			continue;
		}
		uint32_t cnt = tbl.size / 32u;
		if (cnt > 64u) cnt = 64u;
		printf("ONCLITE WIFI: diag SMD tbl %u (%uB):", tbls[s], tbl.size);
		for (uint32_t i = 0; i < cnt; i++) {
			volatile const uint8_t *e = (volatile const uint8_t *)tbl.va + i * 32u;
			if (e[0] == 0) continue;
			char nm[21];
			for (int k = 0; k < 20; k++) {
				uint8_t c = e[k];
				nm[k] = (c >= 0x20 && c < 0x7f) ? (char)c : '\0';
			}
			nm[20] = '\0';
			printf(" %s", nm);
		}
		printf("\n");
	}
}

bool
wcnss_smd_channel_exists(struct wcnss_ipc *ic, const char *name)
{
	struct wcnss_smd_ch tmp;
	return smd_find_channel_raw(ic, name, &tmp) == 0;
}

void
wcnss_smsm_update_apps(struct wcnss_ipc *ic, uint32_t mask, uint32_t val)
{
	if (ic->smsm_apps == NULL) {
		return;
	}
	uint32_t cur = *ic->smsm_apps;
	*ic->smsm_apps = (cur & ~mask) | (val & mask);
	ipc_kick(ic, WCNSS_APCS_IPC_SMSM_BIT);
}

/* ---- SMD packet channel API (WCNSS_CTRL & WLAN_CTRL) ---- */

int
wcnss_smd_open_channel(struct wcnss_ipc *ic, const char *name,
    struct wcnss_smd_ch *ch, uint32_t timeout_ms)
{
	uint32_t elapsed;
	for (elapsed = 0; elapsed < timeout_ms; elapsed += 10u) {
		if (smd_find_channel_raw(ic, name, ch) == 0) {
			break;
		}
		delay(10000);
	}
	if (elapsed >= timeout_ms) {
		printf("ONCLITE WIFI: SMD channel '%s' not published\n", name);
		return ENOENT;
	}
	ch_wr_flag(ch, false, WOFF_DSR, BOFF_DSR, 0);
	ch_wr_flag(ch, false, WOFF_CTS, BOFF_CTS, 0);
	ch_wr_flag(ch, false, WOFF_CD, BOFF_CD, 0);
	ch_wr_flag(ch, false, WOFF_RI, BOFF_RI, 0);
	ch_wr_flag(ch, false, WOFF_FHEAD, BOFF_FHEAD, 0);
	ch_wr_flag(ch, false, WOFF_FTAIL, BOFF_FTAIL, 0);
	ch_wr_flag(ch, false, WOFF_BLOCKREAD, BOFF_BLOCKREAD, 1);
	ch_wr_u32(ch, false, WOFF_HEAD, BOFF_HEAD, 0);
	ch_wr_u32(ch, true, WOFF_TAIL, BOFF_TAIL, 0);
	ch_wr_u32(ch, false, WOFF_STATE, BOFF_STATE, SMD_CH_OPENING);
	ch_wr_flag(ch, false, WOFF_FSTATE, BOFF_FSTATE, 1);
	ch->local_state = SMD_CH_OPENING;
	ipc_kick(ic, WCNSS_APCS_IPC_SMD_BIT);

	uint32_t rx_st = 0;
	for (elapsed = 0; elapsed < timeout_ms; elapsed++) {
		rx_st = ch_rd_u32(ch, true, WOFF_STATE, BOFF_STATE);
		if (rx_st == SMD_CH_OPENING || rx_st == SMD_CH_OPENED) {
			ch_wr_flag(ch, true, WOFF_FSTATE, BOFF_FSTATE, 0);
			break;
		}
		delay(1000);
	}
	if (elapsed >= timeout_ms) {
		printf("ONCLITE WIFI: SMD '%s' remote OPENING timeout (st=%u)\n", name, rx_st);
		return ETIMEDOUT;
	}
	ch_wr_flag(ch, false, WOFF_DSR, BOFF_DSR, 1);
	ch_wr_flag(ch, false, WOFF_CTS, BOFF_CTS, 1);
	ch_wr_flag(ch, false, WOFF_CD, BOFF_CD, 1);
	ch_wr_u32(ch, false, WOFF_STATE, BOFF_STATE, SMD_CH_OPENED);
	ch_wr_flag(ch, false, WOFF_FSTATE, BOFF_FSTATE, 1);
	ch->local_state = SMD_CH_OPENED;
	ipc_kick(ic, WCNSS_APCS_IPC_SMD_BIT);

	for (elapsed = 0; elapsed < timeout_ms; elapsed++) {
		rx_st = ch_rd_u32(ch, true, WOFF_STATE, BOFF_STATE);
		if (rx_st == SMD_CH_OPENED) {
			ch_wr_flag(ch, true, WOFF_FSTATE, BOFF_FSTATE, 0);
			printf("ONCLITE WIFI: SMD '%s' OPENED (fifo %u B, %s)\n",
			    name, ch->fifo_size, ch->word_aligned ? "word" : "byte");
			return 0;
		}
		delay(1000);
	}
	printf("ONCLITE WIFI: SMD '%s' remote OPENED timeout (st=%u)\n", name, rx_st);
	return ETIMEDOUT;
}

void
wcnss_smd_close_channel(struct wcnss_ipc *ic, struct wcnss_smd_ch *ch)
{
	if (ch->info == NULL) {
		return;
	}
	ch_wr_flag(ch, false, WOFF_DSR, BOFF_DSR, 0);
	ch_wr_flag(ch, false, WOFF_CTS, BOFF_CTS, 0);
	ch_wr_flag(ch, false, WOFF_CD, BOFF_CD, 0);
	ch_wr_u32(ch, false, WOFF_STATE, BOFF_STATE, SMD_CH_CLOSED);
	ch_wr_flag(ch, false, WOFF_FSTATE, BOFF_FSTATE, 1);
	ch->local_state = SMD_CH_CLOSED;
	ipc_kick(ic, WCNSS_APCS_IPC_SMD_BIT);
}

int
wcnss_smd_send(struct wcnss_ipc *ic, struct wcnss_smd_ch *ch,
    const void *data, size_t len, uint32_t timeout_ms)
{
	if (ch->info == NULL || ch->local_state != SMD_CH_OPENED) {
		return EPIPE;
	}
	uint32_t total = SMD_PKT_HDR_SZ + (uint32_t)len;
	if (total >= ch->fifo_size) {
		return EMSGSIZE;
	}
	uint32_t elapsed = 0;
	for (;;) {
		uint32_t head = ch_rd_u32(ch, false, WOFF_HEAD, BOFF_HEAD);
		uint32_t tail = ch_rd_u32(ch, false, WOFF_TAIL, BOFF_TAIL);
		uint32_t avail = ch->fifo_mask - ((head - tail) & ch->fifo_mask);
		if (avail >= total) {
			uint8_t hdr[SMD_PKT_HDR_SZ];
			bzero(hdr, sizeof(hdr));
			hdr[0] = (uint8_t)(len & 0xffu);
			hdr[1] = (uint8_t)((len >> 8) & 0xffu);
			hdr[2] = (uint8_t)((len >> 16) & 0xffu);
			hdr[3] = (uint8_t)((len >> 24) & 0xffu);
			ch_wr_flag(ch, false, WOFF_FTAIL, BOFF_FTAIL, 0);
			fifo_write_bytes(ch, head, hdr, SMD_PKT_HDR_SZ);
			fifo_write_bytes(ch, (head + SMD_PKT_HDR_SZ) & ch->fifo_mask,
			    (const uint8_t *)data, len);
			dmb_osh();
			ch_wr_u32(ch, false, WOFF_HEAD, BOFF_HEAD, (head + total) & ch->fifo_mask);
			ch_wr_flag(ch, false, WOFF_FHEAD, BOFF_FHEAD, 1);
			ipc_kick(ic, WCNSS_APCS_IPC_SMD_BIT);
			return 0;
		}
		if (elapsed >= timeout_ms) {
			return ETIMEDOUT;
		}
		delay(1000);
		elapsed++;
	}
}

int
wcnss_smd_recv(struct wcnss_ipc *ic, struct wcnss_smd_ch *ch,
    void *buf, size_t max_len, size_t *out_len)
{
	if (ch->info == NULL) {
		return EPIPE;
	}
	dmb_osh();
	uint32_t head = ch_rd_u32(ch, true, WOFF_HEAD, BOFF_HEAD);
	uint32_t tail = ch_rd_u32(ch, true, WOFF_TAIL, BOFF_TAIL);
	uint32_t avail = (head - tail) & ch->fifo_mask;

	if (ch->pkt_size == 0u) {
		if (avail < SMD_PKT_HDR_SZ) {
			return EAGAIN;
		}
		uint8_t hdr[SMD_PKT_HDR_SZ];
		fifo_read_bytes(ch, tail, hdr, SMD_PKT_HDR_SZ);
		tail = (tail + SMD_PKT_HDR_SZ) & ch->fifo_mask;
		ch_wr_u32(ch, true, WOFF_TAIL, BOFF_TAIL, tail);
		ch->pkt_size = (uint32_t)hdr[0] | ((uint32_t)hdr[1] << 8) |
		    ((uint32_t)hdr[2] << 16) | ((uint32_t)hdr[3] << 24);
		avail -= SMD_PKT_HDR_SZ;
	}
	if (ch->pkt_size == 0u || ch->pkt_size > ch->fifo_size) {
		ch->pkt_size = 0;
		return EIO;
	}
	if (avail < ch->pkt_size) {
		return EAGAIN;
	}
	uint32_t plen = ch->pkt_size;
	if (plen <= max_len) {
		fifo_read_bytes(ch, tail, (uint8_t *)buf, plen);
		*out_len = plen;
	} else {
		*out_len = 0;
	}
	tail = (tail + plen) & ch->fifo_mask;
	ch_wr_u32(ch, true, WOFF_TAIL, BOFF_TAIL, tail);
	ch_wr_flag(ch, true, WOFF_FHEAD, BOFF_FHEAD, 0);
	ch_wr_flag(ch, true, WOFF_FTAIL, BOFF_FTAIL, 1);
	ch->pkt_size = 0;
	dsb_osh();
	if (ch_rd_flag(ch, true, WOFF_BLOCKREAD, BOFF_BLOCKREAD) == 0u) {
		ipc_kick(ic, WCNSS_APCS_IPC_SMD_BIT);
	}
	return plen <= max_len ? 0 : EMSGSIZE;
}

#endif /* ONCLITE */
