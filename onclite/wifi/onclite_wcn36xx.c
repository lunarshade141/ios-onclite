/*
 * Full WCN3680B (Pronto v3) Wi-Fi driver for Redmi 7 (onclite, SDM632).
 *
 * Brings up the stock modem firmware (read at runtime via onclite_emmc + FAT/ext4
 * readers — zero blobs or MACs committed), talks WCNSS_CTRL + WLAN_CTRL over SMD,
 * drives the four Pronto DXE DMA rings (TX_L, TX_H, RX_L, RX_H), scans 2.4/5 GHz,
 * associates with Open or WPA2-PSK APs (kernel 4-way handshake), and bridges
 * Ethernet frames to/from redwood_net (en0) and Apple80211 (wifid / Settings).
 *
 * Gated behind boot-arg onclite_wifi=1.
 */
#include <pexpert/arm64/board_config.h>
#include <pexpert/pexpert.h>

#if defined(ONCLITE)

#include <sys/param.h>
#include <sys/systm.h>
#include <sys/errno.h>
#include <sys/redwood_sta.h>
#include <libkern/libkern.h>
#include <kern/clock.h>
#include <kern/kalloc.h>
#include <kern/locks.h>
#include <kern/thread.h>
#include <mach/vm_param.h>
#include <vm/pmap.h>
#include <vm/vm_kern.h>
#include <machine/machine_routines.h>
#include <arm/caches_internal.h>

#include "onclite_wcnss_hw.h"
#include "onclite_wcnss_fs.h"
#include "onclite_wcnss_crypto.h"
#include "onclite_wcnss_smd.h"

extern vm_offset_t ml_io_map(vm_offset_t phys_addr, vm_size_t size);
extern ppnum_t pmap_find_phys(pmap_t pmap, addr64_t va);
extern void read_random(void *buffer, unsigned int numBytes);
extern kern_return_t thread_terminate(thread_t thread);

/* From vince_adreno.c (serialized TrustZone SMC primitive) */
extern int32_t onclite_scm_invoke(const char *desc, uint64_t fnid, uint64_t args,
    uint64_t arg0, uint64_t arg1, uint64_t arg2, uint64_t *out_answer);

/* From onclite_emmc.c (strictly read-only partition helpers) */
extern int onclite_emmc_find_part(const char *name, uint64_t *out_lba, uint64_t *out_blocks);
extern int onclite_emmc_read_abs(uint64_t lba, uint32_t count, void *dst);
extern void onclite_logdump_panic_flush(void);

/* From onclite_wcnss_pil.c */
struct wcnss_seg_plan {
	uint8_t  index;
	uint8_t  is_bss;
	uint16_t pad;
	uint32_t dst_off;
	uint32_t filesz;
	uint32_t memsz;
};
extern int onclite_wcnss_plan_mdt(const uint8_t *mdt, size_t mdt_len,
    struct wcnss_seg_plan *out, size_t max_out, uint32_t *out_span);

/* Public hooks consumed by onclite_wcnss_sta.c */
void (*onclite_wlan_ready_hook)(void);
void (*onclite_wlan_rx_hook)(const uint8_t *frame, size_t length);
void (*onclite_wlan_link_hook)(bool up);

/* ---- Partition read adapter for wcnss_fat_read_file / wcnss_ext4_read_file ---- */
struct part_ctx {
	uint64_t first_lba;
	uint64_t nblocks;
};

static int
part_read_sec(void *ctx, uint64_t lba_rel, uint32_t count, void *dst)
{
	const struct part_ctx *p = (const struct part_ctx *)ctx;
	if (lba_rel >= p->nblocks || count > p->nblocks - lba_rel) {
		return -1;
	}
	return onclite_emmc_read_abs(p->first_lba + lba_rel, count, dst) == 0 ? 0 : -1;
}

/* ---- Single DMA pool (< 4 GiB contiguous RAM) for DXE rings, BDs, and frames ---- */
#define MAX_TX_L_PKTS   (DXE_NUM_TX_L / 2u)
#define MAX_TX_H_PKTS   (DXE_NUM_TX_H / 2u)

#define DMA_OFF_DESC_TXL  0x000000u
#define DMA_OFF_DESC_TXH  (DMA_OFF_DESC_TXL + DXE_NUM_TX_L * 32u)
#define DMA_OFF_DESC_RXL  (DMA_OFF_DESC_TXH + DXE_NUM_TX_H * 32u)
#define DMA_OFF_DESC_RXH  (DMA_OFF_DESC_RXL + DXE_NUM_RX_L * 32u)
#define DMA_OFF_BD_TXL    ((DMA_OFF_DESC_RXH + DXE_NUM_RX_H * 32u + 127u) & ~127u)
#define DMA_OFF_BD_TXH    ((DMA_OFF_BD_TXL + DXE_NUM_TX_L * DXE_BD_CHUNK_SIZE + 127u) & ~127u)
#define DMA_OFF_PKT_TXL   ((DMA_OFF_BD_TXH + DXE_NUM_TX_H * DXE_BD_CHUNK_SIZE + 127u) & ~127u)
#define DMA_OFF_PKT_TXH   ((DMA_OFF_PKT_TXL + MAX_TX_L_PKTS * DXE_PKT_SIZE + 127u) & ~127u)
#define DMA_OFF_PKT_RXL   ((DMA_OFF_PKT_TXH + MAX_TX_H_PKTS * DXE_PKT_SIZE + 127u) & ~127u)
#define DMA_OFF_PKT_RXH   ((DMA_OFF_PKT_RXL + DXE_NUM_RX_L * DXE_PKT_SIZE + 127u) & ~127u)
#define DMA_POOL_SIZE     ((DMA_OFF_PKT_RXH + DXE_NUM_RX_H * DXE_PKT_SIZE + 0x3fffu) & ~0x3fffu)

struct dxe_ring {
	struct wcnss_dxe_desc *desc;
	uint32_t desc_pa;
	uint32_t num;
	uint32_t head;
	uint32_t tail;
	uint32_t ctrl_idle;
	uint32_t ctrl_bd;
	uint32_t ctrl_pkt;
	uint32_t reg_ctrl;
	uint32_t def_ctrl;
	uint32_t pkt_base_off;
	uint32_t bd_base_off;
};

/* ---- Station state machine ---- */
enum sta_state {
	S_OFF = 0,
	S_IDLE,
	S_AUTH,
	S_ASSOC,
	S_4WAY,
	S_UP,
};

#define MAX_BSS_LIST 64u

struct bss_entry {
	uint8_t  bssid[6];
	uint8_t  ssid[32], ssid_len;
	uint16_t freq;
	int16_t  rssi;
	uint16_t bintval, cap;
	uint64_t seen_ms;
	uint16_t ie_len;
	uint8_t  ie[768];
};

static struct {
	struct wcnss_ipc    ipc;
	struct wcnss_smd_ch wcnss_ctrl;
	struct wcnss_smd_ch wlan_ctrl;
	vm_offset_t         dxe_va;
	vm_offset_t         ccu_va;
	vm_offset_t         pmu_va;

	vm_offset_t         dma_va;
	uint64_t            dma_pa;
	struct dxe_ring     tx_l, tx_h, rx_l, rx_h;

	uint8_t             mac[6];
	uint8_t            *nv_buf;
	size_t              nv_len;
	uint32_t            fw_caps[HAL_CAPS_SIZE];
	uint8_t             hal_buf[HAL_BUF_SIZE];
	size_t              hal_rsp_len;
	uint8_t             self_sta_idx;
	uint8_t             self_dpu_idx;
	uint8_t             bss_idx;
	uint8_t             bss_sta_idx;
	uint8_t             bss_dpu_idx;
	uint8_t             ucast_dpu_sign;

	bool                api_ready;
	bool                poll_run;
	bool                is_24g_only;
	volatile int        state;
	volatile bool       scanning;

	/* Current join context */
	uint8_t             j_ssid[32], j_ssid_len;
	uint8_t             j_bssid[6];
	uint16_t            j_freq;
	uint8_t             j_chan;
	uint16_t            j_bintval;
	uint8_t             j_dtim;
	uint16_t            j_aid;
	bool                j_rsn;
	uint8_t             j_pair_cipher;
	uint8_t             j_group_cipher;
	uint8_t             j_rsn_ie[64];
	uint8_t             j_rsn_ie_len;
	uint8_t             j_pmk[32];
	uint8_t             j_anonce[32], j_snonce[32];
	uint8_t             j_ptk[64];
	uint64_t            j_replay;
	uint8_t             j_msg1s;
	bool                j_ptk_set;
	uint8_t             j_ie[768];
	uint16_t            j_ie_len;
	volatile int        j_result;
	volatile uint32_t   j_done_seq;
	uint16_t            tx_seq;

	/* Scan cache */
	struct bss_entry    bss[MAX_BSS_LIST];
	uint32_t            nbss;

	/* A-MSDU reassembly buffer */
	uint8_t             amsdu_buf[2048];
	uint32_t            amsdu_len;

	/* Join TX/RX diagnostics */
	volatile uint32_t   diag_rx_l;
	volatile uint32_t   diag_rx_h;
	volatile uint32_t   diag_nonbcn;
	volatile uint32_t   diag_txh_irq;
	volatile uint32_t   diag_txh_last_st;
	uint8_t             txh_rate_override; /* 0=default, else value+1 */
	bool                txh_use_bss_sta;
	bool                txh_tx_comp;

	uint8_t             rx_frame[DXE_PKT_SIZE];
} gw;

static LCK_GRP_DECLARE(wifi_lck_grp, "onclite_wifi");
static LCK_MTX_DECLARE(wifi_hal_lock, &wifi_lck_grp);
static LCK_MTX_DECLARE(wifi_bss_lock, &wifi_lck_grp);
static LCK_MTX_DECLARE(wifi_tx_lock, &wifi_lck_grp);

static inline uint64_t
now_ms(void)
{
	uint64_t ns = 0;
	absolutetime_to_nanoseconds(mach_absolute_time(), &ns);
	return ns / 1000000ULL;
}

static inline uint32_t
wcn_rd32(vm_offset_t base, uint32_t off)
{
	return *(volatile uint32_t *)(base + off);
}

static inline void
wcn_wr32(vm_offset_t base, uint32_t off, uint32_t v)
{
	*(volatile uint32_t *)(base + off) = v;
}

static inline void
dma_flush(uint32_t off, uint32_t len)
{
	flush_dcache64((addr64_t)(gw.dma_pa + off), len, TRUE);
	__asm__ volatile("dsb sy" ::: "memory");
}

static inline void
word_swap32(void *buf, size_t nwords)
{
	uint32_t *p = (uint32_t *)buf;
	for (size_t i = 0; i < nwords; i++) {
		p[i] = __builtin_bswap32(p[i]);
	}
}

static uint8_t
freq_to_chan(uint16_t freq)
{
	if (freq == 2484u) return 14u;
	if (freq >= 2412u && freq <= 2472u) return (uint8_t)((freq - 2407u) / 5u);
	if (freq >= 5180u && freq <= 5825u) return (uint8_t)((freq - 5000u) / 5u);
	return 1u;
}

static uint16_t
chan_to_freq(uint8_t ch, bool is_5g)
{
	if (!is_5g) {
		if (ch == 14u) return 2484u;
		return (uint16_t)(2407u + ch * 5u);
	}
	return (uint16_t)(5000u + ch * 5u);
}

/* ---- Stage 1: Parse wlan_mac.bin or fall back to random locally-administered MAC ---- */
static int
hex_nibble(char c)
{
	if (c >= '0' && c <= '9') return c - '0';
	if (c >= 'a' && c <= 'f') return c - 'a' + 10;
	if (c >= 'A' && c <= 'F') return c - 'A' + 10;
	return -1;
}

static bool
parse_mac_file(const uint8_t *buf, size_t len, uint8_t mac[6])
{
	if (len == 6u) {
		memcpy(mac, buf, 6);
		return (mac[0] | mac[1] | mac[2] | mac[3] | mac[4] | mac[5]) != 0;
	}
	static const char key[] = "Intf0MacAddress=";
	const size_t klen = sizeof(key) - 1u;
	for (size_t i = 0; i + klen + 12u <= len; i++) {
		if (memcmp(buf + i, key, klen) == 0) {
			const uint8_t *h = buf + i + klen;
			for (int b = 0; b < 6; b++) {
				int hi = hex_nibble((char)h[b * 2]);
				int lo = hex_nibble((char)h[b * 2 + 1]);
				if (hi < 0 || lo < 0) return false;
				mac[b] = (uint8_t)((hi << 4) | lo);
			}
			return true;
		}
	}
	return false;
}

static void
load_persist_files(void)
{
	uint64_t lba = 0, nblk = 0;
	if (onclite_emmc_find_part("persist", &lba, &nblk) != 0) {
		printf("ONCLITE WIFI: persist partition not found\n");
		goto fallback_mac;
	}
	struct part_ctx pctx = { .first_lba = lba, .nblocks = nblk };
	gw.nv_buf = kalloc_data(128u * 1024u, Z_WAITOK);
	if (gw.nv_buf != NULL) {
		static const char *const nv_paths[] = {
			"WCNSS_qcom_wlan_nv.bin",
			"wlan/prima/WCNSS_qcom_wlan_nv.bin",
			"WCNSS_wlan_dictionary.dat",
			NULL
		};
		for (int i = 0; nv_paths[i] != NULL; i++) {
			size_t sz = 0;
			if (wcnss_ext4_read_file(part_read_sec, &pctx, nblk, nv_paths[i],
			    gw.nv_buf, 128u * 1024u, &sz) == 0 && sz > 16u) {
				gw.nv_len = sz;
				printf("ONCLITE WIFI: loaded NV %s (%zu B) from persist\n", nv_paths[i], sz);
				break;
			}
		}
	}
	uint8_t mbuf[256];
	size_t mlen = 0;
	if ((wcnss_ext4_read_file(part_read_sec, &pctx, nblk, "wlan_mac.bin", mbuf, sizeof(mbuf), &mlen) == 0 ||
	     wcnss_ext4_read_file(part_read_sec, &pctx, nblk, "wlan/wlan_mac.bin", mbuf, sizeof(mbuf), &mlen) == 0) &&
	    parse_mac_file(mbuf, mlen, gw.mac)) {
		printf("ONCLITE WIFI: loaded station MAC from persist\n");
		return;
	}
fallback_mac:
	read_random(gw.mac, 6);
	gw.mac[0] = (uint8_t)((gw.mac[0] & 0xfcu) | 0x02u); /* locally administered unicast */
	printf("ONCLITE WIFI: using random locally-administered MAC\n");
}

/* ---- Stage 2: Load wcnss.mdt + segments from modem (FAT) and boot via PIL PAS 6 ---- */
/* Configure onclite TLMM GPIOs 76..80 to wcnss_default 5-wire RF/data bus (func 1, 6 mA, pull-up). */
static void
configure_wcnss_gpios(void)
{
	vm_offset_t tlmm = ml_io_map((vm_offset_t)0x0104c000ULL, 0x5000u);
	if (tlmm == 0) {
		printf("ONCLITE WIFI: TLMM gpio76-80 map failed\n");
		return;
	}
	uint32_t old[5], cur[5];
	for (int i = 0; i < 5; i++) {
		volatile uint32_t *cfg = (volatile uint32_t *)(tlmm + (uint32_t)i * 0x1000u);
		old[i] = *cfg;
		/* func=1 (wcss_wlan*), drv=2 (6mA), pull=3 (pull-up), oe=0 */
		*cfg = (old[i] & ~0x3ffu) | (1u << 2) | (2u << 6) | 3u;
		cur[i] = *cfg;
	}
	__asm__ volatile("dsb sy" ::: "memory");
	printf("ONCLITE WIFI: TLMM gpio76-80 mux %#x/%#x/%#x/%#x/%#x -> %#x/%#x/%#x/%#x/%#x\n",
	    old[0], old[1], old[2], old[3], old[4], cur[0], cur[1], cur[2], cur[3], cur[4]);
}

#define WCNSS_PMU_IRIS_XO_READ          (1u << 9)
#define WCNSS_PMU_IRIS_XO_READ_STS      (1u << 10)
#define WCNSS_PRONTO_IRIS_REG_READ_OFF  0x1134u

static void
configure_iris_xo(void)
{
	configure_wcnss_gpios();
	uint32_t cfg_before = wcn_rd32(gw.pmu_va, WCNSS_PMU_CFG_OFF);
	/* Indicate NV download capability (qcom_wcnss.c) */
	uint32_t spare = wcn_rd32(gw.pmu_va, WCNSS_PMU_SPARE_OUT_OFF);
	wcn_wr32(gw.pmu_va, WCNSS_PMU_SPARE_OUT_OFF, spare | WCNSS_SPARE_NVBIN_DLND);

	/* Default to 19.2 MHz TCXO for Redmi 7 onclite (2.4 GHz WCN3615/WCN3620); override with onclite_xo=48 */
	uint32_t xo_arg = 192u;
	(void)PE_parse_boot_argn("onclite_xo", &xo_arg, sizeof(xo_arg));
	bool use_48 = (xo_arg == 48u);
	gw.is_24g_only = !use_48;

	wcn_wr32(gw.pmu_va, WCNSS_PMU_CFG_OFF, 0u);
	uint32_t val = WCNSS_PMU_GC_BUS_MUX_SEL_TOP | WCNSS_PMU_IRIS_XO_EN;
	wcn_wr32(gw.pmu_va, WCNSS_PMU_CFG_OFF, val);

	/* Read Iris chip ID (matches onclite qcom,has-autodetect-xo) */
	wcn_wr32(gw.pmu_va, WCNSS_PMU_CFG_OFF, val | WCNSS_PMU_IRIS_XO_READ);
	int idwait = 0;
	for (; idwait < 1000 && (wcn_rd32(gw.pmu_va, WCNSS_PMU_CFG_OFF) & WCNSS_PMU_IRIS_XO_READ_STS); idwait++) {
		delay(10);
	}
	uint32_t iris_id = wcn_rd32(gw.pmu_va, WCNSS_PRONTO_IRIS_REG_READ_OFF);
	wcn_wr32(gw.pmu_va, WCNSS_PMU_CFG_OFF, val);

	val = (val & ~WCNSS_PMU_XO_MODE_MASK) | (use_48 ? WCNSS_PMU_XO_MODE_48 : WCNSS_PMU_XO_MODE_19P2);
	wcn_wr32(gw.pmu_va, WCNSS_PMU_CFG_OFF, val);
	val |= WCNSS_PMU_IRIS_RESET;
	wcn_wr32(gw.pmu_va, WCNSS_PMU_CFG_OFF, val);
	int rwait = 0;
	for (; rwait < 10000 && (wcn_rd32(gw.pmu_va, WCNSS_PMU_CFG_OFF) & WCNSS_PMU_IRIS_RESET_STS); rwait++) {
		delay(10);
	}
	val &= ~WCNSS_PMU_IRIS_RESET;
	wcn_wr32(gw.pmu_va, WCNSS_PMU_CFG_OFF, val);
	val |= WCNSS_PMU_IRIS_XO_CFG;
	wcn_wr32(gw.pmu_va, WCNSS_PMU_CFG_OFF, val);
	int xwait = 0;
	for (; xwait < 10000 && (wcn_rd32(gw.pmu_va, WCNSS_PMU_CFG_OFF) & WCNSS_PMU_IRIS_XO_CFG_STS); xwait++) {
		delay(10);
	}
	val &= ~(WCNSS_PMU_GC_BUS_MUX_SEL_TOP | WCNSS_PMU_IRIS_XO_CFG);
	wcn_wr32(gw.pmu_va, WCNSS_PMU_CFG_OFF, val);
	delay(20000);
	printf("ONCLITE WIFI: IRIS XO %s MHz (id=%#x idw=%d pmu %#x->%#x spare %#x->%#x rwait=%d xwait=%d)\n",
	    use_48 ? "48" : "19.2", iris_id, idwait,
	    cfg_before, wcn_rd32(gw.pmu_va, WCNSS_PMU_CFG_OFF),
	    spare, wcn_rd32(gw.pmu_va, WCNSS_PMU_SPARE_OUT_OFF), rwait, xwait);
}

#define FW_WIN_CHUNK   0x00100000U     /* 1 MiB (same size as working SMEM ml_io_map) */
#define FW_WIN_SLOTS   (WCNSS_FW_SIZE / FW_WIN_CHUNK)

struct fw_win {
	vm_offset_t slot[FW_WIN_SLOTS];
};

static int
fw_win_init(struct fw_win *w)
{
	bzero(w, sizeof(*w));
	return 0;
}

static vm_offset_t
fw_win_va(struct fw_win *w, uint32_t off)
{
	uint32_t idx = off / FW_WIN_CHUNK;
	if (idx >= FW_WIN_SLOTS) {
		return 0;
	}
	if (w->slot[idx] == 0) {
		w->slot[idx] = ml_io_map((vm_offset_t)(WCNSS_FW_PA + (uint64_t)idx * FW_WIN_CHUNK),
		    FW_WIN_CHUNK);
	}
	return w->slot[idx] ? (w->slot[idx] + (off % FW_WIN_CHUNK)) : 0;
}

static void
fw_win_unmap(struct fw_win *w)
{
	(void)w;
}

/* Device (nGnRE) memory safe zero: no DC ZVA, aligned 32-bit stores only. */
static int
fw_win_zero(struct fw_win *w, uint32_t len)
{
	for (uint32_t off = 0; off < len; ) {
		uint32_t chunk = FW_WIN_CHUNK - (off % FW_WIN_CHUNK);
		if (chunk > len - off) {
			chunk = len - off;
		}
		vm_offset_t va = fw_win_va(w, off);
		if (va == 0) {
			return ENOMEM;
		}
		uint32_t i = 0;
		for (; i + 4u <= chunk; i += 4u) {
			*(volatile uint32_t *)(va + i) = 0;
		}
		for (; i < chunk; i++) {
			*(volatile uint8_t *)(va + i) = 0;
		}
		off += chunk;
	}
	return 0;
}

struct fw_seg_writer {
	struct fw_win *w;
	uint32_t       base_off;
};

static int
fw_seg_write_cb(void *wctx, size_t off, const void *data, size_t len)
{
	struct fw_seg_writer *sw = (struct fw_seg_writer *)wctx;
	const uint8_t *src = (const uint8_t *)data;
	uint32_t done = 0;
	while (done < len) {
		uint32_t cur = sw->base_off + (uint32_t)off + done;
		uint32_t chunk = FW_WIN_CHUNK - (cur % FW_WIN_CHUNK);
		if (chunk > (uint32_t)(len - done)) {
			chunk = (uint32_t)(len - done);
		}
		vm_offset_t va = fw_win_va(sw->w, cur);
		if (va == 0) {
			return -1;
		}
		uint32_t i = 0;
		if (((va | (uintptr_t)(src + done)) & 3u) == 0) {
			for (; i + 4u <= chunk; i += 4u) {
				*(volatile uint32_t *)(va + i) = *(const uint32_t *)(src + done + i);
			}
		}
		for (; i < chunk; i++) {
			*(volatile uint8_t *)(va + i) = src[done + i];
		}
		done += chunk;
	}
	return 0;
}

static int
pil_boot_wcnss(void)
{
	uint64_t lba = 0, nblk = 0;
	if (onclite_emmc_find_part("modem", &lba, &nblk) != 0) {
		printf("ONCLITE WIFI: modem partition not found\n");
		return ENOENT;
	}
	struct part_ctx mctx = { .first_lba = lba, .nblocks = nblk };

	uint64_t ans = 0;
	int32_t sret = onclite_scm_invoke("PIL_IS_SUPPORTED(6)", WCNSS_SCM_PIL_SUPPORTED,
	    WCNSS_ARGS_ONE_VAL, WCNSS_PAS_ID, 0, 0, &ans);
	printf("ONCLITE WIFI: PIL_IS_SUPPORTED(6) ret=%d ans=%#llx\n", sret, ans);
	if (sret != 0 || ans != 1) {
		printf("ONCLITE WIFI: PAS 6 unsupported (ret=%d ans=%#llx)\n", sret, ans);
		return ENOTSUP;
	}

	/* Allocate MDT buffer (< 4 GiB contiguous for TZ) */
	vm_offset_t mdt_va = 0;
	if (kmem_alloc_contig(kernel_map, &mdt_va, 64u * 1024u, PAGE_MASK, 0, 0,
	    KMA_DATA | KMA_ZERO, VM_KERN_MEMORY_IOKIT) != KERN_SUCCESS) {
		return ENOMEM;
	}
	uint64_t mdt_pa = ptoa_64(pmap_find_phys(kernel_pmap, (addr64_t)mdt_va));
	size_t mdt_len = 0;
	if (wcnss_fat_read_file(part_read_sec, &mctx, nblk, "image/wcnss.mdt",
	    (uint8_t *)mdt_va, 64u * 1024u, &mdt_len) != 0) {
		printf("ONCLITE WIFI: failed reading image/wcnss.mdt from modem\n");
		kmem_free(kernel_map, mdt_va, 64u * 1024u);
		return ENOENT;
	}
	struct wcnss_seg_plan segs[24];
	uint32_t span = 0;
	int nsegs = onclite_wcnss_plan_mdt((const uint8_t *)mdt_va, mdt_len, segs, 24, &span);
	if (nsegs <= 0) {
		printf("ONCLITE WIFI: invalid wcnss.mdt (%d)\n", nsegs);
		kmem_free(kernel_map, mdt_va, 64u * 1024u);
		return EINVAL;
	}
	flush_dcache64((addr64_t)mdt_pa, (unsigned)mdt_len, TRUE);
	__asm__ volatile("dsb sy" ::: "memory");

	sret = onclite_scm_invoke("PIL_INIT_IMAGE(6)", WCNSS_SCM_PIL_INIT,
	    WCNSS_ARGS_TWO_VAL, WCNSS_PAS_ID, mdt_pa, 0, &ans);
	kmem_free(kernel_map, mdt_va, 64u * 1024u);
	printf("ONCLITE WIFI: PIL_INIT_IMAGE(6) ret=%d ans=%#llx\n", sret, ans);
	if (sret != 0) {
		printf("ONCLITE WIFI: PIL_INIT_IMAGE(6) failed (%d)\n", sret);
		return EIO;
	}
	sret = onclite_scm_invoke("PIL_MEM_SETUP(6)", WCNSS_SCM_PIL_MEM_SETUP,
	    WCNSS_ARGS_THREE_VAL, WCNSS_PAS_ID, WCNSS_FW_PA, WCNSS_FW_SIZE, &ans);
	printf("ONCLITE WIFI: PIL_MEM_SETUP(6) ret=%d ans=%#llx\n", sret, ans);
	if (sret != 0) {
		printf("ONCLITE WIFI: PIL_MEM_SETUP(6) failed (%d)\n", sret);
		return EIO;
	}

	/* Map WCNSS_FW_PA via 1 MiB ml_io_map (Device/nGnRE) chunks: no phystokv, no 7 MiB hole. */
	struct fw_win fw;
	(void)fw_win_init(&fw);
	printf("ONCLITE WIFI: loading %d Pronto segs (span=%#x) via 1 MiB ml_io_map slots\n",
	    nsegs, span);
	if (fw_win_zero(&fw, span) != 0) {
		printf("ONCLITE WIFI: fw_win_zero ml_io_map failed\n");
		return ENOMEM;
	}
	for (int i = 0; i < nsegs; i++) {
		if (segs[i].is_bss) {
			continue;
		}
		char path[32];
		snprintf(path, sizeof(path), "image/wcnss.b%02u", segs[i].index);
		struct fw_seg_writer sw = { .w = &fw, .base_off = segs[i].dst_off };
		size_t got = 0;
		if (wcnss_fat_read_file_cb(part_read_sec, &mctx, nblk, path,
		    fw_seg_write_cb, &sw, segs[i].memsz, &got) != 0) {
			printf("ONCLITE WIFI: failed reading %s\n", path);
			fw_win_unmap(&fw);
			return ENOENT;
		}
	}
	fw_win_unmap(&fw);
	/* ml_io_map is Device/nGnRE (uncached): barrier only, never flush_dcache64 on carveout PA. */
	__asm__ volatile("dsb sy" ::: "memory");

	wcnss_smp2p_setup_out(&gw.ipc);
	configure_iris_xo();

	printf("ONCLITE WIFI: calling PIL_AUTH_AND_RESET(6)\n");
	sret = onclite_scm_invoke("PIL_AUTH_AND_RESET(6)", WCNSS_SCM_PIL_AUTH_RST,
	    WCNSS_ARGS_ONE_VAL, WCNSS_PAS_ID, 0, 0, &ans);
	printf("ONCLITE WIFI: PIL_AUTH_AND_RESET(6) ret=%d ans=%#llx\n", sret, ans);
	if (sret != 0) {
		printf("ONCLITE WIFI: PIL_AUTH_AND_RESET(6) failed (%d)\n", sret);
		return EIO;
	}

	uint32_t bits = 0;
	for (int t = 0; t < 500; t++) {
		bits = wcnss_smp2p_read_in(&gw.ipc);
		if (bits & WCNSS_STATE_READY) {
			printf("ONCLITE WIFI: Pronto WCN3680B READY (smp2p=%#x, t=%d ms, %d segs)\n",
			    bits, t * 10, nsegs);
			return 0;
		}
		if (bits & WCNSS_STATE_FATAL) {
			printf("ONCLITE WIFI: Pronto FATAL during boot (smp2p=%#x)\n", bits);
			return EIO;
		}
		if (t > 20 && (t % 25) == 0 && wcnss_smd_channel_exists(&gw.ipc, "WCNSS_CTRL")) {
			printf("ONCLITE WIFI: WCNSS_CTRL appeared in SMD at t=%d ms (smp2p=%#x); proceeding!\n",
			    t * 10, bits);
			return 0;
		}
		delay_for_interval(10, NSEC_PER_MSEC);
	}
	printf("ONCLITE WIFI: SMP2P READY timeout (last=%#x pmu=%#x spare=%#x)\n",
	    bits, wcn_rd32(gw.pmu_va, WCNSS_PMU_CFG_OFF),
	    wcn_rd32(gw.pmu_va, WCNSS_PMU_SPARE_OUT_OFF));
	wcnss_smp2p_dump_diag(&gw.ipc);
	return ETIMEDOUT;
}

/* ---- Stage 3: WCNSS_CTRL version + NV download ---- */
static int
wcnss_ctrl_handshake(void)
{
	int rc = wcnss_smd_open_channel(&gw.ipc, "WCNSS_CTRL", &gw.wcnss_ctrl, 5000);
	if (rc != 0) {
		return rc;
	}
	uint32_t ver_req[2] = { WCNSS_VERSION_REQ, 8u };
	rc = wcnss_smd_send(&gw.ipc, &gw.wcnss_ctrl, ver_req, sizeof(ver_req), 2000);
	if (rc != 0) {
		return rc;
	}
	uint8_t rsp[256];
	size_t rlen = 0;
	bool got_ver = false;
	for (int t = 0; t < 3000; t++) {
		if (wcnss_smd_recv(&gw.ipc, &gw.wcnss_ctrl, rsp, sizeof(rsp), &rlen) == 0 && rlen >= 12u) {
			uint32_t type = *(const uint32_t *)rsp;
			if (type == WCNSS_VERSION_RESP) {
				printf("ONCLITE WIFI: WCNSS version %u.%u %u.%u\n",
				    rsp[8], rsp[9], rsp[10], rsp[11]);
				got_ver = true;
				break;
			}
		}
		delay(1000);
	}
	if (!got_ver) {
		printf("ONCLITE WIFI: WCNSS_VERSION_RESP timeout\n");
		return ETIMEDOUT;
	}
	if (gw.nv_buf == NULL || gw.nv_len == 0) {
		printf("ONCLITE WIFI: no NV blob from persist; skipping WCNSS_CTRL NV\n");
		return 0;
	}
	uint8_t *pkt = kalloc_data(16u + WCNSS_NV_FRAGMENT_SIZE, Z_WAITOK);
	if (pkt == NULL) {
		return ENOMEM;
	}
	size_t off = 0;
	uint16_t seq = 0;
	while (off < gw.nv_len) {
		size_t left = gw.nv_len - off;
		uint16_t last = (left <= WCNSS_NV_FRAGMENT_SIZE) ? 1u : 0u;
		uint32_t frag = last ? (uint32_t)left : WCNSS_NV_FRAGMENT_SIZE;
		uint32_t total = 16u + frag;
		uint32_t hdr[4];
		hdr[0] = WCNSS_DOWNLOAD_NV_REQ;
		hdr[1] = total;
		hdr[2] = (uint32_t)seq | ((uint32_t)last << 16);
		hdr[3] = frag;
		memcpy(pkt, hdr, 16);
		memcpy(pkt + 16, gw.nv_buf + off, frag);
		rc = wcnss_smd_send(&gw.ipc, &gw.wcnss_ctrl, pkt, total, 2000);
		if (rc != 0) {
			kfree_data(pkt, 16u + WCNSS_NV_FRAGMENT_SIZE);
			return rc;
		}
		off += frag;
		seq++;
	}
	kfree_data(pkt, 16u + WCNSS_NV_FRAGMENT_SIZE);

	uint8_t status = 0;
	bool got_nv = false;
	for (int t = 0; t < 5000; t++) {
		if (wcnss_smd_recv(&gw.ipc, &gw.wcnss_ctrl, rsp, sizeof(rsp), &rlen) == 0 && rlen >= 9u) {
			uint32_t type = *(const uint32_t *)rsp;
			if (type == WCNSS_DOWNLOAD_NV_RESP) {
				status = rsp[8];
				got_nv = true;
				printf("ONCLITE WIFI: WCNSS_CTRL NV_RESP status=%u\n", status);
				break;
			}
		}
		delay(1000);
	}
	if (got_nv && status == WCNSS_ACK_COLD_BOOTING) {
		for (int t = 0; t < 8000; t++) {
			if (wcnss_smd_recv(&gw.ipc, &gw.wcnss_ctrl, rsp, sizeof(rsp), &rlen) == 0 && rlen >= 8u) {
				if (*(const uint32_t *)rsp == WCNSS_CBC_COMPLETE_IND) {
					printf("ONCLITE WIFI: cold boot complete\n");
					break;
				}
			}
			delay(1000);
		}
	}
	return got_nv ? 0 : ETIMEDOUT;
}

/* ---- Stage 4: WLAN_CTRL HAL helper ---- */
static void
hal_handle_ind(const uint8_t *buf, size_t len)
{
	if (len < sizeof(struct hal_msg_hdr)) {
		return;
	}
	const struct hal_msg_hdr *h = (const struct hal_msg_hdr *)buf;
	if (h->msg_type == HAL_DELETE_STA_CONTEXT_IND) {
		printf("ONCLITE WIFI: HAL DELETE_STA_CONTEXT_IND (len=%zu state=%d)\n", len, gw.state);
		if (gw.state == S_UP) {
			gw.state = S_IDLE;
			gw.j_ptk_set = false;
			if (onclite_wlan_link_hook != NULL) {
				onclite_wlan_link_hook(false);
			}
		}
		return;
	}
	static unsigned ind_logs;
	if (ind_logs < 24u || gw.state >= S_AUTH) {
		ind_logs++;
		printf("ONCLITE WIFI: HAL IND type=%u ver=%u len=%zu", h->msg_type, h->msg_version, len);
		for (size_t i = 8; i < len && i < 20u; i++) {
			printf(" %02x", buf[i]);
		}
		printf("\n");
	}
}

static int
hal_send_wait(uint16_t want_rsp, size_t len)
{
	int rc = wcnss_smd_send(&gw.ipc, &gw.wlan_ctrl, gw.hal_buf, len, 3000);
	if (rc != 0) {
		return rc;
	}
	for (int t = 0; t < 5000; t++) {
		size_t rlen = 0;
		int rr = wcnss_smd_recv(&gw.ipc, &gw.wlan_ctrl, gw.hal_buf, sizeof(gw.hal_buf), &rlen);
		if (rr == 0 && rlen >= sizeof(struct hal_msg_hdr)) {
			const struct hal_msg_hdr *h = (const struct hal_msg_hdr *)gw.hal_buf;
			if (h->msg_type == want_rsp) {
				gw.hal_rsp_len = rlen;
				return 0;
			}
			hal_handle_ind(gw.hal_buf, rlen);
		}
		delay(1000);
	}
	printf("ONCLITE WIFI: HAL rsp %u timeout\n", want_rsp);
	return ETIMEDOUT;
}

static int
hal_check_status(void)
{
	if (gw.hal_rsp_len < sizeof(struct hal_msg_hdr) + 4u) {
		printf("ONCLITE WIFI: HAL rsp too short (len=%zu)\n", gw.hal_rsp_len);
		return EIO;
	}
	const struct hal_msg_hdr *h = (const struct hal_msg_hdr *)gw.hal_buf;
	uint32_t st = 0;
	memcpy(&st, gw.hal_buf + sizeof(struct hal_msg_hdr), 4);
	if (st != 0u && st != 1u) {
		printf("ONCLITE WIFI: HAL rsp %u status=%u (len=%zu)\n", h->msg_type, st, gw.hal_rsp_len);
		return EIO;
	}
	return 0;
}

static void
hal_init_hdr(void *buf, uint16_t type, uint16_t ver, uint32_t len)
{
	struct hal_msg_hdr *h = (struct hal_msg_hdr *)buf;
	h->msg_type = type;
	h->msg_version = ver;
	h->len = len;
}

static int
hal_load_nv(void)
{
	if (gw.nv_buf == NULL || gw.nv_len <= 4u) {
		return 0;
	}
	size_t off = 0;
	uint16_t frag_no = 0;
	/* Note: mainline wcn36xx skips the first 4 bytes (&nv_d->table). */
	size_t data_total = gw.nv_len - 4u;
	lck_mtx_lock(&wifi_hal_lock);
	while (off < data_total) {
		size_t left = data_total - off;
		uint16_t last = (left <= WCNSS_NV_FRAGMENT_SIZE) ? 1u : 0u;
		uint32_t chunk = last ? (uint32_t)left : WCNSS_NV_FRAGMENT_SIZE;
		uint32_t total = 16u + chunk;
		bzero(gw.hal_buf, 16);
		hal_init_hdr(gw.hal_buf, HAL_DOWNLOAD_NV_REQ, HAL_MSG_VER0, total);
		memcpy(gw.hal_buf + 8, &frag_no, 2);
		memcpy(gw.hal_buf + 10, &last, 2);
		memcpy(gw.hal_buf + 12, &chunk, 4);
		memcpy(gw.hal_buf + 16, gw.nv_buf + 4u + off, chunk);
		int rc = hal_send_wait(HAL_DOWNLOAD_NV_RSP, total);
		if (rc == 0) {
			rc = hal_check_status();
		}
		if (rc != 0) {
			lck_mtx_unlock(&wifi_hal_lock);
			printf("ONCLITE WIFI: HAL_DOWNLOAD_NV frag %u failed (%d)\n", frag_no, rc);
			return rc;
		}
		off += chunk;
		frag_no++;
	}
	lck_mtx_unlock(&wifi_hal_lock);
	printf("ONCLITE WIFI: HAL_DOWNLOAD_NV OK (%u frags)\n", frag_no);
	return 0;
}

static int
hal_start(void)
{
	/* Key WCN3680B cfg TLVs from mainline wcn36xx/smd.c */
	static const struct { uint16_t id; uint32_t val; } cfgs[] = {
		{ 1, 1 }, { 2, 1 }, { 3, 0 }, { 4, 785 }, { 5, 5 }, { 6, 1 }, { 7, 0 }, { 8, 3 },
		{ 9, 4096 }, { 10, 64 }, { 11, 2347 }, { 12, 15 }, { 13, 15 }, { 14, 8000 },
		{ 15, 5 }, { 16, 10 }, { 17, 15 }, { 18, 0 }, { 19, 4 }, { 20, 0 }, { 21, 0 },
		{ 22, 5 }, { 23, 1 }, { 24, 5 }, { 25, 1 }, { 26, 5 }, { 27, 40 }, { 28, 200 },
		{ 29, 1 }, { 30, 1 }, { 31, 20 }, { 32, 10 }, { 33, 30000 }, { 34, 0 },
		{ 40, 128 }, { 41, 2560 }, { 57, 0 }, { 64, 1 }, { 75, 1 }, { 87, 120000 },
		{ 91, 30000 }, { 98, 10 }, { 99, 0 }, { 100, 0 }, { 112, 3 }, { 113, 0 },
		{ 115, 1 }, { 210, 136 }, { 215, 1000 }, { 226, 0 },
	};
	lck_mtx_lock(&wifi_hal_lock);
	uint32_t hdr_len = 16u; /* hal_msg_hdr(8) + driver_type(4) + cfg_len(4) */
	uint32_t tlv_len = 0u;
	bzero(gw.hal_buf, hdr_len);
	for (unsigned i = 0; i < sizeof(cfgs) / sizeof(cfgs[0]); i++) {
		struct hal_cfg_tlv t = { .id = cfgs[i].id, .len = 4u, .pad_bytes = 0, .reserve = 0, .val = cfgs[i].val };
		memcpy(gw.hal_buf + hdr_len + tlv_len, &t, sizeof(t));
		tlv_len += sizeof(t);
	}
	hal_init_hdr(gw.hal_buf, HAL_START_REQ, HAL_MSG_VER0, hdr_len + tlv_len);
	uint32_t dtype = 0u; /* DRIVER_TYPE_PRODUCTION */
	memcpy(gw.hal_buf + 8, &dtype, 4);
	memcpy(gw.hal_buf + 12, &tlv_len, 4);
	int rc = hal_send_wait(HAL_START_RSP, hdr_len + tlv_len);
	if (rc == 0 && gw.hal_rsp_len >= 12u) {
		uint16_t st = 0;
		memcpy(&st, gw.hal_buf + 8, 2);
		rc = (st == 0u) ? 0 : EIO;
		if (rc == 0 && gw.hal_rsp_len >= 16u) {
			printf("ONCLITE WIFI: HAL_START OK (sta=%u bss=%u api %u.%u.%u.%u)\n",
			    gw.hal_buf[10], gw.hal_buf[11],
			    gw.hal_buf[15], gw.hal_buf[14], gw.hal_buf[13], gw.hal_buf[12]);
		}
	}
	lck_mtx_unlock(&wifi_hal_lock);
	return rc;
}

static int
hal_feature_caps(void)
{
	lck_mtx_lock(&wifi_hal_lock);
	uint32_t caps[HAL_CAPS_SIZE] = { 0 };
	if (!gw.is_24g_only) {
		caps[HAL_FEAT_DOT11AC / 32u] |= (1u << (HAL_FEAT_DOT11AC % 32u));
		caps[HAL_FEAT_WLAN_CH144 / 32u] |= (1u << (HAL_FEAT_WLAN_CH144 % 32u));
	}
	caps[HAL_FEAT_STA_POWERSAVE / 32u] |= (1u << (HAL_FEAT_STA_POWERSAVE % 32u));
	caps[HAL_FEAT_ANTENNA_DIVERSITY / 32u] |= (1u << (HAL_FEAT_ANTENNA_DIVERSITY % 32u));
	hal_init_hdr(gw.hal_buf, HAL_FEATURE_CAPS_REQ, HAL_MSG_VER0, 8u + sizeof(caps));
	memcpy(gw.hal_buf + 8, caps, sizeof(caps));
	int rc = hal_send_wait(HAL_FEATURE_CAPS_RSP, 8u + sizeof(caps));
	if (rc == 0 && gw.hal_rsp_len >= 8u + sizeof(caps)) {
		memcpy(gw.fw_caps, gw.hal_buf + 8, sizeof(caps));
	}
	lck_mtx_unlock(&wifi_hal_lock);
	return rc;
}

static int
hal_add_sta_self(void)
{
	lck_mtx_lock(&wifi_hal_lock);
	bzero(gw.hal_buf, 18);
	hal_init_hdr(gw.hal_buf, HAL_ADD_STA_SELF_REQ, HAL_MSG_VER0, 18u);
	memcpy(gw.hal_buf + 8, gw.mac, 6);
	int rc = hal_send_wait(HAL_ADD_STA_SELF_RSP, 18u);
	if (rc == 0) {
		rc = hal_check_status();
	}
	if (rc == 0 && gw.hal_rsp_len >= 14u) {
		gw.self_sta_idx = gw.hal_buf[12];
		gw.self_dpu_idx = gw.hal_buf[13];
		printf("ONCLITE WIFI: ADD_STA_SELF OK (sta=%u dpu=%u)\n", gw.self_sta_idx, gw.self_dpu_idx);
	}
	lck_mtx_unlock(&wifi_hal_lock);
	return rc;
}

static int
hal_scan_cmd(uint16_t req_id, uint16_t rsp_id, uint8_t ch, uint8_t mode)
{
	lck_mtx_lock(&wifi_hal_lock);
	if (req_id == HAL_INIT_SCAN_REQ) {
		/* wcn36xx_hal_init_scan_req_msg: hdr(8) + mode(4) + bssid(6) + notify(1) + ftype(1) + flen(1) + mmhdr(24) + scan_entry(3) */
		uint32_t sz = 48u;
		bzero(gw.hal_buf, sz);
		hal_init_hdr(gw.hal_buf, req_id, HAL_MSG_VER0, sz);
		uint32_t m = mode;
		memcpy(gw.hal_buf + 8, &m, 4);
		int rc = hal_send_wait(rsp_id, sz);
		if (rc == 0) rc = hal_check_status();
		lck_mtx_unlock(&wifi_hal_lock);
		return rc;
	}
	if (req_id == HAL_FINISH_SCAN_REQ) {
		/* wcn36xx_hal_finish_scan_req_msg (packed): hdr(8) + mode(4) + oper_ch(1) + cb_state(4) + bssid(6) + notify(1) + ftype(1) + flen(1) + mmhdr(24) + scan_entry(3) = 53 B */
		uint32_t sz = 53u;
		bzero(gw.hal_buf, sz);
		hal_init_hdr(gw.hal_buf, req_id, HAL_MSG_VER0, sz);
		uint32_t m = mode;
		memcpy(gw.hal_buf + 8, &m, 4);
		gw.hal_buf[12] = ch;
		int rc = hal_send_wait(rsp_id, sz);
		if (rc == 0) rc = hal_check_status();
		lck_mtx_unlock(&wifi_hal_lock);
		return rc;
	}
	/* START_SCAN / END_SCAN: hdr(8) + scan_channel(1) */
	bzero(gw.hal_buf, 9);
	hal_init_hdr(gw.hal_buf, req_id, HAL_MSG_VER0, 9u);
	gw.hal_buf[8] = ch;
	int rc = hal_send_wait(rsp_id, 9u);
	if (rc == 0) rc = hal_check_status();
	lck_mtx_unlock(&wifi_hal_lock);
	return rc;
}

static int
hal_set_link_st(const uint8_t bssid[6], uint32_t state)
{
	lck_mtx_lock(&wifi_hal_lock);
	bzero(gw.hal_buf, 24);
	hal_init_hdr(gw.hal_buf, HAL_SET_LINK_ST_REQ, HAL_MSG_VER0, 24u);
	memcpy(gw.hal_buf + 8, bssid, 6);
	memcpy(gw.hal_buf + 14, &state, 4);
	memcpy(gw.hal_buf + 18, gw.mac, 6);
	int rc = hal_send_wait(HAL_SET_LINK_ST_RSP, 24u);
	if (rc == 0) rc = hal_check_status();
	lck_mtx_unlock(&wifi_hal_lock);
	return rc;
}

static int
hal_join(const uint8_t bssid[6], uint8_t ch)
{
	lck_mtx_lock(&wifi_hal_lock);
	bzero(gw.hal_buf, 31);
	hal_init_hdr(gw.hal_buf, HAL_JOIN_REQ, HAL_MSG_VER0, 31u);
	memcpy(gw.hal_buf + 8, bssid, 6);
	gw.hal_buf[14] = ch;
	memcpy(gw.hal_buf + 15, gw.mac, 6);
	/* local_power_constraint=0, cb_state=0, link_state=PREASSOC(1), max_tx_power=0xbf */
	uint32_t ls = HAL_LINK_PREASSOC;
	memcpy(gw.hal_buf + 26, &ls, 4);
	gw.hal_buf[30] = 0xbfu;
	int rc = hal_send_wait(HAL_JOIN_RSP, 31u);
	if (rc == 0) rc = hal_check_status();
	lck_mtx_unlock(&wifi_hal_lock);
	return rc;
}

static void
fill_sta_params_v1(struct hal_config_sta_params_v1 *s, const uint8_t bssid[6],
    uint16_t aid, bool peer, uint32_t enc_type, bool is_vht)
{
	bzero(s, sizeof(*s));
	memcpy(s->bssid, bssid, 6);
	memcpy(s->mac, peer ? bssid : gw.mac, 6);
	s->aid = aid;
	s->type = peer ? 1u : 0u;
	s->short_preamble_supported = 1u;
	s->listen_interval = 10u;
	s->ht_capable = 1u;
	s->tx_channel_width_set = 0u;
	s->lsig_txop_protection = 1u;
	s->max_ampdu_size = 3u;
	s->max_ampdu_density = 5u;
	s->sgi_20mhz = 1u;
	s->encrypt_type = enc_type;
	s->green_field_capable = 0u;
	s->mimo_ps = 0u; /* WCN36XX_HAL_HT_MIMO_PS_STATIC (mainline default) */
	s->dsss_cck_mode_40mhz = 0u;
	s->sta_index = peer ? HAL_STA_INVALID_IDX : gw.self_sta_idx;
	s->bssid_index = gw.bss_idx;
	/* Mainline wcn36xx_smd_set_sta_default_ht_ldpc_params: 1 only on WCN3680 */
	s->ldpc_bf_bits = is_vht ? 1u : 0u;
	/* Mainline enum sta_rate_mode: 4=11bg, 5=11a, 6=11n, 7=11ac */
	s->supported_rates.op_rate_mode = is_vht ? 7u : 6u;
	s->supported_rates.dsss_rates[0] = 2u;
	s->supported_rates.dsss_rates[1] = 4u;
	s->supported_rates.dsss_rates[2] = 11u;
	s->supported_rates.dsss_rates[3] = 22u;
	static const uint16_t ofdm[8] = { 12, 18, 24, 36, 48, 72, 96, 108 };
	memcpy(s->supported_rates.ofdm_rates, ofdm, sizeof(ofdm));
	s->supported_rates.supported_mcs_set[0] = 0xffu;
	s->supported_rates.vht_rx_mcs_map = is_vht ? 2u : 0u;
	s->supported_rates.vht_tx_mcs_map = is_vht ? 2u : 0u;
	s->vht_capable = is_vht ? 1u : 0u;
}

/* Mainline wcn36xx/hal.h non-WCN3680 size deltas */
#define WCN36XX_DIFF_STA_V1_NOVHT 10u
#define WCN36XX_DIFF_BSS_V1_NOVHT 12u

static int bss_good_variant = -1;
static bool bss_good_vht = false;

static int
hal_config_bss(const uint8_t bssid[6], const uint8_t *ssid, uint8_t ssid_len,
    uint8_t ch, uint16_t bintval, uint8_t dtim, bool update, bool is_5g,
    uint32_t enc_type)
{
	lck_mtx_lock(&wifi_hal_lock);
	uint32_t full_total = 8u + (uint32_t)sizeof(struct hal_config_bss_params_v1);
	uint32_t novht_total = full_total - WCN36XX_DIFF_BSS_V1_NOVHT; /* 470 B (v1 layout, non-3680) */
	static const uint8_t rs[12] = { 0x82, 0x84, 0x8b, 0x96, 12, 18, 24, 36, 48, 72, 96, 108 };
	/*
	 * Mainline wcn36xx_smd_config_bss_v1:
	 * - Non-WCN3680 (WCN3620/3615/3660): msg_version=0, len=470 (full-12), v1 field order,
	 *   op_rate_mode=STA_11n(6), ht_ldpc_enabled=0, vht_capable=0.
	 * - WCN3680: msg_version=1, len=482, v1 field order, op_rate_mode=STA_11ac(7).
	 */
	static const struct {
		uint16_t ver;
		bool novht;
		uint32_t nw_24g;
		uint32_t rate_mode;
		uint8_t oper_mode;
		bool peer_sta;
		uint8_t ht;
		const char *tag;
	} tries[] = {
		{ HAL_MSG_VER0, true,  3u, 6u, 1u, false, 1u, "novht-11n-self" },
		{ HAL_MSG_VER0, true,  2u, 4u, 1u, false, 0u, "novht-11g-self" },
		{ HAL_MSG_VER1, false, 3u, 6u, 1u, false, 1u, "v1-11n-self" },
		{ HAL_MSG_VER0, true,  3u, 6u, 1u, true,  1u, "novht-11n-peer" },
		{ HAL_MSG_VER1, false, 3u, 7u, 1u, false, 1u, "v1-11ac-self" },
		{ HAL_MSG_VER1, false, 3u, 6u, 1u, true,  1u, "v1-11n-peer" },
	};
	int rc = EIO;
	unsigned n_v1 = (unsigned)(sizeof(tries) / sizeof(tries[0]));
	unsigned start = (update && bss_good_variant >= 0 && bss_good_variant < (int)n_v1) ? (unsigned)bss_good_variant : 0u;
	unsigned end = (update && bss_good_variant >= 0 && bss_good_variant < (int)n_v1) ? (start + 1u) : n_v1;
	bool used_v0 = (update && bss_good_variant == (int)n_v1);
	if (!used_v0) {
		for (unsigned t = start; t < end; t++) {
			uint32_t send_len = tries[t].novht ? novht_total : full_total;
			bool is_vht = !tries[t].novht && (tries[t].rate_mode == 7u || is_5g);
			bzero(gw.hal_buf, full_total);
			hal_init_hdr(gw.hal_buf, HAL_CONFIG_BSS_REQ, tries[t].ver, send_len);
			struct hal_config_bss_params_v1 *b = (struct hal_config_bss_params_v1 *)(gw.hal_buf + 8);
			memcpy(b->bssid, bssid, 6);
			memcpy(b->self_mac_addr, gw.mac, 6);
			b->bss_type = 0u; /* INFRASTRUCTURE */
			b->oper_mode = tries[t].oper_mode;
			b->nw_type = is_5g ? 0u : tries[t].nw_24g;
			b->short_slot_time_supported = 1u;
			b->beacon_interval = bintval ? bintval : 100u;
			b->dtim_period = dtim ? dtim : 1u;
			b->oper_channel = ch;
			b->ssid.length = ssid_len;
			memcpy(b->ssid.ssid, ssid, ssid_len);
			b->action = update ? 1u : 0u;
			b->rateset_num = 12u;
			memcpy(b->rateset_rate, rs, 12);
			b->ht = tries[t].ht;
			b->persona = 0u; /* STA */
			b->max_tx_power = 20;
			fill_sta_params_v1(&b->sta, bssid, update ? gw.j_aid : 0u,
			    tries[t].peer_sta, enc_type, is_vht);
			b->sta.supported_rates.op_rate_mode = tries[t].rate_mode;
			if (!tries[t].ht) {
				b->sta.ht_capable = 0u;
			}
			b->vht_capable = is_vht ? 1u : 0u;

			rc = hal_send_wait(HAL_CONFIG_BSS_RSP, send_len);
			if (rc == 0) rc = hal_check_status();
			if (rc == 0) {
				if (!update) {
					bss_good_variant = (int)t;
					bss_good_vht = !tries[t].novht;
					printf("ONCLITE WIFI: CONFIG_BSS accepted %s (ver=%u len=%u)\n",
					    tries[t].tag, tries[t].ver, send_len);
				}
				break;
			}
			printf("ONCLITE WIFI: CONFIG_BSS %s (ver=%u len=%u) failed rc=%d\n",
			    tries[t].tag, tries[t].ver, send_len, rc);
		}
	}
	if ((rc != 0 && !update) || used_v0) {
		if (!update) {
			printf("ONCLITE WIFI: CONFIG_BSS last rsp hex:");
			for (size_t i = 0; i < gw.hal_rsp_len && i < 32u; i++) {
				printf(" %02x", gw.hal_buf[i]);
			}
			printf("\n");
		}
		/* Genuine v0 layout (fw 1.2.2.24 only: sta at offset 36 before ssid at 142, total=470 B). */
		uint32_t v0_sta_len = (uint32_t)offsetof(struct hal_config_sta_params_v1, supported_rates) + 58u;
		uint32_t v0_total = novht_total;
		bzero(gw.hal_buf, full_total);
		hal_init_hdr(gw.hal_buf, HAL_CONFIG_BSS_REQ, HAL_MSG_VER0, v0_total);
		uint8_t *p0 = gw.hal_buf + 8;
		memcpy(p0 + 0, bssid, 6);
		memcpy(p0 + 6, gw.mac, 6);
		p0[16] = 1u; /* oper_mode = STA */
		uint32_t nw = is_5g ? 0u : 2u;
		memcpy(p0 + 17, &nw, 4);
		p0[21] = 1u; /* short_slot_time_supported */
		uint16_t bi = bintval ? bintval : 100u;
		memcpy(p0 + 29, &bi, 2);
		p0[31] = dtim ? dtim : 1u;
		p0[33] = ch;
		struct hal_config_sta_params_v1 tmp_sta;
		fill_sta_params_v1(&tmp_sta, bssid, update ? gw.j_aid : 0u, false, enc_type, false);
		tmp_sta.ht_capable = 0u;
		tmp_sta.supported_rates.op_rate_mode = 4u; /* STA_11bg */
		memcpy(p0 + 36, &tmp_sta, v0_sta_len);
		p0[142] = ssid_len;
		memcpy(p0 + 143, ssid, ssid_len);
		p0[175] = update ? 1u : 0u;
		p0[176] = 12u;
		memcpy(p0 + 177, rs, 12);
		p0[461] = 20; /* max_tx_power */
		rc = hal_send_wait(HAL_CONFIG_BSS_RSP, v0_total);
		if (rc == 0) rc = hal_check_status();
		if (rc == 0) {
			if (!update) {
				bss_good_variant = (int)n_v1;
				bss_good_vht = false;
			}
			printf("ONCLITE WIFI: CONFIG_BSS accepted genuine v0 (len=%u)\n", v0_total);
		} else {
			printf("ONCLITE WIFI: CONFIG_BSS genuine v0 (len=%u) failed rc=%d\n", v0_total, rc);
		}
	}
	if (rc == 0 && gw.hal_rsp_len >= 8u + 16u) {
		gw.bss_idx = gw.hal_buf[12];
		gw.bss_dpu_idx = gw.hal_buf[13];
		gw.ucast_dpu_sign = gw.hal_buf[14];
		gw.bss_sta_idx = gw.hal_buf[19];
		printf("ONCLITE WIFI: CONFIG_BSS(%s) OK bss=%u sta=%u dpu=%u sig=%u hex:",
		    update ? "upd" : "add", gw.bss_idx, gw.bss_sta_idx, gw.bss_dpu_idx, gw.ucast_dpu_sign);
		for (size_t i = 0; i < gw.hal_rsp_len && i < 32u; i++) {
			printf(" %02x", gw.hal_buf[i]);
		}
		printf("\n");
	}
	lck_mtx_unlock(&wifi_hal_lock);
	return rc;
}

static int
hal_config_sta(const uint8_t bssid[6], uint16_t aid, uint32_t enc_type)
{
	lck_mtx_lock(&wifi_hal_lock);
	uint32_t total = 8u + (uint32_t)sizeof(struct hal_config_sta_params_v1);
	bool use_vht = bss_good_vht;
	uint16_t ver = use_vht ? HAL_MSG_VER1 : HAL_MSG_VER0;
	uint32_t send_len = use_vht ? total : (total - WCN36XX_DIFF_STA_V1_NOVHT); /* 114 B non-3680 */
	bzero(gw.hal_buf, total);
	hal_init_hdr(gw.hal_buf, HAL_CONFIG_STA_REQ, ver, send_len);
	struct hal_config_sta_params_v1 *s = (struct hal_config_sta_params_v1 *)(gw.hal_buf + 8);
	/* Mainline STA mode: type=0 (self), mac=gw.mac, bssid=AP, sta_index=self_sta_idx, bssid_index=bss_idx */
	fill_sta_params_v1(s, bssid, aid, false, enc_type, use_vht);
	int rc = hal_send_wait(HAL_CONFIG_STA_RSP, send_len);
	if (rc == 0) rc = hal_check_status();
	if (rc == 0 && gw.hal_rsp_len >= 20u) {
		/* Keep bss_sta_idx & bss_dpu_idx from CONFIG_BSS_RSP; mainline takes only uc_ucast_sig here */
		gw.ucast_dpu_sign = gw.hal_buf[17];
		printf("ONCLITE WIFI: CONFIG_STA OK sta=%u bss_sta=%u dpu=%u sig=%u\n",
		    gw.hal_buf[12], gw.bss_sta_idx, gw.hal_buf[14], gw.ucast_dpu_sign);
	} else {
		printf("ONCLITE WIFI: CONFIG_STA failed rc=%d (ver=%u len=%u)\n", rc, ver, send_len);
	}
	lck_mtx_unlock(&wifi_hal_lock);
	return rc;
}

static int
hal_set_stakey(uint32_t enc_type, uint8_t keyidx, const uint8_t *key, uint8_t klen)
{
	lck_mtx_lock(&wifi_hal_lock);
	uint32_t total = 8u + (uint32_t)sizeof(struct hal_set_sta_key_params);
	bzero(gw.hal_buf, total);
	hal_init_hdr(gw.hal_buf, HAL_SET_STAKEY_REQ, HAL_MSG_VER0, total);
	struct hal_set_sta_key_params *p = (struct hal_set_sta_key_params *)(gw.hal_buf + 8);
	p->sta_index = gw.bss_sta_idx;
	p->enc_type = enc_type;
	p->key[0].id = keyidx;
	p->key[0].unicast = 1u;
	p->key[0].direction = HAL_KEY_TX_RX;
	p->key[0].pae_role = 0u;
	p->key[0].length = klen;
	memcpy(p->key[0].key, key, klen);
	p->single_tid_rc = 1u;
	int rc = hal_send_wait(HAL_SET_STAKEY_RSP, total);
	if (rc == 0) rc = hal_check_status();
	lck_mtx_unlock(&wifi_hal_lock);
	return rc;
}

static int
hal_set_bsskey(uint32_t enc_type, uint8_t keyidx, const uint8_t *key, uint8_t klen)
{
	lck_mtx_lock(&wifi_hal_lock);
	uint32_t total = 8u + 1u + 4u + 1u + (4u * (uint32_t)sizeof(struct hal_key_info)) + 1u;
	bzero(gw.hal_buf, total);
	hal_init_hdr(gw.hal_buf, HAL_SET_BSSKEY_REQ, HAL_MSG_VER0, total);
	uint8_t *p = gw.hal_buf + 8;
	p[0] = gw.bss_idx;
	memcpy(p + 1, &enc_type, 4);
	p[5] = 1u; /* num_keys */
	struct hal_key_info *k = (struct hal_key_info *)(p + 6);
	k->id = keyidx;
	k->unicast = 0u;
	k->direction = HAL_KEY_RX_ONLY;
	k->pae_role = 0u;
	k->length = klen;
	memcpy(k->key, key, klen);
	p[6 + 4 * sizeof(struct hal_key_info)] = 1u; /* single_tid_rc */
	int rc = hal_send_wait(HAL_SET_BSSKEY_RSP, total);
	if (rc == 0) rc = hal_check_status();
	lck_mtx_unlock(&wifi_hal_lock);
	return rc;
}

static int
hal_delete_bss(void)
{
	if (gw.bss_idx == HAL_BSS_INVALID_IDX) return 0;
	lck_mtx_lock(&wifi_hal_lock);
	hal_init_hdr(gw.hal_buf, HAL_DELETE_BSS_REQ, HAL_MSG_VER0, 9u);
	gw.hal_buf[8] = gw.bss_idx;
	int rc = hal_send_wait(HAL_DELETE_BSS_RSP, 9u);
	gw.bss_idx = HAL_BSS_INVALID_IDX;
	lck_mtx_unlock(&wifi_hal_lock);
	return rc;
}

/* ---- Stage 5: Pronto DXE 4-ring DMA Engine ---- */
static void
dxe_setup_ring(struct dxe_ring *r, uint32_t desc_off, uint32_t num, uint32_t ctrl_idle,
    uint32_t ctrl_bd, uint32_t ctrl_pkt, uint32_t reg_ctrl, uint32_t def_ctrl,
    uint32_t bd_off, uint32_t pkt_off, bool is_rx)
{
	uint32_t tx_wq = DXE_WQ_TX_PRONTO_V3;
	(void)PE_parse_boot_argn("onclite_tx_wq", &tx_wq, sizeof(tx_wq));
	r->desc = (struct wcnss_dxe_desc *)(gw.dma_va + desc_off);
	r->desc_pa = (uint32_t)(gw.dma_pa + desc_off);
	r->num = num;
	r->head = 0;
	r->tail = 0;
	r->ctrl_idle = ctrl_idle;
	r->ctrl_bd = ctrl_bd;
	r->ctrl_pkt = ctrl_pkt;
	r->reg_ctrl = reg_ctrl;
	r->def_ctrl = def_ctrl;
	r->bd_base_off = bd_off;
	r->pkt_base_off = pkt_off;

	for (uint32_t i = 0; i < num; i++) {
		struct wcnss_dxe_desc *d = &r->desc[i];
		bzero(d, sizeof(*d));
		d->ctrl = ctrl_idle;
		if (is_rx) {
			d->src_addr_l = (reg_ctrl == DXE_RX_LOW_OFF) ? DXE_WQ_RX_LOW : DXE_WQ_RX_HIGH;
			d->dst_addr_l = (uint32_t)(gw.dma_pa + pkt_off + i * DXE_PKT_SIZE);
		} else {
			d->dst_addr_l = tx_wq;
		}
		if (i > 0) {
			r->desc[i - 1].phy_next_l = r->desc_pa + i * 32u;
		}
	}
	r->desc[num - 1].phy_next_l = r->desc_pa;
	dma_flush(desc_off, num * 32u);
}

static int
dxe_init(void)
{
	if (kmem_alloc_contig(kernel_map, &gw.dma_va, DMA_POOL_SIZE, PAGE_MASK, 0, 0,
	    KMA_DATA | KMA_ZERO | KMA_PERMANENT, VM_KERN_MEMORY_IOKIT) != KERN_SUCCESS) {
		printf("ONCLITE WIFI: DXE contig alloc (%u B) failed\n", DMA_POOL_SIZE);
		return ENOMEM;
	}
	ppnum_t pn = pmap_find_phys(kernel_pmap, (addr64_t)gw.dma_va);
	gw.dma_pa = ptoa_64(pn);
	if (!pn || ((gw.dma_pa + DMA_POOL_SIZE - 1u) >> 32) != 0) {
		printf("ONCLITE WIFI: DXE DMA PA %#llx invalid/above 4 GiB\n", gw.dma_pa);
		return ENXIO;
	}
	wcnss_smsm_update_apps(&gw.ipc, WCNSS_SMSM_WLAN_TX_ENABLE | WCNSS_SMSM_WLAN_TX_RINGS_EMPTY,
	    WCNSS_SMSM_WLAN_TX_RINGS_EMPTY);

	wcn_wr32(gw.dxe_va, DXE_CSR_RESET, DXE_REG_RESET_VAL);
	uint32_t sel = ((DXE_INT_CH3_RX_H | DXE_INT_CH1_RX_L) << 16) | DXE_INT_CH0_TX_L | DXE_INT_CH4_TX_H;
	wcn_wr32(gw.ccu_va, WCN36XX_CCU_DXE_INT_SELECT, sel);

	dxe_setup_ring(&gw.tx_l, DMA_OFF_DESC_TXL, DXE_NUM_TX_L, DXE_DESC_CTRL_TX_L,
	    DXE_DESC_CTRL_TX_L_BD, DXE_DESC_CTRL_TX_L_PKT, DXE_TX_LOW_OFF, DXE_CH_DEF_CTL_TX_L,
	    DMA_OFF_BD_TXL, DMA_OFF_PKT_TXL, false);
	dxe_setup_ring(&gw.tx_h, DMA_OFF_DESC_TXH, DXE_NUM_TX_H, DXE_DESC_CTRL_TX_H,
	    DXE_DESC_CTRL_TX_H_BD, DXE_DESC_CTRL_TX_H_PKT, DXE_TX_HIGH_OFF, DXE_CH_DEF_CTL_TX_H,
	    DMA_OFF_BD_TXH, DMA_OFF_PKT_TXH, false);
	dxe_setup_ring(&gw.rx_l, DMA_OFF_DESC_RXL, DXE_NUM_RX_L, DXE_DESC_CTRL_RX_L,
	    0, 0, DXE_RX_LOW_OFF, DXE_CH_DEF_CTL_RX_L, 0, DMA_OFF_PKT_RXL, true);
	dxe_setup_ring(&gw.rx_h, DMA_OFF_DESC_RXH, DXE_NUM_RX_H, DXE_DESC_CTRL_RX_H,
	    0, 0, DXE_RX_HIGH_OFF, DXE_CH_DEF_CTL_RX_H, 0, DMA_OFF_PKT_RXH, true);

	uint32_t tx_wq = DXE_WQ_TX_PRONTO_V3;
	(void)PE_parse_boot_argn("onclite_tx_wq", &tx_wq, sizeof(tx_wq));
	wcn_wr32(gw.dxe_va, DXE_TX_LOW_OFF + DXE_CH_NEXT_DESC_OFF, gw.tx_l.desc_pa);
	wcn_wr32(gw.dxe_va, DXE_TX_LOW_OFF + DXE_CH_DEST_ADDR_OFF, tx_wq);
	wcn_wr32(gw.dxe_va, DXE_TX_HIGH_OFF + DXE_CH_NEXT_DESC_OFF, gw.tx_h.desc_pa);
	wcn_wr32(gw.dxe_va, DXE_TX_HIGH_OFF + DXE_CH_DEST_ADDR_OFF, tx_wq);

	wcn_wr32(gw.dxe_va, DXE_RX_LOW_OFF + DXE_CH_NEXT_DESC_OFF, gw.rx_l.desc_pa);
	wcn_wr32(gw.dxe_va, DXE_RX_LOW_OFF + DXE_CH_SRC_ADDR_OFF, DXE_WQ_RX_LOW);
	wcn_wr32(gw.dxe_va, DXE_RX_LOW_OFF + DXE_CH_DEST_ADDR_OFF, gw.rx_l.desc[0].phy_next_l);
	wcn_wr32(gw.dxe_va, DXE_RX_LOW_OFF, DXE_CH_DEF_CTL_RX_L);

	wcn_wr32(gw.dxe_va, DXE_RX_HIGH_OFF + DXE_CH_NEXT_DESC_OFF, gw.rx_h.desc_pa);
	wcn_wr32(gw.dxe_va, DXE_RX_HIGH_OFF + DXE_CH_SRC_ADDR_OFF, DXE_WQ_RX_HIGH);
	wcn_wr32(gw.dxe_va, DXE_RX_HIGH_OFF + DXE_CH_DEST_ADDR_OFF, gw.rx_h.desc[0].phy_next_l);
	wcn_wr32(gw.dxe_va, DXE_RX_HIGH_OFF, DXE_CH_DEF_CTL_RX_H);

	wcn_wr32(gw.dxe_va, DXE_INT_MASK, DXE_INT_CH0_TX_L | DXE_INT_CH1_RX_L | DXE_INT_CH3_RX_H | DXE_INT_CH4_TX_H);
	printf("ONCLITE WIFI: DXE rings live (DMA PA %#llx, %u KiB)\n", gw.dma_pa, DMA_POOL_SIZE / 1024u);
	return 0;
}

static bool
dxe_tx_raw(bool is_low, const uint8_t *frame, uint32_t flen, uint8_t hdr_len, bool encrypt)
{
	if (flen == 0 || flen > DXE_PKT_SIZE) {
		return false;
	}
	lck_mtx_lock(&wifi_tx_lock);
	struct dxe_ring *r = is_low ? &gw.tx_l : &gw.tx_h;
	uint32_t idx_bd = r->head;
	uint32_t idx_pkt = (r->head + 1u) % r->num;
	uint32_t next_head = (r->head + 2u) % r->num;
	uint32_t pkt_slot = idx_bd / 2u;

	uint32_t desc_base_off = is_low ? DMA_OFF_DESC_TXL : DMA_OFF_DESC_TXH;
	uint32_t tx_wq = DXE_WQ_TX_PRONTO_V3;
	(void)PE_parse_boot_argn("onclite_tx_wq", &tx_wq, sizeof(tx_wq));
	uint32_t tx_reinit = 1u;
	(void)PE_parse_boot_argn("onclite_tx_reinit", &tx_reinit, sizeof(tx_reinit));
	if (!is_low && tx_reinit != 0u) {
		/* Wait briefly for any in-flight TX_H DMA to finish before resetting CH4 to slot 0. */
		for (int w = 0; w < 5; w++) {
			dma_flush(desc_base_off, 64u);
			if (!((r->desc[0].ctrl | r->desc[1].ctrl) & DXE_CTRL_VLD)) {
				break;
			}
			delay_for_interval(1, NSEC_PER_MSEC);
		}
		idx_bd = 0u;
		idx_pkt = 1u;
		next_head = 0u;
		pkt_slot = 0u;
		wcn_wr32(gw.dxe_va, DXE_TX_HIGH_OFF, 0u);
		wcn_wr32(gw.dxe_va, DXE_INT_CLR, DXE_INT_CH4_TX_H);
		wcn_wr32(gw.dxe_va, DXE_INT_ED_CLR, DXE_INT_CH4_TX_H);
		wcn_wr32(gw.dxe_va, DXE_INT_DONE_CLR, DXE_INT_CH4_TX_H);
		wcn_wr32(gw.dxe_va, DXE_INT_ERR_CLR, DXE_INT_CH4_TX_H);
		wcn_wr32(gw.dxe_va, DXE_TX_HIGH_OFF + DXE_CH_NEXT_DESC_OFF, r->desc_pa);
		wcn_wr32(gw.dxe_va, DXE_TX_HIGH_OFF + DXE_CH_DEST_ADDR_OFF, tx_wq);
	}
	dma_flush(desc_base_off + idx_bd * 32u, 64u);
	if ((r->desc[idx_bd].ctrl & DXE_CTRL_VLD) || (r->desc[idx_pkt].ctrl & DXE_CTRL_VLD)) {
		lck_mtx_unlock(&wifi_tx_lock);
		return false;
	}

	uint32_t bd_off = r->bd_base_off + idx_bd * DXE_BD_CHUNK_SIZE;
	uint32_t pkt_off = r->pkt_base_off + pkt_slot * DXE_PKT_SIZE;
	struct wcnss_tx_bd bd;
	bzero(&bd, sizeof(bd));
	bd.dpu_rf = DXE_BMU_WQ_TX;
	bd.pdu.mpdu_header_len = hdr_len;
	bd.pdu.mpdu_header_off = (uint32_t)sizeof(bd);
	bd.pdu.mpdu_data_off = (uint32_t)sizeof(bd) + hdr_len;
	bd.pdu.mpdu_len = flen;
	bd.pdu.bd_ssn = 1u; /* FILL_DPU_NON_QOS */
	bool bcast = (flen >= 10u) && ((frame[4] & 1u) != 0);
	if (is_low) {
		bd.bd_rate = DXE_BD_RATE_DATA;
		bd.sta_index = bcast ? gw.self_sta_idx : gw.bss_sta_idx;
		bd.dpu_desc_idx = bcast ? gw.self_dpu_idx : gw.bss_dpu_idx;
		bd.dpu_sign = gw.ucast_dpu_sign;
		bd.dpu_ne = encrypt ? 0u : 1u;
		bd.queue_id = 0u;
	} else {
		bd.bd_rate = gw.txh_rate_override ? (uint32_t)(gw.txh_rate_override - 1u) :
		    ((gw.j_freq >= 4000u) ? DXE_BD_RATE_CTRL : DXE_BD_RATE_MGMT);
		bd.sta_index = gw.txh_use_bss_sta ? gw.bss_sta_idx : gw.self_sta_idx;
		bd.dpu_desc_idx = gw.txh_use_bss_sta ? gw.bss_dpu_idx : gw.self_dpu_idx;
		bd.dpu_ne = 1u;
		bd.queue_id = bcast ? DXE_TX_B_WQ_ID : DXE_TX_U_WQ_ID;
		bd.pdu.tid = 7u;
		if (gw.txh_tx_comp) {
			bd.tx_comp = 1u;
		}
	}
	if (bcast) {
		bd.ub = 1u;
		bd.ack_policy = 1u;
	}
	word_swap32(&bd, sizeof(bd) / 4u);
	bd.tx_bd_sign = 0xbdbdbdbdu;

	static unsigned tx_h_cnt;
	unsigned txh_n = is_low ? 0u : ++tx_h_cnt;
	if (!is_low && txh_n <= 3u) {
		printf("ONCLITE WIFI: TX_H#%u start (len=%u idx=%u pa=%#x comp=%d)\n",
		    txh_n, flen, idx_bd, (uint32_t)(gw.dma_pa + bd_off), gw.txh_tx_comp);
		onclite_logdump_panic_flush();
	}

	memcpy((void *)(gw.dma_va + bd_off), &bd, sizeof(bd));
	memcpy((void *)(gw.dma_va + pkt_off), frame, flen);
	dma_flush(bd_off, sizeof(bd));
	dma_flush(pkt_off, flen);

	r->desc[idx_bd].src_addr_l = (uint32_t)(gw.dma_pa + bd_off);
	r->desc[idx_bd].dst_addr_l = tx_wq;
	r->desc[idx_bd].fr_len = (uint32_t)sizeof(bd);
	r->desc[idx_pkt].src_addr_l = (uint32_t)(gw.dma_pa + pkt_off);
	r->desc[idx_pkt].dst_addr_l = tx_wq;
	r->desc[idx_pkt].fr_len = flen;
	__asm__ volatile("dsb sy" ::: "memory");
	r->desc[idx_pkt].ctrl = r->ctrl_pkt;
	dma_flush(desc_base_off + idx_pkt * 32u, 32u);
	r->desc[idx_bd].ctrl = r->ctrl_bd;
	dma_flush(desc_base_off + idx_bd * 32u, 32u);
	r->head = next_head;

	if (!is_low && txh_n <= 3u) {
		printf("ONCLITE WIFI: TX_H#%u pre-db (next=%#x ch4=%#x en=%#x)\n",
		    txh_n, wcn_rd32(gw.dxe_va, DXE_TX_HIGH_OFF + DXE_CH_NEXT_DESC_OFF),
		    wcn_rd32(gw.dxe_va, DXE_TX_HIGH_OFF + DXE_CH_STATUS_OFF),
		    wcn_rd32(gw.dxe_va, DXE_CH_EN));
		onclite_logdump_panic_flush();
	}
	if (!is_low) {
		wcnss_smsm_update_apps(&gw.ipc, WCNSS_SMSM_WLAN_TX_ENABLE, WCNSS_SMSM_WLAN_TX_ENABLE);
	}
	wcn_wr32(gw.dxe_va, r->reg_ctrl, r->def_ctrl);
	if (!is_low && txh_n <= 3u) {
		printf("ONCLITE WIFI: TX_H#%u post-db (ch4=%#x en=%#x)\n",
		    txh_n, wcn_rd32(gw.dxe_va, DXE_TX_HIGH_OFF + DXE_CH_STATUS_OFF),
		    wcn_rd32(gw.dxe_va, DXE_CH_EN));
		onclite_logdump_panic_flush();
	}
	lck_mtx_unlock(&wifi_tx_lock);
	return true;
}

/* ---- Stage 6: 802.11 Mgmt, Scan Cache, WPA2 4-way Handshake, Ether Bridge ---- */
static const uint8_t *
find_ie(const uint8_t *ies, uint16_t len, uint8_t id)
{
	for (uint16_t o = 0; o + 2u <= len && o + 2u + ies[o + 1] <= len; o += (uint16_t)(2u + ies[o + 1])) {
		if (ies[o] == id) return ies + o;
	}
	return NULL;
}

static bool
tx_ether(const uint8_t *eth, size_t len, bool clear)
{
	if (len < 14u || len - 14u + 32u > DXE_PKT_SIZE) {
		return false;
	}
	uint8_t f[DXE_PKT_SIZE];
	bzero(f, 24);
	f[0] = 0x08u; /* data */
	bool enc = (gw.j_ptk_set && !clear);
	f[1] = (uint8_t)(0x01u | (enc ? 0x40u : 0u)); /* To-DS (+Protected) */
	memcpy(f + 4, gw.j_bssid, 6);
	memcpy(f + 10, gw.mac, 6);
	memcpy(f + 16, eth, 6);
	static const uint8_t snap[6] = { 0xaa, 0xaa, 0x03, 0x00, 0x00, 0x00 };
	memcpy(f + 24, snap, 6);
	memcpy(f + 30, eth + 12, 2);
	memcpy(f + 32, eth + 14, len - 14u);
	return dxe_tx_raw(true, f, (uint32_t)(len - 14u + 32u), 24u, enc);
}

static void
send_eapol(uint16_t info, const uint8_t *nonce, const uint8_t *data, uint16_t dlen)
{
	uint8_t e[14 + 4 + 95 + 64];
	bzero(e, sizeof(e));
	memcpy(e, gw.j_bssid, 6);
	memcpy(e + 6, gw.mac, 6);
	e[12] = 0x88u; e[13] = 0x8eu;
	uint16_t body = (uint16_t)(95u + dlen);
	e[14] = 1u; e[15] = 3u;
	e[16] = (uint8_t)(body >> 8); e[17] = (uint8_t)body;
	uint8_t *k = e + 18;
	k[0] = 2u;
	k[1] = (uint8_t)(info >> 8); k[2] = (uint8_t)info;
	for (int i = 0; i < 8; i++) {
		k[5 + i] = (uint8_t)(gw.j_replay >> (56 - 8 * i));
	}
	if (nonce != NULL) {
		memcpy(k + 13, nonce, 32);
	}
	k[93] = (uint8_t)(dlen >> 8); k[94] = (uint8_t)dlen;
	if (dlen) {
		memcpy(k + 95, data, dlen);
	}
	uint8_t mic[20];
	wcnss_hmac_sha1(gw.j_ptk, 16, e + 14, 4u + body, NULL, 0, NULL, 0, mic);
	memcpy(k + 77, mic, 16);
	(void)tx_ether(e, 14u + 4u + body, true);
}

static void
join_finish(int err)
{
	if (err != 0) {
		hal_delete_bss();
		hal_set_link_st(gw.j_bssid, HAL_LINK_IDLE);
		gw.state = S_IDLE;
		gw.j_ptk_set = false;
	} else {
		gw.state = S_UP;
		if (onclite_wlan_link_hook != NULL) {
			onclite_wlan_link_hook(true);
		}
	}
	bzero(gw.j_pmk, sizeof(gw.j_pmk));
	gw.j_result = err;
	gw.j_done_seq++;
}

static void
rx_eapol(const uint8_t *eth, size_t elen)
{
	if (gw.state != S_4WAY || elen < 14u + 4u + 95u || elen - 14u > 512u) return;
	if (memcmp(eth + 6, gw.j_bssid, 6) != 0) return;
	uint8_t frame[512];
	size_t len = elen - 14u;
	memcpy(frame, eth + 14, len);
	uint8_t *k = frame + 4;
	if (frame[1] != 3u || k[0] != 2u) return;
	uint16_t info = (uint16_t)((k[1] << 8) | k[2]);
	uint16_t dlen = (uint16_t)((k[93] << 8) | k[94]);
	if (95u + (size_t)dlen > len - 4u) return;
	printf("ONCLITE WIFI: RX EAPOL len=%zu info=%#x dlen=%u\n", len, info, dlen);
	uint64_t replay = 0;
	for (int i = 0; i < 8; i++) replay = (replay << 8) | k[5 + i];

	bool pairwise = (info & 0x0008u) != 0;
	bool ack = (info & 0x0080u) != 0;
	bool has_mic = (info & 0x0100u) != 0;
	bool install = (info & 0x0040u) != 0;

	if (pairwise && ack && !has_mic) {
		if (++gw.j_msg1s > 3u) {
			join_finish(EAUTH);
			return;
		}
		gw.j_replay = replay;
		memcpy(gw.j_anonce, k + 13, 32);
		read_random(gw.j_snonce, 32);
		uint8_t data[76];
		bool amin = memcmp(gw.j_bssid, gw.mac, 6) < 0;
		bool nmin = memcmp(gw.j_anonce, gw.j_snonce, 32) < 0;
		memcpy(data, amin ? gw.j_bssid : gw.mac, 6);
		memcpy(data + 6, amin ? gw.mac : gw.j_bssid, 6);
		memcpy(data + 12, nmin ? gw.j_anonce : gw.j_snonce, 32);
		memcpy(data + 44, nmin ? gw.j_snonce : gw.j_anonce, 32);
		uint8_t ptk_len = (gw.j_pair_cipher == 2u) ? 64u : 48u;
		wcnss_prf_sha1(gw.j_pmk, 32, "Pairwise key expansion", data, sizeof(data), gw.j_ptk, ptk_len);
		send_eapol(0x010au, gw.j_snonce, gw.j_rsn_ie, gw.j_rsn_ie_len);
		printf("ONCLITE WIFI: WPA2 M1 -> M2 sent (rsn_len=%u)\n", gw.j_rsn_ie_len);
		return;
	}
	if (pairwise && ack && has_mic && install) {
		uint8_t want[16], got[20];
		memcpy(want, k + 77, 16);
		bzero(k + 77, 16);
		wcnss_hmac_sha1(gw.j_ptk, 16, frame, len, NULL, 0, NULL, 0, got);
		if (memcmp(want, got, 16) != 0) {
			printf("ONCLITE WIFI: WPA2 M3 MIC mismatch (bad passphrase)\n");
			join_finish(EAUTH);
			return;
		}
		gw.j_replay = replay;
		uint8_t plain[256], gtk[32];
		uint8_t gtk_len = 0, gtk_idx = 1;
		if ((info & 0x1000u) && dlen >= 24u && dlen <= sizeof(plain) + 8u &&
		    wcnss_aes128_unwrap(gw.j_ptk + 16, k + 95, dlen, plain)) {
			for (uint32_t o = 0; o + 2u <= (uint32_t)dlen - 8u &&
			     o + 2u + plain[o + 1] <= (uint32_t)dlen - 8u; o += 2u + plain[o + 1]) {
				if (plain[o] == 0xddu && plain[o + 1] >= 6u && plain[o + 2] == 0x00 &&
				    plain[o + 3] == 0x0f && plain[o + 4] == 0xac && plain[o + 5] == 0x01) {
					gtk_idx = plain[o + 6] & 3u;
					gtk_len = (uint8_t)MIN((uint32_t)plain[o + 1] - 6u, 32u);
					memcpy(gtk, plain + o + 8, gtk_len);
				}
			}
		}
		send_eapol(0x030au, NULL, NULL, 0);
		delay_for_interval(5, NSEC_PER_MSEC);
		/* Mainline wcn36xx_set_key: reconfigure BSS & STA with pairwise cipher before installing PTK */
		bool is_5g = gw.j_freq >= 4000u;
		uint32_t pair_ed = (gw.j_pair_cipher == 2u) ? HAL_ED_TKIP : HAL_ED_CCMP;
		uint32_t grp_ed = (gw.j_group_cipher == 2u) ? HAL_ED_TKIP : HAL_ED_CCMP;
		(void)hal_config_bss(gw.j_bssid, gw.j_ssid, gw.j_ssid_len, gw.j_chan,
		    gw.j_bintval, gw.j_dtim, true, is_5g, pair_ed);
		(void)hal_config_sta(gw.j_bssid, gw.j_aid, pair_ed);
		uint8_t ptk_tk[32];
		uint8_t ptk_klen = (pair_ed == HAL_ED_TKIP) ? 32u : 16u;
		memcpy(ptk_tk, gw.j_ptk + 32, ptk_klen);
		if (pair_ed == HAL_ED_TKIP) {
			/* HW expects TK(16)+RX_MIC(8)+TX_MIC(8); IEEE 802.11 PRF gives TX_MIC then RX_MIC */
			uint8_t tmp[8];
			memcpy(tmp, ptk_tk + 16, 8);
			memcpy(ptk_tk + 16, ptk_tk + 24, 8);
			memcpy(ptk_tk + 24, tmp, 8);
		}
		int krc1 = hal_set_stakey(pair_ed, 0u, ptk_tk, ptk_klen);
		bzero(ptk_tk, sizeof(ptk_tk));
		int krc2 = 0;
		if (gtk_len != 0u) {
			if (grp_ed == HAL_ED_TKIP && gtk_len == 32u) {
				/* HW expects TK(16)+RX_MIC(8)+TX_MIC(8) */
				uint8_t tmp[8];
				memcpy(tmp, gtk + 16, 8);
				memcpy(gtk + 16, gtk + 24, 8);
				memcpy(gtk + 24, tmp, 8);
			}
			krc2 = hal_set_bsskey(grp_ed, gtk_idx, gtk, gtk_len);
		}
		bzero(gtk, sizeof(gtk));
		gw.j_ptk_set = true;
		printf("ONCLITE WIFI: *** WPA2-PSK keys installed (pair=%u PTK rc=%d grp=%u GTK=%s rc=%d) ***\n",
		    pair_ed, krc1, grp_ed, gtk_len ? "yes" : "no", krc2);
		join_finish(0);
	}
}

static void
send_probe_req(const uint8_t *ssid, uint8_t slen)
{
	uint8_t f[128], *p = f + 24;
	bzero(f, 24);
	f[0] = 0x40u; /* Probe Request */
	memset(f + 4, 0xff, 6);
	memcpy(f + 10, gw.mac, 6);
	memset(f + 16, 0xff, 6);
	*p++ = 0u; *p++ = slen;
	if (slen) { memcpy(p, ssid, slen); p += slen; }
	static const uint8_t rates[10] = { 1, 8, 0x82, 0x84, 0x8b, 0x96, 12, 18, 24, 36 };
	static const uint8_t erates[6] = { 50, 4, 48, 72, 96, 108 };
	memcpy(p, rates, sizeof(rates)); p += sizeof(rates);
	memcpy(p, erates, sizeof(erates)); p += sizeof(erates);
	(void)dxe_tx_raw(false, f, (uint32_t)(p - f), 24u, false);
}

static void
send_auth_req(void)
{
	uint8_t f[30];
	bzero(f, sizeof(f));
	f[0] = 0xb0u; /* Auth */
	memcpy(f + 4, gw.j_bssid, 6);
	memcpy(f + 10, gw.mac, 6);
	memcpy(f + 16, gw.j_bssid, 6);
	f[26] = 1u; /* seq 1 */
	(void)dxe_tx_raw(false, f, sizeof(f), 24u, false);
}

static void
send_assoc_req(void)
{
	uint8_t f[192], *p = f + 24;
	bzero(f, 24);
	f[0] = 0x00u; /* Assoc Req */
	memcpy(f + 4, gw.j_bssid, 6);
	memcpy(f + 10, gw.mac, 6);
	memcpy(f + 16, gw.j_bssid, 6);
	uint16_t cap = (uint16_t)(0x0421u | (gw.j_rsn ? 0x0010u : 0u));
	*p++ = (uint8_t)cap; *p++ = (uint8_t)(cap >> 8);
	*p++ = 10u; *p++ = 0u; /* listen interval */
	*p++ = 0u; *p++ = gw.j_ssid_len;
	memcpy(p, gw.j_ssid, gw.j_ssid_len); p += gw.j_ssid_len;
	static const uint8_t rates[10] = { 1, 8, 0x82, 0x84, 0x8b, 0x96, 12, 18, 24, 36 };
	static const uint8_t erates[6] = { 50, 4, 48, 72, 96, 108 };
	memcpy(p, rates, sizeof(rates)); p += sizeof(rates);
	memcpy(p, erates, sizeof(erates)); p += sizeof(erates);
	if (gw.j_rsn && gw.j_rsn_ie_len >= 22u && gw.j_rsn_ie_len <= sizeof(gw.j_rsn_ie)) {
		memcpy(p, gw.j_rsn_ie, gw.j_rsn_ie_len);
		p += gw.j_rsn_ie_len;
	}
	(void)dxe_tx_raw(false, f, (uint32_t)(p - f), 24u, false);
}

static void
record_bss(const uint8_t *f, uint32_t flen, uint16_t freq, int16_t rssi)
{
	if (flen < 36u) return;
	const uint8_t *ies = f + 36;
	uint16_t ie_len = (uint16_t)(flen - 36u);
	if (ie_len > 768u) ie_len = 768u;
	const uint8_t *ssid_ie = find_ie(ies, ie_len, 0u);
	uint8_t slen = (ssid_ie && ssid_ie[1] <= 32u) ? ssid_ie[1] : 0u;
	uint16_t bintval = (uint16_t)(f[32] | (f[33] << 8));
	uint16_t cap = (uint16_t)(f[34] | (f[35] << 8));
	const uint8_t *bssid = f + 16;
	/* Always trust the beacon's DS Parameter Set (IE 3) or HT Operation (IE 61) for true 2.4 GHz channel. */
	const uint8_t *ds = find_ie(ies, ie_len, 3u);
	if (ds != NULL && ds[1] == 1u && ds[2] >= 1u && ds[2] <= 14u) {
		freq = chan_to_freq(ds[2], false);
	} else {
		const uint8_t *ht = find_ie(ies, ie_len, 61u);
		if (ht != NULL && ht[1] >= 1u && ht[2] >= 1u && ht[2] <= 14u) {
			freq = chan_to_freq(ht[2], false);
		}
	}

	lck_mtx_lock(&wifi_bss_lock);
	int slot = -1;
	for (uint32_t i = 0; i < gw.nbss; i++) {
		if (memcmp(gw.bss[i].bssid, bssid, 6) == 0) {
			slot = (int)i;
			break;
		}
	}
	if (slot < 0) {
		if (gw.nbss < MAX_BSS_LIST) {
			slot = (int)gw.nbss++;
		} else {
			slot = 0;
			for (uint32_t i = 1; i < MAX_BSS_LIST; i++) {
				if (gw.bss[i].seen_ms < gw.bss[slot].seen_ms) slot = (int)i;
			}
		}
	}
	struct bss_entry *e = &gw.bss[slot];
	memcpy(e->bssid, bssid, 6);
	if (slen > 0u) {
		memcpy(e->ssid, ssid_ie + 2, slen);
		e->ssid_len = slen;
	}
	e->freq = freq;
	e->rssi = rssi;
	e->bintval = bintval;
	e->cap = cap;
	e->seen_ms = now_ms();
	e->ie_len = ie_len;
	memcpy(e->ie, ies, ie_len);
	lck_mtx_unlock(&wifi_bss_lock);
}

static void
rx_mgmt(const uint8_t *f, uint32_t flen, uint16_t freq, int16_t rssi)
{
	if (flen < 24u) return;
	uint8_t sub = (uint8_t)(f[0] >> 4);
	if (sub == 8u || sub == 5u) { /* Beacon / Probe Response */
		record_bss(f, flen, freq, rssi);
		return;
	}
	gw.diag_nonbcn++;
	static unsigned nb_logs;
	if (gw.state >= S_AUTH && nb_logs < 24u) {
		nb_logs++;
		printf("ONCLITE WIFI: RX mgmt sub=%u len=%u freq=%u a1=%02x:%02x a2=%02x:%02x a3=%02x:%02x (j=%02x:%02x st=%d)\n",
		    sub, flen, freq, f[4], f[9], f[10], f[15], f[16], f[21], gw.j_bssid[0], gw.j_bssid[5], gw.state);
	}
	if (memcmp(f + 16, gw.j_bssid, 6) != 0) return;
	if (sub == 11u && gw.state == S_AUTH && flen >= 30u) { /* Auth */
		uint16_t status = (uint16_t)(f[28] | (f[29] << 8));
		printf("ONCLITE WIFI: auth resp status=%u\n", status);
		if (status != 0u) {
			join_finish(EACCES);
			return;
		}
		gw.state = S_ASSOC;
		send_assoc_req();
		return;
	}
	if (sub == 1u && gw.state == S_ASSOC && flen >= 30u) { /* Assoc Resp */
		uint16_t status = (uint16_t)(f[26] | (f[27] << 8));
		if (status != 0u) {
			printf("ONCLITE WIFI: assoc resp rejected status=%u\n", status);
			join_finish(EACCES);
			return;
		}
		gw.j_aid = (uint16_t)((f[28] | (f[29] << 8)) & 0x3fffu);
		bool is_5g = gw.j_freq >= 4000u;
		hal_set_link_st(gw.j_bssid, HAL_LINK_POSTASSOC);
		hal_config_bss(gw.j_bssid, gw.j_ssid, gw.j_ssid_len, gw.j_chan,
		    gw.j_bintval, gw.j_dtim, true, is_5g, HAL_ED_NONE);
		hal_config_sta(gw.j_bssid, gw.j_aid, HAL_ED_NONE);
		if (gw.j_rsn) {
			gw.state = S_4WAY;
			gw.j_msg1s = 0;
			printf("ONCLITE WIFI: associated (AID=%u), waiting for WPA2 4-way\n", gw.j_aid);
		} else {
			printf("ONCLITE WIFI: associated Open (AID=%u)\n", gw.j_aid);
			join_finish(0);
		}
		return;
	}
	if ((sub == 12u || sub == 10u) && gw.state >= S_AUTH) { /* Deauth / Disassoc */
		if (gw.state == S_UP) {
			gw.state = S_IDLE;
			gw.j_ptk_set = false;
			if (onclite_wlan_link_hook != NULL) onclite_wlan_link_hook(false);
		} else {
			join_finish(ECONNRESET);
		}
	}
}

static void
rx_data(const uint8_t *f, uint32_t flen, uint32_t data_off)
{
	if (flen < data_off + 8u) return;
	const uint8_t *llc = f + data_off;
	if (llc[0] != 0xaa || llc[1] != 0xaa || llc[2] != 0x03) return;
	uint8_t eth[DXE_PKT_SIZE];
	/* From-DS: addr1=DA, addr2=BSSID, addr3=SA */
	memcpy(eth, f + 4, 6);
	memcpy(eth + 6, f + 16, 6);
	memcpy(eth + 12, llc + 6, 2);
	uint32_t pay = flen - data_off - 8u;
	if (14u + pay > sizeof(eth)) return;
	memcpy(eth + 14, llc + 8, pay);
	if (eth[12] == 0x88u && eth[13] == 0x8eu) {
		rx_eapol(eth, 14u + pay);
		return;
	}
	if (gw.state == S_UP && onclite_wlan_rx_hook != NULL) {
		onclite_wlan_rx_hook(eth, 14u + pay);
	}
}

static void
dxe_drain_rx(struct dxe_ring *r, uint32_t desc_off, uint32_t en_mask, uint32_t st_off)
{
	uint32_t st = wcn_rd32(gw.dxe_va, st_off);
	wcn_wr32(gw.dxe_va, DXE_INT_CLR, en_mask);
	if (st & DXE_CH_STAT_INT_ERR)  wcn_wr32(gw.dxe_va, DXE_INT_ERR_CLR, en_mask);
	if (st & DXE_CH_STAT_INT_DONE) wcn_wr32(gw.dxe_va, DXE_INT_DONE_CLR, en_mask);
	if (st & DXE_CH_STAT_INT_ED)   wcn_wr32(gw.dxe_va, DXE_INT_ED_CLR, en_mask);

	for (uint32_t guard = 0; guard < r->num; guard++) {
		uint32_t idx = r->head;
		dma_flush(desc_off + idx * 32u, 32u);
		if (r->desc[idx].ctrl & DXE_CTRL_VLD) {
			break;
		}
		uint32_t pkt_off = r->pkt_base_off + idx * DXE_PKT_SIZE;
		dma_flush(pkt_off, DXE_PKT_SIZE);
		const uint8_t *raw = (const uint8_t *)(gw.dma_va + pkt_off);
		struct wcnss_rx_bd bd;
		memcpy(&bd, raw, sizeof(bd));
		word_swap32(&bd, sizeof(bd) / 4u);

		if (bd.pdu.mpdu_header_off >= sizeof(bd) &&
		    bd.pdu.mpdu_len >= bd.pdu.mpdu_header_len &&
		    bd.pdu.mpdu_header_off + bd.pdu.mpdu_len <= DXE_PKT_SIZE) {
			uint32_t flen = bd.pdu.mpdu_len;
			memcpy(gw.rx_frame, raw + bd.pdu.mpdu_header_off, flen);
			uint8_t type = (uint8_t)(gw.rx_frame[0] & 0x0cu);
			if (r == &gw.rx_l) gw.diag_rx_l++; else gw.diag_rx_h++;
			if (type == 0x00u) {
				static const uint8_t ab_ch[25] = {
					36,40,44,48,52,56,60,64,100,104,108,112,116,120,
					124,128,132,136,140,149,153,157,161,165,144
				};
				uint8_t hwch = (uint8_t)((bd.reserved0 << 4) + bd.rx_ch);
				bool is_5g = (bd.rf_band != 1u && hwch >= 1u && hwch <= 25u);
				uint16_t freq = chan_to_freq(is_5g ? ab_ch[hwch - 1u] : hwch, is_5g);
				int16_t rssi = (int16_t)-(100 - (int)((bd.phy_stat0 >> 24) & 0xffu));
				rx_mgmt(gw.rx_frame, flen, freq, rssi);
			} else if (type == 0x08u) {
				uint32_t doff = (bd.pdu.mpdu_data_off >= bd.pdu.mpdu_header_off &&
				    (uint32_t)(bd.pdu.mpdu_data_off - bd.pdu.mpdu_header_off) + 8u <= flen) ?
				    (uint32_t)(bd.pdu.mpdu_data_off - bd.pdu.mpdu_header_off) :
				    (uint32_t)bd.pdu.mpdu_header_len;
				rx_data(gw.rx_frame, flen, doff);
			}
		}

		r->desc[idx].ctrl = r->ctrl_idle;
		dma_flush(desc_off + idx * 32u, 32u);
		r->head = (idx + 1u) % r->num;
	}
	wcn_wr32(gw.dxe_va, DXE_ENCH_ADDR, en_mask);
}

static void
wifi_poll_thread(__unused void *arg, __unused wait_result_t wr)
{
	while (gw.poll_run) {
		uint32_t src = wcn_rd32(gw.dxe_va, DXE_INT_SRC_RAW);
		if (src & DXE_INT_CH1_RX_L) {
			dxe_drain_rx(&gw.rx_l, DMA_OFF_DESC_RXL, DXE_INT_CH1_RX_L, DXE_RX_LOW_OFF + DXE_CH_STATUS_OFF);
		}
		if (src & DXE_INT_CH3_RX_H) {
			dxe_drain_rx(&gw.rx_h, DMA_OFF_DESC_RXH, DXE_INT_CH3_RX_H, DXE_RX_HIGH_OFF + DXE_CH_STATUS_OFF);
		}
		if (src & DXE_INT_CH0_TX_L) {
			wcn_wr32(gw.dxe_va, DXE_INT_CLR, DXE_INT_CH0_TX_L);
			wcn_wr32(gw.dxe_va, DXE_INT_ED_CLR, DXE_INT_CH0_TX_L);
			wcn_wr32(gw.dxe_va, DXE_INT_DONE_CLR, DXE_INT_CH0_TX_L);
			wcn_wr32(gw.dxe_va, DXE_INT_ERR_CLR, DXE_INT_CH0_TX_L);
		}
		if (src & DXE_INT_CH4_TX_H) {
			uint32_t st4 = wcn_rd32(gw.dxe_va, DXE_TX_HIGH_OFF + DXE_CH_STATUS_OFF);
			gw.diag_txh_last_st = st4;
			gw.diag_txh_irq++;
			if (gw.diag_txh_irq <= 10u) {
				printf("ONCLITE WIFI: TX_H irq#%u st=%#x\n", gw.diag_txh_irq, st4);
			}
			wcn_wr32(gw.dxe_va, DXE_INT_CLR, DXE_INT_CH4_TX_H);
			wcn_wr32(gw.dxe_va, DXE_INT_ED_CLR, DXE_INT_CH4_TX_H);
			wcn_wr32(gw.dxe_va, DXE_INT_DONE_CLR, DXE_INT_CH4_TX_H);
			wcn_wr32(gw.dxe_va, DXE_INT_ERR_CLR, DXE_INT_CH4_TX_H);
		}
		/* Drain asynchronous HAL indications when no HAL command holds the lock */
		if (lck_mtx_try_lock(&wifi_hal_lock)) {
			size_t rlen = 0;
			if (wcnss_smd_recv(&gw.ipc, &gw.wlan_ctrl, gw.hal_buf, sizeof(gw.hal_buf), &rlen) == 0) {
				hal_handle_ind(gw.hal_buf, rlen);
			}
			lck_mtx_unlock(&wifi_hal_lock);
		}
		delay_for_interval((gw.state == S_UP || gw.scanning) ? 1 : 5, NSEC_PER_MSEC);
	}
	thread_terminate(current_thread());
}

/* ---- Public C API used by onclite_wcnss_sta.c ---- */
int
onclite_wcn36xx_start(void)
{
	gw.bss_idx = HAL_BSS_INVALID_IDX;
	gw.self_sta_idx = HAL_STA_INVALID_IDX;
	gw.bss_sta_idx = HAL_STA_INVALID_IDX;

	int rc = wcnss_ipc_init(&gw.ipc);
	if (rc != 0) return rc;

	gw.dxe_va = ml_io_map((vm_offset_t)WCNSS_DXE_PA, WCNSS_DXE_SIZE);
	gw.ccu_va = ml_io_map((vm_offset_t)WCNSS_CCU_PA, WCNSS_CCU_SIZE);
	gw.pmu_va = ml_io_map((vm_offset_t)WCNSS_PMU_PA, WCNSS_PMU_SIZE);
	if (!gw.dxe_va || !gw.ccu_va || !gw.pmu_va) {
		printf("ONCLITE WIFI: Pronto MMIO map failed\n");
		return ENXIO;
	}

	wcnss_rpm_power_wcnss(&gw.ipc, true);
	load_persist_files();

	rc = pil_boot_wcnss();
	if (rc != 0) return rc;

	rc = wcnss_ctrl_handshake();
	if (rc != 0) return rc;

	rc = wcnss_smd_open_channel(&gw.ipc, "WLAN_CTRL", &gw.wlan_ctrl, 5000);
	if (rc != 0) return rc;

	(void)hal_load_nv();
	rc = hal_start();
	if (rc != 0) return rc;

	(void)hal_feature_caps();
	rc = dxe_init();
	if (rc != 0) return rc;

	rc = hal_add_sta_self();
	if (rc != 0) return rc;

	gw.state = S_IDLE;
	gw.poll_run = true;
	gw.api_ready = true;
	thread_t th;
	if (kernel_thread_start(wifi_poll_thread, NULL, &th) == KERN_SUCCESS) {
		thread_deallocate(th);
	}
	printf("ONCLITE WIFI: WCN3680B fully online!\n");
	if (onclite_wlan_ready_hook != NULL) {
		onclite_wlan_ready_hook();
	}
	return 0;
}

int
onclite_wlan_scan(const struct redwood_sta_scan *what)
{
	if (!gw.api_ready) return ENXIO;
	static const uint8_t default_chs_24[] = {
		1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13
	};
	static const uint8_t default_chs_all[] = {
		1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13,
		36, 40, 44, 48, 149, 153, 157, 161, 165
	};
	uint8_t chs[64];
	unsigned nch = 0;
	if (what != NULL && what->frequency_count > 0u) {
		for (unsigned i = 0; i < what->frequency_count && nch < 64u; i++) {
			if (gw.is_24g_only && what->frequencies[i] >= 4000u) {
				continue;
			}
			chs[nch++] = freq_to_chan(what->frequencies[i]);
		}
		if (nch == 0u) {
			nch = (unsigned)sizeof(default_chs_24);
			memcpy(chs, default_chs_24, nch);
		}
	} else if (gw.is_24g_only) {
		nch = (unsigned)sizeof(default_chs_24);
		memcpy(chs, default_chs_24, nch);
	} else {
		nch = (unsigned)sizeof(default_chs_all);
		memcpy(chs, default_chs_all, nch);
	}
	uint8_t oper = (gw.state == S_UP && gw.j_chan) ? gw.j_chan : 1u;
	bool passive = (what != NULL && what->passive);
	uint32_t dwell = (what != NULL && what->dwell_ms) ? what->dwell_ms : 60u;

	uint32_t noscan = 0u;
	(void)PE_parse_boot_argn("onclite_wifi_noscan", &noscan, sizeof(noscan));
	if (noscan != 0u) {
		printf("ONCLITE WIFI: scan skipped (onclite_wifi_noscan=1)\n");
		return ENXIO;
	}
	uint32_t passive_arg = 1u;
	(void)PE_parse_boot_argn("onclite_wifi_passive", &passive_arg, sizeof(passive_arg));
	passive = (passive_arg != 0u);
	uint32_t maxch = 0u;
	if (PE_parse_boot_argn("onclite_wifi_maxch", &maxch, sizeof(maxch)) && maxch > 0u && maxch < nch) {
		nch = maxch;
	}

	gw.scanning = true;
	int rc = hal_scan_cmd(HAL_INIT_SCAN_REQ, HAL_INIT_SCAN_RSP, 0, HAL_SYS_MODE_SCAN);
	if (rc == 0) {
		for (unsigned i = 0; i < nch; i++) {
			if (hal_scan_cmd(HAL_START_SCAN_REQ, HAL_START_SCAN_RSP, chs[i], 0) != 0) {
				continue;
			}
			if (!passive) {
				send_probe_req(what ? what->ssid : NULL, what ? what->ssid_length : 0);
			}
			delay_for_interval(dwell, NSEC_PER_MSEC);
			(void)hal_scan_cmd(HAL_END_SCAN_REQ, HAL_END_SCAN_RSP, chs[i], 0);
		}
		int frc = hal_scan_cmd(HAL_FINISH_SCAN_REQ, HAL_FINISH_SCAN_RSP, oper, HAL_SYS_MODE_NORMAL);
		if (frc != 0) {
			printf("ONCLITE WIFI: scan FINISH rc=%d (oper=%u)\n", frc, oper);
		}
	}
	gw.scanning = false;
	printf("ONCLITE WIFI: scan complete (%u ch, passive=%d, %u APs cached)\n", nch, passive, gw.nbss);
	return rc;
}

bool
onclite_wlan_heard(unsigned index, struct onclite_wlan_bss *out)
{
	lck_mtx_lock(&wifi_bss_lock);
	if (index >= gw.nbss) {
		lck_mtx_unlock(&wifi_bss_lock);
		return false;
	}
	const struct bss_entry *e = &gw.bss[index];
	uint64_t now = now_ms();
	bzero(out, sizeof(*out));
	memcpy(out->bssid, e->bssid, 6);
	memcpy(out->ssid, e->ssid, e->ssid_len);
	out->ssid_length = e->ssid_len;
	out->frequency = e->freq;
	out->rssi = e->rssi;
	out->beacon_interval = e->bintval;
	out->capability = e->cap;
	out->age_ms = (uint32_t)(now > e->seen_ms ? now - e->seen_ms : 0u);
	out->elements_length = e->ie_len;
	memcpy(out->elements, e->ie, e->ie_len);
	lck_mtx_unlock(&wifi_bss_lock);
	return true;
}

void
onclite_wlan_address(uint8_t address[6])
{
	memcpy(address, gw.mac, 6);
}

int onclite_wlan_leave(void);

static int
join_with_pmk(const uint8_t *ssid, unsigned ssid_len, const uint8_t *bssid, const uint8_t *pmk)
{
	if (!gw.api_ready || ssid_len == 0u || ssid_len > 32u) {
		return gw.api_ready ? EINVAL : ENXIO;
	}
	if (gw.state >= S_AUTH) {
		onclite_wlan_leave();
	}
	lck_mtx_lock(&wifi_bss_lock);
	int best = -1;
	for (uint32_t i = 0; i < gw.nbss; i++) {
		bool match = (bssid != NULL) ? (memcmp(gw.bss[i].bssid, bssid, 6) == 0) :
		    (gw.bss[i].ssid_len == ssid_len && memcmp(gw.bss[i].ssid, ssid, ssid_len) == 0);
		if (match && (best < 0 || gw.bss[i].rssi > gw.bss[best].rssi)) {
			best = (int)i;
		}
	}
	if (best < 0) {
		lck_mtx_unlock(&wifi_bss_lock);
		return ENOENT;
	}
	memcpy(gw.j_bssid, gw.bss[best].bssid, 6);
	memcpy(gw.j_ssid, ssid, ssid_len);
	gw.j_ssid_len = (uint8_t)ssid_len;
	gw.j_freq = gw.bss[best].freq;
	gw.j_chan = freq_to_chan(gw.j_freq);
	gw.j_bintval = gw.bss[best].bintval;
	gw.j_dtim = 1u;
	gw.j_ie_len = gw.bss[best].ie_len;
	memcpy(gw.j_ie, gw.bss[best].ie, gw.j_ie_len);
	lck_mtx_unlock(&wifi_bss_lock);

	const uint8_t *rsn = find_ie(gw.j_ie, gw.j_ie_len, 48u);
	gw.j_rsn = (rsn != NULL && pmk != NULL);
	gw.j_pair_cipher = 4u; /* CCMP */
	gw.j_group_cipher = 4u;
	uint8_t akm_type = 2u; /* PSK */
	uint8_t rsn_caps0 = 0u;
	if (rsn != NULL && rsn[1] >= 8u) {
		const uint8_t *r = rsn + 2;
		uint16_t rlen = rsn[1];
		uint16_t pos = 2u; /* version */
		if (pos + 4u <= rlen) {
			gw.j_group_cipher = r[pos + 3];
			pos += 4u;
		}
		if (pos + 2u <= rlen) {
			uint16_t pcnt = (uint16_t)(r[pos] | (r[pos + 1] << 8));
			pos += 2u;
			bool has_ccmp = false, has_tkip = false;
			for (uint16_t i = 0; i < pcnt && pos + 4u <= rlen; i++, pos += 4u) {
				if (r[pos] == 0x00 && r[pos + 1] == 0x0f && r[pos + 2] == 0xac) {
					if (r[pos + 3] == 4u) has_ccmp = true;
					if (r[pos + 3] == 2u) has_tkip = true;
				}
			}
			gw.j_pair_cipher = has_ccmp ? 4u : (has_tkip ? 2u : 4u);
		}
		if (pos + 2u <= rlen) {
			uint16_t acnt = (uint16_t)(r[pos] | (r[pos + 1] << 8));
			pos += 2u;
			bool has_psk = false, has_psk256 = false;
			for (uint16_t i = 0; i < acnt && pos + 4u <= rlen; i++, pos += 4u) {
				if (r[pos] == 0x00 && r[pos + 1] == 0x0f && r[pos + 2] == 0xac) {
					if (r[pos + 3] == 2u) has_psk = true;
					if (r[pos + 3] == 6u) has_psk256 = true;
				}
			}
			if (!has_psk && has_psk256) akm_type = 6u;
		}
		if (pos + 2u <= rlen) {
			/* Preserve MFPC (bit 7) if AP advertises it; never force MFPR (bit 6). */
			rsn_caps0 = (uint8_t)(r[pos] & 0x80u);
		}
	}
	static const uint8_t rsn_hdr[4] = { 48u, 20u, 1u, 0u };
	memcpy(gw.j_rsn_ie, rsn_hdr, 4);
	uint8_t *q = gw.j_rsn_ie + 4;
	*q++ = 0x00; *q++ = 0x0f; *q++ = 0xac; *q++ = gw.j_group_cipher;
	*q++ = 1; *q++ = 0; *q++ = 0x00; *q++ = 0x0f; *q++ = 0xac; *q++ = gw.j_pair_cipher;
	*q++ = 1; *q++ = 0; *q++ = 0x00; *q++ = 0x0f; *q++ = 0xac; *q++ = akm_type;
	*q++ = rsn_caps0; *q++ = 0;
	gw.j_rsn_ie_len = (uint8_t)(q - gw.j_rsn_ie);
	printf("ONCLITE WIFI: join AP ch=%u freq=%u rsn=%d pair=%u grp=%u akm=%u mfpc=%d ielen=%u\n",
	    gw.j_chan, gw.j_freq, gw.j_rsn, gw.j_pair_cipher, gw.j_group_cipher, akm_type,
	    (rsn_caps0 & 0x80u) ? 1 : 0, gw.j_ie_len);
	if (pmk != NULL) {
		memcpy(gw.j_pmk, pmk, 32);
	} else {
		bzero(gw.j_pmk, 32);
	}
	gw.j_ptk_set = false;
	bool is_5g = gw.j_freq >= 4000u;

	int lrc = hal_set_link_st(gw.j_bssid, HAL_LINK_PREASSOC);
	int rc = hal_join(gw.j_bssid, gw.j_chan);
	printf("ONCLITE WIFI: link_st=%d hal_join ch=%u rc=%d\n", lrc, gw.j_chan, rc);
	onclite_logdump_panic_flush();
	if (rc != 0) return rc;
	rc = hal_config_bss(gw.j_bssid, gw.j_ssid, gw.j_ssid_len, gw.j_chan,
	    gw.j_bintval, gw.j_dtim, false, is_5g, HAL_ED_NONE);
	printf("ONCLITE WIFI: hal_config_bss rc=%d (rsn=%d)\n", rc, gw.j_rsn);
	onclite_logdump_panic_flush();
	if (rc != 0) return rc;

	uint32_t before = gw.j_done_seq;
	uint32_t tx_max = 3u;
	(void)PE_parse_boot_argn("onclite_tx_max", &tx_max, sizeof(tx_max));
	uint32_t tx_comp_arg = 1u;
	(void)PE_parse_boot_argn("onclite_tx_comp", &tx_comp_arg, sizeof(tx_comp_arg));
	gw.diag_rx_l = gw.diag_rx_h = gw.diag_nonbcn = 0;
	gw.txh_rate_override = 0;
	gw.txh_use_bss_sta = false;
	gw.txh_tx_comp = (tx_comp_arg != 0u);
	gw.state = S_AUTH;
	send_auth_req();
	printf("ONCLITE WIFI: auth req sent (self=%u/%u bss=%u/%u/%u comp=%d max=%u)\n",
	    gw.self_sta_idx, gw.self_dpu_idx, gw.bss_idx, gw.bss_sta_idx, gw.bss_dpu_idx,
	    gw.txh_tx_comp, tx_max);
	onclite_logdump_panic_flush();
	bool dumped_tx = false;
	unsigned sent = 1u;
	for (int i = 0; i < 200 && gw.j_done_seq == before; i++) {
		delay_for_interval(50, NSEC_PER_MSEC);
		if (!dumped_tx && i == 2) {
			dumped_tx = true;
			dma_flush(DMA_OFF_DESC_TXH, 64u);
			printf("ONCLITE WIFI: TX_H@150ms ch4=%#x en=%#x done=%#x err=%#x raw=%#x next=%#x d0=%#x d1=%#x irq=%u/%#x rx=%u/%u nb=%u smp2p=%#x\n",
			    wcn_rd32(gw.dxe_va, DXE_TX_HIGH_OFF + DXE_CH_STATUS_OFF),
			    wcn_rd32(gw.dxe_va, DXE_CH_EN),
			    wcn_rd32(gw.dxe_va, DXE_CH_DONE),
			    wcn_rd32(gw.dxe_va, DXE_CH_ERR),
			    wcn_rd32(gw.dxe_va, DXE_INT_SRC_RAW),
			    wcn_rd32(gw.dxe_va, DXE_TX_HIGH_OFF + DXE_CH_NEXT_DESC_OFF),
			    gw.tx_h.desc[0].ctrl, gw.tx_h.desc[1].ctrl,
			    gw.diag_txh_irq, gw.diag_txh_last_st,
			    gw.diag_rx_l, gw.diag_rx_h, gw.diag_nonbcn,
			    wcnss_smp2p_read_in(&gw.ipc));
			if (gw.tx_h.desc[0].ctrl & DXE_CTRL_VLD) {
				/* DXE hasn't consumed desc[0]; pulse SMSM TX_ENABLE and re-kick doorbell */
				wcnss_smsm_update_apps(&gw.ipc, WCNSS_SMSM_WLAN_TX_ENABLE, WCNSS_SMSM_WLAN_TX_ENABLE);
				wcn_wr32(gw.dxe_va, gw.tx_h.reg_ctrl, gw.tx_h.def_ctrl);
				printf("ONCLITE WIFI: TX_H desc0 still VLD; pulsed SMSM TX_ENABLE\n");
			}
			onclite_logdump_panic_flush();
		}
		if (gw.state == S_AUTH && sent < tx_max && (i == 15 || i == 35 || i == 55 || i == 75)) {
			sent++;
			if (i == 15) { gw.txh_tx_comp = false; gw.txh_use_bss_sta = false; gw.txh_rate_override = 0; }
			if (i == 35) { gw.txh_tx_comp = false; gw.txh_use_bss_sta = true;  gw.txh_rate_override = 0; }
			if (i == 55) { gw.txh_tx_comp = false; gw.txh_use_bss_sta = false; gw.txh_rate_override = (uint8_t)(DXE_BD_RATE_CTRL + 1u); }
			if (i == 75) { gw.txh_tx_comp = true;  gw.txh_use_bss_sta = false; gw.txh_rate_override = 0; }
			send_auth_req();
			printf("ONCLITE WIFI: auth retry i=%d bss_sta=%d rate=%u comp=%d\n",
			    i, gw.txh_use_bss_sta, gw.txh_rate_override, gw.txh_tx_comp);
		}
	}
	gw.txh_rate_override = 0;
	gw.txh_use_bss_sta = false;
	gw.txh_tx_comp = false;
	if (gw.j_done_seq == before) {
		printf("ONCLITE WIFI: auth timeout rx=%u/%u nb=%u irq=%u/%#x\n",
		    gw.diag_rx_l, gw.diag_rx_h, gw.diag_nonbcn, gw.diag_txh_irq, gw.diag_txh_last_st);
		join_finish(ETIMEDOUT);
	}
	return gw.j_result;
}

int
onclite_wlan_join(const uint8_t *ssid, unsigned ssid_len,
    const uint8_t *bssid, const uint8_t *pass, unsigned pass_len)
{
	uint8_t pmk[32];
	if (pass != NULL && pass_len > 0u) {
		wcnss_pbkdf2_pmk(pass, pass_len, ssid, ssid_len, pmk);
	}
	int rc = join_with_pmk(ssid, ssid_len, bssid, (pass != NULL && pass_len > 0u) ? pmk : NULL);
	bzero(pmk, sizeof(pmk));
	return rc;
}

int
onclite_wlan_join_pmk(const uint8_t *ssid, unsigned ssid_len,
    const uint8_t *bssid, const uint8_t pmk[32])
{
	return join_with_pmk(ssid, ssid_len, bssid, pmk);
}

int
onclite_wlan_leave(void)
{
	if (!gw.api_ready) return ENXIO;
	bool was_up = (gw.state == S_UP);
	if (gw.state >= S_AUTH) {
		hal_delete_bss();
		hal_set_link_st(gw.j_bssid, HAL_LINK_IDLE);
	}
	gw.state = S_IDLE;
	gw.j_ptk_set = false;
	if (was_up && onclite_wlan_link_hook != NULL) {
		onclite_wlan_link_hook(false);
	}
	return 0;
}

bool
onclite_wlan_joined(void)
{
	return gw.state == S_UP;
}

bool
onclite_wlan_transmit(const uint8_t *frame, size_t length)
{
	if (gw.state != S_UP) return false;
	return tx_ether(frame, length, false);
}

#endif /* ONCLITE */
