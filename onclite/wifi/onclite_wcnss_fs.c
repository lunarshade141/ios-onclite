/*
 * Minimal read-only FAT16/FAT32 (modem) and ext4 (persist) file readers.
 * Handles short 8.3 names and LFN entries for FAT, and extents + direct/single-
 * indirect blocks for ext4. Strictly read-only, bounded buffers, host-testable.
 */
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#ifdef KERNEL
#include <libkern/libkern.h>
#else
#include <string.h>
#endif

#include "onclite_wcnss_fs.h"

static uint16_t
u16le(const uint8_t *p)
{
	return (uint16_t)p[0] | ((uint16_t)p[1] << 8);
}

static uint32_t
u32le(const uint8_t *p)
{
	return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
	       ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static int
ascii_ieq(const char *a, const char *b)
{
	for (; *a && *b; a++, b++) {
		char ca = (*a >= 'A' && *a <= 'Z') ? (char)(*a + 32) : *a;
		char cb = (*b >= 'A' && *b <= 'Z') ? (char)(*b + 32) : *b;
		if (ca != cb) {
			return 0;
		}
	}
	return *a == *b;
}

static const char *
next_comp(const char *p, char *comp, size_t max_comp)
{
	size_t n = 0;
	while (*p == '/') {
		p++;
	}
	if (*p == '\0') {
		comp[0] = '\0';
		return NULL;
	}
	while (*p && *p != '/') {
		if (n + 1 >= max_comp) {
			return NULL;
		}
		comp[n++] = *p++;
	}
	comp[n] = '\0';
	while (*p == '/') {
		p++;
	}
	return p;
}

/* ---- FAT16 / FAT32 ---- */

struct fat_fs {
	wcnss_sec_read_fn read_fn;
	void *ctx;
	uint64_t part_sectors;
	uint32_t bps;
	uint32_t spc;
	uint32_t rsvd;
	uint32_t nfats;
	uint32_t fat_sz;
	uint32_t root_ents;
	uint32_t root_dir_secs;
	uint32_t first_data_sec;
	uint32_t root_clus;
	uint32_t num_clus;
	bool     is_fat32;
	uint8_t  sec[512];
};

static uint32_t
fat_clus_lba(const struct fat_fs *fs, uint32_t clus)
{
	return fs->first_data_sec + (clus - 2u) * fs->spc;
}

static uint32_t
fat_next_clus(struct fat_fs *fs, uint32_t clus)
{
	uint32_t fat_off = fs->is_fat32 ? clus * 4u : clus * 2u;
	uint32_t lba = fs->rsvd + (fat_off / 512u);
	uint32_t off = fat_off % 512u;
	if (lba >= fs->part_sectors || fs->read_fn(fs->ctx, lba, 1, fs->sec) != 0) {
		return 0x0fffffffu;
	}
	if (fs->is_fat32) {
		uint32_t v = u32le(fs->sec + off) & 0x0fffffffu;
		return (v >= 0x0ffffff8u || v < 2u) ? 0xffffffffu : v;
	}
	uint16_t v = u16le(fs->sec + off);
	return (v >= 0xfff8u || v < 2u) ? 0xffffffffu : v;
}

static void
fat_format_83(const uint8_t e[32], char out[13])
{
	size_t n = 0;
	for (int i = 0; i < 8 && e[i] != ' '; i++) {
		out[n++] = (char)e[i];
	}
	if (e[8] != ' ') {
		out[n++] = '.';
		for (int i = 8; i < 11 && e[i] != ' '; i++) {
			out[n++] = (char)e[i];
		}
	}
	out[n] = '\0';
}

static void
fat_lfn_put(const uint8_t e[32], char lfn[256])
{
	static const uint8_t offs[13] = { 1,3,5,7,9, 14,16,18,20,22,24, 28,30 };
	int seq = (e[0] & 0x1fu);
	if (seq < 1 || seq > 19) {
		return;
	}
	size_t base = (size_t)(seq - 1) * 13u;
	for (int i = 0; i < 13 && base + (size_t)i < 255u; i++) {
		uint16_t ch = u16le(e + offs[i]);
		if (ch == 0x0000u || ch == 0xffffu) {
			lfn[base + (size_t)i] = '\0';
			break;
		}
		lfn[base + (size_t)i] = (ch < 128u) ? (char)ch : '?';
	}
}

static bool
fat_dir_find(struct fat_fs *fs, uint32_t dir_clus, bool is_fat16_root,
    const char *want, uint32_t *out_clus, uint32_t *out_size, uint8_t *out_attr)
{
	char lfn[256];
	bool has_lfn = false;
	uint32_t clus = dir_clus;
	uint32_t sec_idx = 0;
	uint8_t sec[512];

	memset(lfn, 0, sizeof(lfn));
	for (uint32_t guard = 0; guard < 16384u; guard++) {
		uint32_t lba;
		if (is_fat16_root) {
			if (sec_idx >= fs->root_dir_secs) {
				return false;
			}
			lba = fs->rsvd + fs->nfats * fs->fat_sz + sec_idx++;
		} else {
			if (clus < 2u || clus == 0xffffffffu) {
				return false;
			}
			lba = fat_clus_lba(fs, clus) + sec_idx++;
		}
		if (lba >= fs->part_sectors || fs->read_fn(fs->ctx, lba, 1, sec) != 0) {
			return false;
		}
		for (uint32_t off = 0; off < 512u; off += 32u) {
			const uint8_t *e = sec + off;
			if (e[0] == 0x00u) {
				return false;
			}
			if (e[0] == 0xe5u) {
				has_lfn = false;
				continue;
			}
			if (e[11] == 0x0fu) {
				if (e[0] & 0x40u) {
					memset(lfn, 0, sizeof(lfn));
				}
				fat_lfn_put(e, lfn);
				has_lfn = true;
				continue;
			}
			if (e[11] & 0x08u) {
				has_lfn = false;
				continue;
			}
			char sname[13];
			fat_format_83(e, sname);
			if (ascii_ieq(sname, want) || (has_lfn && ascii_ieq(lfn, want))) {
				*out_clus = ((uint32_t)u16le(e + 20) << 16) | u16le(e + 26);
				*out_size = u32le(e + 28);
				*out_attr = e[11];
				return true;
			}
			has_lfn = false;
		}
		if (!is_fat16_root && sec_idx >= fs->spc) {
			sec_idx = 0;
			clus = fat_next_clus(fs, clus);
		}
	}
	return false;
}

static int
fat_buf_write(void *wctx, size_t off, const void *data, size_t len)
{
	memcpy((uint8_t *)wctx + off, data, len);
	return 0;
}

int
wcnss_fat_read_file_cb(wcnss_sec_read_fn read_fn, void *ctx, uint64_t part_sectors,
    const char *path, wcnss_write_fn write_fn, void *wctx, size_t max_out, size_t *out_len)
{
	struct fat_fs fs;
	uint8_t bpb[512];
	char comp[128];
	const char *rest = path;
	uint32_t cur_clus, fsize = 0;
	uint8_t attr = 0;
	bool is_root;

	if (read_fn == NULL || path == NULL || write_fn == NULL || part_sectors < 16) {
		return -1;
	}
	memset(&fs, 0, sizeof(fs));
	fs.read_fn = read_fn;
	fs.ctx = ctx;
	fs.part_sectors = part_sectors;
	if (read_fn(ctx, 0, 1, bpb) != 0) {
		return -2;
	}
	if (bpb[510] != 0x55 || bpb[511] != 0xaa) {
		return -3;
	}
	fs.bps = u16le(bpb + 11);
	fs.spc = bpb[13];
	fs.rsvd = u16le(bpb + 14);
	fs.nfats = bpb[16];
	fs.root_ents = u16le(bpb + 17);
	uint32_t tot = u16le(bpb + 19);
	if (tot == 0) {
		tot = u32le(bpb + 32);
	}
	fs.fat_sz = u16le(bpb + 22);
	if (fs.fat_sz == 0) {
		fs.fat_sz = u32le(bpb + 36);
	}
	if (fs.bps != 512u || fs.spc == 0 || fs.nfats == 0 || fs.fat_sz == 0) {
		return -4;
	}
	fs.root_dir_secs = ((fs.root_ents * 32u) + 511u) / 512u;
	fs.first_data_sec = fs.rsvd + fs.nfats * fs.fat_sz + fs.root_dir_secs;
	if (tot <= fs.first_data_sec) {
		return -5;
	}
	fs.num_clus = (tot - fs.first_data_sec) / fs.spc;
	fs.is_fat32 = (fs.num_clus >= 65525u);
	fs.root_clus = fs.is_fat32 ? u32le(bpb + 44) : 0;

	cur_clus = fs.root_clus;
	is_root = !fs.is_fat32;
	for (;;) {
		rest = next_comp(rest, comp, sizeof(comp));
		if (comp[0] == '\0') {
			return -6;
		}
		if (!fat_dir_find(&fs, cur_clus, is_root, comp, &cur_clus, &fsize, &attr)) {
			return -7;
		}
		is_root = false;
		if (rest == NULL || *rest == '\0') {
			break;
		}
		if (!(attr & 0x10u)) {
			return -8;
		}
	}
	if ((attr & 0x10u) || fsize > max_out) {
		return -9;
	}

	size_t copied = 0;
	uint32_t clus = cur_clus;
	uint32_t clus_bytes = fs.spc * 512u;
	while (copied < fsize && clus >= 2u && clus != 0xffffffffu) {
		uint32_t lba = fat_clus_lba(&fs, clus);
		uint32_t left = fsize - (uint32_t)copied;
		uint32_t want_bytes = left < clus_bytes ? left : clus_bytes;
		uint32_t want_secs = (want_bytes + 511u) / 512u;
		for (uint32_t s = 0; s < want_secs; s++) {
			if (lba + s >= fs.part_sectors || read_fn(ctx, lba + s, 1, fs.sec) != 0) {
				return -10;
			}
			uint32_t take = (fsize - (uint32_t)copied < 512u) ? (fsize - (uint32_t)copied) : 512u;
			if (write_fn(wctx, copied, fs.sec, take) != 0) {
				return -12;
			}
			copied += take;
		}
		clus = fat_next_clus(&fs, clus);
	}
	if (copied != fsize) {
		return -11;
	}
	if (out_len != NULL) {
		*out_len = fsize;
	}
	return 0;
}

int
wcnss_fat_read_file(wcnss_sec_read_fn read_fn, void *ctx, uint64_t part_sectors,
    const char *path, uint8_t *out, size_t max_out, size_t *out_len)
{
	if (out == NULL) {
		return -1;
	}
	return wcnss_fat_read_file_cb(read_fn, ctx, part_sectors, path,
	    fat_buf_write, out, max_out, out_len);
}

/* ---- Minimal Read-Only ext4 (persist) ---- */

struct ext4_fs {
	wcnss_sec_read_fn read_fn;
	void *ctx;
	uint64_t part_sectors;
	uint32_t blk_size;
	uint32_t spb;
	uint32_t inodes_per_grp;
	uint16_t inode_size;
	uint16_t desc_size;
	uint32_t first_data_blk;
	uint32_t gdt_blk;
	uint8_t  blk[4096];
};

static int
ext4_read_blk(struct ext4_fs *fs, uint64_t blk, void *dst)
{
	uint64_t lba = blk * fs->spb;
	if (lba + fs->spb > fs->part_sectors) {
		return -1;
	}
	return fs->read_fn(fs->ctx, lba, fs->spb, dst);
}

static int
ext4_read_inode(struct ext4_fs *fs, uint32_t ino, uint8_t inode[256])
{
	if (ino == 0) {
		return -1;
	}
	uint32_t grp = (ino - 1u) / fs->inodes_per_grp;
	uint32_t idx = (ino - 1u) % fs->inodes_per_grp;
	uint32_t gd_off = grp * fs->desc_size;
	uint64_t gd_blk = (uint64_t)fs->gdt_blk + (gd_off / fs->blk_size);
	if (ext4_read_blk(fs, gd_blk, fs->blk) != 0) {
		return -2;
	}
	const uint8_t *gd = fs->blk + (gd_off % fs->blk_size);
	uint64_t itbl_blk = u32le(gd + 8);
	if (fs->desc_size >= 64u) {
		itbl_blk |= (uint64_t)u32le(gd + 40) << 32;
	}
	uint64_t i_off = (uint64_t)idx * fs->inode_size;
	if (ext4_read_blk(fs, itbl_blk + (i_off / fs->blk_size), fs->blk) != 0) {
		return -3;
	}
	uint32_t take = fs->inode_size < 256u ? fs->inode_size : 256u;
	memcpy(inode, fs->blk + (i_off % fs->blk_size), take);
	return 0;
}

static uint64_t
ext4_map_extent(struct ext4_fs *fs, const uint8_t *node, uint32_t lblock, int depth_guard)
{
	if (depth_guard > 4 || u16le(node + 0) != 0xf30au) {
		return 0;
	}
	uint16_t entries = u16le(node + 2);
	uint16_t depth = u16le(node + 6);
	if (depth == 0) {
		for (uint16_t i = 0; i < entries; i++) {
			const uint8_t *ex = node + 12u + (size_t)i * 12u;
			uint32_t ee_blk = u32le(ex + 0);
			uint16_t ee_len = u16le(ex + 4);
			if (ee_len > 32768u) {
				continue; /* uninitialized */
			}
			if (lblock >= ee_blk && lblock < ee_blk + ee_len) {
				uint64_t start = ((uint64_t)u16le(ex + 6) << 32) | u32le(ex + 8);
				return start + (lblock - ee_blk);
			}
		}
		return 0;
	}
	uint64_t child_blk = 0;
	for (uint16_t i = 0; i < entries; i++) {
		const uint8_t *ix = node + 12u + (size_t)i * 12u;
		uint32_t ei_blk = u32le(ix + 0);
		if (lblock >= ei_blk) {
			child_blk = ((uint64_t)u16le(ix + 8) << 32) | u32le(ix + 4);
		} else {
			break;
		}
	}
	if (child_blk == 0) {
		return 0;
	}
	uint8_t child[4096];
	if (ext4_read_blk(fs, child_blk, child) != 0) {
		return 0;
	}
	return ext4_map_extent(fs, child, lblock, depth_guard + 1);
}

static uint64_t
ext4_map_block(struct ext4_fs *fs, const uint8_t inode[256], uint32_t lblock)
{
	uint32_t flags = u32le(inode + 32);
	if (flags & 0x00080000u) { /* EXT4_EXTENTS_FL */
		return ext4_map_extent(fs, inode + 40, lblock, 0);
	}
	if (lblock < 12u) {
		return u32le(inode + 40 + lblock * 4u);
	}
	uint32_t ptrs = fs->blk_size / 4u;
	lblock -= 12u;
	if (lblock < ptrs) {
		uint32_t ind = u32le(inode + 40 + 12u * 4u);
		if (ind == 0 || ext4_read_blk(fs, ind, fs->blk) != 0) {
			return 0;
		}
		return u32le(fs->blk + lblock * 4u);
	}
	return 0;
}

static uint32_t
ext4_dir_find(struct ext4_fs *fs, const uint8_t dir_inode[256], const char *want)
{
	uint32_t size = u32le(dir_inode + 4);
	uint32_t nblks = (size + fs->blk_size - 1u) / fs->blk_size;
	size_t wlen = strlen(want);
	uint8_t dbuf[4096];

	for (uint32_t lb = 0; lb < nblks; lb++) {
		uint64_t pb = ext4_map_block(fs, dir_inode, lb);
		if (pb == 0 || ext4_read_blk(fs, pb, dbuf) != 0) {
			continue;
		}
		for (uint32_t off = 0; off + 8u <= fs->blk_size; ) {
			uint32_t ino = u32le(dbuf + off);
			uint16_t rec_len = u16le(dbuf + off + 4);
			uint8_t name_len = dbuf[off + 6];
			if (rec_len < 8u || off + rec_len > fs->blk_size) {
				break;
			}
			if (ino != 0 && name_len == wlen &&
			    memcmp(dbuf + off + 8, want, wlen) == 0) {
				return ino;
			}
			off += rec_len;
		}
	}
	return 0;
}

int
wcnss_ext4_read_file(wcnss_sec_read_fn read_fn, void *ctx, uint64_t part_sectors,
    const char *path, uint8_t *out, size_t max_out, size_t *out_len)
{
	struct ext4_fs fs;
	uint8_t sb[1024];
	uint8_t inode[256];
	char comp[128];
	const char *rest = path;

	if (read_fn == NULL || path == NULL || out == NULL || part_sectors < 8) {
		return -1;
	}
	memset(&fs, 0, sizeof(fs));
	fs.read_fn = read_fn;
	fs.ctx = ctx;
	fs.part_sectors = part_sectors;
	if (read_fn(ctx, 2, 2, sb) != 0) {
		return -2;
	}
	if (u16le(sb + 0x38) != 0xef53u) {
		return -3;
	}
	uint32_t log_bs = u32le(sb + 0x18);
	if (log_bs > 2u) {
		return -4;
	}
	fs.blk_size = 1024u << log_bs;
	fs.spb = fs.blk_size / 512u;
	fs.inodes_per_grp = u32le(sb + 0x28);
	fs.first_data_blk = u32le(sb + 0x14);
	fs.gdt_blk = fs.first_data_blk + 1u;
	uint32_t rev = u32le(sb + 0x4c);
	fs.inode_size = (rev >= 1u) ? u16le(sb + 0x58) : 128u;
	uint32_t incompat = u32le(sb + 0x60);
	fs.desc_size = (incompat & 0x80u) ? u16le(sb + 0xfe) : 32u;
	if (fs.desc_size < 32u) {
		fs.desc_size = 32u;
	}
	if (fs.inodes_per_grp == 0 || fs.inode_size < 128u) {
		return -5;
	}

	uint32_t ino = 2u; /* root inode */
	for (;;) {
		if (ext4_read_inode(&fs, ino, inode) != 0) {
			return -6;
		}
		rest = next_comp(rest, comp, sizeof(comp));
		if (comp[0] == '\0') {
			return -7;
		}
		ino = ext4_dir_find(&fs, inode, comp);
		if (ino == 0) {
			return -8;
		}
		if (rest == NULL || *rest == '\0') {
			break;
		}
	}
	if (ext4_read_inode(&fs, ino, inode) != 0) {
		return -9;
	}
	uint16_t mode = u16le(inode + 0);
	uint32_t fsize = u32le(inode + 4);
	if ((mode & 0xf000u) != 0x8000u || fsize > max_out) {
		return -10;
	}
	size_t copied = 0;
	uint32_t nblks = (fsize + fs.blk_size - 1u) / fs.blk_size;
	for (uint32_t lb = 0; lb < nblks; lb++) {
		uint64_t pb = ext4_map_block(&fs, inode, lb);
		uint32_t take = (fsize - (uint32_t)copied < fs.blk_size) ?
		    (fsize - (uint32_t)copied) : fs.blk_size;
		if (pb == 0) {
			memset(out + copied, 0, take);
		} else {
			if (ext4_read_blk(&fs, pb, fs.blk) != 0) {
				return -11;
			}
			memcpy(out + copied, fs.blk, take);
		}
		copied += take;
	}
	if (out_len != NULL) {
		*out_len = fsize;
	}
	return 0;
}
