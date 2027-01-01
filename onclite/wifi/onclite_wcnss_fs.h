/*
 * Minimal read-only FAT16/FAT32 (modem) and ext4 (persist) file readers.
 * Host-testable with zero XNU dependencies; callers supply a 512-byte sector
 * read callback bound to one GPT partition.
 */
#ifndef _ONCLITE_WCNSS_FS_H_
#define _ONCLITE_WCNSS_FS_H_

#include <stddef.h>
#include <stdint.h>

typedef int (*wcnss_sec_read_fn)(void *ctx, uint64_t lba_rel, uint32_t count, void *dst);
typedef int (*wcnss_write_fn)(void *wctx, size_t off, const void *data, size_t len);

/* Read `path` (e.g. "image/wcnss.mdt", case-insensitive 8.3) from a FAT16/32 partition. */
int wcnss_fat_read_file(wcnss_sec_read_fn read_fn, void *ctx, uint64_t part_sectors,
    const char *path, uint8_t *out, size_t max_out, size_t *out_len);

/* Stream `path` from a FAT16/32 partition into `write_fn` (avoids large contiguous buffers). */
int wcnss_fat_read_file_cb(wcnss_sec_read_fn read_fn, void *ctx, uint64_t part_sectors,
    const char *path, wcnss_write_fn write_fn, void *wctx, size_t max_out, size_t *out_len);

/* Read `path` (e.g. "WCNSS_qcom_wlan_nv.bin" or "wlan/prima/...") from an ext4 partition. */
int wcnss_ext4_read_file(wcnss_sec_read_fn read_fn, void *ctx, uint64_t part_sectors,
    const char *path, uint8_t *out, size_t max_out, size_t *out_len);

#endif /* _ONCLITE_WCNSS_FS_H_ */
