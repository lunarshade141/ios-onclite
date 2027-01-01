/*
 * SMEM v11, SMP2P, SMSM, SMD channel transport, and RPM rail helper for
 * onclite WCN3680B (Pronto v3).
 */
#ifndef _ONCLITE_WCNSS_SMD_H_
#define _ONCLITE_WCNSS_SMD_H_

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

struct wcnss_smd_ch {
	char              name[24];
	volatile uint32_t *info;
	volatile uint8_t  *tx_fifo;
	volatile uint8_t  *rx_fifo;
	uint32_t           fifo_size;
	uint32_t           fifo_mask;
	bool               word_aligned;
	uint32_t           local_state;
	uint32_t           pkt_size;
};

struct wcnss_ipc {
	volatile uint32_t *smem;
	volatile uint32_t *msg_ram;
	volatile uint32_t *ipc;
	volatile uint32_t *smp2p_out;
	volatile uint32_t *smp2p_in;
	volatile uint32_t *smsm_apps;
};

int  wcnss_ipc_init(struct wcnss_ipc *ic);
int  wcnss_rpm_power_wcnss(struct wcnss_ipc *ic, bool on);
void wcnss_smp2p_setup_out(struct wcnss_ipc *ic);
uint32_t wcnss_smp2p_read_in(struct wcnss_ipc *ic);
void wcnss_smp2p_dump_diag(struct wcnss_ipc *ic);
bool wcnss_smd_channel_exists(struct wcnss_ipc *ic, const char *name);
void wcnss_smsm_update_apps(struct wcnss_ipc *ic, uint32_t mask, uint32_t val);

int  wcnss_smd_open_channel(struct wcnss_ipc *ic, const char *name,
    struct wcnss_smd_ch *ch, uint32_t timeout_ms);
void wcnss_smd_close_channel(struct wcnss_ipc *ic, struct wcnss_smd_ch *ch);
int  wcnss_smd_send(struct wcnss_ipc *ic, struct wcnss_smd_ch *ch,
    const void *data, size_t len, uint32_t timeout_ms);
int  wcnss_smd_recv(struct wcnss_ipc *ic, struct wcnss_smd_ch *ch,
    void *buf, size_t max_len, size_t *out_len);

#endif /* _ONCLITE_WCNSS_SMD_H_ */
