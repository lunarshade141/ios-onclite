/*
 * onclite: redwood_sta.h / redwood_net.h adapter over onclite_wcn36xx.c
 * (mirrors ios-topaz's topaz_sta.c). Gated behind boot-arg onclite_wifi=1.
 */
#include <pexpert/arm64/board_config.h>

#if defined(ONCLITE)

#include <kern/clock.h>
#include <kern/thread.h>
#include <libkern/libkern.h>
#include <pexpert/pexpert.h>
#include <sys/errno.h>
#include <sys/redwood_net.h>
#include <sys/redwood_sta.h>
#include <sys/systm.h>

#include "onclite_wcnss_hw.h"

extern kern_return_t thread_terminate(thread_t thread);

extern void (*onclite_wlan_ready_hook)(void);
extern void (*onclite_wlan_rx_hook)(const uint8_t *frame, size_t length);
extern void (*onclite_wlan_link_hook)(bool up);

extern int  onclite_wcn36xx_start(void);
extern int  onclite_wlan_scan(const struct redwood_sta_scan *what);
extern bool onclite_wlan_heard(unsigned index, struct onclite_wlan_bss *bss);
extern void onclite_wlan_address(uint8_t address[6]);
extern int  onclite_wlan_join(const uint8_t *ssid, unsigned ssid_len,
    const uint8_t *bssid, const uint8_t *pass, unsigned pass_len);
extern int  onclite_wlan_join_pmk(const uint8_t *ssid, unsigned ssid_len,
    const uint8_t *bssid, const uint8_t pmk[32]);
extern int  onclite_wlan_leave(void);
extern bool onclite_wlan_joined(void);
extern bool onclite_wlan_transmit(const uint8_t *frame, size_t length);

static struct redwood_sta_bss sta_joined_bss;
static int sta_last_error;

static const uint16_t sta_freqs[] = {
	2412, 2417, 2422, 2427, 2432, 2437, 2442, 2447, 2452, 2457, 2462, 2467, 2472,
	5180, 5200, 5220, 5240, 5260, 5280, 5300, 5320,
	5500, 5520, 5540, 5560, 5580, 5600, 5620, 5640, 5660, 5680, 5700,
	5745, 5765, 5785, 5805, 5825,
};

static int
sta_power(__unused bool on)
{
	return 0;
}

static int
sta_scan(const struct redwood_sta_scan *what)
{
	return onclite_wlan_scan(what);
}

static void
sta_heard(void (*each)(const struct redwood_sta_bss *bss, void *context), void *context)
{
	static struct onclite_wlan_bss t;
	static struct redwood_sta_bss b;

	for (unsigned i = 0; onclite_wlan_heard(i, &t); i++) {
		if (t.age_ms > 60000u) {
			continue;
		}
		bzero(&b, sizeof(b));
		memcpy(b.bssid, t.bssid, 6);
		memcpy(b.ssid, t.ssid, t.ssid_length);
		b.ssid_length = t.ssid_length;
		b.frequency = t.frequency;
		b.rssi = t.rssi;
		b.beacon_interval = t.beacon_interval;
		b.capability = t.capability;
		b.age_ms = t.age_ms;
		b.elements_length = t.elements_length < REDWOOD_STA_ELEMENTS_MOST ?
		    t.elements_length : REDWOOD_STA_ELEMENTS_MOST;
		memcpy(b.elements, t.elements, b.elements_length);
		each(&b, context);
	}
}

static int
sta_join(const struct redwood_sta_join *what)
{
	static struct onclite_wlan_bss t;
	bool any = false;
	int error;

	for (int i = 0; i < 6; i++) {
		any |= what->bssid[i] != 0;
	}
	if (what->security == REDWOOD_STA_WPA2_PSK && what->passphrase_length == 0) {
		error = onclite_wlan_join_pmk(what->ssid, what->ssid_length,
		    any ? what->bssid : NULL, what->pmk);
	} else {
		error = onclite_wlan_join(what->ssid, what->ssid_length,
		    any ? what->bssid : NULL,
		    what->security == REDWOOD_STA_WPA2_PSK ? what->passphrase : NULL,
		    what->security == REDWOOD_STA_WPA2_PSK ? what->passphrase_length : 0);
	}
	sta_last_error = error;
	bzero(&sta_joined_bss, sizeof(sta_joined_bss));
	if (error == 0) {
		for (unsigned i = 0; onclite_wlan_heard(i, &t); i++) {
			if (t.ssid_length == what->ssid_length &&
			    memcmp(t.ssid, what->ssid, t.ssid_length) == 0) {
				memcpy(sta_joined_bss.bssid, t.bssid, 6);
				memcpy(sta_joined_bss.ssid, t.ssid, t.ssid_length);
				sta_joined_bss.ssid_length = t.ssid_length;
				sta_joined_bss.frequency = t.frequency;
				sta_joined_bss.rssi = t.rssi;
				sta_joined_bss.beacon_interval = t.beacon_interval;
				sta_joined_bss.capability = t.capability;
				sta_joined_bss.elements_length = t.elements_length < REDWOOD_STA_ELEMENTS_MOST ?
				    t.elements_length : REDWOOD_STA_ELEMENTS_MOST;
				memcpy(sta_joined_bss.elements, t.elements, sta_joined_bss.elements_length);
				break;
			}
		}
	}
	printf("onclite wifi: join -> %d\n", error);
	return error;
}

static int
sta_leave(void)
{
	return onclite_wlan_leave();
}

static void
sta_state(struct redwood_sta_state *state)
{
	bzero(state, sizeof(*state));
	state->phase = onclite_wlan_joined() ? REDWOOD_STA_JOINED : REDWOOD_STA_IDLE;
	if (state->phase == REDWOOD_STA_JOINED) {
		state->bss = sta_joined_bss;
	}
	state->last_error = sta_last_error;
}

static unsigned
sta_channels(struct redwood_sta_channel *channels, unsigned most)
{
	uint32_t xo_arg = 192u;
	(void)PE_parse_boot_argn("onclite_xo", &xo_arg, sizeof(xo_arg));
	bool only_24g = (xo_arg != 48u);
	unsigned n = 0;
	for (unsigned i = 0; n < most && i < sizeof(sta_freqs) / sizeof(sta_freqs[0]); i++) {
		if (only_24g && sta_freqs[i] >= 4000u) {
			continue;
		}
		channels[n].frequency = sta_freqs[i];
		channels[n].flags = REDWOOD_STA_CHANNEL_PASSIVE;
		n++;
	}
	return n;
}

static struct redwood_sta_ops sta_ops = {
	.power = sta_power,
	.scan = sta_scan,
	.heard = sta_heard,
	.join = sta_join,
	.leave = sta_leave,
	.state = sta_state,
	.channels = sta_channels,
};

static bool
sta_transmit(mbuf_t packet, size_t length)
{
	static uint8_t frame[REDWOOD_NET_FRAME_MAX];
	if (length > sizeof(frame) || mbuf_copydata(packet, 0, length, frame) != 0) {
		return false;
	}
	return onclite_wlan_transmit(frame, length);
}

static void
sta_rx(const uint8_t *frame, size_t length)
{
	redwood_net_input(frame, length);
}

static void
sta_link_changed(bool up)
{
	redwood_net_link_state(up);
	if (!up && sta_last_error == 0) {
		redwood_sta_lost(ECONNRESET);
	}
}

static struct redwood_net_link sta_link = {
	.name = "wcn3680b",
	.wireless = true,
	.up = false,
	.transmit = sta_transmit,
	.poll = NULL,
};

static void
sta_bring_up(__unused void *arg, __unused wait_result_t wr)
{
	onclite_wlan_address(sta_link.address);
	memcpy(sta_ops.address, sta_link.address, 6);
	onclite_wlan_rx_hook = sta_rx;
	onclite_wlan_link_hook = sta_link_changed;
	if (redwood_net_attach(&sta_link)) {
		redwood_sta_attach(&sta_ops);
		printf("onclite wifi: en0 and WCN3680B station are up for iOS\n");
	}
	thread_terminate(current_thread());
}

static void
sta_ready(void)
{
	thread_t thread;
	if (kernel_thread_start(sta_bring_up, NULL, &thread) == KERN_SUCCESS) {
		thread_deallocate(thread);
	}
}

static void
wifi_boot_thread(__unused void *arg, __unused wait_result_t wr)
{
	/* Let Adreno step 10 finish TZ SCM before invoking PAS_WCNSS = 6. */
	delay_for_interval(3000, NSEC_PER_MSEC);
	int rc = onclite_wcn36xx_start();
	printf("onclite wifi: bringup finished -> %d\n", rc);
	thread_terminate(current_thread());
}

void onclite_wifi_init(void);

void
onclite_wifi_init(void)
{
	uint32_t on = 0;
	if (!PE_parse_boot_argn("onclite_wifi", &on, sizeof(on)) || on == 0u) {
		return;
	}
	redwood_net_init();
	onclite_wlan_ready_hook = sta_ready;
	thread_t thread;
	if (kernel_thread_start(wifi_boot_thread, NULL, &thread) == KERN_SUCCESS) {
		thread_deallocate(thread);
	}
}

#endif /* ONCLITE */
