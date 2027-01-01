/*
 * Live-DT- and mainline-Linux-verified hardware & protocol definitions for
 * Redmi 7 (onclite, SDM632, PM8953, WCN3680B Pronto v3).
 *
 * Zero firmware blobs or MAC addresses live in this file; firmware and NV/MAC
 * files are read from stock modem (FAT) and persist (ext4) partitions at boot.
 */
#ifndef _ONCLITE_WCNSS_HW_H_
#define _ONCLITE_WCNSS_HW_H_

#include <stdint.h>

/* Reserved firmware region (onclite live DT wcnss_fw_region@0, outside XNU DRAM) */
#define WCNSS_FW_PA                     0x8ea00000ULL
#define WCNSS_FW_SIZE                   0x00700000U     /* 7 MiB */

/* ELF link base from stock wcnss.mdt (RELOC segments) */
#define WCNSS_ELF_LINK_BASE             0x8e600000U
#define WCNSS_ELF_LINK_SPAN             0x006561fcU     /* 6.34 MiB */

/* TrustZone PAS ID & SMEM identifiers (onclite live DT + msm8953.dtsi) */
#define WCNSS_PAS_ID                    6U
#define WCNSS_SMEM_CRASH_REASON         422U            /* 0x1a6 */
#define WCNSS_REMOTE_PID                4U              /* WCNSS */
#define WCNSS_LOCAL_PID                 0U              /* APPS */
#define WCNSS_SMD_EDGE                  6U              /* APPS <-> Pronto */

/* Pronto v3 MMIO blocks (msm8953.dtsi / SDM632 compatible) */
#define WCNSS_DXE_PA                    0x0a202000ULL
#define WCNSS_DXE_SIZE                  0x00001000U
#define WCNSS_CCU_PA                    0x0a204000ULL
#define WCNSS_CCU_SIZE                  0x00002000U
#define WCNSS_PMU_PA                    0x0a21b000ULL
#define WCNSS_PMU_SIZE                  0x00003000U

/* Pronto PMU offsets (drivers/remoteproc/qcom_wcnss.c pronto_v3_data) */
#define WCNSS_PMU_CFG_OFF               0x1004U
#define WCNSS_PMU_SPARE_OUT_OFF         0x1088U
#define WCNSS_SPARE_NVBIN_DLND          (1u << 25)
#define WCNSS_PMU_XO_MODE_MASK          (3u << 1)
#define WCNSS_PMU_XO_MODE_19P2          (0u << 1)
#define WCNSS_PMU_XO_MODE_48            (3u << 1)
#define WCNSS_PMU_IRIS_XO_CFG           (1u << 3)
#define WCNSS_PMU_IRIS_XO_EN            (1u << 4)
#define WCNSS_PMU_GC_BUS_MUX_SEL_TOP    (1u << 5)
#define WCNSS_PMU_IRIS_XO_CFG_STS       (1u << 6)
#define WCNSS_PMU_IRIS_RESET            (1u << 7)
#define WCNSS_PMU_IRIS_RESET_STS        (1u << 8)

/* CCU DXE interrupt select register (Pronto) */
#define WCN36XX_CCU_DXE_INT_SELECT      0x10dcU

/* SMEM v11 & RPM MSG RAM (verified on-device by onclite_rpm.c / 0112) */
#define WCNSS_SMEM_PA                   0x86300000ULL
#define WCNSS_SMEM_SIZE                 0x00100000U
#define WCNSS_RPM_MSG_RAM_PA            0x00060000ULL
#define WCNSS_RPM_MSG_RAM_SIZE          0x00008000U
#define WCNSS_SMEM_VERSION7_OFF         0x05cU
#define WCNSS_SMEM_INITIALIZED_OFF      0x0c0U
#define WCNSS_SMEM_TOC_OFF              0x0d0U
#define WCNSS_SMEM_TOC_ENTRIES          512U
#define WCNSS_SMEM_TOC_ENTRY_SZ         16U

/* SMEM item IDs (qcom_smd.c, msm8953.dtsi, smsm.c) */
#define WCNSS_SMEM_SMD_ALLOC_0          13U
#define WCNSS_SMEM_SMD_INFO_BASE_0      14U
#define WCNSS_SMEM_SMD_FIFO_BASE_0      338U
#define WCNSS_SMEM_SMD_ALLOC_1          266U
#define WCNSS_SMEM_SMD_INFO_BASE_1      138U
#define WCNSS_SMEM_SMD_FIFO_BASE_1      202U
/* msm8953.dtsi: qcom,smem = <451>, <431>; smp2p.c: INBOUND=0 (451), OUTBOUND=1 (431) */
#define WCNSS_SMEM_SMP2P_IN             451U            /* slave-kernel <- WCNSS */
#define WCNSS_SMEM_SMP2P_OUT            431U            /* master-kernel -> WCNSS */
#define WCNSS_SMEM_SMSM_STATE           85U
#define WCNSS_SMEM_SMSM_INTR_MASK       333U
#define WCNSS_SMEM_SMSM_SIZE_INFO       419U

/* APCS IPC doorbell (0x0b011008) bits from msm8953.dtsi */
#define WCNSS_APCS_IPC_PA               0x0b011008ULL
#define WCNSS_APCS_IPC_RPM_BIT          0U
#define WCNSS_APCS_IPC_SMD_BIT          17U             /* <&apcs 17> smd-edge */
#define WCNSS_APCS_IPC_SMP2P_BIT        18U             /* <&apcs 18> smp2p-wcnss */
#define WCNSS_APCS_IPC_SMSM_BIT         19U             /* <&apcs 19> smsm wcnss@6 */

/* GIC SPI numbers (reference; polling avoids SPI routing changes) */
#define WCNSS_IRQ_SMD_SPI               142U
#define WCNSS_IRQ_SMP2P_SPI             143U
#define WCNSS_IRQ_SMSM_SPI              144U
#define WCNSS_IRQ_WLAN_TX_SPI           145U
#define WCNSS_IRQ_WLAN_RX_SPI           146U
#define WCNSS_IRQ_WDOG_SPI              149U

/* Firmware ELF segment flags (Qualcomm MDT) */
#define WCNSS_PF_TYPE_MASK              (0x7u << 24)
#define WCNSS_PF_TYPE_HASH              (0x2u << 24)
#define WCNSS_PF_TYPE_HDR               (0x7u << 24)
#define WCNSS_PF_RELOC                  (1u << 27)

/* Stock SCM PIL calls (proven on device by vince_adreno.c) */
#define WCNSS_SCM_PIL_INIT              0x02000201ULL
#define WCNSS_SCM_PIL_MEM_SETUP         0x02000202ULL
#define WCNSS_SCM_PIL_AUTH_RST          0x02000205ULL
#define WCNSS_SCM_PIL_SHUTDOWN          0x02000206ULL
#define WCNSS_SCM_PIL_SUPPORTED         0x02000207ULL
#define WCNSS_ARGS_ONE_VAL              0x01ULL
#define WCNSS_ARGS_TWO_VAL              0x82ULL         /* 1 val + 1 RW buffer */
#define WCNSS_ARGS_THREE_VAL            0x03ULL

/* SMP2P constants (drivers/soc/qcom/smp2p.c) */
#define WCNSS_SMP2P_MAGIC               0x504d5324U     /* "$SMP" */
#define WCNSS_SMP2P_MAX_ENTRIES         16U
#define WCNSS_SMP2P_MAX_NAME            16U
#define WCNSS_SMP2P_FEAT_SSR_ACK        0x1U
#define WCNSS_STATE_FATAL               (1u << 0)
#define WCNSS_STATE_READY               (1u << 1)
#define WCNSS_STATE_HANDOVER            (1u << 2)
#define WCNSS_STATE_STOP_ACK            (1u << 3)

/* SMSM constants (dxe.h / msm8953.dtsi) */
#define WCNSS_SMSM_WLAN_TX_RINGS_EMPTY  (1u << 9)
#define WCNSS_SMSM_WLAN_TX_ENABLE       (1u << 10)
#define WCNSS_SMSM_APPS_ENTRY           0U
#define WCNSS_SMSM_WCNSS_HOST           2U              /* apps=0, modem=1, wcnss=2 */

/* PM8953 regulator rails & RF_CLK2 for WCN3680 (sdm632-fairphone-fp3.dts) */
#define WCNSS_RPM_LDOA_TYPE             0x616f646cU     /* "ldoa" */
#define WCNSS_RPM_CLKA_TYPE             0x616b6c63U     /* "clka" */
#define WCNSS_RPM_KEY_SWEN              0x6e657773U     /* "swen" */
#define WCNSS_RPM_KEY_UV                0x00007675U     /* "uv\0\0" */
#define WCNSS_RPM_KEY_UA                0x00006175U     /* "ua\0\0" */
#define WCNSS_RPM_LDO_VDDPX_DIG         5U              /* 1.8 V */
#define WCNSS_RPM_LDO_VDDXO             7U              /* 1.8 V */
#define WCNSS_RPM_LDO_VDDPA             9U              /* 3.3 V */
#define WCNSS_RPM_LDO_VDDRFA            19U             /* 1.3 V */
#define WCNSS_RPM_RF_CLK2               5U              /* 19.2 MHz XO buf */

/* WCNSS_CTRL SMD protocol (drivers/soc/qcom/wcnss_ctrl.c) */
#define WCNSS_VERSION_REQ               0x01000000U
#define WCNSS_VERSION_RESP              0x01000001U
#define WCNSS_DOWNLOAD_NV_REQ           0x01000002U
#define WCNSS_DOWNLOAD_NV_RESP          0x01000003U
#define WCNSS_CBC_COMPLETE_IND          0x0100000cU
#define WCNSS_ACK_DONE_BOOTING          1U
#define WCNSS_ACK_COLD_BOOTING          2U
#define WCNSS_NV_FRAGMENT_SIZE          3072U

/* DXE register offsets relative to WCNSS_DXE_PA (wcn36xx/dxe.h) */
#define DXE_CSR_RESET                   0x000U
#define DXE_ENCH_ADDR                   0x004U
#define DXE_CH_EN                       0x008U
#define DXE_CH_DONE                     0x00cU
#define DXE_CH_ERR                      0x010U
#define DXE_INT_MASK                    0x018U
#define DXE_INT_SRC_RAW                 0x020U
#define DXE_INT_CLR                     0x030U
#define DXE_INT_ED_CLR                  0x034U
#define DXE_INT_DONE_CLR                0x038U
#define DXE_INT_ERR_CLR                 0x03cU
#define DXE_REG_RESET_VAL               0x5c89U

#define DXE_TX_LOW_OFF                  0x400U
#define DXE_RX_LOW_OFF                  0x440U
#define DXE_RX_HIGH_OFF                 0x4c0U
#define DXE_TX_HIGH_OFF                 0x500U
#define DXE_CH_STATUS_OFF               0x004U
#define DXE_CH_SRC_ADDR_OFF             0x00cU
#define DXE_CH_DEST_ADDR_OFF            0x014U
#define DXE_CH_NEXT_DESC_OFF            0x01cU

#define DXE_CH_STAT_INT_DONE            0x00008000U
#define DXE_CH_STAT_INT_ERR             0x00004000U
#define DXE_CH_STAT_INT_ED              0x00002000U

#define DXE_INT_CH0_TX_L                0x00000001U
#define DXE_INT_CH1_RX_L                0x00000002U
#define DXE_INT_CH3_RX_H                0x00000008U
#define DXE_INT_CH4_TX_H                0x00000010U

#define DXE_CTRL_VLD                    (1u << 0)
#define DXE_CTRL_XTYPE(x)               ((x) << 1)
#define DXE_CTRL_EOP                    (1u << 3)
#define DXE_CTRL_SIQ                    (1u << 5)
#define DXE_CTRL_DIQ                    (1u << 6)
#define DXE_CTRL_PDU_REL                (1u << 8)
#define DXE_CTRL_BTHLD(x)               ((x) << 9)
#define DXE_CTRL_PRIO(x)                ((x) << 13)
#define DXE_CTRL_INT                    (1u << 17)
#define DXE_CTRL_SWAP                   (1u << 20)
#define DXE_CTRL_ENDIAN                 (1u << 21)

#define DXE_CH_CTRL_EN                  (1u << 0)
#define DXE_CH_CTRL_XTYPE(x)            ((x) << 1)
#define DXE_CH_CTRL_EOP                 (1u << 3)
#define DXE_CH_CTRL_SIQ                 (1u << 5)
#define DXE_CH_CTRL_DIQ                 (1u << 6)
#define DXE_CH_CTRL_PDU_REL             (1u << 8)
#define DXE_CH_CTRL_BTHLD(x)            ((x) << 9)
#define DXE_CH_CTRL_PRIO(x)             ((x) << 13)
#define DXE_CH_CTRL_INE_ED              (1u << 17)
#define DXE_CH_CTRL_INE_ERR             (1u << 18)
#define DXE_CH_CTRL_INE_DONE            (1u << 19)
#define DXE_CH_CTRL_EDEN                (1u << 20)
#define DXE_CH_CTRL_EDVEN               (1u << 21)
#define DXE_CH_CTRL_SEL(x)              ((x) << 22)
#define DXE_CH_CTRL_ENDIAN              (1u << 26)
#define DXE_CH_CTRL_SWAP                (1u << 31)

#define DXE_XTYPE_H2B                   2U
#define DXE_XTYPE_B2H                   3U

#define DXE_DESC_CTRL_TX_L              (DXE_CTRL_XTYPE(DXE_XTYPE_H2B) | DXE_CTRL_DIQ | DXE_CTRL_BTHLD(5) | DXE_CTRL_PRIO(4) | DXE_CTRL_INT | DXE_CTRL_SWAP | DXE_CTRL_ENDIAN)
#define DXE_DESC_CTRL_TX_H              (DXE_CTRL_XTYPE(DXE_XTYPE_H2B) | DXE_CTRL_DIQ | DXE_CTRL_BTHLD(7) | DXE_CTRL_PRIO(6) | DXE_CTRL_INT | DXE_CTRL_SWAP | DXE_CTRL_ENDIAN)
#define DXE_DESC_CTRL_RX_L              (DXE_CTRL_VLD | DXE_CTRL_XTYPE(DXE_XTYPE_B2H) | DXE_CTRL_EOP | DXE_CTRL_SIQ | DXE_CTRL_PDU_REL | DXE_CTRL_BTHLD(6) | DXE_CTRL_PRIO(5) | DXE_CTRL_INT | DXE_CTRL_SWAP)
#define DXE_DESC_CTRL_RX_H              (DXE_CTRL_VLD | DXE_CTRL_XTYPE(DXE_XTYPE_B2H) | DXE_CTRL_EOP | DXE_CTRL_SIQ | DXE_CTRL_PDU_REL | DXE_CTRL_BTHLD(8) | DXE_CTRL_PRIO(6) | DXE_CTRL_INT | DXE_CTRL_SWAP)
#define DXE_DESC_CTRL_TX_L_BD           (DXE_CTRL_VLD | DXE_CTRL_XTYPE(DXE_XTYPE_H2B) | DXE_CTRL_DIQ | DXE_CTRL_BTHLD(5) | DXE_CTRL_PRIO(4) | DXE_CTRL_SWAP | DXE_CTRL_ENDIAN)
#define DXE_DESC_CTRL_TX_L_PKT          (DXE_CTRL_VLD | DXE_CTRL_XTYPE(DXE_XTYPE_H2B) | DXE_CTRL_EOP | DXE_CTRL_DIQ | DXE_CTRL_BTHLD(5) | DXE_CTRL_PRIO(4) | DXE_CTRL_INT | DXE_CTRL_SWAP | DXE_CTRL_ENDIAN)
#define DXE_DESC_CTRL_TX_H_BD           (DXE_CTRL_VLD | DXE_CTRL_XTYPE(DXE_XTYPE_H2B) | DXE_CTRL_DIQ | DXE_CTRL_BTHLD(7) | DXE_CTRL_PRIO(6) | DXE_CTRL_SWAP | DXE_CTRL_ENDIAN)
#define DXE_DESC_CTRL_TX_H_PKT          (DXE_CTRL_VLD | DXE_CTRL_XTYPE(DXE_XTYPE_H2B) | DXE_CTRL_EOP | DXE_CTRL_DIQ | DXE_CTRL_BTHLD(7) | DXE_CTRL_PRIO(6) | DXE_CTRL_INT | DXE_CTRL_SWAP | DXE_CTRL_ENDIAN)

#define DXE_CH_DEF_CTL_RX_L             (DXE_CH_CTRL_EN | DXE_CH_CTRL_XTYPE(DXE_XTYPE_B2H) | DXE_CH_CTRL_EOP | DXE_CH_CTRL_SIQ | DXE_CH_CTRL_PDU_REL | DXE_CH_CTRL_BTHLD(6) | DXE_CH_CTRL_PRIO(5) | DXE_CH_CTRL_INE_ED | DXE_CH_CTRL_INE_ERR | DXE_CH_CTRL_INE_DONE | DXE_CH_CTRL_EDEN | DXE_CH_CTRL_EDVEN | DXE_CH_CTRL_SEL(1) | DXE_CH_CTRL_ENDIAN | DXE_CH_CTRL_SWAP)
#define DXE_CH_DEF_CTL_RX_H             (DXE_CH_CTRL_EN | DXE_CH_CTRL_XTYPE(DXE_XTYPE_B2H) | DXE_CH_CTRL_EOP | DXE_CH_CTRL_SIQ | DXE_CH_CTRL_PDU_REL | DXE_CH_CTRL_BTHLD(8) | DXE_CH_CTRL_PRIO(6) | DXE_CH_CTRL_INE_ED | DXE_CH_CTRL_INE_ERR | DXE_CH_CTRL_INE_DONE | DXE_CH_CTRL_EDEN | DXE_CH_CTRL_EDVEN | DXE_CH_CTRL_SEL(3) | DXE_CH_CTRL_ENDIAN | DXE_CH_CTRL_SWAP)
#define DXE_CH_DEF_CTL_TX_H             (DXE_CH_CTRL_EN | DXE_CH_CTRL_XTYPE(DXE_XTYPE_H2B) | DXE_CH_CTRL_EOP | DXE_CH_CTRL_DIQ | DXE_CH_CTRL_PDU_REL | DXE_CH_CTRL_BTHLD(7) | DXE_CH_CTRL_PRIO(6) | DXE_CH_CTRL_INE_ED | DXE_CH_CTRL_INE_ERR | DXE_CH_CTRL_INE_DONE | DXE_CH_CTRL_EDEN | DXE_CH_CTRL_EDVEN | DXE_CH_CTRL_SEL(4) | DXE_CH_CTRL_ENDIAN | DXE_CH_CTRL_SWAP)
#define DXE_CH_DEF_CTL_TX_L             (DXE_CH_CTRL_EN | DXE_CH_CTRL_XTYPE(DXE_XTYPE_H2B) | DXE_CH_CTRL_EOP | DXE_CH_CTRL_DIQ | DXE_CH_CTRL_PDU_REL | DXE_CH_CTRL_BTHLD(5) | DXE_CH_CTRL_PRIO(4) | DXE_CH_CTRL_INE_ED | DXE_CH_CTRL_INE_ERR | DXE_CH_CTRL_INE_DONE | DXE_CH_CTRL_EDEN | DXE_CH_CTRL_EDVEN | DXE_CH_CTRL_SEL(0) | DXE_CH_CTRL_ENDIAN | DXE_CH_CTRL_SWAP)

#define DXE_WQ_TX_PRONTO_V3             0x6U
#define DXE_WQ_RX_LOW                   0xbU
#define DXE_WQ_RX_HIGH                  0x4U
#define DXE_BMU_WQ_TX                   25U
#define DXE_TX_B_WQ_ID                  0xaU
#define DXE_TX_U_WQ_ID                  0x9U
#define DXE_BD_RATE_DATA                0U
#define DXE_BD_RATE_MGMT                2U
#define DXE_BD_RATE_CTRL                3U
#define DXE_BD_CHUNK_SIZE               144U            /* 128 + 16 - (128 % 8) */
#define DXE_PKT_SIZE                    0xf20U
#define DXE_NUM_TX_L                    64U             /* 32 BD+PKT pairs */
#define DXE_NUM_TX_H                    16U             /* 8 BD+PKT pairs */
#define DXE_NUM_RX_L                    64U
#define DXE_NUM_RX_H                    32U

struct wcnss_dxe_desc {
	uint32_t ctrl;
	uint32_t fr_len;
	uint32_t src_addr_l;
	uint32_t dst_addr_l;
	uint32_t phy_next_l;
	uint32_t src_addr_h;
	uint32_t dst_addr_h;
	uint32_t phy_next_h;
} __attribute__((packed));

struct wcnss_pdu {
	uint32_t dpu_fb:8;
	uint32_t adu_fb:8;
	uint32_t pdu_id:16;
	uint32_t tail_pdu_idx:16;
	uint32_t head_pdu_idx:16;
	uint32_t pdu_count:7;
	uint32_t mpdu_data_off:9;
	uint32_t mpdu_header_off:8;
	uint32_t mpdu_header_len:8;
	uint32_t reserved4:8;
	uint32_t tid:4;
	uint32_t bd_ssn:2;
	uint32_t reserved3:2;
	uint32_t mpdu_len:16;
};

struct wcnss_rx_bd {
	uint32_t bdt:2;
	uint32_t ft:1;
	uint32_t dpu_ne:1;
	uint32_t rx_key_id:3;
	uint32_t ub:1;
	uint32_t rmf:1;
	uint32_t uma_bypass:1;
	uint32_t csr11:1;
	uint32_t reserved0:1;
	uint32_t scan_learn:1;
	uint32_t rx_ch:4;
	uint32_t rtsf:1;
	uint32_t bsf:1;
	uint32_t a2hf:1;
	uint32_t st_auf:1;
	uint32_t dpu_sign:3;
	uint32_t dpu_rf:8;
	struct wcnss_pdu pdu;
	uint32_t addr3:8;
	uint32_t addr2:8;
	uint32_t addr1:8;
	uint32_t dpu_desc_idx:8;
	uint32_t rxp_flags:23;
	uint32_t rate_id:9;
	uint32_t phy_stat0;
	uint32_t phy_stat1;
	uint32_t rx_times;
	uint32_t pmi_cmd[6];
	uint32_t reserved7:4;
	uint32_t reorder_slot_id:6;
	uint32_t reorder_fwd_id:6;
	uint32_t reserved6:12;
	uint32_t reorder_code:4;
	uint32_t exp_seq_num:12;
	uint32_t cur_seq_num:12;
	uint32_t rf_band:2;
	uint32_t fr_type_subtype:6;
	uint32_t msdu_size:16;
	uint32_t sub_fr_id:4;
	uint32_t proc_order:4;
	uint32_t reserved9:4;
	uint32_t aef:1;
	uint32_t lsf:1;
	uint32_t esf:1;
	uint32_t asf:1;
};

struct wcnss_tx_bd {
	uint32_t bdt:2;
	uint32_t ft:1;
	uint32_t dpu_ne:1;
	uint32_t fw_tx_comp:1;
	uint32_t tx_comp:1;
	uint32_t reserved1:1;
	uint32_t ub:1;
	uint32_t rmf:1;
	uint32_t reserved0:12;
	uint32_t dpu_sign:3;
	uint32_t dpu_rf:8;
	struct wcnss_pdu pdu;
	uint32_t reserved5:7;
	uint32_t queue_id:5;
	uint32_t bd_rate:2;
	uint32_t ack_policy:2;
	uint32_t sta_index:8;
	uint32_t dpu_desc_idx:8;
	uint32_t tx_bd_sign;
	uint32_t reserved6;
	uint32_t dxe_start_time;
	uint32_t dxe_end_time;
};

/* HAL message IDs (drivers/net/wireless/ath/wcn36xx/hal.h) */
enum {
	HAL_START_REQ = 0,          HAL_START_RSP = 1,
	HAL_STOP_REQ = 2,           HAL_STOP_RSP = 3,
	HAL_INIT_SCAN_REQ = 4,      HAL_INIT_SCAN_RSP = 5,
	HAL_START_SCAN_REQ = 6,     HAL_START_SCAN_RSP = 7,
	HAL_END_SCAN_REQ = 8,       HAL_END_SCAN_RSP = 9,
	HAL_FINISH_SCAN_REQ = 10,   HAL_FINISH_SCAN_RSP = 11,
	HAL_CONFIG_STA_REQ = 12,    HAL_CONFIG_STA_RSP = 13,
	HAL_DELETE_STA_REQ = 14,    HAL_DELETE_STA_RSP = 15,
	HAL_CONFIG_BSS_REQ = 16,    HAL_CONFIG_BSS_RSP = 17,
	HAL_DELETE_BSS_REQ = 18,    HAL_DELETE_BSS_RSP = 19,
	HAL_JOIN_REQ = 20,          HAL_JOIN_RSP = 21,
	HAL_SET_BSSKEY_REQ = 24,    HAL_SET_BSSKEY_RSP = 25,
	HAL_SET_STAKEY_REQ = 26,    HAL_SET_STAKEY_RSP = 27,
	HAL_SET_LINK_ST_REQ = 44,   HAL_SET_LINK_ST_RSP = 45,
	HAL_DOWNLOAD_NV_REQ = 55,   HAL_DOWNLOAD_NV_RSP = 56,
	HAL_DELETE_STA_CONTEXT_IND = 67,
	HAL_ADD_STA_SELF_REQ = 125, HAL_ADD_STA_SELF_RSP = 126,
	HAL_DEL_STA_SELF_REQ = 127, HAL_DEL_STA_SELF_RSP = 128,
	HAL_FEATURE_CAPS_REQ = 175, HAL_FEATURE_CAPS_RSP = 176,
	HAL_OTA_TX_COMPL_IND = 184, /* handled benignly if seen */
};

enum {
	HAL_ED_NONE = 0, HAL_ED_WEP40 = 1, HAL_ED_WEP104 = 2,
	HAL_ED_TKIP = 3, HAL_ED_CCMP = 4,
};

enum {
	HAL_LINK_IDLE = 0, HAL_LINK_PREASSOC = 1, HAL_LINK_POSTASSOC = 2,
};

enum {
	HAL_SYS_MODE_NORMAL = 0, HAL_SYS_MODE_SCAN = 2,
};

enum {
	HAL_KEY_TX_ONLY = 0, HAL_KEY_RX_ONLY = 1, HAL_KEY_TX_RX = 2,
};

#define HAL_MSG_VER0                    0U
#define HAL_MSG_VER1                    1U
#define HAL_VERSION_LEN                 64U
#define HAL_STA_INVALID_IDX             0xffU
#define HAL_BSS_INVALID_IDX             0xffU
#define HAL_NUM_BSSID                   2U
#define HAL_BUF_SIZE                    4096U
#define HAL_CAPS_SIZE                   4U

/* Feature cap bit positions (wcn36xx/firmware.h) */
#define HAL_FEAT_DOT11AC                2U
#define HAL_FEAT_STA_POWERSAVE          13U
#define HAL_FEAT_WLAN_CH144             37U
#define HAL_FEAT_ANTENNA_DIVERSITY      62U

/* Shared HAL structures (packed to match firmware wire layout 1:1) */
struct hal_msg_hdr {
	uint16_t msg_type;
	uint16_t msg_version;
	uint32_t len;
} __attribute__((packed));

struct hal_cfg_tlv {
	uint16_t id;
	uint16_t len;
	uint16_t pad_bytes;
	uint16_t reserve;
	uint32_t val;
} __attribute__((packed));

struct hal_mac_ssid {
	uint8_t length;
	uint8_t ssid[32];
} __attribute__((packed));

struct hal_key_info {
	uint8_t  id;
	uint8_t  unicast;
	uint32_t direction;
	uint8_t  rsc[16];
	uint8_t  pae_role;
	uint16_t length;
	uint8_t  key[32];
} __attribute__((packed));

struct hal_set_sta_key_params {
	uint16_t sta_index;
	uint32_t enc_type;
	uint32_t wep_type;
	uint8_t  def_wep_idx;
	struct hal_key_info key[4];
	uint8_t  single_tid_rc;
} __attribute__((packed));

struct hal_supported_rates_v1 {
	uint32_t op_rate_mode;          /* 7 = STA_11ac */
	uint16_t dsss_rates[4];
	uint16_t ofdm_rates[8];
	uint16_t legacy_rates[3];
	uint16_t reserved;
	uint32_t enhanced_rate_bitmap;
	uint8_t  supported_mcs_set[16];
	uint16_t rx_highest_data_rate;
	uint16_t vht_rx_mcs_map;
	uint16_t vht_rx_highest_data_rate;
	uint16_t vht_tx_mcs_map;
	uint16_t vht_tx_highest_data_rate;
} __attribute__((packed));

struct hal_config_sta_params_v1 {
	uint8_t  bssid[6];
	uint16_t aid;
	uint8_t  type;
	uint8_t  short_preamble_supported;
	uint8_t  mac[6];
	uint16_t listen_interval;
	uint8_t  wmm_enabled;
	uint8_t  ht_capable;
	uint8_t  tx_channel_width_set;
	uint8_t  rifs_mode;
	uint8_t  lsig_txop_protection;
	uint8_t  max_ampdu_size;
	uint8_t  max_ampdu_density;
	uint8_t  max_amsdu_size;
	uint8_t  sgi_40mhz;
	uint8_t  sgi_20mhz;
	uint8_t  rmf;
	uint32_t encrypt_type;
	uint8_t  action;
	uint8_t  uapsd;
	uint8_t  max_sp_len;
	uint8_t  green_field_capable;
	uint32_t mimo_ps;
	uint8_t  delayed_ba_support;
	uint8_t  max_ampdu_duration;
	uint8_t  dsss_cck_mode_40mhz;
	uint8_t  sta_index;
	uint8_t  bssid_index;
	uint8_t  p2p;
	uint8_t  ldpc_bf_bits;
	struct hal_supported_rates_v1 supported_rates;
	uint8_t  vht_capable;
	uint8_t  vht_tx_channel_width_set;
} __attribute__((packed));

struct hal_config_bss_params_v1 {
	uint8_t  bssid[6];
	uint8_t  self_mac_addr[6];
	uint32_t bss_type;
	uint8_t  oper_mode;
	uint32_t nw_type;
	uint8_t  short_slot_time_supported;
	uint8_t  lla_coexist;
	uint8_t  llb_coexist;
	uint8_t  llg_coexist;
	uint8_t  ht20_coexist;
	uint8_t  lln_non_gf_coexist;
	uint8_t  lsig_tx_op_protection_full_support;
	uint8_t  rifs_mode;
	uint16_t beacon_interval;
	uint8_t  dtim_period;
	uint8_t  tx_channel_width_set;
	uint8_t  oper_channel;
	uint8_t  ext_channel;
	uint8_t  reserved;
	struct hal_mac_ssid ssid;
	uint8_t  action;
	uint8_t  rateset_num;
	uint8_t  rateset_rate[12];
	uint8_t  ht;
	uint8_t  obss_prot_enabled;
	uint8_t  rmf;
	uint32_t ht_oper_mode;
	uint8_t  dual_cts_protection;
	uint8_t  max_probe_resp_retry_limit;
	uint8_t  hidden_ssid;
	uint8_t  proxy_probe_resp;
	uint8_t  edca_params_valid;
	uint8_t  acbe[4];
	uint8_t  acbk[4];
	uint8_t  acvi[4];
	uint8_t  acvo[4];
	uint8_t  ext_set_sta_key_param_valid;
	struct hal_set_sta_key_params ext_set_sta_key_param;
	uint8_t  persona;
	uint8_t  spectrum_mgt_enable;
	int8_t   tx_mgmt_power;
	int8_t   max_tx_power;
	struct hal_config_sta_params_v1 sta;
	uint8_t  vht_capable;
	uint8_t  vht_tx_channel_width_set;
} __attribute__((packed));

/* Struct layout safety checks against mainline Linux arm64 ABI */
_Static_assert(sizeof(struct wcnss_dxe_desc) == 32, "DXE descriptor must be 32 B");
_Static_assert(sizeof(struct wcnss_tx_bd) == 40, "TX BD must be 40 B");
_Static_assert(sizeof(struct wcnss_rx_bd) == 76, "RX BD must be 76 B");
_Static_assert(sizeof(struct hal_msg_hdr) == 8, "HAL header must be 8 B");
_Static_assert(sizeof(struct hal_key_info) == 57, "HAL key_info must be 57 B");
_Static_assert(sizeof(struct hal_set_sta_key_params) == 240, "HAL set_sta_key_params must be 240 B");
_Static_assert(sizeof(struct hal_supported_rates_v1) == 66, "HAL supported_rates_v1 must be 66 B");

/* BSS record shared with onclite_wcnss_sta.c (matches topaz_wlan_bss layout) */
struct onclite_wlan_bss {
	uint8_t  bssid[6];
	uint8_t  ssid[32], ssid_length;
	uint16_t frequency;
	int16_t  rssi;
	uint16_t beacon_interval, capability;
	uint32_t age_ms;
	uint16_t elements_length;
	uint8_t  elements[768];
};

#endif /* _ONCLITE_WCNSS_HW_H_ */
