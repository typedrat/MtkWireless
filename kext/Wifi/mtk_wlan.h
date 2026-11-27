//
//  mtk_wlan.h
//  MtkWireless
//
//  C ABI of the Rust Wi-Fi core (rust/mtk-ffi/src/wifi.rs). Keep in sync.
//  Functions return 0 or an errno value.
//

#ifndef mtk_wlan_h
#define mtk_wlan_h

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "mtk_rust.h"

#ifdef __cplusplus
extern "C" {
#endif

/* A block to download: image[offset .. offset + len) to addr, with mode.
 * Always inside the image when the call returns 0. */
typedef struct mtk_wlan_fw_region {
    uint32_t addr;
    uint32_t len;
    uint32_t mode;
    size_t offset;
    uint8_t feature;
    bool download; /* false: RAM region marked not-downloaded, skip it */
} mtk_wlan_fw_region;

typedef struct mtk_wlan_patch_info {
    uint32_t hw_sw_ver;
    uint32_t patch_ver;
    uint32_t regions;
    char build_date[17];
} mtk_wlan_patch_info;

typedef struct mtk_wlan_ram_info {
    uint8_t chip_id;
    uint8_t eco_code;
    uint8_t regions;
    char fw_ver[11];
    char build_date[16];
    uint32_t override_addr; /* for the start-firmware command */
    uint32_t start_option;
} mtk_wlan_ram_info;

int32_t mtk_wlan_patch_parse(const uint8_t *image, size_t len, mtk_wlan_patch_info *info);
int32_t mtk_wlan_patch_region(const uint8_t *image, size_t len, uint32_t index, mtk_wlan_fw_region *out);
int32_t mtk_wlan_ram_parse(const uint8_t *image, size_t len, mtk_wlan_ram_info *info);
int32_t mtk_wlan_ram_region(const uint8_t *image, size_t len, uint32_t index, mtk_wlan_fw_region *out);

/* Optional diagnostic release features; independent of RAM download parsing.
 * CNM is a firmware offload flag, not proof of simultaneous physical radios.
 * Return 0 with present=false for absent metadata/feature; EINVAL for malformed
 * metadata or NULL out. Output is cleared on error. Duplicate feature records
 * and feature payloads other than the documented 16 bytes are malformed. */
#define MTK_WLAN_FW_CAP_CNM 0x80
typedef struct mtk_wlan_fw_features {
    bool present;
    uint8_t segment;
    uint8_t flags;
} mtk_wlan_fw_features;
int32_t mtk_wlan_ram_features(const uint8_t *image, size_t len, mtk_wlan_fw_features *out);

/* Raw MT_NIC_CAP_PHY payload, without the TLV header. At least 12 bytes are
 * required; trailing extension bytes are ignored. Values are neither clamped
 * nor normalized, and dbdc/hw_path do not prove simultaneous RF capability.
 * Return EINVAL for malformed input or NULL out; clear output on error. */
typedef struct mtk_wlan_phy_caps {
    uint8_t ht;
    uint8_t vht;
    uint8_t band_5ghz;
    uint8_t max_bw;
    uint8_t nss;
    uint8_t dbdc;
    uint8_t tx_ldpc;
    uint8_t rx_ldpc;
    uint8_t tx_stbc;
    uint8_t rx_stbc;
    uint8_t hw_path;
    uint8_t he;
} mtk_wlan_phy_caps;
int32_t mtk_wlan_phy_caps_parse(const uint8_t *payload, size_t len, mtk_wlan_phy_caps *out);
#ifdef __cplusplus
static_assert(sizeof(mtk_wlan_fw_features) == 3, "firmware feature Rust ABI");
static_assert(offsetof(mtk_wlan_fw_features, present) == 0, "firmware present offset");
static_assert(offsetof(mtk_wlan_fw_features, segment) == 1, "firmware segment offset");
static_assert(offsetof(mtk_wlan_fw_features, flags) == 2, "firmware flags offset");
static_assert(sizeof(mtk_wlan_phy_caps) == 12, "PHY capability Rust ABI");
static_assert(offsetof(mtk_wlan_phy_caps, ht) == 0, "PHY HT offset");
static_assert(offsetof(mtk_wlan_phy_caps, vht) == 1, "PHY VHT offset");
static_assert(offsetof(mtk_wlan_phy_caps, band_5ghz) == 2, "PHY 5 GHz offset");
static_assert(offsetof(mtk_wlan_phy_caps, max_bw) == 3, "PHY bandwidth offset");
static_assert(offsetof(mtk_wlan_phy_caps, nss) == 4, "PHY NSS offset");
static_assert(offsetof(mtk_wlan_phy_caps, dbdc) == 5, "PHY DBDC offset");
static_assert(offsetof(mtk_wlan_phy_caps, tx_ldpc) == 6, "PHY TX LDPC offset");
static_assert(offsetof(mtk_wlan_phy_caps, rx_ldpc) == 7, "PHY RX LDPC offset");
static_assert(offsetof(mtk_wlan_phy_caps, tx_stbc) == 8, "PHY TX STBC offset");
static_assert(offsetof(mtk_wlan_phy_caps, rx_stbc) == 9, "PHY RX STBC offset");
static_assert(offsetof(mtk_wlan_phy_caps, hw_path) == 10, "PHY hardware path offset");
static_assert(offsetof(mtk_wlan_phy_caps, he) == 11, "PHY HE offset");
#endif

/* Tahoe WCL scan targets, parsed with mtk_common::Reader. */
#define MTK_WLAN_SCAN_MAX_SSIDS 10
typedef struct mtk_wlan_scan_ssids {
    uint8_t count;
    uint8_t lengths[MTK_WLAN_SCAN_MAX_SSIDS];
    uint8_t ssids[MTK_WLAN_SCAN_MAX_SSIDS][32];
    bool wildcard;
} mtk_wlan_scan_ssids;
int32_t mtk_wlan_scan_ssids_parse(const uint8_t *request, size_t len,
                                 mtk_wlan_scan_ssids *out);
#ifdef __cplusplus
static_assert(sizeof(mtk_wlan_scan_ssids) == 332, "scan SSID Rust ABI");
static_assert(offsetof(mtk_wlan_scan_ssids, ssids) == 11, "scan SSID offset");
static_assert(offsetof(mtk_wlan_scan_ssids, wildcard) == 331, "scan wildcard offset");
#endif

/* Key-free plaintext RX observation before STA address/replay filtering. */
typedef struct mtk_wlan_eapol_observation {
    uint8_t receiver[6], transmitter[6];
    uint16_t info, data_length;
} mtk_wlan_eapol_observation;
int32_t mtk_wlan_eapol_observe(const uint8_t *frame, size_t len,
                              mtk_wlan_eapol_observation *out);
#ifdef __cplusplus
static_assert(sizeof(mtk_wlan_eapol_observation) == 16, "EAPOL observation ABI");
static_assert(offsetof(mtk_wlan_eapol_observation, info) == 12, "EAPOL info ABI");
#endif

/* RX descriptor (rust/mtk-wlan/src/connac2/rxd.rs). */
enum mtk_wlan_rx_drop {
    MTK_WLAN_RX_OK = 0,
    MTK_WLAN_RX_SHORT_RXD = 1,
    MTK_WLAN_RX_BAND_IDX = 2,
    MTK_WLAN_RX_AMSDU_ERR = 3,
    MTK_WLAN_RX_HDR_TRANS = 4,
    MTK_WLAN_RX_ICV = 5,
    MTK_WLAN_RX_FCS = 6,
    MTK_WLAN_RX_TKIP_MIC = 7,
    MTK_WLAN_RX_MAX_LEN = 8,
    MTK_WLAN_RX_SHORT_GROUPS = 9,
    MTK_WLAN_RX_SHORT_80211 = 10,
};

typedef struct mtk_wlan_rx_info {
    uint32_t rxd[5];
    size_t hdr_gap; /* descriptor + padding before the 802.11 header */
    uint32_t rate;  /* P-RXV word 0, 0 without group 3 */
    uint16_t wlan_idx;
    uint8_t channel;
    bool unicast;
    bool hw_decrypted;
    bool has_rssi;
    int8_t rssi;
} mtk_wlan_rx_info;

/* 0 or a drop reason. On success hdr_gap + 16 <= len. */
uint32_t mtk_wlan_rx_parse(const uint8_t *frame, size_t len, uint8_t num_streams,
                           uint32_t antenna_mask, mtk_wlan_rx_info *info);
const char *mtk_wlan_rx_drop_name(uint32_t reason);

/* RX ring packet class (rust/mtk-wlan/src/connac2/event.rs). PKT_TYPE_*
 * values; an RX event with flag 1 is reported as PKT_TYPE_NORMAL_MCU.
 * false for packets shorter than one dword. */
bool mtk_wlan_rx_classify(const uint8_t *packet, size_t len, uint32_t *kind, uint32_t *flag,
                          uint32_t *rxd0);
/* 8-dword TX status records in a TXS packet of len bytes (from dword 2). */
size_t mtk_wlan_txs_records(size_t len);
/* Bounded raw TXS observation. NO token/session/peer-incarnation identity.
 * rate/errors/sequence are raw decoded fields; format 0/1 is MPDU, 2/3 PPDU.
 * Keep in sync with connac2::event::TxStatus (44 bytes, 4-byte alignment). */
typedef struct mtk_wlan_tx_status {
    uint32_t raw[8];
    uint32_t errors; /* raw[0] & 0x00070000 */
    uint16_t rate;   /* raw[0] & 0x3fff, NOT the requested TXD6 rate */
    uint16_t wcid;
    uint16_t sequence;
    uint8_t pid;
    uint8_t format;
} mtk_wlan_tx_status;
/* False clears out. At least 32 bytes are required, trailing bytes ignored. */
bool mtk_wlan_txs_parse(const uint8_t *record, size_t len, mtk_wlan_tx_status *out);

/* MSDUs released by a TXRX_NOTIFY packet. */
typedef struct mtk_wlan_tx_free_iter {
    const uint8_t *words;
    size_t len;
    size_t index;
    size_t count;
} mtk_wlan_tx_free_iter;
typedef struct mtk_wlan_tx_freed {
    uint16_t msdu; /* still range-check against the TXWI table */
    uint8_t status; /* 0 = acknowledged */
    uint16_t count; /* transmissions */
    uint32_t raw;
} mtk_wlan_tx_freed;
void mtk_wlan_tx_free_begin(const uint8_t *packet, size_t len, mtk_wlan_tx_free_iter *it);
bool mtk_wlan_tx_free_next(mtk_wlan_tx_free_iter *it, mtk_wlan_tx_freed *out);

/* WFDMA values read from the hardware (rust/mtk-wlan/src/connac2/dma.rs). */
bool mtk_wlan_dma_hw_index(uint32_t raw, uint32_t count, uint32_t *out);
bool mtk_wlan_dma_rx_segment(uint32_t ctrl, uint32_t capacity, uint32_t *len, bool *last);

/* Connac3 (MT7925 / MT7927) descriptors and MCU events
 * (rust/mtk-ffi/src/connac3.rs, rust/mtk-wlan/src/connac3). */

/* RX descriptor: 8 fixed dwords. Drop codes are mtk_wlan_rx_drop; band 1 is
 * the 5/6 GHz band of a DBDC chip, not an error. rate/rate_mode are P-RXV
 * words 0 and 2 (0 without group 3). */
typedef struct mtk_wlan_c3_rx_info {
    uint32_t rxd[8];
    size_t hdr_gap;
    uint32_t rate;
    uint32_t rate_mode;
    uint16_t wlan_idx;
    uint8_t channel;  /* 6 GHz channel n as 181 + (n - 1) / 4 */
    uint8_t band;
    uint8_t amsdu;    /* RXD4 payload format: 3 first, 2 middle, 1 last */
    uint8_t key_id;
    bool unicast;
    bool hw_decrypted;
    bool ccmp_frag;   /* decrypted CCMP fragment: reinsert the IV */
    bool has_rssi;
    int8_t rssi;
} mtk_wlan_c3_rx_info;
uint32_t mtk_wlan_c3_rx_parse(const uint8_t *frame, size_t len, uint8_t num_streams,
                              uint32_t antenna_mask, mtk_wlan_c3_rx_info *info);

/* Like mtk_wlan_rx_classify; a frame forwarded by the MCU (software type
 * 0x3801) is reported as PKT_TYPE_NORMAL_MCU. */
bool mtk_wlan_c3_rx_classify(const uint8_t *packet, size_t len, uint32_t *kind,
                             uint32_t *flag, uint32_t *rxd0);

/* PCIe TXS packet: 4-dword header, then 12-dword records. raw[] in
 * mtk_wlan_tx_status keeps a record's first 8 dwords; wcid is 12 bits. */
#define MTK_WLAN_C3_TXS_HEADER 16
#define MTK_WLAN_C3_TXS_RECORD 48
size_t mtk_wlan_c3_txs_records(size_t len);
bool mtk_wlan_c3_txs_parse(const uint8_t *record, size_t len, mtk_wlan_tx_status *out);

/* Version-4 TXRX_NOTIFY: tokens with the station (wcid, 0xffff before any)
 * and the retry count/status of the last HEADER word. */
typedef struct mtk_wlan_c3_tx_free_iter {
    const uint8_t *words;
    size_t len;
    size_t offset, remaining;
    uint16_t wcid;
    uint8_t status, count;
    bool pending;
    uint16_t pending_msdu;
    uint32_t pending_raw;
} mtk_wlan_c3_tx_free_iter;
typedef struct mtk_wlan_c3_tx_freed {
    uint16_t msdu; /* still range-check against the TXWI table */
    uint16_t wcid;
    uint8_t status; /* 0 = acknowledged */
    uint8_t count;  /* transmissions */
    uint32_t raw;
} mtk_wlan_c3_tx_freed;
void mtk_wlan_c3_tx_free_begin(const uint8_t *packet, size_t len, mtk_wlan_c3_tx_free_iter *it);
bool mtk_wlan_c3_tx_free_next(mtk_wlan_c3_tx_free_iter *it, mtk_wlan_c3_tx_freed *out);

/* TX descriptor fields; mtk_wlan_c3_txd_build writes 32 bytes, LE. The
 * fixed rate is a rate-table index (MT_WTBL_ITCR), not a rate. Policy such
 * as BA_DISABLE on fixed-rate frames is the caller's. */
typedef struct mtk_wlan_c3_txd {
    uint32_t frame_len; /* after the TXD, 802.11 header included */
    uint16_t wlan_idx;
    uint16_t seq;
    uint8_t queue, own_mac, band, hdr_len, tid, frame_type, subtype;
    uint8_t fixed_rate, pid, tx_count;
    bool has_fixed_rate, has_seq, protect, bip, no_ack, multicast, hw_amsdu;
    bool ba_disable, power_mgmt, tx_status, dis_mat;
} mtk_wlan_c3_txd;
int32_t mtk_wlan_c3_txd_build(const mtk_wlan_c3_txd *params, uint8_t out[32]);

/* MCU event header (8 RXD dwords + 12 bytes). */
typedef struct mtk_wlan_c3_event {
    uint8_t eid, ext_eid, seq, option, s2d_index;
    bool unsolicited;
    size_t payload_offset, payload_len;
} mtk_wlan_c3_event;
int32_t mtk_wlan_c3_event_parse(const uint8_t *packet, size_t len, mtk_wlan_c3_event *out);
/* 0 with *status, 35 (EAGAIN) for a response to another command. */
int32_t mtk_wlan_c3_uni_status(const uint8_t *packet, size_t len, uint16_t cid,
                               uint32_t *status);

#ifdef __cplusplus
static_assert(sizeof(mtk_wlan_c3_rx_info) == 64, "Connac3 RX info ABI");
static_assert(offsetof(mtk_wlan_c3_rx_info, hdr_gap) == 32, "Connac3 RX hdr_gap");
static_assert(offsetof(mtk_wlan_c3_rx_info, rate_mode) == 44, "Connac3 RX rate_mode");
static_assert(offsetof(mtk_wlan_c3_rx_info, rssi) == 58, "Connac3 RX rssi");
static_assert(sizeof(mtk_wlan_c3_tx_free_iter) == 48, "Connac3 TX-free iterator ABI");
static_assert(sizeof(mtk_wlan_c3_tx_freed) == 12, "Connac3 TX-free entry ABI");
static_assert(sizeof(mtk_wlan_c3_txd) == 32, "Connac3 TXD params ABI");
static_assert(offsetof(mtk_wlan_c3_txd, has_fixed_rate) == 18, "Connac3 TXD flags");
static_assert(sizeof(mtk_wlan_c3_event) == 24, "Connac3 event ABI");
static_assert(offsetof(mtk_wlan_c3_event, payload_offset) == 8, "Connac3 event payload");
#endif

/* Connac3 MCU commands and event payloads (rust/mtk-ffi/src/connac3/mcu_ffi.rs,
 * rust/mtk-wlan/src/connac3/mcu). The values below are checked against the
 * Rust constants by a unit test that reads this header.
 *
 * Builders write one UNI command body into buf[0 .. cap) and return 0 with
 * *written set, 28 (ENOSPC) when cap is too small, or EINVAL for NULL or
 * out-of-range parameters. On error *written is 0 and buf[0 .. cap) is
 * zeroed. A NULL buffer is accepted only with cap 0. */

#define MTK_WLAN_C3_EVENT_HEADER 44 /* event payload starts here */

/* Unified command ids (MCU_UNI_CMD_*). */
#define MTK_WLAN_C3_CID_DEV_INFO_UPDATE 0x01
#define MTK_WLAN_C3_CID_BSS_INFO_UPDATE 0x02
#define MTK_WLAN_C3_CID_STA_REC_UPDATE 0x03
#define MTK_WLAN_C3_CID_EDCA_UPDATE 0x04
#define MTK_WLAN_C3_CID_SUSPEND 0x05
#define MTK_WLAN_C3_CID_OFFLOAD 0x06
#define MTK_WLAN_C3_CID_HIF_CTRL 0x07
#define MTK_WLAN_C3_CID_BAND_CONFIG 0x08
#define MTK_WLAN_C3_CID_WSYS_CONFIG 0x0b
#define MTK_WLAN_C3_CID_REG_ACCESS 0x0d
#define MTK_WLAN_C3_CID_CHIP_CONFIG 0x0e
#define MTK_WLAN_C3_CID_POWER_CTRL 0x0f
#define MTK_WLAN_C3_CID_SET_DOMAIN_INFO 0x15
#define MTK_WLAN_C3_CID_SCAN_REQ 0x16
#define MTK_WLAN_C3_CID_SNIFFER 0x24
#define MTK_WLAN_C3_CID_ROC 0x27
#define MTK_WLAN_C3_CID_SET_DBDC_PARMS 0x28
#define MTK_WLAN_C3_CID_TXPOWER 0x2b
#define MTK_WLAN_C3_CID_SET_POWER_LIMIT 0x2c
#define MTK_WLAN_C3_CID_EFUSE_CTRL 0x2d
#define MTK_WLAN_C3_CID_THERMAL 0x35
#define MTK_WLAN_C3_CID_RSSI_MONITOR 0x41
#define MTK_WLAN_C3_CID_RADIO_STATUS 0x80

/* Unified event ids (MCU_UNI_EVENT_*), mtk_wlan_c3_event.eid. */
#define MTK_WLAN_C3_EID_RESULT 0x01
#define MTK_WLAN_C3_EID_HIF_CTRL 0x03
#define MTK_WLAN_C3_EID_FW_LOG_2_HOST 0x04
#define MTK_WLAN_C3_EID_ACCESS_REG 0x06
#define MTK_WLAN_C3_EID_IE_COUNTDOWN 0x09
#define MTK_WLAN_C3_EID_COREDUMP 0x0a
#define MTK_WLAN_C3_EID_BSS_BEACON_LOSS 0x0c
#define MTK_WLAN_C3_EID_SCAN_DONE 0x0e
#define MTK_WLAN_C3_EID_RDD_REPORT 0x11
#define MTK_WLAN_C3_EID_ROC 0x27
#define MTK_WLAN_C3_EID_MBMC 0x28
#define MTK_WLAN_C3_EID_TX_DONE 0x2d
#define MTK_WLAN_C3_EID_THERMAL 0x35
#define MTK_WLAN_C3_EID_RSSI_MONITOR 0x41
#define MTK_WLAN_C3_EID_NIC_CAPAB 0x43
#define MTK_WLAN_C3_EID_NAN 0x56
#define MTK_WLAN_C3_EID_WED_RRO 0x57
#define MTK_WLAN_C3_EID_PER_STA_INFO 0x6d
#define MTK_WLAN_C3_EID_ALL_STA_INFO 0x6e

/* Cipher ids of the BSS and key commands. */
#define MTK_WLAN_C3_CIPHER_NONE 0
#define MTK_WLAN_C3_CIPHER_WEP40 1
#define MTK_WLAN_C3_CIPHER_TKIP 2
#define MTK_WLAN_C3_CIPHER_AES_CCMP 4
#define MTK_WLAN_C3_CIPHER_WEP104 5
#define MTK_WLAN_C3_CIPHER_BIP_CMAC_128 6
#define MTK_WLAN_C3_CIPHER_WEP128 7
#define MTK_WLAN_C3_CIPHER_WAPI 8
#define MTK_WLAN_C3_CIPHER_CCMP_256 10
#define MTK_WLAN_C3_CIPHER_GCMP 11
#define MTK_WLAN_C3_CIPHER_GCMP_256 12

/* Two band numberings. BAND_*: net80211 order, used by the STA, scan, ROC
 * and power commands. FW_BAND_*: firmware code, the band of the BSS,
 * channel and sniffer parameters and of every helper taking "band" below
 * unless it says otherwise. */
#define MTK_WLAN_C3_BAND_2GHZ 0
#define MTK_WLAN_C3_BAND_5GHZ 1
#define MTK_WLAN_C3_BAND_6GHZ 2
#define MTK_WLAN_C3_FW_BAND_2GHZ 1
#define MTK_WLAN_C3_FW_BAND_5GHZ 2
#define MTK_WLAN_C3_FW_BAND_6GHZ 3

/* Channel width (CMD_CBW_*): channel/sniffer width and ROC width. */
#define MTK_WLAN_C3_WIDTH_20 0
#define MTK_WLAN_C3_WIDTH_40 1
#define MTK_WLAN_C3_WIDTH_80 2
#define MTK_WLAN_C3_WIDTH_160 3
#define MTK_WLAN_C3_WIDTH_10 4
#define MTK_WLAN_C3_WIDTH_5 5
#define MTK_WLAN_C3_WIDTH_80P80 6
#define MTK_WLAN_C3_WIDTH_320 7

/* Device-wide control. */
#define MTK_WLAN_C3_HIF_SDIO 0
#define MTK_WLAN_C3_HIF_USB 1
#define MTK_WLAN_C3_HIF_PCIE 2
#define MTK_WLAN_C3_FIF_FCSFAIL 0x4
#define MTK_WLAN_C3_FIF_CONTROL 0x20
#define MTK_WLAN_C3_FIF_OTHER_BSS 0x40
#define MTK_WLAN_C3_FIF_ENABLE 0x80000000u
#define MTK_WLAN_C3_BIT_OP_SET 1
#define MTK_WLAN_C3_BIT_OP_CLR 2
#define MTK_WLAN_C3_RFCR_DROP_OTHER_BEACON 0x800
#define MTK_WLAN_C3_RTS_THRESH_DEFAULT 0x92b
#define MTK_WLAN_C3_THERMAL_PROTECT_MSGS 2

uint8_t mtk_wlan_c3_uni_option(uint16_t cid, bool query); /* TXD option byte */
bool mtk_wlan_c3_expects_response(uint16_t cid);
int32_t mtk_wlan_c3_dbdc(bool enable, uint8_t *buf, size_t cap, size_t *written);

/* band: MTK_WLAN_C3_FW_BAND_*, or 0 for no channel. */
int32_t mtk_wlan_c3_sniffer_band_idx(bool mt7927, uint8_t band, uint8_t *out);
int32_t mtk_wlan_c3_sniffer_enable(uint8_t band_idx, bool enable, uint8_t *buf, size_t cap,
                                   size_t *written);
typedef struct mtk_wlan_c3_sniffer_params {
    bool mt7927;
    uint8_t band, width; /* FW_BAND_*, WIDTH_* */
    uint8_t control_channel, center_channel;
    uint8_t center_channel2; /* 0 when none */
} mtk_wlan_c3_sniffer_params;
int32_t mtk_wlan_c3_sniffer_config(const mtk_wlan_c3_sniffer_params *p, uint8_t *buf,
                                   size_t cap, size_t *written);
/* fif nonzero: FIF_* flags; 0: set/clear bit_map register bits per bit_op. */
int32_t mtk_wlan_c3_rx_filter(uint8_t band_idx, uint32_t fif, uint8_t bit_op, uint32_t bit_map,
                              uint8_t *buf, size_t cap, size_t *written);
int32_t mtk_wlan_c3_rx_filter_bits(uint8_t band_idx, uint8_t bit_op, uint32_t bit_map,
                                   uint8_t *buf, size_t cap, size_t *written);
int32_t mtk_wlan_c3_rts_thresh(uint8_t band_idx, uint32_t len_thresh, uint8_t *buf, size_t cap,
                               size_t *written);
int32_t mtk_wlan_c3_radio_enable(uint8_t band_idx, bool enable, uint8_t *buf, size_t cap,
                                 size_t *written);
/* cmd without its NUL; at most 319 bytes, none of them NUL. */
int32_t mtk_wlan_c3_chip_config(const uint8_t *cmd, size_t cmd_len, uint8_t *buf, size_t cap,
                                size_t *written);
int32_t mtk_wlan_c3_deep_sleep(bool enable, uint8_t *buf, size_t cap, size_t *written);
/* Chip config index (< THERMAL_PROTECT_MSGS): 2.4 GHz, then 5 GHz. */
int32_t mtk_wlan_c3_thermal_protect(uint32_t index, uint8_t *buf, size_t cap, size_t *written);
/* Not acknowledged; completion is an EID_HIF_CTRL event. */
int32_t mtk_wlan_c3_hif_ctrl(uint8_t hif_type, bool suspend, uint8_t *buf, size_t cap,
                             size_t *written);
int32_t mtk_wlan_c3_fw_log(uint8_t ctrl_value, uint8_t *buf, size_t cap, size_t *written);
int32_t mtk_wlan_c3_eeprom_efuse(uint8_t *buf, size_t cap, size_t *written);
/* EFUSE_CTRL query (send as a query) for the 16-byte block holding offset;
 * parse_eeprom_read takes that response's payload and the same offset. */
int32_t mtk_wlan_c3_eeprom_read(uint32_t offset, uint8_t *buf, size_t cap, size_t *written);
int32_t mtk_wlan_c3_parse_eeprom_read(const uint8_t *payload, size_t len, uint32_t offset,
                                      uint8_t *out);

/* Device and BSS. band_idx is per-link firmware state: BAND_IDX_AUTO on
 * MT7925, mtk_wlan_c3_initial_band_idx on MT7927, then the dbdc_band of
 * each JOIN ROC grant. */
#define MTK_WLAN_C3_BAND_IDX_AUTO 0xff
#define MTK_WLAN_C3_STATUS_WLAN_FAILURE 0xc0000001u /* harmless on deactivation */
#define MTK_WLAN_C3_BSS_INFO_MAX 156
#define MTK_WLAN_C3_PS_STATE_AWAKE 0
#define MTK_WLAN_C3_PS_STATE_STATIC 1
#define MTK_WLAN_C3_PS_STATE_DYNAMIC 2
#define MTK_WLAN_C3_PS_STATE_TWT_ENTER 3
#define MTK_WLAN_C3_PS_STATE_TWT_LEAVE 4
/* mtk_wlan_c3_edca_params.ac index (mac80211 order). */
#define MTK_WLAN_C3_AC_VO 0
#define MTK_WLAN_C3_AC_VI 1
#define MTK_WLAN_C3_AC_BE 2
#define MTK_WLAN_C3_AC_BK 3

typedef struct mtk_wlan_c3_dev_params {
    uint8_t bss_idx, omac_idx, band_idx, wmm_idx;
    uint8_t link_idx; /* 0 without MLO */
    uint16_t wlan_idx; /* the interface's own WCID */
    uint8_t own_addr[6];
    bool active;
} mtk_wlan_c3_dev_params;
/* The two command ids of interface up (active) or down, in send order. */
int32_t mtk_wlan_c3_add_dev_order(bool active, uint16_t out[2]);
int32_t mtk_wlan_c3_dev_info(const mtk_wlan_c3_dev_params *p, uint8_t *buf, size_t cap,
                             size_t *written);
int32_t mtk_wlan_c3_dev_bss_basic(const mtk_wlan_c3_dev_params *p, uint8_t *buf, size_t cap,
                                  size_t *written);
/* MLD station removal: del_dev_bss_basic, then del_dev_info. */
int32_t mtk_wlan_c3_del_dev_bss_basic(const mtk_wlan_c3_dev_params *p, uint8_t *buf, size_t cap,
                                      size_t *written);
int32_t mtk_wlan_c3_del_dev_info(const mtk_wlan_c3_dev_params *p, uint8_t *buf, size_t cap,
                                 size_t *written);

int32_t mtk_wlan_c3_phy_mode(uint8_t band, bool ht, bool vht, bool he, uint8_t *out);
int32_t mtk_wlan_c3_phy_mode_ext(uint8_t band, bool he_6ghz, bool eht, uint8_t *out);
/* Microseconds; short_slot as mac80211's use_short_slot. */
int32_t mtk_wlan_c3_slot_time(uint8_t band, bool short_slot, uint16_t *out);
int32_t mtk_wlan_c3_initial_band_idx(uint8_t band, bool mt7927, uint8_t *out);

typedef struct mtk_wlan_c3_channel_params {
    uint8_t band, width; /* FW_BAND_*, WIDTH_* */
    uint8_t control_channel;
    uint8_t center_channel;  /* of the first segment for 80+80 */
    uint8_t center_channel2; /* sent only for 80+80 and 320 MHz */
    uint8_t streams;
} mtk_wlan_c3_channel_params;

typedef struct mtk_wlan_c3_bss_params {
    uint8_t bss_idx, omac_idx, band_idx, wmm_idx;
    uint8_t bssid[6], own_addr[6];
    uint16_t bmc_wlan_idx;
    uint16_t sta_wlan_idx; /* the AP's WCID, bmc_wlan_idx before it exists */
    uint16_t beacon_interval; /* TU */
    uint8_t dtim_period;
    bool connected;
    mtk_wlan_c3_channel_params channel;
    /* The AP's negotiated modes once it is a station, else our own. */
    bool ht, vht, he, eht, he_6ghz, qos;
    uint8_t cipher;       /* pairwise CIPHER_*, NONE until a key is set */
    uint8_t bmc_rate_idx; /* fixed-rate entry for broadcast/multicast */
    uint16_t slot_time;   /* mtk_wlan_c3_slot_time */
    uint8_t he_pe_duration; /* 0: default 4 */
    uint16_t he_rts_thres;  /* 0: default 1023 */
    uint16_t he_max_nss_mcs[3]; /* 80, 160, 80+80 MHz */
    bool bss_color_enabled;
    uint8_t bss_color, bssid_indicator, bssid_index;
} mtk_wlan_c3_bss_params;
int32_t mtk_wlan_c3_bss_info(const mtk_wlan_c3_bss_params *p, uint8_t *buf, size_t cap,
                             size_t *written);
int32_t mtk_wlan_c3_chctx(uint8_t bss_idx, const mtk_wlan_c3_channel_params *c, uint8_t *buf,
                          size_t cap, size_t *written);

/* Microseconds; a time applies only with its *_valid flag. */
typedef struct mtk_wlan_c3_ifs_params {
    bool slot_valid, sifs_valid, rifs_valid, eifs_valid, eifs_cck_valid;
    uint16_t slot_time, sifs_time, rifs_time, eifs_time, eifs_cck_time;
} mtk_wlan_c3_ifs_params;
int32_t mtk_wlan_c3_timing(uint8_t bss_idx, const mtk_wlan_c3_ifs_params *p, uint8_t *buf,
                           size_t cap, size_t *written);
int32_t mtk_wlan_c3_bss_ps(uint8_t bss_idx, uint8_t state, uint8_t *buf, size_t cap,
                           size_t *written);
int32_t mtk_wlan_c3_bss_bcnft(uint8_t bss_idx, uint16_t beacon_interval, uint8_t dtim_period,
                              uint8_t *buf, size_t cap, size_t *written);
int32_t mtk_wlan_c3_bss_pm_disable(uint8_t bss_idx, uint8_t *buf, size_t cap, size_t *written);

typedef struct mtk_wlan_c3_edca_ac {
    uint8_t aifs;
    uint16_t cw_min, cw_max; /* 2^n - 1; 0 sends 2^5 / 2^10 */
    uint16_t txop;           /* 32 us units */
} mtk_wlan_c3_edca_ac;
typedef struct mtk_wlan_c3_edca_params {
    uint8_t bss_idx;
    mtk_wlan_c3_edca_ac ac[4]; /* by AC_* */
} mtk_wlan_c3_edca_params;
int32_t mtk_wlan_c3_edca(const mtk_wlan_c3_edca_params *p, uint8_t *buf, size_t cap,
                         size_t *written);
/* ac[] index of a net80211 WME_AC_*. */
int32_t mtk_wlan_c3_edca_queue(uint8_t wme_ac, uint8_t *out);

/* STA_REC_UPDATE bodies. */
#define MTK_WLAN_C3_STA_INFO_STATE_NONE 0
#define MTK_WLAN_C3_STA_INFO_STATE_AUTH 1
#define MTK_WLAN_C3_STA_INFO_STATE_ASSOC 2
#define MTK_WLAN_C3_RX_BW_20 0
#define MTK_WLAN_C3_RX_BW_40 1
#define MTK_WLAN_C3_RX_BW_80 2
#define MTK_WLAN_C3_RX_BW_160 3
#define MTK_WLAN_C3_WLAN_IDX_MAX 0x7ff
#define MTK_WLAN_C3_MUAR_IDX_OWN 0x0e /* the interface's own (group key) record */

/* A peer's capabilities as negotiated for the link; a block is ignored
 * without its flag. Legacy rate bitmaps: 2.4 GHz 1, 2, 5.5, 11, then 6-54
 * Mb/s; 5/6 GHz 6-54 Mb/s. */
typedef struct mtk_wlan_c3_sta_rec_params {
    uint8_t bss_idx;
    uint16_t wlan_idx;
    uint8_t muar_idx; /* interface omac_idx */
    uint8_t state;    /* STA_INFO_STATE_* */
    bool p2p;         /* we are a P2P client, the peer a GO */
    uint16_t aid;
    uint8_t peer_addr[6];
    bool qos;
    uint8_t band; /* BAND_* */
    uint16_t basic_rates, supp_rates;
    bool ht;
    uint16_t ht_cap;
    uint8_t ht_ampdu_factor, ht_ampdu_density;
    uint8_t ht_rx_mcs[10];
    bool vht;
    uint32_t vht_cap;
    uint16_t vht_rx_mcs_map, vht_tx_mcs_map;
    bool he;
    uint8_t he_mac_cap[6], he_phy_cap[11];
    uint16_t he_rx_mcs_80, he_rx_mcs_160, he_rx_mcs_80p80;
    uint16_t he_6ghz_capa; /* 0 when absent; ignored off 6 GHz */
    uint8_t bandwidth;     /* RX_BW_* */
    uint8_t rx_nss;        /* 1-8 */
    uint16_t max_amsdu_len; /* bytes, 0 for none */
    bool to_ds, from_ds, rx_hdr_trans;
} mtk_wlan_c3_sta_rec_params;
int32_t mtk_wlan_c3_sta_rec_update(const mtk_wlan_c3_sta_rec_params *p, uint8_t *buf, size_t cap,
                                   size_t *written);

typedef struct mtk_wlan_c3_sta_remove_params {
    uint8_t bss_idx;
    uint16_t wlan_idx;
    uint8_t muar_idx;
} mtk_wlan_c3_sta_remove_params;
int32_t mtk_wlan_c3_sta_rec_remove(const mtk_wlan_c3_sta_remove_params *p, uint8_t *buf,
                                   size_t cap, size_t *written);

typedef struct mtk_wlan_c3_ba_params {
    uint8_t bss_idx;
    uint16_t wlan_idx;
    uint8_t muar_idx;
    uint8_t tid; /* 0-7 */
    bool tx;     /* originator; otherwise recipient */
    bool enable, amsdu;
    uint16_t ssn, winsize;
} mtk_wlan_c3_ba_params;
int32_t mtk_wlan_c3_sta_rec_ba(const mtk_wlan_c3_ba_params *p, uint8_t *buf, size_t cap,
                               size_t *written);

/* key_len must be the cipher's (TKIP 32: TK, TX MIC, RX MIC; CCMP 16,
 * CCMP-256 32, GCMP 16, GCMP-256 32, BIP-CMAC-128 16). The key is read in
 * place, never copied or logged; on error buf is zeroed. Clear both after
 * sending. */
typedef struct mtk_wlan_c3_key_params {
    uint8_t bss_idx;
    uint16_t wlan_idx; /* peer's (pairwise) or the interface's own (group) */
    uint8_t muar_idx;  /* omac_idx for a peer, MUAR_IDX_OWN for our own */
    bool add;          /* otherwise delete */
    bool pairwise;
    uint8_t peer_addr[6]; /* BSSID for a group key */
    uint8_t cipher, key_idx, key_len;
    uint8_t key[32];
    /* BIP only: index and key of the last CCMP-128 key on this entry. */
    uint8_t bip_ccmp_idx;
    uint8_t bip_ccmp_key[16];
} mtk_wlan_c3_key_params;
int32_t mtk_wlan_c3_sta_rec_key(const mtk_wlan_c3_key_params *p, uint8_t *buf, size_t cap,
                                size_t *written);

/* SCAN_REQ and SET_DOMAIN_INFO. */
#define MTK_WLAN_C3_SCAN_MAX_SSIDS 10
#define MTK_WLAN_C3_SCAN_MAX_RNR_BSSIDS 10
#define MTK_WLAN_C3_SCAN_MAX_CHANNELS 64
#define MTK_WLAN_C3_SCAN_IE_LEN 600 /* all probe IEs plus 8 per extra band */
#define MTK_WLAN_C3_HW_SCAN_MAX_LEN 1308
#define MTK_WLAN_C3_CHANNEL_TYPE_FULL 0
#define MTK_WLAN_C3_CHANNEL_TYPE_ONLY_2GHZ 1
#define MTK_WLAN_C3_CHANNEL_TYPE_ONLY_5GHZ 2
#define MTK_WLAN_C3_CHANNEL_TYPE_P2P_SOCIAL 3
#define MTK_WLAN_C3_CHAN_FLAG_DISABLED 0x1
#define MTK_WLAN_C3_CHAN_FLAG_NO_IR 0x2
#define MTK_WLAN_C3_CHAN_FLAG_PSD 0x4
#define MTK_WLAN_C3_CHAN_FLAG_RADAR 0x8
#define MTK_WLAN_C3_CHAN_FLAG_NO_HT40PLUS 0x10
#define MTK_WLAN_C3_CHAN_FLAG_NO_HT40MINUS 0x20
#define MTK_WLAN_C3_CHAN_FLAG_NO_OFDM 0x40
#define MTK_WLAN_C3_CHAN_FLAG_NO_80MHZ 0x80
#define MTK_WLAN_C3_CHAN_FLAG_NO_160MHZ 0x100
#define MTK_WLAN_C3_DOMAIN_BW_20_40 0
#define MTK_WLAN_C3_DOMAIN_BW_20 1
#define MTK_WLAN_C3_DOMAIN_BW_20_40_80 2
#define MTK_WLAN_C3_DOMAIN_BW_20_40_80_160 3
#define MTK_WLAN_C3_DOMAIN_BW_20_40_80_8080 4

/* band: BAND_*; out: FW_BAND_*. */
int32_t mtk_wlan_c3_fw_band(uint8_t band, uint8_t *out);

typedef struct mtk_wlan_c3_ssid {
    uint8_t len; /* 0: wildcard, makes the scan active but is not sent */
    uint8_t ssid[32];
} mtk_wlan_c3_ssid;
typedef struct mtk_wlan_c3_scan_channel {
    uint8_t band; /* BAND_* */
    uint8_t channel;
} mtk_wlan_c3_scan_channel;
typedef struct mtk_wlan_c3_rnr_bssid {
    uint8_t bssid[6];
    uint8_t channel;
} mtk_wlan_c3_rnr_bssid;
typedef struct mtk_wlan_c3_scan_params {
    uint8_t seq_num;  /* 7 bits; pass the same one to cancel_hw_scan */
    uint8_t band_idx; /* only bit 0 is sent */
    uint8_t bss_idx;
    uint8_t n_ssids;
    mtk_wlan_c3_ssid ssids[MTK_WLAN_C3_SCAN_MAX_SSIDS];
    uint8_t n_channels; /* 0 scans all_channels_type */
    mtk_wlan_c3_scan_channel channels[MTK_WLAN_C3_SCAN_MAX_CHANNELS];
    uint8_t all_channels_type; /* CHANNEL_TYPE_* */
    uint8_t bssid[6];          /* filter, broadcast for any; ignored with n_rnr */
    uint8_t n_rnr;
    mtk_wlan_c3_rnr_bssid rnr[MTK_WLAN_C3_SCAN_MAX_RNR_BSSIDS];
    bool random_mac; /* probe from mac, already randomised by the caller */
    uint8_t mac[6];
    uint16_t min_dwell_ms, dwell_ms, timeout_ms, probe_delay_ms; /* 0: firmware default */
} mtk_wlan_c3_scan_params;
/* Probe request IEs per band; NULL with length 0 for none. */
typedef struct mtk_wlan_c3_probe_ies {
    const uint8_t *ie_2g;
    size_t len_2g;
    const uint8_t *ie_5g;
    size_t len_5g;
    const uint8_t *ie_6g;
    size_t len_6g;
} mtk_wlan_c3_probe_ies;
/* ies may be NULL. IEs over the SCAN_IE_LEN budget are EINVAL, not dropped. */
int32_t mtk_wlan_c3_hw_scan(const mtk_wlan_c3_scan_params *p, const mtk_wlan_c3_probe_ies *ies,
                            uint8_t *buf, size_t cap, size_t *written);
/* No SCAN_DONE follows; complete the scan as aborted. */
int32_t mtk_wlan_c3_cancel_hw_scan(uint8_t seq_num, uint8_t bss_idx, uint8_t *buf, size_t cap,
                                   size_t *written);

typedef struct mtk_wlan_c3_domain_channel {
    uint8_t band; /* BAND_* */
    uint8_t channel;
    uint32_t flags; /* CHAN_FLAG_*; DISABLED channels are left out */
} mtk_wlan_c3_domain_channel;
typedef struct mtk_wlan_c3_domain_params {
    uint8_t alpha2[2]; /* "00" for world */
    uint8_t bw_2g, bw_5g, bw_6g; /* DOMAIN_BW_* */
} mtk_wlan_c3_domain_params;
int32_t mtk_wlan_c3_set_channel_domain(const mtk_wlan_c3_domain_params *p,
                                       const mtk_wlan_c3_domain_channel *channels,
                                       size_t n_channels, uint8_t *buf, size_t cap,
                                       size_t *written);
/* band: BAND_*. RADAR on the 5 GHz DFS channels, else 0. */
uint32_t mtk_wlan_c3_default_chan_flags(uint8_t band, uint8_t channel);

/* ROC. The grant is an EID_ROC event (mtk_wlan_c3_parse_roc). */
#define MTK_WLAN_C3_ROC_REQ_JOIN 0
#define MTK_WLAN_C3_ROC_REQ_ROC 1
#define MTK_WLAN_C3_ROC_REQ_SUB_LINK 2
#define MTK_WLAN_C3_ROC_REQ_MLSR_AG 10
#define MTK_WLAN_C3_ROC_REQ_MLSR_AA 11
#define MTK_WLAN_C3_DBDC_AUTO 0xff
#define MTK_WLAN_C3_DBDC_ALL 0xfe
#define MTK_WLAN_C3_SET_ROC_LEN 28
#define MTK_WLAN_C3_ABORT_ROC_LEN 16

/* Secondary channel offset of control inside a channel centered on center. */
uint8_t mtk_wlan_c3_sco(uint8_t control, uint8_t center);
typedef struct mtk_wlan_c3_roc_params {
    uint8_t bss_idx;
    uint8_t token_id; /* echoed in the grant; pass it to abort_roc */
    uint8_t band;     /* BAND_* */
    uint8_t control_channel;
    uint8_t center_channel; /* equal to control_channel for 20 MHz */
    uint8_t width;          /* WIDTH_20, _40, _80 or _160 */
    uint8_t req_type;       /* ROC_REQ_* */
    uint8_t dbdc_band;
    uint32_t max_interval_ms;
} mtk_wlan_c3_roc_params;
int32_t mtk_wlan_c3_set_roc(const mtk_wlan_c3_roc_params *p, uint8_t *buf, size_t cap,
                            size_t *written);
int32_t mtk_wlan_c3_abort_roc(uint8_t bss_idx, uint8_t token_id, uint8_t dbdc_band, uint8_t *buf,
                              size_t cap, size_t *written);

/* SET_POWER_LIMIT: rate power limits and CLC tables, several messages per
 * call. The multi-message builders build each message in the caller's buf
 * and pass it to a send callback before building the next; msg points into
 * buf and is valid until the callback returns. A nonzero callback result
 * stops the sequence and is returned unchanged. */
#define MTK_WLAN_C3_POWER_LIMIT_MSG_MAX 1402
#define MTK_WLAN_C3_NO_LIMIT 127 /* half-dB units */
#define MTK_WLAN_C3_ENVIRON_ANY 0
#define MTK_WLAN_C3_ENVIRON_INDOOR 1
#define MTK_WLAN_C3_ENVIRON_OUTDOOR 2
/* EEPROM byte whose ENCAP bits are set_clc's hw_encap. */
#define MTK_WLAN_C3_EE_HW_TYPE 0xa71
#define MTK_WLAN_C3_EE_HW_TYPE_ENCAP 0x03

/* Per-rate limits for one channel, half-dB. */
typedef struct mtk_wlan_c3_power_limits {
    int8_t cck[4];
    int8_t ofdm[8];
    int8_t mcs[4][10]; /* HT/VHT MCS 0-9 at 20, 40, 80, 160 MHz */
    int8_t ru[7][12];  /* HE RU 26, 52, 106, 242, 484, 996, 2x996 */
    int8_t eht[16][16];
} mtk_wlan_c3_power_limits;
typedef int32_t (*mtk_wlan_c3_send_fn)(void *ctx, const uint8_t *msg, size_t len);
/* out starts at NO_LIMIT everywhere. */
typedef int32_t (*mtk_wlan_c3_limits_fn)(void *ctx, uint8_t channel,
                                         mtk_wlan_c3_power_limits *out);

/* band: BAND_*. */
int32_t mtk_wlan_c3_power_limit_msgs(uint8_t band, size_t *count);
/* Bit n set: program BAND n. */
uint8_t mtk_wlan_c3_rate_txpower_bands(bool has_2ghz, bool has_5ghz, bool has_6ghz,
                                       uint8_t clc_chan_conf);
/* Message msg (< power_limit_msgs) only. */
int32_t mtk_wlan_c3_power_limit_msg(uint8_t band, const uint8_t alpha2[2], size_t msg,
                                    mtk_wlan_c3_limits_fn limits, void *ctx, uint8_t *buf,
                                    size_t cap, size_t *written);
/* Every message of band; cap >= POWER_LIMIT_MSG_MAX. */
int32_t mtk_wlan_c3_rate_txpower_band(uint8_t band, const uint8_t alpha2[2],
                                      mtk_wlan_c3_limits_fn limits, mtk_wlan_c3_send_fn send,
                                      void *ctx, uint8_t *buf, size_t cap);
/* Every CLC message for alpha2 from a RAM image's CLC tables, falling back
 * to "00" indoor per table. *chan_conf is updated as each message is sent,
 * also when a later one fails. No CLC tables: 0, nothing sent. env:
 * ENVIRON_*. */
int32_t mtk_wlan_c3_set_clc(const uint8_t *image, size_t len, uint8_t hw_encap,
                            const uint8_t alpha2[2], uint8_t env, uint8_t *chan_conf,
                            mtk_wlan_c3_send_fn send, void *ctx, uint8_t *buf, size_t cap);

/* Event payload parsers: payload is packet + payload_offset, len
 * payload_len (mtk_wlan_c3_event). EINVAL for a truncated or malformed
 * payload; out is then zeroed. */
enum mtk_wlan_c3_unsolicited {
    MTK_WLAN_C3_UNSOL_OTHER = 0, /* not unsolicited, or ignored */
    MTK_WLAN_C3_UNSOL_HIF_CTRL = 1,
    MTK_WLAN_C3_UNSOL_FW_LOG = 2,
    MTK_WLAN_C3_UNSOL_ROC = 3,
    MTK_WLAN_C3_UNSOL_MBMC = 4,
    MTK_WLAN_C3_UNSOL_SCAN_DONE = 5,
    MTK_WLAN_C3_UNSOL_TX_DONE = 6,
    MTK_WLAN_C3_UNSOL_BEACON_LOSS = 7,
    MTK_WLAN_C3_UNSOL_RSSI_MONITOR = 8,
    MTK_WLAN_C3_UNSOL_COREDUMP = 9, /* firmware gone until a reset */
    MTK_WLAN_C3_UNSOL_NAN = 10,
};
uint32_t mtk_wlan_c3_event_classify(uint8_t eid, bool unsolicited);

typedef struct mtk_wlan_c3_roc_grant {
    uint8_t bss_idx, token_id, status, primary_channel, rf_sco;
    uint8_t rf_band; /* FW_BAND_* */
    uint8_t channel_width, center_seg1, center_seg2;
    uint8_t req_type;  /* a JOIN grant moves the link to dbdc_band */
    uint8_t dbdc_band;
    uint32_t max_interval_ms;
} mtk_wlan_c3_roc_grant;
typedef struct mtk_wlan_c3_roc_event {
    mtk_wlan_c3_roc_grant grant;
    bool has_grant;
    bool sub_link; /* an MLO sub-link grant was present */
} mtk_wlan_c3_roc_event;
int32_t mtk_wlan_c3_parse_roc(const uint8_t *payload, size_t len, mtk_wlan_c3_roc_event *out);

typedef struct mtk_wlan_c3_scan_done {
    uint8_t header[4]; /* undecoded */
    bool done;         /* the one-shot scan finished */
    bool has_country;
    uint8_t country[3]; /* alpha2, then NUL or environment */
    uint8_t country_channels;
    bool sched_results;
} mtk_wlan_c3_scan_done;
int32_t mtk_wlan_c3_parse_scan_done(const uint8_t *payload, size_t len,
                                    mtk_wlan_c3_scan_done *out);

/* present false: no BASIC TLV. */
typedef struct mtk_wlan_c3_hif_ctrl_event {
    uint32_t status;
    bool present;
    uint8_t cid, hif_type, tx_traffic, rx_traffic;
    bool suspended;    /* else resumed */
    bool traffic_idle; /* both directions; Linux only logs when not */
} mtk_wlan_c3_hif_ctrl_event;
int32_t mtk_wlan_c3_parse_hif_ctrl(const uint8_t *payload, size_t len,
                                   mtk_wlan_c3_hif_ctrl_event *out);

typedef struct mtk_wlan_c3_beacon_loss {
    uint8_t bss_idx;
    bool has_reason;
    uint8_t reason, nr_btolink;
} mtk_wlan_c3_beacon_loss;
int32_t mtk_wlan_c3_parse_beacon_loss(const uint8_t *payload, size_t len,
                                      mtk_wlan_c3_beacon_loss *out);

typedef struct mtk_wlan_c3_mbmc {
    uint16_t tag;
    bool present;
    uint8_t enabled, band;
} mtk_wlan_c3_mbmc;
int32_t mtk_wlan_c3_parse_mbmc(const uint8_t *payload, size_t len, mtk_wlan_c3_mbmc *out);

typedef struct mtk_wlan_c3_rssi_monitor {
    int32_t rssi; /* dBm */
    bool present;
} mtk_wlan_c3_rssi_monitor;
int32_t mtk_wlan_c3_parse_rssi_monitor(const uint8_t *payload, size_t len,
                                       mtk_wlan_c3_rssi_monitor *out);

/* CHIP_CONFIG NIC_CAPA response. Bands: phy.hw_path bit 0 2.4 GHz, bit 1
 * 5 GHz; has_6ghz. */
#define MTK_WLAN_C3_CHIP_CAP_CLC_EVT_EN 0x1ull
#define MTK_WLAN_C3_CHIP_CAP_RSSI_NOTIFY_EVT_EN 0x2ull
#define MTK_WLAN_C3_CHIP_CAP_WF_RF_PIN_CTRL_EVT_EN 0x8ull
#define MTK_WLAN_C3_CHIP_CAP_D11_EN 0x10ull
#define MTK_WLAN_C3_CHIP_CAP_REGD_EN 0x20ull
#define MTK_WLAN_C3_CHIP_CAP_MLO_EN 0x100ull
#define MTK_WLAN_C3_CHIP_CAP_MLO_EML_EN 0x200ull
typedef struct mtk_wlan_c3_nic_caps {
    bool has_mac_addr;
    uint8_t mac_addr[6];
    bool has_phy;
    mtk_wlan_phy_caps phy;
    bool has_phy_eht;
    uint8_t phy_eht;
    bool has_6ghz_tlv;
    bool has_6ghz; /* the 6G TLV's first byte was nonzero */
    bool has_eml_cap;
    uint16_t eml_cap;
    bool has_chip_cap;
    uint64_t chip_cap; /* CHIP_CAP_* */
} mtk_wlan_c3_nic_caps;
int32_t mtk_wlan_c3_parse_nic_capability(const uint8_t *payload, size_t len,
                                         mtk_wlan_c3_nic_caps *out);
uint8_t mtk_wlan_c3_nic_antenna_mask(const mtk_wlan_c3_nic_caps *caps);

/* RAW TX-done records of a validated EID_TX_DONE payload, which must stay
 * valid while iterating. */
typedef struct mtk_wlan_c3_tx_done_iter {
    const uint8_t *payload;
    size_t len, offset;
} mtk_wlan_c3_tx_done_iter;
typedef struct mtk_wlan_c3_txs_raw {
    const uint8_t *txs; /* for mtk_wlan_c3_txs_parse */
    size_t len;
    uint8_t ver;
} mtk_wlan_c3_txs_raw;
/* EINVAL: malformed, and the iterator yields nothing. */
int32_t mtk_wlan_c3_tx_done_begin(const uint8_t *payload, size_t len,
                                  mtk_wlan_c3_tx_done_iter *it);
bool mtk_wlan_c3_tx_done_next(mtk_wlan_c3_tx_done_iter *it, mtk_wlan_c3_txs_raw *out);

#ifdef __cplusplus
static_assert(sizeof(mtk_wlan_c3_sniffer_params) == 6, "Connac3 sniffer params ABI");
static_assert(offsetof(mtk_wlan_c3_sniffer_params, center_channel2) == 5, "Connac3 sniffer");
static_assert(sizeof(mtk_wlan_c3_dev_params) == 16, "Connac3 dev params ABI");
static_assert(offsetof(mtk_wlan_c3_dev_params, wlan_idx) == 6, "Connac3 dev wlan_idx");
static_assert(offsetof(mtk_wlan_c3_dev_params, own_addr) == 8, "Connac3 dev own_addr");
static_assert(offsetof(mtk_wlan_c3_dev_params, active) == 14, "Connac3 dev active");
static_assert(sizeof(mtk_wlan_c3_channel_params) == 6, "Connac3 channel params ABI");
static_assert(offsetof(mtk_wlan_c3_channel_params, streams) == 5, "Connac3 channel streams");
static_assert(sizeof(mtk_wlan_c3_bss_params) == 54, "Connac3 BSS params ABI");
static_assert(offsetof(mtk_wlan_c3_bss_params, bssid) == 4, "Connac3 BSS bssid");
static_assert(offsetof(mtk_wlan_c3_bss_params, bmc_wlan_idx) == 16, "Connac3 BSS bmc_wlan_idx");
static_assert(offsetof(mtk_wlan_c3_bss_params, dtim_period) == 22, "Connac3 BSS dtim");
static_assert(offsetof(mtk_wlan_c3_bss_params, channel) == 24, "Connac3 BSS channel");
static_assert(offsetof(mtk_wlan_c3_bss_params, ht) == 30, "Connac3 BSS ht");
static_assert(offsetof(mtk_wlan_c3_bss_params, cipher) == 36, "Connac3 BSS cipher");
static_assert(offsetof(mtk_wlan_c3_bss_params, slot_time) == 38, "Connac3 BSS slot_time");
static_assert(offsetof(mtk_wlan_c3_bss_params, he_pe_duration) == 40, "Connac3 BSS HE PE");
static_assert(offsetof(mtk_wlan_c3_bss_params, he_rts_thres) == 42, "Connac3 BSS HE RTS");
static_assert(offsetof(mtk_wlan_c3_bss_params, he_max_nss_mcs) == 44, "Connac3 BSS HE MCS");
static_assert(offsetof(mtk_wlan_c3_bss_params, bss_color_enabled) == 50, "Connac3 BSS color");
static_assert(offsetof(mtk_wlan_c3_bss_params, bssid_index) == 53, "Connac3 BSS bssid_index");
static_assert(sizeof(mtk_wlan_c3_ifs_params) == 16, "Connac3 IFS params ABI");
static_assert(offsetof(mtk_wlan_c3_ifs_params, slot_time) == 6, "Connac3 IFS slot_time");
static_assert(offsetof(mtk_wlan_c3_ifs_params, eifs_cck_time) == 14, "Connac3 IFS EIFS CCK");
static_assert(sizeof(mtk_wlan_c3_edca_ac) == 8, "Connac3 EDCA AC ABI");
static_assert(offsetof(mtk_wlan_c3_edca_ac, cw_min) == 2, "Connac3 EDCA cw_min");
static_assert(offsetof(mtk_wlan_c3_edca_ac, txop) == 6, "Connac3 EDCA txop");
static_assert(sizeof(mtk_wlan_c3_edca_params) == 34, "Connac3 EDCA params ABI");
static_assert(offsetof(mtk_wlan_c3_edca_params, ac) == 2, "Connac3 EDCA ac");
static_assert(sizeof(mtk_wlan_c3_sta_rec_params) == 84, "Connac3 STA_REC params ABI");
static_assert(offsetof(mtk_wlan_c3_sta_rec_params, wlan_idx) == 2, "Connac3 STA wlan_idx");
static_assert(offsetof(mtk_wlan_c3_sta_rec_params, aid) == 8, "Connac3 STA aid");
static_assert(offsetof(mtk_wlan_c3_sta_rec_params, peer_addr) == 10, "Connac3 STA peer");
static_assert(offsetof(mtk_wlan_c3_sta_rec_params, basic_rates) == 18, "Connac3 STA rates");
static_assert(offsetof(mtk_wlan_c3_sta_rec_params, ht_cap) == 24, "Connac3 STA ht_cap");
static_assert(offsetof(mtk_wlan_c3_sta_rec_params, ht_rx_mcs) == 28, "Connac3 STA HT MCS");
static_assert(offsetof(mtk_wlan_c3_sta_rec_params, vht_cap) == 40, "Connac3 STA vht_cap");
static_assert(offsetof(mtk_wlan_c3_sta_rec_params, he) == 48, "Connac3 STA he");
static_assert(offsetof(mtk_wlan_c3_sta_rec_params, he_phy_cap) == 55, "Connac3 STA HE PHY");
static_assert(offsetof(mtk_wlan_c3_sta_rec_params, he_rx_mcs_80) == 66, "Connac3 STA HE MCS");
static_assert(offsetof(mtk_wlan_c3_sta_rec_params, he_6ghz_capa) == 72, "Connac3 STA 6 GHz");
static_assert(offsetof(mtk_wlan_c3_sta_rec_params, max_amsdu_len) == 76, "Connac3 STA A-MSDU");
static_assert(offsetof(mtk_wlan_c3_sta_rec_params, rx_hdr_trans) == 80, "Connac3 STA hdr_trans");
static_assert(sizeof(mtk_wlan_c3_sta_remove_params) == 6, "Connac3 STA remove ABI");
static_assert(offsetof(mtk_wlan_c3_sta_remove_params, muar_idx) == 4, "Connac3 STA remove muar");
static_assert(sizeof(mtk_wlan_c3_ba_params) == 14, "Connac3 BA params ABI");
static_assert(offsetof(mtk_wlan_c3_ba_params, tid) == 5, "Connac3 BA tid");
static_assert(offsetof(mtk_wlan_c3_ba_params, ssn) == 10, "Connac3 BA ssn");
static_assert(sizeof(mtk_wlan_c3_key_params) == 66, "Connac3 key params ABI");
static_assert(offsetof(mtk_wlan_c3_key_params, muar_idx) == 4, "Connac3 key muar");
static_assert(offsetof(mtk_wlan_c3_key_params, key) == 16, "Connac3 key key");
static_assert(offsetof(mtk_wlan_c3_key_params, bip_ccmp_key) == 49, "Connac3 key BIP");
static_assert(sizeof(mtk_wlan_c3_ssid) == 33, "Connac3 SSID ABI");
static_assert(sizeof(mtk_wlan_c3_scan_channel) == 2, "Connac3 scan channel ABI");
static_assert(sizeof(mtk_wlan_c3_rnr_bssid) == 7, "Connac3 RNR BSSID ABI");
static_assert(sizeof(mtk_wlan_c3_scan_params) == 556, "Connac3 scan params ABI");
static_assert(offsetof(mtk_wlan_c3_scan_params, ssids) == 4, "Connac3 scan ssids");
static_assert(offsetof(mtk_wlan_c3_scan_params, n_channels) == 334, "Connac3 scan n_channels");
static_assert(offsetof(mtk_wlan_c3_scan_params, channels) == 335, "Connac3 scan channels");
static_assert(offsetof(mtk_wlan_c3_scan_params, bssid) == 464, "Connac3 scan bssid");
static_assert(offsetof(mtk_wlan_c3_scan_params, rnr) == 471, "Connac3 scan rnr");
static_assert(offsetof(mtk_wlan_c3_scan_params, mac) == 542, "Connac3 scan mac");
static_assert(offsetof(mtk_wlan_c3_scan_params, min_dwell_ms) == 548, "Connac3 scan dwell");
static_assert(offsetof(mtk_wlan_c3_scan_params, probe_delay_ms) == 554, "Connac3 scan delay");
static_assert(sizeof(mtk_wlan_c3_probe_ies) == 48, "Connac3 probe IEs ABI");
static_assert(offsetof(mtk_wlan_c3_probe_ies, len_6g) == 40, "Connac3 probe IEs 6 GHz");
static_assert(sizeof(mtk_wlan_c3_domain_channel) == 8, "Connac3 domain channel ABI");
static_assert(offsetof(mtk_wlan_c3_domain_channel, flags) == 4, "Connac3 domain flags");
static_assert(sizeof(mtk_wlan_c3_domain_params) == 5, "Connac3 domain params ABI");
static_assert(sizeof(mtk_wlan_c3_roc_params) == 12, "Connac3 ROC params ABI");
static_assert(offsetof(mtk_wlan_c3_roc_params, max_interval_ms) == 8, "Connac3 ROC interval");
static_assert(sizeof(mtk_wlan_c3_power_limits) == 392, "Connac3 power limits ABI");
static_assert(offsetof(mtk_wlan_c3_power_limits, ru) == 52, "Connac3 power limits RU");
static_assert(offsetof(mtk_wlan_c3_power_limits, eht) == 136, "Connac3 power limits EHT");
static_assert(sizeof(mtk_wlan_c3_roc_grant) == 16, "Connac3 ROC grant ABI");
static_assert(offsetof(mtk_wlan_c3_roc_grant, dbdc_band) == 10, "Connac3 ROC grant band");
static_assert(offsetof(mtk_wlan_c3_roc_grant, max_interval_ms) == 12, "Connac3 ROC grant time");
static_assert(sizeof(mtk_wlan_c3_roc_event) == 20, "Connac3 ROC event ABI");
static_assert(offsetof(mtk_wlan_c3_roc_event, has_grant) == 16, "Connac3 ROC has_grant");
static_assert(sizeof(mtk_wlan_c3_scan_done) == 11, "Connac3 scan done ABI");
static_assert(offsetof(mtk_wlan_c3_scan_done, country) == 6, "Connac3 scan done country");
static_assert(sizeof(mtk_wlan_c3_hif_ctrl_event) == 12, "Connac3 HIF control ABI");
static_assert(offsetof(mtk_wlan_c3_hif_ctrl_event, present) == 4, "Connac3 HIF present");
static_assert(offsetof(mtk_wlan_c3_hif_ctrl_event, traffic_idle) == 10, "Connac3 HIF idle");
static_assert(sizeof(mtk_wlan_c3_beacon_loss) == 4, "Connac3 beacon loss ABI");
static_assert(sizeof(mtk_wlan_c3_mbmc) == 6, "Connac3 MBMC ABI");
static_assert(offsetof(mtk_wlan_c3_mbmc, present) == 2, "Connac3 MBMC present");
static_assert(offsetof(mtk_wlan_c3_mbmc, band) == 4, "Connac3 MBMC band");
static_assert(sizeof(mtk_wlan_c3_rssi_monitor) == 8, "Connac3 RSSI monitor ABI");
static_assert(offsetof(mtk_wlan_c3_rssi_monitor, present) == 4, "Connac3 RSSI present");
static_assert(sizeof(mtk_wlan_c3_nic_caps) == 40, "Connac3 NIC caps ABI");
static_assert(offsetof(mtk_wlan_c3_nic_caps, has_phy) == 7, "Connac3 NIC has_phy");
static_assert(offsetof(mtk_wlan_c3_nic_caps, phy) == 8, "Connac3 NIC phy");
static_assert(offsetof(mtk_wlan_c3_nic_caps, has_phy_eht) == 20, "Connac3 NIC EHT");
static_assert(offsetof(mtk_wlan_c3_nic_caps, eml_cap) == 26, "Connac3 NIC EML");
static_assert(offsetof(mtk_wlan_c3_nic_caps, has_chip_cap) == 28, "Connac3 NIC has_chip_cap");
static_assert(offsetof(mtk_wlan_c3_nic_caps, chip_cap) == 32, "Connac3 NIC chip_cap");
static_assert(sizeof(mtk_wlan_c3_tx_done_iter) == 24, "Connac3 TX-done iterator ABI");
static_assert(sizeof(mtk_wlan_c3_txs_raw) == 24, "Connac3 TX-done record ABI");
static_assert(offsetof(mtk_wlan_c3_txs_raw, ver) == 16, "Connac3 TX-done record ver");
#endif

/* WPA3-Personal SAE, group 19 with hunting-and-pecking
 * (rust/mtk-ffi/src/sae.rs, rust/mtk-wlan/src/sae). Zero the context before
 * mtk_wlan_sae_init and clear it when done. Bodies are the Authentication
 * frame after algorithm, sequence and status. */
#define MTK_WLAN_SAE_AUTH_ALG 3
#define MTK_WLAN_SAE_GROUP 19
#define MTK_WLAN_SAE_COMMIT_MAX (2 + 128 + 32 + 64)
#define MTK_WLAN_SAE_CONFIRM_LEN (2 + 32)
#define MTK_WLAN_SAE_STATUS_ANTI_CLOGGING 76
#define MTK_WLAN_SAE_STATUS_UNSUPPORTED_GROUP 77
#define MTK_WLAN_SAE_STATUS_H2E 126
typedef struct mtk_wlan_sae {
    uint64_t opaque[512 / 8];
} mtk_wlan_sae;
int32_t mtk_wlan_sae_init(mtk_wlan_sae *ctx, const uint8_t own[6], const uint8_t peer[6],
                          const uint8_t *password, size_t password_len);
/* 35 (EAGAIN): draw new random bytes and call again. */
int32_t mtk_wlan_sae_commit(mtk_wlan_sae *ctx, const uint8_t rand[32], const uint8_t mask[32]);
int32_t mtk_wlan_sae_write_commit(mtk_wlan_sae *ctx, uint8_t *out, size_t out_len,
                                  size_t *written);
int32_t mtk_wlan_sae_set_token(mtk_wlan_sae *ctx, const uint8_t *body, size_t len);
int32_t mtk_wlan_sae_process_commit(mtk_wlan_sae *ctx, const uint8_t *body, size_t len);
int32_t mtk_wlan_sae_write_confirm(mtk_wlan_sae *ctx, uint16_t send_confirm, uint8_t *out,
                                   size_t out_len, size_t *written);
/* 80 (EAUTH): confirm mismatch, i.e. wrong password. */
int32_t mtk_wlan_sae_check_confirm(mtk_wlan_sae *ctx, const uint8_t *body, size_t len);
int32_t mtk_wlan_sae_keys(mtk_wlan_sae *ctx, uint8_t pmk[32], uint8_t pmkid[16]);
void mtk_wlan_sae_clear(mtk_wlan_sae *ctx);

#ifdef __cplusplus
}
#endif

#endif /* mtk_wlan_h */
