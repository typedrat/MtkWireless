//! Device, BSS and EDCA commands for a station link without MLO
//! (`mt76_connac_mcu_uni_add_dev`, `mt7925_mcu_add_bss_info_sta`,
//! `mt7925_mcu_set_tx` and the BSS power-save helpers in `mt7925/mcu.c`).
//!
//! Linux's call order, which the firmware relies on:
//!
//! - Interface up: [`add_dev_order`]`(true)`, i.e. [`dev_info`] then
//!   [`dev_bss_basic`]. Down: the reverse. MT7927 (`mt7927_reconfig_band`)
//!   repeats down + up with the new `band_idx` when a channel context is
//!   assigned, before every join; a deactivation failing with
//!   [`STATUS_WLAN_FAILURE`] is ignored.
//! - Station added, before association: [`bss_info`] with `connected`
//!   false. Associated: again with `connected` true, then again whenever the
//!   pairwise cipher becomes known. Station removed: `connected` false.
//! - ERP slot change: [`timing`]; channel switch: [`chctx`].
//! - QoS / beacon change: [`edca`]. Power save toggled: [`bss_ps`].
//!   Association: [`bss_bcnft`] (beacon filter on); disassociation:
//!   [`bss_pm_disable`]. Both go with an RX filter update (`ctrl::rx_filter`).
//!
//! Not built here, though Linux sends them under BSS_INFO_UPDATE:
//! `UNI_BSS_INFO_BCN_CONTENT` (beacon offload, AP/GO on beacon changes),
//! `UNI_BSS_INFO_EHT` (`mt7925_mcu_set_eht_pp`, EHT puncturing on an EHT
//! link), and the NAN basic-TLV variant (NAN interfaces only).
//!
//! `band_idx` is firmware state the HAL tracks per link: 0xff on MT7925,
//! [`Band::mt7927_band_idx`] on MT7927, and for a station the `dbdcband`
//! of each JOIN ROC grant thereafter (`mt7925_mcu_roc_iter`). Every command
//! of a link must carry the current value.

use mtk_common::bytes::Writer;
use mtk_common::{Error, Result};

use super::{block, cid, tlv};

/// BSS_INFO_UPDATE tags (`UNI_BSS_INFO_*`).
pub mod tag {
    pub const BASIC: u16 = 0;
    pub const RLM: u16 = 2;
    pub const BSS_COLOR: u16 = 4;
    pub const HE_BASIC: u16 = 5;
    pub const MBSSID: u16 = 6;
    pub const RATE: u16 = 11;
    pub const QBSS: u16 = 15;
    pub const SEC: u16 = 16;
    pub const PS: u16 = 21;
    pub const BCNFT: u16 = 22;
    pub const IFS_TIME: u16 = 23;
    pub const MLD: u16 = 26;
    pub const PM_DISABLE: u16 = 27;
}

/// DEV_INFO_UPDATE tag `DEV_INFO_ACTIVE`.
pub const DEV_INFO_ACTIVE: u16 = 0;
/// EDCA_UPDATE tag `MCU_EDCA_AC_PARAM`.
pub const EDCA_AC_PARAM: u16 = 0;

/// `MT76_CONNAC_MCU_STATUS_WLAN_FAILURE`: returned for deactivating a BSS
/// the firmware already considers inactive; harmless then, an error when
/// activating.
pub const STATUS_WLAN_FAILURE: u32 = 0xc000_0001;

/// `band_idx` meaning "firmware picks the band" (MT7925 before a JOIN grant).
pub const BAND_IDX_AUTO: u8 = 0xff;

const HDR: usize = 4;
const DEV_TLV: usize = 12;
const BASIC_TLV: usize = 32;
const RLM_TLV: usize = 16;
const COLOR_TLV: usize = 8;
const HE_TLV: usize = 16;
const MBSSID_TLV: usize = 8;
const RATE_TLV: usize = 16;
const QOS_TLV: usize = 8;
const SEC_TLV: usize = 8;
const PS_TLV: usize = 8;
const BCNFT_TLV: usize = 12;
const IFS_TLV: usize = 20;
const MLD_TLV: usize = 20;
const PM_DISABLE_TLV: usize = 4;
const EDCA_TLV: usize = 12;

/// Largest [`bss_info`] body (connected, with HE).
pub const BSS_INFO_MAX: usize = HDR
    + BASIC_TLV
    + SEC_TLV
    + RATE_TLV
    + QOS_TLV
    + MLD_TLV
    + IFS_TLV
    + HE_TLV
    + COLOR_TLV
    + RLM_TLV
    + MBSSID_TLV;

/// `CONNECTION_INFRA_STA`: `STA_TYPE_STA | NETWORK_INFRA`.
const CONNECTION_INFRA_STA: u32 = 1 | 1 << 16;
/// `omac_idx` values above this are extended BSSIDs, which use HW BSSID 0.
const EXT_BSSID_START: u8 = 0x10;

const PHY_MODE_A: u8 = 1 << 0;
const PHY_MODE_B: u8 = 1 << 1;
const PHY_MODE_G: u8 = 1 << 2;
const PHY_MODE_GN: u8 = 1 << 3;
const PHY_MODE_AN: u8 = 1 << 4;
const PHY_MODE_AC: u8 = 1 << 5;
const PHY_MODE_AX_24G: u8 = 1 << 6;
const PHY_MODE_AX_5G: u8 = 1 << 7;
const PHY_MODE_EXT_AX_6G: u8 = 1 << 0;
const PHY_MODE_EXT_BE_24G: u8 = 1 << 1;
const PHY_MODE_EXT_BE_5G: u8 = 1 << 2;
const PHY_MODE_EXT_BE_6G: u8 = 1 << 3;

const PHY_TYPE_ERP_INDEX: u16 = 1;
const PHY_TYPE_OFDM_INDEX: u16 = 3;
/// Firmware rate bits: 0-3 CCK 1/2/5.5/11, 4-11 OFDM 6..54 Mbit/s.
const HR_DSSS_ERP_BASIC_RATE: u16 = 0x000f;
const OFDM_BASIC_RATE: u16 = 1 << 6 | 1 << 8 | 1 << 10;

/// Pairwise cipher ids (`enum connac3_mcu_cipher_type`).
pub mod cipher {
    pub const NONE: u8 = 0;
    pub const WEP40: u8 = 1;
    pub const TKIP: u8 = 2;
    pub const AES_CCMP: u8 = 4;
    pub const WEP104: u8 = 5;
    pub const BIP_CMAC_128: u8 = 6;
    pub const WEP128: u8 = 7;
    pub const WAPI: u8 = 8;
    pub const CCMP_256: u8 = 10;
    pub const GCMP: u8 = 11;
    pub const GCMP_256: u8 = 12;
}

const MODE_OPEN: u8 = 0;
const MODE_SHARED: u8 = 1;
const MODE_WPA2_PSK: u8 = 7;
const MODE_WPA3_SAE: u8 = 11;

/// Radio band. The value is the firmware's channel band encoding (RLM and
/// sniffer `band`); `band_idx` is a different number, see
/// [`Band::mt7927_band_idx`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Band {
    Ghz2 = 1,
    Ghz5 = 2,
    Ghz6 = 3,
}

impl Band {
    pub fn from_raw(v: u8) -> Result<Self> {
        match v {
            1 => Ok(Self::Ghz2),
            2 => Ok(Self::Ghz5),
            3 => Ok(Self::Ghz6),
            _ => Err(Error::Invalid("band")),
        }
    }

    /// MT7927's DBDC band: 0 for 2.4 GHz, 1 for 5 and 6 GHz.
    pub fn mt7927_band_idx(self) -> u8 {
        match self {
            Self::Ghz2 => 0,
            Self::Ghz5 | Self::Ghz6 => 1,
        }
    }

    /// `band_idx` of a new link (`mt7925_mac_link_bss_add`).
    pub fn initial_band_idx(self, mt7927: bool) -> u8 {
        if mt7927 {
            self.mt7927_band_idx()
        } else {
            BAND_IDX_AUTO
        }
    }
}

/// Channel width. The value is the firmware's `CMD_CBW_*` encoding (RLM
/// `bw`); the sniffer uses another one, see [`Width::sniffer_bw`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Width {
    /// 20 MHz with or without HT.
    Mhz20 = 0,
    Mhz40 = 1,
    Mhz80 = 2,
    Mhz160 = 3,
    Mhz10 = 4,
    Mhz5 = 5,
    Mhz80p80 = 6,
    Mhz320 = 7,
}

impl Width {
    pub fn from_raw(v: u8) -> Result<Self> {
        Ok(match v {
            0 => Self::Mhz20,
            1 => Self::Mhz40,
            2 => Self::Mhz80,
            3 => Self::Mhz160,
            4 => Self::Mhz10,
            5 => Self::Mhz5,
            6 => Self::Mhz80p80,
            7 => Self::Mhz320,
            _ => return Err(Error::Invalid("channel width")),
        })
    }

    /// `ch_width` of `mt7925_mcu_config_sniffer`: 20 and 40 MHz are both 0.
    pub fn sniffer_bw(self) -> u8 {
        match self {
            Self::Mhz20 | Self::Mhz40 => 0,
            Self::Mhz80 => 1,
            Self::Mhz160 => 2,
            Self::Mhz80p80 => 3,
            Self::Mhz5 => 4,
            Self::Mhz10 => 5,
            Self::Mhz320 => 6,
        }
    }
}

/// Secondary channel offset from control and center channel: 1 above
/// (SCA), 3 below (SCB), 0 none.
pub(crate) fn sco(control: u8, center: u8) -> u8 {
    match control.cmp(&center) {
        core::cmp::Ordering::Less => 1,
        core::cmp::Ordering::Greater => 3,
        core::cmp::Ordering::Equal => 0,
    }
}

fn written(w: &Writer, start: usize) -> Result<usize> {
    Ok(w.len() - start)
}

// --- DEV_INFO_UPDATE ---------------------------------------------------

#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DevParams {
    /// BSS index (`mvif->idx`): the BSS_INFO header.
    pub bss_idx: u8,
    pub omac_idx: u8,
    /// Current `band_idx` (module docs).
    pub band_idx: u8,
    pub wmm_idx: u8,
    /// Hardware link index: the number of MLO links before this one, 0
    /// without MLO.
    pub link_idx: u8,
    /// The interface's own WCID (`MT792x_WTBL_RESERVED - bss_idx` in
    /// Linux), used as both BMC and station index.
    pub wlan_idx: u16,
    pub own_addr: [u8; 6],
    pub active: bool,
}

/// Commands of one `mt76_connac_mcu_uni_add_dev`, in send order.
pub fn add_dev_order(active: bool) -> [u16; 2] {
    if active {
        [cid::DEV_INFO_UPDATE, cid::BSS_INFO_UPDATE]
    } else {
        [cid::BSS_INFO_UPDATE, cid::DEV_INFO_UPDATE]
    }
}

/// DEV_INFO_UPDATE body of `mt76_connac_mcu_uni_add_dev`.
pub fn dev_info(w: &mut Writer, p: &DevParams) -> Result<usize> {
    let start = w.len();
    block(w, HDR, |f| {
        f.u8(0, p.omac_idx)?;
        f.u8(1, p.band_idx)
    })?;
    tlv(w, DEV_INFO_ACTIVE, DEV_TLV, |f| {
        f.u8(4, p.active as u8)?;
        f.u8(5, p.link_idx)?;
        f.bytes(6, &p.own_addr)
    })?;
    written(w, start)
}

/// BSS_INFO_UPDATE body (basic TLV only) of `mt76_connac_mcu_uni_add_dev`
/// for a station interface.
pub fn dev_bss_basic(w: &mut Writer, p: &DevParams) -> Result<usize> {
    let start = w.len();
    block(w, HDR, |f| f.u8(0, p.bss_idx))?;
    tlv(w, tag::BASIC, BASIC_TLV, |f| {
        f.u8(4, p.active as u8)?;
        f.u8(5, p.omac_idx)?;
        f.u8(6, hw_bss_idx(p.omac_idx))?;
        f.u8(7, p.band_idx)?;
        f.le32(8, CONNECTION_INFRA_STA)?;
        f.u8(12, 1)?; // conn_state: disconnected
        f.u8(13, p.wmm_idx)?;
        f.le16(20, p.wlan_idx)?;
        f.le16(26, p.wlan_idx)?;
        f.u8(31, p.link_idx)
    })?;
    written(w, start)
}

/// `mt7925_mcu_del_dev` (an MLD station's removal) sends the same two
/// commands as deactivation but with `active` set in both, `conn_state`
/// disconnected and no connection type, restoring the interface address.
/// Order: [`del_dev_bss_basic`], then [`del_dev_info`].
pub fn del_dev_bss_basic(w: &mut Writer, p: &DevParams) -> Result<usize> {
    let start = w.len();
    block(w, HDR, |f| f.u8(0, p.bss_idx))?;
    tlv(w, tag::BASIC, BASIC_TLV, |f| {
        f.u8(4, 1)?;
        f.u8(5, p.omac_idx)?;
        f.u8(7, p.band_idx)?;
        f.u8(12, 1)?;
        f.u8(31, p.link_idx)
    })?;
    written(w, start)
}

/// DEV_INFO_UPDATE body of `mt7925_mcu_del_dev` (`link_idx` stays 0).
pub fn del_dev_info(w: &mut Writer, p: &DevParams) -> Result<usize> {
    let start = w.len();
    block(w, HDR, |f| {
        f.u8(0, p.omac_idx)?;
        f.u8(1, p.band_idx)
    })?;
    tlv(w, DEV_INFO_ACTIVE, DEV_TLV, |f| {
        f.u8(4, 1)?;
        f.bytes(6, &p.own_addr)
    })?;
    written(w, start)
}

fn hw_bss_idx(omac_idx: u8) -> u8 {
    if omac_idx > EXT_BSSID_START {
        0
    } else {
        omac_idx
    }
}

// --- BSS_INFO_UPDATE ---------------------------------------------------

/// Channel of a link (`cfg80211_chan_def` as the RLM TLV reads it).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChannelParams {
    /// A [`Band`] value.
    pub band: u8,
    /// A [`Width`] value.
    pub width: u8,
    pub control_channel: u8,
    /// Center of the whole channel (of the first segment for 80+80).
    pub center_channel: u8,
    /// Second segment center, sent only for 80+80 and 320 MHz.
    pub center_channel2: u8,
    /// Spatial streams: the antenna count (`hweight8(antenna_mask)`).
    pub streams: u8,
}

impl Default for ChannelParams {
    fn default() -> Self {
        Self {
            band: Band::Ghz2 as u8,
            width: Width::Mhz20 as u8,
            control_channel: 1,
            center_channel: 1,
            center_channel2: 0,
            streams: 2,
        }
    }
}

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BssParams {
    pub bss_idx: u8,
    pub omac_idx: u8,
    /// Current `band_idx` (module docs).
    pub band_idx: u8,
    pub wmm_idx: u8,
    pub bssid: [u8; 6],
    pub own_addr: [u8; 6],
    /// The interface's own WCID (broadcast/multicast TX).
    pub bmc_wlan_idx: u16,
    /// The AP's WCID, or `bmc_wlan_idx` when there is no AP station yet.
    pub sta_wlan_idx: u16,
    /// TU.
    pub beacon_interval: u16,
    pub dtim_period: u8,
    /// Associated: `conn_state` connected, RLM and MBSSID TLVs sent,
    /// BSS color applied.
    pub connected: bool,
    pub channel: ChannelParams,
    /// PHY modes of the link: the AP's negotiated capabilities once a
    /// station exists, otherwise our own band capabilities. `he` also adds
    /// the HE and color TLVs (Linux `he_support`).
    pub ht: bool,
    pub vht: bool,
    pub he: bool,
    pub eht: bool,
    /// 6 GHz HE capabilities element present (`he_6ghz_capa.capa != 0`).
    pub he_6ghz: bool,
    /// WMM negotiated.
    pub qos: bool,
    /// Pairwise cipher, a [`cipher`] id; [`cipher::NONE`] until a key is set.
    pub cipher: u8,
    /// Fixed-rate table entry for broadcast/multicast: the multicast rate
    /// entry if one was set, else the basic-rate entry (Linux: 14 on
    /// 2.4 GHz, 18 otherwise, from the band at interface creation).
    pub bmc_rate_idx: u8,
    /// µs: [`slot_time`].
    pub slot_time: u16,
    /// HE PE duration from the HE operation (`htc_trig_based_pkt_ext`);
    /// 0 sends Linux's default of 4.
    pub he_pe_duration: u8,
    /// TXOP duration RTS threshold from the HE operation; 0 sends 1023.
    pub he_rts_thres: u16,
    /// Our own HE TX MCS/NSS maps for 80, 160 and 80+80 MHz.
    pub he_max_nss_mcs: [u16; 3],
    pub bss_color_enabled: bool,
    pub bss_color: u8,
    /// Multiple-BSSID indicator and index of the BSS (0 when none).
    pub bssid_indicator: u8,
    pub bssid_index: u8,
}

impl Default for BssParams {
    fn default() -> Self {
        Self {
            bss_idx: 0,
            omac_idx: 0,
            band_idx: BAND_IDX_AUTO,
            wmm_idx: 0,
            bssid: [0; 6],
            own_addr: [0; 6],
            bmc_wlan_idx: 0,
            sta_wlan_idx: 0,
            beacon_interval: 100,
            dtim_period: 1,
            connected: false,
            channel: ChannelParams::default(),
            ht: false,
            vht: false,
            he: false,
            eht: false,
            he_6ghz: false,
            qos: false,
            cipher: cipher::NONE,
            bmc_rate_idx: 14,
            slot_time: 9,
            he_pe_duration: 0,
            he_rts_thres: 0,
            he_max_nss_mcs: [0; 3],
            bss_color_enabled: false,
            bss_color: 0,
            bssid_indicator: 0,
            bssid_index: 0,
        }
    }
}

/// `mt76_connac_get_phy_mode`.
pub fn phy_mode(band: Band, ht: bool, vht: bool, he: bool) -> u8 {
    match band {
        Band::Ghz2 => {
            let mut m = PHY_MODE_B | PHY_MODE_G;
            if ht {
                m |= PHY_MODE_GN;
            }
            if he {
                m |= PHY_MODE_AX_24G;
            }
            m
        }
        Band::Ghz5 => {
            let mut m = PHY_MODE_A;
            if ht {
                m |= PHY_MODE_AN;
            }
            if vht {
                m |= PHY_MODE_AC;
            }
            if he {
                m |= PHY_MODE_AX_5G;
            }
            m
        }
        Band::Ghz6 => PHY_MODE_A | PHY_MODE_AN | PHY_MODE_AC | PHY_MODE_AX_5G,
    }
}

/// `mt7925_get_phy_mode_ext`.
pub fn phy_mode_ext(band: Band, he_6ghz: bool, eht: bool) -> u8 {
    match band {
        Band::Ghz2 if eht => PHY_MODE_EXT_BE_24G,
        Band::Ghz5 if eht => PHY_MODE_EXT_BE_5G,
        Band::Ghz6 => {
            let mut m = 0;
            if he_6ghz {
                m |= PHY_MODE_EXT_AX_6G;
            }
            if eht {
                m |= PHY_MODE_EXT_BE_6G;
            }
            m
        }
        _ => 0,
    }
}

/// Slot time in µs: short (9) unless a 2.4 GHz BSS without short slot
/// (ERP), as mac80211 reports `use_short_slot` (always set on 5/6 GHz).
pub fn slot_time(band: Band, short_slot: bool) -> u16 {
    if band != Band::Ghz2 || short_slot {
        9
    } else {
        20
    }
}

/// BSS_INFO_UPDATE body of `mt7925_mcu_add_bss_info_sta` for a station
/// link. TLV order is Linux's (basic first, which the firmware requires).
pub fn bss_info(w: &mut Writer, p: &BssParams) -> Result<usize> {
    let band = Band::from_raw(p.channel.band)?;
    let start = w.len();
    block(w, HDR, |f| f.u8(0, p.bss_idx))?;
    basic_tlv(w, p, band)?;
    sec_tlv(w, p.cipher)?;
    rate_tlv(w, band, p.bmc_rate_idx)?;
    tlv(w, tag::QBSS, QOS_TLV, |f| f.u8(4, p.qos as u8))?;
    mld_tlv(w, p)?;
    ifs_tlv(
        w,
        &IfsParams {
            slot_time: p.slot_time,
            ..IfsParams::default()
        },
    )?;
    if p.he {
        he_tlv(w, p)?;
        tlv(w, tag::BSS_COLOR, COLOR_TLV, |f| {
            if p.connected {
                f.u8(4, p.bss_color_enabled as u8)?;
                f.u8(5, p.bss_color)?;
            }
            Ok(())
        })?;
    }
    if p.connected {
        rlm_tlv(w, &p.channel)?;
        tlv(w, tag::MBSSID, MBSSID_TLV, |f| {
            f.u8(4, p.bssid_indicator)?;
            f.u8(5, p.bssid_index)
        })?;
    }
    written(w, start)
}

fn basic_tlv(w: &mut Writer, p: &BssParams, band: Band) -> Result<()> {
    tlv(w, tag::BASIC, BASIC_TLV, |f| {
        f.u8(4, 1)?; // active: always for a station
        f.u8(5, p.omac_idx)?;
        f.u8(6, hw_bss_idx(p.omac_idx))?;
        f.u8(7, p.band_idx)?;
        f.le32(8, CONNECTION_INFRA_STA)?;
        f.u8(12, !p.connected as u8)?;
        f.u8(13, p.wmm_idx)?;
        f.bytes(14, &p.bssid)?;
        f.le16(20, p.bmc_wlan_idx)?;
        f.le16(22, p.beacon_interval)?;
        f.u8(24, p.dtim_period)?;
        f.u8(25, phy_mode(band, p.ht, p.vht, p.he))?;
        f.le16(26, p.sta_wlan_idx)?;
        let nonht = if band == Band::Ghz2 {
            PHY_TYPE_ERP_INDEX
        } else {
            PHY_TYPE_OFDM_INDEX
        };
        f.le16(28, nonht)?;
        f.u8(30, phy_mode_ext(band, p.he_6ghz, p.eht))?;
        f.u8(31, p.bss_idx)
    })
}

fn sec_tlv(w: &mut Writer, cipher: u8) -> Result<()> {
    let (mode, status) = match cipher {
        cipher::GCMP_256 | cipher::GCMP => (MODE_WPA3_SAE, 8),
        cipher::AES_CCMP => (MODE_WPA2_PSK, 6),
        cipher::TKIP => (MODE_WPA2_PSK, 4),
        cipher::WEP104 | cipher::WEP40 => (MODE_SHARED, 0),
        _ => (MODE_OPEN, 1),
    };
    tlv(w, tag::SEC, SEC_TLV, |f| {
        f.u8(4, mode)?;
        f.u8(5, status)?;
        f.u8(6, cipher)
    })
}

/// `mt7925_mcu_bss_bmc_tlv`: the basic rates are the band's mandatory
/// set, not the BSS's basic rate set.
fn rate_tlv(w: &mut Writer, band: Band, idx: u8) -> Result<()> {
    let ghz2 = band == Band::Ghz2;
    tlv(w, tag::RATE, RATE_TLV, |f| {
        let basic = if ghz2 {
            HR_DSSS_ERP_BASIC_RATE
        } else {
            OFDM_BASIC_RATE
        };
        f.le16(6, basic)?;
        f.u8(12, ghz2 as u8)?;
        f.u8(13, idx)?;
        f.u8(14, idx)
    })
}

/// `mt7925_mcu_bss_mld_tlv` for a link that is not part of an MLD.
fn mld_tlv(w: &mut Writer, p: &BssParams) -> Result<()> {
    tlv(w, tag::MLD, MLD_TLV, |f| {
        f.u8(4, 0xff)?; // group_mld_id
        f.u8(5, p.bss_idx.wrapping_add(32))?; // own_mld_id
        f.bytes(6, &p.own_addr)?;
        f.u8(12, 0xff)?; // remap_idx
        f.u8(13, 0xff) // link_id
    })
}

fn he_tlv(w: &mut Writer, p: &BssParams) -> Result<()> {
    tlv(w, tag::HE_BASIC, HE_TLV, |f| {
        let rts = if p.he_rts_thres == 0 {
            1023
        } else {
            p.he_rts_thres
        };
        let pe = if p.he_pe_duration == 0 {
            4
        } else {
            p.he_pe_duration
        };
        f.le16(4, rts)?;
        f.u8(6, pe)?;
        for (i, mcs) in p.he_max_nss_mcs.iter().enumerate() {
            f.le16(8 + 2 * i, *mcs)?;
        }
        Ok(())
    })
}

/// `mt7925_mcu_bss_rlm_tlv`.
fn rlm_tlv(w: &mut Writer, c: &ChannelParams) -> Result<()> {
    let band = Band::from_raw(c.band)?;
    let width = Width::from_raw(c.width)?;
    tlv(w, tag::RLM, RLM_TLV, |f| {
        f.u8(4, c.control_channel)?;
        f.u8(5, c.center_channel)?;
        if matches!(width, Width::Mhz80p80 | Width::Mhz320) {
            f.u8(6, c.center_channel2)?;
        }
        f.u8(7, width as u8)?;
        f.u8(8, c.streams)?;
        f.u8(9, c.streams)?;
        // ht_op_info: 40 MHz allowed, except for 20 MHz (and NOHT).
        f.u8(10, if width == Width::Mhz20 { 0 } else { 4 })?;
        f.u8(11, sco(c.control_channel, c.center_channel))?;
        f.u8(12, band as u8)
    })
}

/// BSS_INFO_UPDATE body of `mt7925_mcu_set_chctx`: the RLM TLV alone.
pub fn chctx(w: &mut Writer, bss_idx: u8, c: &ChannelParams) -> Result<usize> {
    let start = w.len();
    block(w, HDR, |f| f.u8(0, bss_idx))?;
    rlm_tlv(w, c)?;
    written(w, start)
}

/// Interframe spacing (`struct bss_ifs_time_tlv`), µs. A time is applied
/// only with its `*_valid` flag. Linux sets only the slot time; the
/// firmware then keeps SIFS/RIFS/EIFS for the band itself.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IfsParams {
    pub slot_valid: bool,
    pub sifs_valid: bool,
    pub rifs_valid: bool,
    pub eifs_valid: bool,
    pub eifs_cck_valid: bool,
    pub slot_time: u16,
    pub sifs_time: u16,
    pub rifs_time: u16,
    pub eifs_time: u16,
    pub eifs_cck_time: u16,
}

impl Default for IfsParams {
    fn default() -> Self {
        Self {
            slot_valid: true,
            sifs_valid: false,
            rifs_valid: false,
            eifs_valid: false,
            eifs_cck_valid: false,
            slot_time: 9,
            sifs_time: 0,
            rifs_time: 0,
            eifs_time: 0,
            eifs_cck_time: 0,
        }
    }
}

fn ifs_tlv(w: &mut Writer, p: &IfsParams) -> Result<()> {
    tlv(w, tag::IFS_TIME, IFS_TLV, |f| {
        f.u8(4, p.slot_valid as u8)?;
        f.u8(5, p.sifs_valid as u8)?;
        f.u8(6, p.rifs_valid as u8)?;
        f.u8(7, p.eifs_valid as u8)?;
        f.le16(8, p.slot_time)?;
        f.le16(10, p.sifs_time)?;
        f.le16(12, p.rifs_time)?;
        f.le16(14, p.eifs_time)?;
        f.u8(16, p.eifs_cck_valid as u8)?;
        f.le16(18, p.eifs_cck_time)
    })
}

/// BSS_INFO_UPDATE body of `mt7925_mcu_set_timing`.
pub fn timing(w: &mut Writer, bss_idx: u8, p: &IfsParams) -> Result<usize> {
    let start = w.len();
    block(w, HDR, |f| f.u8(0, bss_idx))?;
    ifs_tlv(w, p)?;
    written(w, start)
}

/// `ps_state` of [`bss_ps`].
pub mod ps_state {
    pub const AWAKE: u8 = 0;
    pub const STATIC: u8 = 1;
    /// What Linux sends while mac80211 power save is on.
    pub const DYNAMIC: u8 = 2;
    pub const TWT_ENTER: u8 = 3;
    pub const TWT_LEAVE: u8 = 4;
}

/// BSS_INFO_UPDATE body of `mt7925_mcu_uni_bss_ps` (station only).
pub fn bss_ps(w: &mut Writer, bss_idx: u8, state: u8) -> Result<usize> {
    let start = w.len();
    block(w, HDR, |f| f.u8(0, bss_idx))?;
    tlv(w, tag::PS, PS_TLV, |f| f.u8(4, state))?;
    written(w, start)
}

/// BSS_INFO_UPDATE body of `mt7925_mcu_uni_bss_bcnft` (station only):
/// enables firmware beacon filtering / power management for the BSS.
pub fn bss_bcnft(
    w: &mut Writer,
    bss_idx: u8,
    beacon_interval: u16,
    dtim_period: u8,
) -> Result<usize> {
    let start = w.len();
    block(w, HDR, |f| f.u8(0, bss_idx))?;
    tlv(w, tag::BCNFT, BCNFT_TLV, |f| {
        f.le16(4, beacon_interval)?;
        f.u8(6, dtim_period)
    })?;
    written(w, start)
}

/// BSS_INFO_UPDATE body of the first message of `mt7925_mcu_set_bss_pm`.
/// With `enable`, Linux follows it with [`bss_bcnft`].
pub fn bss_pm_disable(w: &mut Writer, bss_idx: u8) -> Result<usize> {
    let start = w.len();
    block(w, HDR, |f| f.u8(0, bss_idx))?;
    tlv(w, tag::PM_DISABLE, PM_DISABLE_TLV, |_| Ok(()))?;
    written(w, start)
}

// --- EDCA_UPDATE -------------------------------------------------------

/// mac80211 access category order, which is also the firmware `queue`
/// value Linux sends (unlike net80211's BE/BK/VI/VO).
pub mod ac {
    pub const VO: usize = 0;
    pub const VI: usize = 1;
    pub const BE: usize = 2;
    pub const BK: usize = 3;

    /// Index of a net80211 `WME_AC_*` (0 BE, 1 BK, 2 VI, 3 VO).
    pub fn from_net80211(wme_ac: u8) -> Option<usize> {
        match wme_ac {
            0 => Some(BE),
            1 => Some(BK),
            2 => Some(VI),
            3 => Some(VO),
            _ => None,
        }
    }
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct EdcaAc {
    pub aifs: u8,
    /// Contention windows as values (2^n - 1, net80211 `(1 << logcw) - 1`);
    /// 0 sends Linux's default (cw_min 2^5, cw_max 2^10).
    pub cw_min: u16,
    pub cw_max: u16,
    /// TXOP limit in 32 µs units.
    pub txop: u16,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct EdcaParams {
    pub bss_idx: u8,
    /// Indexed by [`ac`].
    pub ac: [EdcaAc; 4],
}

/// `fls`: index of the highest set bit, 1-based.
fn fls(v: u16) -> u8 {
    (16 - v.leading_zeros()) as u8
}

/// EDCA_UPDATE body of `mt7925_mcu_set_tx`. Linux sends no MU-EDCA
/// parameters on mt7925.
pub fn edca(w: &mut Writer, p: &EdcaParams) -> Result<usize> {
    const SET_ALL: u8 = 0xf; // AIFS | CW_MIN | CW_MAX | TXOP
    let start = w.len();
    block(w, HDR, |f| f.u8(0, p.bss_idx))?;
    for (queue, q) in p.ac.iter().enumerate() {
        tlv(w, EDCA_AC_PARAM, EDCA_TLV, |f| {
            f.u8(4, queue as u8)?;
            f.u8(5, SET_ALL)?;
            f.u8(6, if q.cw_min == 0 { 5 } else { fls(q.cw_min) })?;
            f.u8(7, if q.cw_max == 0 { 10 } else { fls(q.cw_max) })?;
            f.le16(8, q.txop)?;
            f.u8(10, q.aifs)
        })?;
    }
    written(w, start)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::vec::Vec;

    fn build(f: impl FnOnce(&mut Writer) -> Result<usize>) -> Vec<u8> {
        let mut buf = [0xaau8; 512];
        let mut w = Writer::new(&mut buf);
        let n = f(&mut w).unwrap();
        assert_eq!(n, w.len());
        w.written().to_vec()
    }

    /// Expected TLV: zeroed `len` bytes with the header and `fields`
    /// (offset, bytes) applied.
    fn exp(tag: u16, len: usize, fields: &[(usize, &[u8])]) -> Vec<u8> {
        let mut v = std::vec![0u8; len];
        v[0..2].copy_from_slice(&tag.to_le_bytes());
        v[2..4].copy_from_slice(&(len as u16).to_le_bytes());
        for (off, b) in fields {
            v[*off..*off + b.len()].copy_from_slice(b);
        }
        v
    }

    const OWN: [u8; 6] = [0x02, 0x11, 0x22, 0x33, 0x44, 0x55];
    const AP: [u8; 6] = [0xa0, 0xb1, 0xc2, 0xd3, 0xe4, 0xf5];

    fn dev(active: bool) -> DevParams {
        DevParams {
            bss_idx: 0,
            omac_idx: 0,
            band_idx: 1,
            wmm_idx: 0,
            link_idx: 0,
            wlan_idx: 0x1ff,
            own_addr: OWN,
            active,
        }
    }

    #[test]
    fn dev_info_layout() {
        let got = build(|w| dev_info(w, &dev(true)));
        let mut e = std::vec![0, 1, 0, 0];
        e.extend(exp(0, 12, &[(4, &[1]), (6, &OWN)]));
        assert_eq!(got, e);
        assert_eq!(got.len(), 16);
        let got = build(|w| dev_info(w, &dev(false)));
        assert_eq!(got[8], 0);
        assert_eq!(add_dev_order(true), [0x01, 0x02]);
        assert_eq!(add_dev_order(false), [0x02, 0x01]);
    }

    #[test]
    fn dev_bss_basic_layout() {
        let got = build(|w| dev_bss_basic(w, &dev(true)));
        let mut e = std::vec![0, 0, 0, 0];
        e.extend(exp(
            0,
            32,
            &[
                (4, &[1]),
                (7, &[1]),
                (8, &[0x01, 0, 0x01, 0]),
                (12, &[1]),
                (20, &[0xff, 0x01]),
                (26, &[0xff, 0x01]),
            ],
        ));
        assert_eq!(got, e);
        // Extended BSSIDs share HW BSSID 0; 0x10 itself is not extended.
        let p = DevParams {
            omac_idx: 0x11,
            ..dev(false)
        };
        let got = build(|w| dev_bss_basic(w, &p));
        assert_eq!((got[8], got[9], got[10]), (0, 0x11, 0));
        let p = DevParams {
            omac_idx: 0x10,
            ..dev(false)
        };
        assert_eq!(build(|w| dev_bss_basic(w, &p))[10], 0x10);
    }

    #[test]
    fn del_dev_layout() {
        let p = DevParams {
            link_idx: 2,
            ..dev(false)
        };
        let got = build(|w| del_dev_bss_basic(w, &p));
        let mut e = std::vec![0, 0, 0, 0];
        e.extend(exp(0, 32, &[(4, &[1]), (7, &[1]), (12, &[1]), (31, &[2])]));
        assert_eq!(got, e);
        let got = build(|w| del_dev_info(w, &p));
        let mut e = std::vec![0, 1, 0, 0];
        e.extend(exp(0, 12, &[(4, &[1]), (6, &OWN)]));
        assert_eq!(got, e);
    }

    #[test]
    fn band_and_width_encodings() {
        assert_eq!(Band::from_raw(2), Ok(Band::Ghz5));
        assert!(Band::from_raw(0).is_err() && Band::from_raw(4).is_err());
        assert_eq!(Band::Ghz2.mt7927_band_idx(), 0);
        assert_eq!(Band::Ghz5.mt7927_band_idx(), 1);
        assert_eq!(Band::Ghz6.mt7927_band_idx(), 1);
        assert_eq!(Band::Ghz5.initial_band_idx(false), 0xff);
        assert_eq!(Band::Ghz5.initial_band_idx(true), 1);
        for v in 0..8 {
            assert_eq!(Width::from_raw(v).unwrap() as u8, v);
        }
        assert!(Width::from_raw(8).is_err());
        let sniffer: Vec<u8> = (0..8)
            .map(|v| Width::from_raw(v).unwrap().sniffer_bw())
            .collect();
        // 20, 40, 80, 160, 10, 5, 80+80, 320
        assert_eq!(sniffer, [0, 0, 1, 2, 5, 4, 3, 6]);
    }

    #[test]
    fn phy_modes() {
        assert_eq!(phy_mode(Band::Ghz2, true, true, true), 0x4e);
        assert_eq!(phy_mode(Band::Ghz2, false, false, false), 0x06);
        assert_eq!(phy_mode(Band::Ghz5, true, true, false), 0x31);
        assert_eq!(phy_mode(Band::Ghz5, true, true, true), 0xb1);
        assert_eq!(phy_mode(Band::Ghz6, false, false, false), 0xb1);
        assert_eq!(phy_mode_ext(Band::Ghz2, true, false), 0);
        assert_eq!(phy_mode_ext(Band::Ghz2, false, true), 0x02);
        assert_eq!(phy_mode_ext(Band::Ghz5, false, true), 0x04);
        assert_eq!(phy_mode_ext(Band::Ghz6, true, true), 0x09);
        assert_eq!(slot_time(Band::Ghz2, false), 20);
        assert_eq!(slot_time(Band::Ghz2, true), 9);
        assert_eq!(slot_time(Band::Ghz5, false), 9);
    }

    /// Associated 5 GHz VHT80 BSS on channel 36 (center 42), WPA2-CCMP.
    fn vht80(band_idx: u8) -> BssParams {
        BssParams {
            bss_idx: 0,
            omac_idx: 0,
            band_idx,
            wmm_idx: 0,
            bssid: AP,
            own_addr: OWN,
            bmc_wlan_idx: 0x1ff,
            sta_wlan_idx: 1,
            beacon_interval: 100,
            dtim_period: 3,
            connected: true,
            channel: ChannelParams {
                band: Band::Ghz5 as u8,
                width: Width::Mhz80 as u8,
                control_channel: 36,
                center_channel: 42,
                center_channel2: 0,
                streams: 2,
            },
            ht: true,
            vht: true,
            qos: true,
            cipher: cipher::AES_CCMP,
            bmc_rate_idx: 18,
            slot_time: 9,
            ..BssParams::default()
        }
    }

    fn vht80_expected(band_idx: u8) -> Vec<u8> {
        let mut e = std::vec![0, 0, 0, 0];
        e.extend(exp(
            0,
            32,
            &[
                (4, &[1]),
                (7, &[band_idx]),
                (8, &[0x01, 0, 0x01, 0]),
                (14, &AP),
                (20, &[0xff, 0x01]),
                (22, &[100, 0]),
                (24, &[3]),
                (25, &[0x31]),
                (26, &[1, 0]),
                (28, &[3, 0]),
            ],
        ));
        e.extend(exp(16, 8, &[(4, &[7, 6, 4])]));
        e.extend(exp(11, 16, &[(6, &[0x40, 0x05]), (13, &[18, 18])]));
        e.extend(exp(15, 8, &[(4, &[1])]));
        e.extend(exp(
            26,
            20,
            &[(4, &[0xff, 32]), (6, &OWN), (12, &[0xff, 0xff])],
        ));
        e.extend(exp(23, 20, &[(4, &[1]), (8, &[9, 0])]));
        e.extend(exp(2, 16, &[(4, &[36, 42, 0, 2, 2, 2, 4, 1, 2])]));
        e.extend(exp(6, 8, &[]));
        e
    }

    #[test]
    fn bss_info_vht80_mt7927() {
        let got = build(|w| bss_info(w, &vht80(1)));
        assert_eq!(got, vht80_expected(1));
        assert_eq!(got.len(), 4 + 32 + 8 + 16 + 8 + 20 + 20 + 16 + 8);
    }

    #[test]
    fn bss_info_vht80_mt7925() {
        let got = build(|w| bss_info(w, &vht80(0xff)));
        assert_eq!(got, vht80_expected(0xff));
        let tags: Vec<u16> = super::super::Tlvs::new(&got, 4).map(|(t, _)| t).collect();
        assert_eq!(tags, [0, 16, 11, 15, 26, 23, 2, 6]);
    }

    #[test]
    fn bss_info_he_and_disconnected() {
        let p = BssParams {
            he: true,
            bss_color_enabled: true,
            bss_color: 0x2a,
            he_max_nss_mcs: [0xfffa, 0xffff, 0xfffe],
            ..vht80(1)
        };
        let got = build(|w| bss_info(w, &p));
        assert_eq!(got.len(), BSS_INFO_MAX);
        let tlvs: Vec<_> = super::super::Tlvs::new(&got, 4).collect();
        let tags: Vec<u16> = tlvs.iter().map(|(t, _)| *t).collect();
        assert_eq!(tags, [0, 16, 11, 15, 26, 23, 5, 4, 2, 6]);
        assert_eq!(tlvs[0].1[25], 0xb1);
        assert_eq!(
            tlvs[6].1,
            exp(
                5,
                16,
                &[
                    (4, &[0xff, 0x03, 4]),
                    (8, &[0xfa, 0xff, 0xff, 0xff, 0xfe, 0xff])
                ]
            )
            .as_slice()
        );
        assert_eq!(tlvs[7].1, exp(4, 8, &[(4, &[1, 0x2a])]).as_slice());

        // Before association: disconnected, no RLM/MBSSID, color withheld.
        let got = build(|w| {
            bss_info(
                w,
                &BssParams {
                    connected: false,
                    cipher: cipher::NONE,
                    he_pe_duration: 2,
                    he_rts_thres: 100,
                    ..p
                },
            )
        });
        let tlvs: Vec<_> = super::super::Tlvs::new(&got, 4).collect();
        let tags: Vec<u16> = tlvs.iter().map(|(t, _)| *t).collect();
        assert_eq!(tags, [0, 16, 11, 15, 26, 23, 5, 4]);
        assert_eq!(tlvs[0].1[12], 1);
        assert_eq!(&tlvs[1].1[4..7], &[0, 1, 0]);
        assert_eq!(&tlvs[6].1[4..7], &[100, 0, 2]);
        assert_eq!(tlvs[7].1, exp(4, 8, &[]).as_slice());
    }

    #[test]
    fn bss_info_2ghz_rates_and_sec_modes() {
        let p = BssParams {
            channel: ChannelParams {
                band: Band::Ghz2 as u8,
                width: Width::Mhz20 as u8,
                control_channel: 6,
                center_channel: 6,
                center_channel2: 0,
                streams: 1,
            },
            vht: false,
            bmc_rate_idx: 14,
            slot_time: 20,
            cipher: cipher::GCMP_256,
            ..vht80(0)
        };
        let got = build(|w| bss_info(w, &p));
        let tlvs: Vec<_> = super::super::Tlvs::new(&got, 4).collect();
        assert_eq!(tlvs[0].1[25], 0x0e);
        assert_eq!(&tlvs[0].1[28..30], &[1, 0]);
        assert_eq!(&tlvs[1].1[4..7], &[11, 8, 12]);
        assert_eq!(
            tlvs[2].1,
            exp(11, 16, &[(6, &[0x0f, 0]), (12, &[1, 14, 14])]).as_slice()
        );
        assert_eq!(&tlvs[5].1[8..10], &[20, 0]);
        assert_eq!(
            tlvs[6].1,
            exp(2, 16, &[(4, &[6, 6, 0, 0, 1, 1, 0, 0, 1])]).as_slice()
        );

        for (c, mode, status) in [
            (cipher::TKIP, 7, 4),
            (cipher::WEP40, 1, 0),
            (cipher::WEP104, 1, 0),
            (cipher::GCMP, 11, 8),
            (cipher::CCMP_256, 0, 1),
        ] {
            let got = build(|w| bss_info(w, &BssParams { cipher: c, ..p }));
            assert_eq!(&got[36 + 4..36 + 7], &[mode, status, c]);
        }
        let bad = BssParams {
            channel: ChannelParams {
                band: 0,
                ..p.channel
            },
            ..p
        };
        let mut buf = [0u8; 256];
        assert!(bss_info(&mut Writer::new(&mut buf), &bad).is_err());
    }

    #[test]
    fn chctx_rlm_widths() {
        let rlm = |width: Width, control, center, center2| {
            let c = ChannelParams {
                band: Band::Ghz6 as u8,
                width: width as u8,
                control_channel: control,
                center_channel: center,
                center_channel2: center2,
                streams: 2,
            };
            build(|w| chctx(w, 3, &c))
        };
        let got = rlm(Width::Mhz40, 37, 35, 99);
        let mut e = std::vec![3, 0, 0, 0];
        e.extend(exp(2, 16, &[(4, &[37, 35, 0, 1, 2, 2, 4, 3, 3])]));
        assert_eq!(got, e);
        assert_eq!(
            &rlm(Width::Mhz80p80, 36, 42, 155)[8..17],
            &[36, 42, 155, 6, 2, 2, 4, 1, 3]
        );
        assert_eq!(rlm(Width::Mhz320, 1, 31, 63)[10], 63);
        assert_eq!(rlm(Width::Mhz160, 1, 15, 63)[10], 0);
    }

    #[test]
    fn timing_layout() {
        let got = build(|w| timing(w, 1, &IfsParams::default()));
        let mut e = std::vec![1, 0, 0, 0];
        e.extend(exp(23, 20, &[(4, &[1]), (8, &[9, 0])]));
        assert_eq!(got, e);
        let p = IfsParams {
            slot_valid: true,
            sifs_valid: true,
            rifs_valid: true,
            eifs_valid: true,
            eifs_cck_valid: true,
            slot_time: 20,
            sifs_time: 10,
            rifs_time: 2,
            eifs_time: 0x1234,
            eifs_cck_time: 0x0302,
        };
        let got = build(|w| timing(w, 0, &p));
        assert_eq!(
            &got[4..],
            exp(
                23,
                20,
                &[
                    (4, &[1, 1, 1, 1]),
                    (8, &[20, 0, 10, 0, 2, 0, 0x34, 0x12]),
                    (16, &[1, 0, 0x02, 0x03])
                ]
            )
            .as_slice()
        );
    }

    #[test]
    fn power_save_tlvs() {
        assert_eq!(
            build(|w| bss_ps(w, 2, ps_state::DYNAMIC)),
            [2, 0, 0, 0, 21, 0, 8, 0, 2, 0, 0, 0]
        );
        assert_eq!(
            build(|w| bss_bcnft(w, 1, 0x0164, 2)),
            [1, 0, 0, 0, 22, 0, 12, 0, 0x64, 0x01, 2, 0, 0, 0, 0, 0]
        );
        assert_eq!(build(|w| bss_pm_disable(w, 1)), [1, 0, 0, 0, 27, 0, 4, 0]);
    }

    #[test]
    fn edca_layout() {
        let mut p = EdcaParams {
            bss_idx: 1,
            ..Default::default()
        };
        p.ac[ac::VO] = EdcaAc {
            aifs: 2,
            cw_min: 3,
            cw_max: 7,
            txop: 47,
        };
        p.ac[ac::BE] = EdcaAc {
            aifs: 3,
            cw_min: 15,
            cw_max: 1023,
            txop: 0,
        };
        let got = build(|w| edca(w, &p));
        assert_eq!(got.len(), 4 + 4 * 12);
        let mut e = std::vec![1, 0, 0, 0];
        e.extend(exp(0, 12, &[(4, &[0, 0xf, 2, 3, 47, 0, 2])]));
        e.extend(exp(0, 12, &[(4, &[1, 0xf, 5, 10, 0, 0, 0])]));
        e.extend(exp(0, 12, &[(4, &[2, 0xf, 4, 10, 0, 0, 3])]));
        e.extend(exp(0, 12, &[(4, &[3, 0xf, 5, 10, 0, 0, 0])]));
        assert_eq!(got, e);
        assert_eq!(ac::from_net80211(0), Some(ac::BE));
        assert_eq!(ac::from_net80211(3), Some(ac::VO));
        assert_eq!(ac::from_net80211(4), None);
    }

    #[test]
    fn full_buffer_is_an_error() {
        let mut buf = [0u8; BSS_INFO_MAX - 1];
        let p = BssParams {
            he: true,
            ..vht80(1)
        };
        assert!(bss_info(&mut Writer::new(&mut buf), &p).is_err());
    }
}
