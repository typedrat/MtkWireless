//! STA_REC_UPDATE bodies ([`cid::STA_REC_UPDATE`](super::cid::STA_REC_UPDATE)):
//! peer records, block-ack sessions and keys, for one non-MLD link
//! (`mt7925_mcu_sta_cmd`, `mt7925_mcu_sta_ba`, `mt7925_mcu_add_key`).
//!
//! A body is the 8-byte `sta_req_hdr` and its TLVs; `tlv_num` is patched to
//! the TLVs actually written. Every builder returns the bytes it wrote; on
//! error the writer holds a partial body that must not be sent.
//!
//! Linux TLVs never written here, and when Linux would send them:
//! - `STA_REC_EHT`: the peer has EHT capabilities (EHT is not supported).
//! - `STA_REC_EHT_MLD`: the interface is an MLD.
//! - `STA_REC_APPS` (U-APSD): the interface is an AP and the peer uses WMM.
//! - The record without a peer (`link_sta` NULL: hdr_trans only), sent for
//!   an AP interface's own entry.
//!
//! `STA_REC_MLD` is written although the link is not MLD: Linux sends it on
//! every update past [`STA_INFO_STATE_NONE`], since a non-MLD station's
//! `deflink_id` is 0 and resolves to the interface's only link.

use mtk_common::{Error, Result, bytes::Writer};

use super::{Fields, block, tlv};

/// STA_REC TLV tags.
pub mod tag {
    pub const BASIC: u16 = 0x00;
    pub const RA: u16 = 0x01;
    pub const BA: u16 = 0x06;
    pub const STATE: u16 = 0x07;
    pub const HT: u16 = 0x09;
    pub const VHT: u16 = 0x0a;
    pub const HW_AMSDU: u16 = 0x0f;
    pub const PHY: u16 = 0x15;
    pub const HE_6G: u16 = 0x17;
    pub const HE_V2: u16 = 0x19;
    pub const MLD: u16 = 0x20;
    pub const MLD_OFF: u16 = 0x23;
    pub const REMOVE: u16 = 0x25;
    pub const KEY_V3: u16 = 0x27;
    pub const HDR_TRANS: u16 = 0x2b;
}

/// Connac3 cipher ids (`CONNAC3_CIPHER_*`).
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

pub const STA_REQ_HDR_LEN: usize = 8;
const BASIC_LEN: usize = 20;
const PHY_LEN: usize = 12;
const HT_LEN: usize = 8;
const VHT_LEN: usize = 16;
const AMSDU_LEN: usize = 8;
const HE_V2_LEN: usize = 28;
const HE_6G_LEN: usize = 8;
const RA_LEN: usize = 16;
const STATE_V2_LEN: usize = 16;
const MLD_LEN: usize = 28;
const HDR_TRANS_LEN: usize = 8;
const REMOVE_LEN: usize = 8;
const MLD_OFF_LEN: usize = 4;
const BA_LEN: usize = 16;
const SEC_LEN: usize = 68;

/// Largest WTBL index the header can carry (8 low + 3 high bits).
pub const WLAN_IDX_MAX: u16 = 0x7ff;

/// `muar_idx` of the interface's own (group key) record; peers use the
/// interface's `omac_idx`.
pub const MUAR_IDX_OWN: u8 = 0x0e;

/// `mt76_sta_info_state`.
pub const STA_INFO_STATE_NONE: u8 = 0;
pub const STA_INFO_STATE_AUTH: u8 = 1;
pub const STA_INFO_STATE_ASSOC: u8 = 2;

pub const BAND_2GHZ: u8 = 0;
pub const BAND_5GHZ: u8 = 1;
pub const BAND_6GHZ: u8 = 2;

/// Receive bandwidth (`ieee80211_sta_rx_bandwidth`).
pub const RX_BW_20: u8 = 0;
pub const RX_BW_40: u8 = 1;
pub const RX_BW_80: u8 = 2;
pub const RX_BW_160: u8 = 3;

const CONNECTION_INFRA_AP: u32 = 1 << 1 | 1 << 16;
const CONNECTION_P2P_GO: u32 = 1 << 1 | 1 << 17;
const CONN_STATE_PORT_SECURE: u8 = 2;
const EXTRA_INFO_VER: u16 = 1 << 0;
const EXTRA_INFO_NEW: u16 = 1 << 1;

const PHY_TYPE_BIT_HR_DSSS: u8 = 1 << 0;
const PHY_TYPE_BIT_ERP: u8 = 1 << 1;
const PHY_TYPE_BIT_OFDM: u8 = 1 << 3;
const PHY_TYPE_BIT_HT: u8 = 1 << 4;
const PHY_TYPE_BIT_VHT: u8 = 1 << 5;
const PHY_TYPE_BIT_HE: u8 = 1 << 6;

const VHT_CAP_MAX_AMPDU_EXP_SHIFT: u32 = 23;
const HE_6GHZ_CAP_MIN_MPDU_START: u16 = 0x0007;
const HE_6GHZ_CAP_MAX_AMPDU_EXP_SHIFT: u16 = 3;
const HE_PHY_CAP0_80PLUS80_IN_5G: u8 = 0x10;
const HE_PHY_CAP9_NOMINAL_PKT_PADDING_16US: u8 = 2;
const OPMODE_NOTIF_RX_NSS_SHIFT: u8 = 4;

const RA_LEGACY_OFDM_SHIFT: u16 = 6;
const RA_LEGACY_OFDM_MASK: u16 = 0x3fc0;
const RA_LEGACY_CCK_MASK: u16 = 0x000f;

const MT_BA_TYPE_ORIGINATOR: u8 = 1;
const MT_BA_TYPE_RECIPIENT: u8 = 2;

/// An open STA_REC body: the header is written, TLVs are counted.
struct Body<'w, 'b> {
    w: &'w mut Writer<'b>,
    start: usize,
    count: u16,
}

impl<'w, 'b> Body<'w, 'b> {
    /// `__mt76_connac_mcu_alloc_sta_req`.
    fn begin(w: &'w mut Writer<'b>, bss_idx: u8, wlan_idx: u16, muar_idx: u8) -> Result<Self> {
        if wlan_idx > WLAN_IDX_MAX {
            return Err(Error::Invalid("WTBL index out of range"));
        }
        let start = w.len();
        block(w, STA_REQ_HDR_LEN, |f| {
            f.u8(0, bss_idx)?;
            f.u8(1, wlan_idx as u8)?;
            f.u8(4, 1)?; // is_tlv_append
            f.u8(5, muar_idx)?;
            f.u8(6, (wlan_idx >> 8) as u8)
        })?;
        Ok(Self { w, start, count: 0 })
    }

    fn tlv(
        &mut self,
        tag: u16,
        len: usize,
        fill: impl FnOnce(&mut Fields) -> Result<()>,
    ) -> Result<()> {
        tlv(self.w, tag, len, fill)?;
        self.count += 1;
        Ok(())
    }

    fn finish(self) -> Result<usize> {
        self.w.patch(self.start + 2, &self.count.to_le_bytes())?;
        Ok(self.w.len() - self.start)
    }
}

/// A peer's record, added or updated (`mt7925_mcu_sta_update` with
/// `enable`). Capability fields are the peer's as negotiated for the link
/// (mac80211's `link_sta`); a capability block is ignored unless its flag
/// is set.
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct StaRecParams {
    /// Interface BSS index.
    pub bss_idx: u8,
    /// Peer WTBL index.
    pub wlan_idx: u16,
    /// Interface `omac_idx`.
    pub muar_idx: u8,
    /// `STA_INFO_STATE_*`: NONE when the peer is added, ASSOC once associated.
    pub state: u8,
    /// The interface is a P2P client, so the peer is a GO.
    pub p2p: bool,
    /// Our association ID.
    pub aid: u16,
    pub peer_addr: [u8; 6],
    /// The peer uses WMM.
    pub qos: bool,
    /// `BAND_*` of the operating channel.
    pub band: u8,
    /// BSS basic rates; bit i is the band's i-th legacy rate (2.4 GHz:
    /// 1, 2, 5.5, 11, then 6-54 Mb/s; 5/6 GHz: 6-54 Mb/s).
    pub basic_rates: u16,
    /// Peer's legacy rates, same bit order.
    pub supp_rates: u16,
    pub ht: bool,
    /// HT Capability Information.
    pub ht_cap: u16,
    /// HT A-MPDU maximum length exponent (0-3).
    pub ht_ampdu_factor: u8,
    /// HT A-MPDU minimum start spacing (0-7).
    pub ht_ampdu_density: u8,
    /// HT Rx MCS bitmask.
    pub ht_rx_mcs: [u8; 10],
    pub vht: bool,
    /// VHT Capabilities Information.
    pub vht_cap: u32,
    pub vht_rx_mcs_map: u16,
    pub vht_tx_mcs_map: u16,
    pub he: bool,
    /// HE MAC Capabilities Information, as in the element.
    pub he_mac_cap: [u8; 6],
    /// HE PHY Capabilities Information, as in the element.
    pub he_phy_cap: [u8; 11],
    /// Rx HE-MCS map for <= 80 MHz.
    pub he_rx_mcs_80: u16,
    /// Rx HE-MCS map for 160 MHz.
    pub he_rx_mcs_160: u16,
    /// Rx HE-MCS map for 80+80 MHz.
    pub he_rx_mcs_80p80: u16,
    /// HE 6 GHz Band Capabilities, 0 when absent; ignored off 6 GHz.
    pub he_6ghz_capa: u16,
    /// `RX_BW_*` the peer receives on this link (mac80211 takes the
    /// narrower of its capabilities and the channel width).
    pub bandwidth: u8,
    /// Spatial streams the peer receives (1-8).
    pub rx_nss: u8,
    /// Largest A-MSDU the peer accepts in bytes, 0 for none (mac80211
    /// derives it from the HT/VHT maximum MPDU length).
    pub max_amsdu_len: u16,
    /// Frames to the peer go to the DS; Linux sets it for a station.
    pub to_ds: bool,
    pub from_ds: bool,
    /// Let the firmware turn received frames into 802.3 frames.
    pub rx_hdr_trans: bool,
}

/// Writes the STA_REC_UPDATE body for a peer (`mt7925_mcu_sta_cmd`,
/// `enable` with a `link_sta`).
pub fn sta_rec_update(w: &mut Writer, p: &StaRecParams) -> Result<usize> {
    if p.state > STA_INFO_STATE_ASSOC {
        return Err(Error::Invalid("bad STA info state"));
    }
    if p.band > BAND_6GHZ {
        return Err(Error::Invalid("bad band"));
    }
    if p.bandwidth > RX_BW_160 {
        return Err(Error::Invalid("bad peer bandwidth"));
    }
    if p.vht && !(1..=8).contains(&p.rx_nss) {
        return Err(Error::Invalid("bad peer NSS"));
    }
    let he_6ghz_capa = if p.band == BAND_6GHZ {
        p.he_6ghz_capa
    } else {
        0
    };

    let mut b = Body::begin(w, p.bss_idx, p.wlan_idx, p.muar_idx)?;

    // mt76_connac_mcu_sta_basic_tlv
    b.tlv(tag::BASIC, BASIC_LEN, |f| {
        let conn_type = if p.p2p {
            CONNECTION_P2P_GO
        } else {
            CONNECTION_INFRA_AP
        };
        let newly = p.state != STA_INFO_STATE_ASSOC;
        f.le32(4, conn_type)?;
        f.u8(8, CONN_STATE_PORT_SECURE)?;
        f.u8(9, p.qos as u8)?;
        f.le16(10, p.aid)?;
        f.bytes(12, &p.peer_addr)?;
        let extra = EXTRA_INFO_VER | if newly { EXTRA_INFO_NEW } else { 0 };
        f.le16(18, extra)
    })?;

    // mt7925_mcu_sta_phy_tlv
    b.tlv(tag::PHY, PHY_LEN, |f| {
        let (mut af, mut mm) = (0u8, 0u8);
        if p.ht {
            af = p.ht_ampdu_factor;
            mm = p.ht_ampdu_density;
        }
        if p.vht {
            af = af.max((p.vht_cap >> VHT_CAP_MAX_AMPDU_EXP_SHIFT) as u8 & 7);
        }
        if he_6ghz_capa != 0 {
            af = (he_6ghz_capa >> HE_6GHZ_CAP_MAX_AMPDU_EXP_SHIFT) as u8 & 7;
            mm = (he_6ghz_capa & HE_6GHZ_CAP_MIN_MPDU_START) as u8;
        }
        f.le16(4, p.basic_rates)?;
        f.u8(6, phy_mode(p))?;
        f.u8(7, (af & 0x03) | ((mm << 2) & 0x1c))?;
        f.u8(10, af)
    })?;

    if p.ht {
        b.tlv(tag::HT, HT_LEN, |f| f.le16(4, p.ht_cap))?;
    }

    // A 6 GHz peer needs this TLV even without VHT.
    if p.vht || he_6ghz_capa != 0 {
        b.tlv(tag::VHT, VHT_LEN, |f| {
            if !p.vht {
                return Ok(());
            }
            f.le32(4, p.vht_cap)?;
            f.le16(8, p.vht_rx_mcs_map)?;
            f.le16(10, p.vht_tx_mcs_map)
        })?;
    }

    if p.max_amsdu_len != 0 {
        b.tlv(tag::HW_AMSDU, AMSDU_LEN, |f| {
            // IEEE80211_VHT_CAP_MAX_MPDU_LENGTH_{3895,7991,11454}
            let max_mpdu_size = match p.max_amsdu_len {
                11454 => 2,
                7935 | 7991 => 1,
                _ => 0,
            };
            f.u8(4, 8)?; // max_amsdu_num
            f.u8(5, max_mpdu_size)?;
            f.u8(6, 1) // amsdu_en
        })?;
    }

    // mt76_connac_mcu_sta_he_tlv_v2
    if p.he {
        b.tlv(tag::HE_V2, HE_V2_LEN, |f| {
            f.bytes(4, &p.he_mac_cap)?;
            f.bytes(10, &p.he_phy_cap)?;
            f.u8(21, HE_PHY_CAP9_NOMINAL_PKT_PADDING_16US)?;
            if p.bandwidth == RX_BW_160 {
                if p.he_phy_cap[0] & HE_PHY_CAP0_80PLUS80_IN_5G != 0 {
                    f.le16(26, p.he_rx_mcs_80p80)?;
                }
                f.le16(24, p.he_rx_mcs_160)?;
            }
            f.le16(22, p.he_rx_mcs_80)
        })?;
    }

    if he_6ghz_capa != 0 {
        b.tlv(tag::HE_6G, HE_6G_LEN, |f| f.le16(4, he_6ghz_capa))?;
    }

    // mt7925_mcu_sta_rate_ctrl_tlv
    b.tlv(tag::RA, RA_LEN, |f| {
        let legacy = if p.band == BAND_2GHZ {
            ((p.supp_rates >> 4) << RA_LEGACY_OFDM_SHIFT & RA_LEGACY_OFDM_MASK)
                | (p.supp_rates & RA_LEGACY_CCK_MASK)
        } else {
            p.supp_rates << RA_LEGACY_OFDM_SHIFT & RA_LEGACY_OFDM_MASK
        };
        f.le16(4, legacy)?;
        if p.ht {
            f.bytes(6, &p.ht_rx_mcs)?;
        }
        Ok(())
    })?;

    // mt7925_mcu_sta_state_v2_tlv. Linux shifts the stream count itself,
    // not NSS - 1 as an Operating Mode field would carry.
    b.tlv(tag::STATE, STATE_V2_LEN, |f| {
        f.u8(4, p.state)?;
        if p.vht {
            f.u8(12, p.bandwidth | (p.rx_nss << OPMODE_NOTIF_RX_NSS_SHIFT))?;
        }
        Ok(())
    })?;

    // mt7925_mcu_sta_mld_tlv: the link is its own primary.
    if p.state != STA_INFO_STATE_NONE {
        b.tlv(tag::MLD, MLD_LEN, |f| {
            f.bytes(4, &p.peer_addr)?;
            f.le16(10, p.wlan_idx)?; // primary_id
            f.le16(14, p.wlan_idx)?; // wlan_id
            f.u8(16, 1)?; // link_num
            f.le16(20, p.wlan_idx)?;
            f.u8(22, p.bss_idx)
        })?;
    }

    // mt7925_mcu_sta_hdr_trans_tlv
    b.tlv(tag::HDR_TRANS, HDR_TRANS_LEN, |f| {
        f.u8(4, p.from_ds as u8)?;
        f.u8(5, p.to_ds as u8)?;
        f.u8(6, !p.rx_hdr_trans as u8)
    })?;

    b.finish()
}

/// `mt76_connac_get_phy_mode_v2` for a peer (EHT off).
fn phy_mode(p: &StaRecParams) -> u8 {
    let mut mode = if p.band == BAND_2GHZ {
        PHY_TYPE_BIT_HR_DSSS | PHY_TYPE_BIT_ERP
    } else {
        PHY_TYPE_BIT_OFDM
    };
    if p.ht {
        mode |= PHY_TYPE_BIT_HT;
    }
    if p.vht && p.band != BAND_2GHZ {
        mode |= PHY_TYPE_BIT_VHT;
    }
    if p.he {
        mode |= PHY_TYPE_BIT_HE;
    }
    mode
}

/// A peer's record, removed (`mt7925_mcu_sta_update` without `enable`).
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct StaRemoveParams {
    /// Interface BSS index.
    pub bss_idx: u8,
    /// Peer WTBL index.
    pub wlan_idx: u16,
    /// Interface `omac_idx`.
    pub muar_idx: u8,
}

/// Writes the STA_REC_UPDATE body removing a peer: REMOVE and MLD_OFF.
pub fn sta_rec_remove(w: &mut Writer, p: &StaRemoveParams) -> Result<usize> {
    let mut b = Body::begin(w, p.bss_idx, p.wlan_idx, p.muar_idx)?;
    b.tlv(tag::REMOVE, REMOVE_LEN, |_| Ok(()))?; // action 0
    b.tlv(tag::MLD_OFF, MLD_OFF_LEN, |_| Ok(()))?;
    b.finish()
}

/// A block-ack session start or stop (`mt7925_mcu_uni_tx_ba`,
/// `mt7925_mcu_uni_rx_ba`).
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct BaParams {
    /// Interface BSS index.
    pub bss_idx: u8,
    /// Peer WTBL index.
    pub wlan_idx: u16,
    /// Interface `omac_idx`.
    pub muar_idx: u8,
    /// TID 0-7.
    pub tid: u8,
    /// We are the originator (TX session); otherwise the recipient.
    pub tx: bool,
    pub enable: bool,
    /// A-MSDUs allowed inside the A-MPDUs.
    pub amsdu: bool,
    /// Starting sequence number.
    pub ssn: u16,
    /// Negotiated buffer size.
    pub winsize: u16,
}

/// Writes the STA_REC_UPDATE body with the BA TLV (`mt7925_mcu_sta_ba`).
pub fn sta_rec_ba(w: &mut Writer, p: &BaParams) -> Result<usize> {
    // ba_en is a u8 bitmap with one bit per TID.
    if p.tid > 7 {
        return Err(Error::Invalid("BA TID out of range"));
    }
    let mut b = Body::begin(w, p.bss_idx, p.wlan_idx, p.muar_idx)?;
    b.tlv(tag::BA, BA_LEN, |f| {
        f.u8(4, p.tid)?;
        let ba_type = if p.tx {
            MT_BA_TYPE_ORIGINATOR
        } else {
            MT_BA_TYPE_RECIPIENT
        };
        f.u8(5, ba_type)?;
        f.u8(6, p.amsdu as u8)?;
        f.u8(7, (p.enable as u8) << p.tid)?;
        f.le16(8, p.ssn)?;
        f.le16(10, p.winsize)
    })?;
    b.finish()
}

/// A key install or delete (`mt7925_mcu_add_key`). Not `Debug`: it holds
/// key material.
#[repr(C)]
#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub struct KeyParams {
    /// Interface BSS index.
    pub bss_idx: u8,
    /// WTBL index: the peer's for a pairwise key, the interface's own for
    /// a group key.
    pub wlan_idx: u16,
    /// Interface `omac_idx` for a peer, [`MUAR_IDX_OWN`] for the
    /// interface's own record.
    pub muar_idx: u8,
    /// Install; otherwise delete.
    pub add: bool,
    /// Key bound to the peer (pairwise); otherwise a group key.
    pub pairwise: bool,
    /// Peer address for a pairwise key, the BSSID for a group key.
    pub peer_addr: [u8; 6],
    /// `cipher::*`; ignored on delete.
    pub cipher: u8,
    /// Key index; ignored for BIP.
    pub key_idx: u8,
    /// Bytes used in `key`: the cipher's key length (TKIP 32, CCMP 16,
    /// CCMP-256 32, GCMP 16, GCMP-256 32, BIP-CMAC-128 16).
    pub key_len: u8,
    /// Key; TKIP is TK, TX MIC key, RX MIC key, as mac80211 orders it.
    pub key: [u8; 32],
    /// BIP only: index of the last CCMP-128 key installed on this WTBL
    /// entry (Linux keeps it in `mlink->bip`); the firmware takes it as
    /// the IGTK's key id.
    pub bip_ccmp_idx: u8,
    /// BIP only: that CCMP-128 key, sent ahead of the IGTK.
    pub bip_ccmp_key: [u8; 16],
}

/// Writes the STA_REC_UPDATE body with the KEY_V3 TLV
/// (`mt7925_mcu_sta_key_tlv`).
pub fn sta_rec_key(w: &mut Writer, p: &KeyParams) -> Result<usize> {
    if p.add {
        let want = match p.cipher {
            cipher::TKIP | cipher::CCMP_256 | cipher::GCMP_256 => 32,
            cipher::AES_CCMP | cipher::GCMP | cipher::BIP_CMAC_128 => 16,
            _ => return Err(Error::Invalid("unsupported cipher")),
        };
        if p.key_len != want {
            return Err(Error::Invalid("key length does not match cipher"));
        }
    }
    let mut b = Body::begin(w, p.bss_idx, p.wlan_idx, p.muar_idx)?;
    b.tlv(tag::KEY_V3, SEC_LEN, |f| {
        f.u8(4, p.add as u8)?;
        if p.pairwise {
            f.u8(5, 1)?; // tx_key
            f.u8(6, 1)?; // key_type
        }
        f.bytes(8, &p.peer_addr)?;
        f.u8(14, p.bss_idx)?;
        f.u8(18, p.wlan_idx as u8)?;
        f.u8(19, 1)?; // mgmt_prot
        if !p.add {
            return Ok(());
        }
        f.u8(15, p.cipher)?;
        match p.cipher {
            cipher::BIP_CMAC_128 => {
                f.u8(16, p.bip_ccmp_idx)?;
                f.u8(17, 32)?;
                f.bytes(20, &p.bip_ccmp_key)?;
                f.bytes(36, &p.key[..16])
            }
            cipher::TKIP => {
                f.u8(16, p.key_idx)?;
                f.u8(17, 32)?;
                // The firmware wants the RX and TX MIC keys swapped.
                f.bytes(20, &p.key[..16])?;
                f.bytes(36, &p.key[24..32])?;
                f.bytes(44, &p.key[16..24])
            }
            _ => {
                let len = p.key_len as usize;
                f.u8(16, p.key_idx)?;
                f.u8(17, p.key_len)?;
                f.bytes(20, &p.key[..len])
            }
        }
    })?;
    b.finish()
}

#[cfg(test)]
mod tests {
    use super::*;
    use mtk_common::bytes::le16_at;
    use std::vec::Vec;

    const PEER: [u8; 6] = [0x02, 0x11, 0x22, 0x33, 0x44, 0x55];

    fn build(f: impl FnOnce(&mut Writer) -> Result<usize>) -> Vec<u8> {
        let mut buf = [0xa5u8; 512];
        let mut w = Writer::new(&mut buf);
        let n = f(&mut w).unwrap();
        assert_eq!(n, w.len());
        w.written().to_vec()
    }

    /// Splits a body into its header and (tag, TLV) list, checking that
    /// `tlv_num` matches.
    fn split(body: &[u8]) -> ([u8; 8], Vec<(u16, Vec<u8>)>) {
        let hdr: [u8; 8] = body[..8].try_into().unwrap();
        let tlvs: Vec<_> = super::super::Tlvs::new(body, 8)
            .map(|(t, d)| (t, d.to_vec()))
            .collect();
        assert_eq!(le16_at(&hdr, 2).unwrap() as usize, tlvs.len());
        (hdr, tlvs)
    }

    fn find(tlvs: &[(u16, Vec<u8>)], tag: u16) -> &[u8] {
        &tlvs.iter().find(|(t, _)| *t == tag).unwrap().1
    }

    /// Expected TLV: header, then the given (offset, bytes), zero elsewhere.
    fn expect(tag: u16, len: usize, fields: &[(usize, &[u8])]) -> Vec<u8> {
        let mut v = std::vec![0u8; len];
        v[..2].copy_from_slice(&tag.to_le_bytes());
        v[2..4].copy_from_slice(&(len as u16).to_le_bytes());
        for (off, b) in fields {
            v[*off..*off + b.len()].copy_from_slice(b);
        }
        v
    }

    /// HE 2x2 80 MHz peer AP on channel 36, associated.
    fn he_80() -> StaRecParams {
        StaRecParams {
            bss_idx: 1,
            wlan_idx: 0x103,
            muar_idx: 0,
            state: STA_INFO_STATE_ASSOC,
            aid: 5,
            peer_addr: PEER,
            qos: true,
            band: BAND_5GHZ,
            basic_rates: 0x15,
            supp_rates: 0xff,
            ht: true,
            ht_cap: 0x09ef,
            ht_ampdu_factor: 3,
            ht_ampdu_density: 5,
            ht_rx_mcs: [0xff, 0xff, 0, 0, 0, 0, 0, 0, 0, 0],
            vht: true,
            vht_cap: 0x0f82_59b2,
            vht_rx_mcs_map: 0xfffa,
            vht_tx_mcs_map: 0xfffa,
            he: true,
            he_mac_cap: [0x01, 0x08, 0x00, 0x02, 0x00, 0x00],
            he_phy_cap: [
                0x04, 0x20, 0x0e, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            ],
            he_rx_mcs_80: 0xfffa,
            he_rx_mcs_160: 0xfff0,
            he_rx_mcs_80p80: 0xff00,
            he_6ghz_capa: 0x1234,
            bandwidth: RX_BW_80,
            rx_nss: 2,
            max_amsdu_len: 7991,
            to_ds: true,
            ..Default::default()
        }
    }

    #[test]
    fn he_80mhz_full_body() {
        let body = build(|w| sta_rec_update(w, &he_80()));
        assert_eq!(body.len(), 8 + 20 + 12 + 8 + 16 + 8 + 28 + 16 + 16 + 28 + 8);
        let (hdr, tlvs) = split(&body);
        // bss_idx, wlan_idx_lo, tlv_num 10, is_tlv_append, muar, wlan_idx_hi
        assert_eq!(hdr, [1, 0x03, 10, 0, 1, 0, 0x01, 0]);
        let order: Vec<u16> = tlvs.iter().map(|t| t.0).collect();
        assert_eq!(
            order,
            [
                tag::BASIC,
                tag::PHY,
                tag::HT,
                tag::VHT,
                tag::HW_AMSDU,
                tag::HE_V2,
                tag::RA,
                tag::STATE,
                tag::MLD,
                tag::HDR_TRANS
            ]
        );
        let [b0, b1, b2, b3, b4, b5] = PEER;
        // conn_type INFRA_AP, PORT_SECURE, qos, aid 5, peer, extra_info VER
        assert_eq!(
            find(&tlvs, tag::BASIC),
            expect(
                0x00,
                20,
                &[
                    (4, &[0x02, 0, 0x01, 0]),
                    (8, &[2, 1, 5, 0]),
                    (12, &PEER),
                    (18, &[1, 0])
                ]
            )
        );
        // basic 0x15, phy_type OFDM|HT|VHT|HE, ampdu: af max(3, 7) & 3 |
        // density 5 << 2, max_ampdu_len 7
        assert_eq!(
            find(&tlvs, tag::PHY),
            expect(0x15, 12, &[(4, &[0x15, 0, 0x78, 0x17]), (10, &[7])])
        );
        assert_eq!(find(&tlvs, tag::HT), expect(0x09, 8, &[(4, &[0xef, 0x09])]));
        assert_eq!(
            find(&tlvs, tag::VHT),
            expect(
                0x0a,
                16,
                &[(4, &[0xb2, 0x59, 0x82, 0x0f, 0xfa, 0xff, 0xfa, 0xff])]
            )
        );
        // 8 MSDUs, 7991-byte MPDUs, enabled
        assert_eq!(
            find(&tlvs, tag::HW_AMSDU),
            expect(0x0f, 8, &[(4, &[8, 1, 1])])
        );
        // MAC caps, PHY caps, pkt_ext 2, only the <= 80 MHz map at 80 MHz
        assert_eq!(
            find(&tlvs, tag::HE_V2),
            expect(
                0x19,
                28,
                &[
                    (4, &[0x01, 0x08, 0x00, 0x02, 0x00, 0x00]),
                    (10, &[0x04, 0x20, 0x0e, 0x80]),
                    (21, &[2, 0xfa, 0xff])
                ]
            )
        );
        // legacy: 8 OFDM rates in bits 6-13, HT MCS 0-15
        assert_eq!(
            find(&tlvs, tag::RA),
            expect(0x01, 16, &[(4, &[0xc0, 0x3f, 0xff, 0xff])])
        );
        // state ASSOC, vht_opmode 80 MHz | 2 << 4
        assert_eq!(
            find(&tlvs, tag::STATE),
            expect(0x07, 16, &[(4, &[2]), (12, &[0x22])])
        );
        // peer, primary 0x103, wlan_id 0x103, one link {0x103, bss 1}
        assert_eq!(
            find(&tlvs, tag::MLD),
            expect(
                0x20,
                28,
                &[
                    (4, &[b0, b1, b2, b3, b4, b5, 0x03, 0x01]),
                    (14, &[0x03, 0x01, 1]),
                    (20, &[0x03, 0x01, 1])
                ]
            )
        );
        // to_ds, RX header translation disabled
        assert_eq!(
            find(&tlvs, tag::HDR_TRANS),
            expect(0x2b, 8, &[(5, &[1, 1])])
        );
    }

    #[test]
    fn new_peer_has_no_mld_and_marks_new() {
        let p = StaRecParams {
            state: STA_INFO_STATE_NONE,
            ..he_80()
        };
        let (_, tlvs) = split(&build(|w| sta_rec_update(w, &p)));
        assert!(tlvs.iter().all(|t| t.0 != tag::MLD));
        assert_eq!(le16_at(find(&tlvs, tag::BASIC), 18), Ok(3));
        assert_eq!(find(&tlvs, tag::STATE)[4], 0);
    }

    #[test]
    fn legacy_2ghz_peer() {
        let p = StaRecParams {
            bss_idx: 0,
            wlan_idx: 2,
            muar_idx: 0,
            state: STA_INFO_STATE_ASSOC,
            band: BAND_2GHZ,
            peer_addr: PEER,
            basic_rates: 0x000f,
            supp_rates: 0x0fff,
            p2p: true,
            rx_hdr_trans: true,
            ..Default::default()
        };
        let (hdr, tlvs) = split(&build(|w| sta_rec_update(w, &p)));
        assert_eq!(hdr, [0, 2, 6, 0, 1, 0, 0, 0]);
        let order: Vec<u16> = tlvs.iter().map(|t| t.0).collect();
        assert_eq!(
            order,
            [
                tag::BASIC,
                tag::PHY,
                tag::RA,
                tag::STATE,
                tag::MLD,
                tag::HDR_TRANS
            ]
        );
        // P2P GO, no QoS
        assert_eq!(&find(&tlvs, tag::BASIC)[4..10], &[0x02, 0, 0x02, 0, 2, 0]);
        // HR/DSSS | ERP, no A-MPDU
        assert_eq!(
            find(&tlvs, tag::PHY),
            expect(0x15, 12, &[(4, &[0x0f, 0, 0x03])])
        );
        // OFDM 0xff << 6 | CCK 0xf
        assert_eq!(
            find(&tlvs, tag::RA),
            expect(0x01, 16, &[(4, &[0xcf, 0x3f])])
        );
        assert_eq!(find(&tlvs, tag::STATE), expect(0x07, 16, &[(4, &[2])]));
        assert_eq!(find(&tlvs, tag::HDR_TRANS), expect(0x2b, 8, &[]));
    }

    #[test]
    fn he_6ghz_peer() {
        let p = StaRecParams {
            band: BAND_6GHZ,
            ht: false,
            vht: false,
            // min start spacing 5, max A-MPDU exponent 7
            he_6ghz_capa: 0x003d,
            max_amsdu_len: 11454,
            ..he_80()
        };
        let (hdr, tlvs) = split(&build(|w| sta_rec_update(w, &p)));
        assert_eq!(hdr[2], 10);
        let order: Vec<u16> = tlvs.iter().map(|t| t.0).collect();
        assert_eq!(
            order,
            [
                tag::BASIC,
                tag::PHY,
                tag::VHT,
                tag::HW_AMSDU,
                tag::HE_V2,
                tag::HE_6G,
                tag::RA,
                tag::STATE,
                tag::MLD,
                tag::HDR_TRANS
            ]
        );
        // OFDM | HE; A-MPDU parameters from the 6 GHz capability
        assert_eq!(
            find(&tlvs, tag::PHY),
            expect(0x15, 12, &[(4, &[0x15, 0, 0x48, 0x17]), (10, &[7])])
        );
        assert_eq!(find(&tlvs, tag::VHT), expect(0x0a, 16, &[]));
        assert_eq!(find(&tlvs, tag::HW_AMSDU)[5], 2);
        assert_eq!(find(&tlvs, tag::HE_6G), expect(0x17, 8, &[(4, &[0x3d, 0])]));
        assert_eq!(
            find(&tlvs, tag::RA),
            expect(0x01, 16, &[(4, &[0xc0, 0x3f])])
        );
        assert_eq!(find(&tlvs, tag::STATE), expect(0x07, 16, &[(4, &[2])]));
    }

    #[test]
    fn he_160_mcs_maps() {
        let mut p = StaRecParams {
            bandwidth: RX_BW_160,
            ..he_80()
        };
        let (_, tlvs) = split(&build(|w| sta_rec_update(w, &p)));
        assert_eq!(
            &find(&tlvs, tag::HE_V2)[22..28],
            &[0xfa, 0xff, 0xf0, 0xff, 0, 0]
        );
        assert_eq!(find(&tlvs, tag::STATE)[12], 0x23);
        p.he_phy_cap[0] |= 0x10;
        let (_, tlvs) = split(&build(|w| sta_rec_update(w, &p)));
        assert_eq!(
            &find(&tlvs, tag::HE_V2)[22..28],
            &[0xfa, 0xff, 0xf0, 0xff, 0x00, 0xff]
        );
    }

    #[test]
    fn amsdu_mpdu_sizes() {
        for (len, size) in [(3839, 0), (3895, 0), (7935, 1), (7991, 1), (11454, 2)] {
            let p = StaRecParams {
                max_amsdu_len: len,
                ..he_80()
            };
            let (_, tlvs) = split(&build(|w| sta_rec_update(w, &p)));
            assert_eq!(find(&tlvs, tag::HW_AMSDU)[5], size, "{len}");
        }
    }

    #[test]
    fn rejects_bad_sta_params() {
        let mut buf = [0u8; 512];
        for p in [
            StaRecParams {
                wlan_idx: 0x800,
                ..he_80()
            },
            StaRecParams {
                state: 3,
                ..he_80()
            },
            StaRecParams { band: 3, ..he_80() },
            StaRecParams {
                bandwidth: 4,
                ..he_80()
            },
            StaRecParams {
                rx_nss: 0,
                ..he_80()
            },
        ] {
            assert!(sta_rec_update(&mut Writer::new(&mut buf), &p).is_err());
        }
        // Too small a buffer is an error, not a panic.
        let mut small = [0u8; 100];
        assert!(sta_rec_update(&mut Writer::new(&mut small), &he_80()).is_err());
    }

    #[test]
    fn remove_body() {
        let p = StaRemoveParams {
            bss_idx: 1,
            wlan_idx: 3,
            muar_idx: 0,
        };
        let body = build(|w| sta_rec_remove(w, &p));
        assert_eq!(
            body,
            [
                1, 3, 2, 0, 1, 0, 0, 0, // header, 2 TLVs
                0x25, 0, 8, 0, 0, 0, 0, 0, // REMOVE, action 0
                0x23, 0, 4, 0, // MLD_OFF
            ]
        );
    }

    #[test]
    fn ba_bodies() {
        let tx = BaParams {
            bss_idx: 1,
            wlan_idx: 3,
            muar_idx: 0,
            tid: 5,
            tx: true,
            enable: true,
            amsdu: true,
            ssn: 0x0123,
            winsize: 64,
        };
        assert_eq!(
            build(|w| sta_rec_ba(w, &tx)),
            [
                1, 3, 1, 0, 1, 0, 0, 0, //
                0x06, 0, 16, 0, 5, 1, 1, 0x20, 0x23, 0x01, 64, 0, 0, 0, 0, 0,
            ]
        );
        let rx = BaParams {
            tx: false,
            enable: false,
            amsdu: false,
            ..tx
        };
        let body = build(|w| sta_rec_ba(w, &rx));
        assert_eq!(&body[12..16], &[5, 2, 0, 0]);
        let mut buf = [0u8; 64];
        let bad = BaParams { tid: 8, ..tx };
        assert!(sta_rec_ba(&mut Writer::new(&mut buf), &bad).is_err());
    }

    fn key_bytes() -> [u8; 32] {
        core::array::from_fn(|i| i as u8 + 0x40)
    }

    fn ccmp_pairwise() -> KeyParams {
        KeyParams {
            bss_idx: 1,
            wlan_idx: 0x103,
            muar_idx: 0,
            add: true,
            pairwise: true,
            peer_addr: PEER,
            cipher: cipher::AES_CCMP,
            key_idx: 0,
            key_len: 16,
            key: key_bytes(),
            ..Default::default()
        }
    }

    #[test]
    fn ccmp_pairwise_key() {
        let body = build(|w| sta_rec_key(w, &ccmp_pairwise()));
        let (hdr, tlvs) = split(&body);
        assert_eq!(hdr, [1, 0x03, 1, 0, 1, 0, 0x01, 0]);
        let k = key_bytes();
        // add, tx_key, key_type, peer, bss_idx, cipher, key_id 0, len 16,
        // wlan_idx low byte, mgmt_prot, key
        assert_eq!(
            tlvs[0].1,
            expect(
                0x27,
                68,
                &[
                    (4, &[1, 1, 1, 0]),
                    (8, &PEER),
                    (14, &[1, 4, 0, 16, 0x03, 1]),
                    (20, &k[..16])
                ]
            )
        );
    }

    #[test]
    fn group_gcmp256_key() {
        let p = KeyParams {
            wlan_idx: 0,
            muar_idx: MUAR_IDX_OWN,
            pairwise: false,
            cipher: cipher::GCMP_256,
            key_idx: 2,
            key_len: 32,
            ..ccmp_pairwise()
        };
        let (hdr, tlvs) = split(&build(|w| sta_rec_key(w, &p)));
        assert_eq!(hdr[5], 0x0e);
        let k = key_bytes();
        assert_eq!(
            tlvs[0].1,
            expect(
                0x27,
                68,
                &[
                    (4, &[1, 0, 0, 0]),
                    (8, &PEER),
                    (14, &[1, 12, 2, 32, 0, 1]),
                    (20, &k)
                ]
            )
        );
    }

    #[test]
    fn tkip_mic_keys_swapped() {
        let p = KeyParams {
            cipher: cipher::TKIP,
            key_len: 32,
            ..ccmp_pairwise()
        };
        let (_, tlvs) = split(&build(|w| sta_rec_key(w, &p)));
        let k = key_bytes();
        let sec = &tlvs[0].1;
        assert_eq!(&sec[15..18], &[2, 0, 32]);
        assert_eq!(&sec[20..36], &k[..16]);
        assert_eq!(&sec[36..44], &k[24..32]);
        assert_eq!(&sec[44..52], &k[16..24]);
        assert_eq!(&sec[52..68], &[0; 16]);
    }

    #[test]
    fn bip_cmac_igtk() {
        let p = KeyParams {
            wlan_idx: 0,
            muar_idx: MUAR_IDX_OWN,
            pairwise: false,
            cipher: cipher::BIP_CMAC_128,
            key_idx: 4,
            key_len: 16,
            bip_ccmp_idx: 1,
            bip_ccmp_key: [0x99; 16],
            ..ccmp_pairwise()
        };
        let (_, tlvs) = split(&build(|w| sta_rec_key(w, &p)));
        let k = key_bytes();
        // key_id is the stored CCMP key's, key = CCMP key | IGTK, len 32
        assert_eq!(
            tlvs[0].1,
            expect(
                0x27,
                68,
                &[
                    (4, &[1, 0, 0, 0]),
                    (8, &PEER),
                    (14, &[1, 6, 1, 32, 0, 1]),
                    (20, &[0x99; 16]),
                    (36, &k[..16])
                ]
            )
        );
    }

    #[test]
    fn key_delete() {
        let p = KeyParams {
            add: false,
            cipher: 0,
            key_len: 0,
            ..ccmp_pairwise()
        };
        let (_, tlvs) = split(&build(|w| sta_rec_key(w, &p)));
        assert_eq!(
            tlvs[0].1,
            expect(
                0x27,
                68,
                &[(4, &[0, 1, 1, 0]), (8, &PEER), (14, &[1, 0, 0, 0, 0x03, 1])]
            )
        );
    }

    #[test]
    fn rejects_bad_keys() {
        let mut buf = [0u8; 128];
        for p in [
            KeyParams {
                cipher: cipher::WEP40,
                key_len: 5,
                ..ccmp_pairwise()
            },
            KeyParams {
                cipher: cipher::WAPI,
                key_len: 32,
                ..ccmp_pairwise()
            },
            KeyParams {
                key_len: 32,
                ..ccmp_pairwise()
            },
            KeyParams {
                cipher: cipher::BIP_CMAC_128,
                key_len: 32,
                ..ccmp_pairwise()
            },
            KeyParams {
                wlan_idx: 0x800,
                ..ccmp_pairwise()
            },
        ] {
            assert!(sta_rec_key(&mut Writer::new(&mut buf), &p).is_err());
        }
    }
}
