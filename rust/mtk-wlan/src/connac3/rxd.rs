//! RX descriptor (RXD) in front of every received 802.11 frame
//! (`mt7925_mac_fill_rx`).
//!
//! ```text
//! dword 0..7   fixed part (rxd0..rxd7)
//! group 4      4 dwords   (frame control, seq/qos, HT control)
//! group 1      4 dwords   (IV)
//! group 2      4 dwords   (timestamp)
//! group 3      4 dwords   P-RXV: v0 rate/NSS, v2 mode/bandwidth/GI, v3 RCPI
//! group 5     24 dwords   C-RXV (only together with group 3)
//! then 2 * hdr_offset bytes of padding, then the 802.11 header
//! ```
//!
//! Unlike Connac2, the band index is a two-bit field and band 1 is the
//! normal 5/6 GHz band of a DBDC chip, so it is reported instead of dropped.

use mtk_common::bytes::le32_at;

pub use crate::connac2::rxd::{Drop, signal};

const RXD1_WLAN_IDX_MASK: u32 = 0x0000_0fff;
const RXD1_GROUP_1: u32 = 1 << 16;
const RXD1_GROUP_2: u32 = 1 << 17;
const RXD1_GROUP_3: u32 = 1 << 18;
const RXD1_GROUP_4: u32 = 1 << 19;
const RXD1_GROUP_5: u32 = 1 << 20;
const RXD1_KEY_ID_MASK: u32 = 0x0060_0000;
const RXD1_KEY_ID_SHIFT: u32 = 21;
const RXD1_CM: u32 = 1 << 23;
const RXD1_CLM: u32 = 1 << 24;
const RXD1_ICV_ERR: u32 = 1 << 25;
const RXD1_TKIP_MIC_ERR: u32 = 1 << 26;
const RXD1_BAND_IDX_MASK: u32 = 0x1800_0000;
const RXD1_BAND_IDX_SHIFT: u32 = 27;
const RXD2_HDR_TRANS: u32 = 1 << 7;
const RXD2_HDR_OFFSET_MASK: u32 = 0x0000_e000;
const RXD2_HDR_OFFSET_SHIFT: u32 = 13;
const RXD2_SEC_MODE_MASK: u32 = 0x001f_0000;
const RXD2_AMSDU_ERR: u32 = 1 << 23;
const RXD2_MAX_LEN_ERROR: u32 = 1 << 24;
const RXD2_FRAG: u32 = 1 << 27;
const RXD3_CH_FREQ_MASK: u32 = 0x0000_ff00;
const RXD3_CH_FREQ_SHIFT: u32 = 8;
const RXD3_ADDR_TYPE_MASK: u32 = 0x0003_0000;
const RXD3_U2M: u32 = 1 << 16;
const RXD3_FCS_ERR: u32 = 1 << 24;
const RXD4_PAYLOAD_FORMAT_MASK: u32 = 0x0000_0003;

const FIXED_DWORDS: usize = 8;
/// `sizeof(struct ieee80211_frame_min)`: fc, duration, addr1, addr2.
const FRAME_MIN: usize = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RxInfo {
    pub rxd: [u32; 8],
    /// Bytes before the 802.11 header (descriptor + padding).
    pub hdr_gap: usize,
    /// RXD channel field: 2.4/5 GHz channel number, 6 GHz channel n as
    /// 181 + (n - 1) / 4.
    pub channel: u8,
    /// 0 = 2.4 GHz band, 1 = 5/6 GHz band on DBDC chips.
    pub band: u8,
    pub unicast: bool,
    pub wlan_idx: u16,
    /// Decrypted by the hardware (IV/MIC removed).
    pub hw_decrypted: bool,
    /// Hardware-decrypted CCMP fragment: the IV must be reinserted from
    /// group 1 before defragmentation.
    pub ccmp_frag: bool,
    pub key_id: u8,
    /// RXD4 payload format: 0 = not an A-MSDU subframe, 3 = first,
    /// 2 = middle, 1 = last.
    pub amsdu: u8,
    /// P-RXV words 0 (rate index, NSS) and 2 (PHY mode, bandwidth, GI,
    /// STBC) when group 3 is present, else 0.
    pub rate: u32,
    pub rate_mode: u32,
    /// Strongest chain (dBm) when group 3 is present.
    pub rssi: Option<i8>,
}

pub fn parse(frame: &[u8], num_streams: u8, antenna_mask: u32) -> Result<RxInfo, Drop> {
    let dword = |i: usize| le32_at(frame, i * 4).map_err(|_| Drop::ShortGroups);
    if frame.len() < FIXED_DWORDS * 4 {
        return Err(Drop::ShortRxd);
    }
    let mut rxd = [0; FIXED_DWORDS];
    for (i, word) in rxd.iter_mut().enumerate() {
        *word = dword(i)?;
    }
    let [_, rxd1, rxd2, rxd3, rxd4, ..] = rxd;

    if rxd2 & RXD2_AMSDU_ERR != 0 {
        return Err(Drop::AmsduErr);
    }
    // net80211 takes 802.11 frames only; header translation stays off in
    // the STA record, so a translated frame is a firmware/WTBL mismatch.
    if rxd2 & RXD2_HDR_TRANS != 0 {
        return Err(Drop::HdrTrans);
    }
    if rxd1 & RXD1_ICV_ERR != 0 {
        return Err(Drop::Icv);
    }
    if rxd3 & RXD3_FCS_ERR != 0 {
        return Err(Drop::Fcs);
    }
    if rxd1 & RXD1_TKIP_MIC_ERR != 0 {
        return Err(Drop::TkipMic);
    }
    if rxd2 & RXD2_MAX_LEN_ERROR != 0 {
        return Err(Drop::MaxLen);
    }
    let sec_mode = (rxd2 & RXD2_SEC_MODE_MASK) >> 16;
    let hw_decrypted = sec_mode != 0 && rxd1 & (RXD1_CLM | RXD1_CM) == 0;
    let remove_pad = ((rxd2 & RXD2_HDR_OFFSET_MASK) >> RXD2_HDR_OFFSET_SHIFT) as usize;

    let mut dwords = FIXED_DWORDS;
    for group in [RXD1_GROUP_4, RXD1_GROUP_1, RXD1_GROUP_2] {
        if rxd1 & group != 0 {
            dwords += 4;
        }
    }
    let mut rate = 0;
    let mut rate_mode = 0;
    let mut rssi = None;
    if rxd1 & RXD1_GROUP_3 != 0 {
        let prxv = dwords;
        dwords += 4;
        if rxd1 & RXD1_GROUP_5 != 0 {
            dwords += 24;
        }
        if frame.len() < dwords * 4 {
            return Err(Drop::ShortGroups);
        }
        rate = dword(prxv)?;
        rate_mode = dword(prxv + 2)?;
        rssi = Some(signal(dword(prxv + 3)?, num_streams, antenna_mask));
    }
    if frame.len() < dwords * 4 {
        return Err(Drop::ShortGroups);
    }

    let hdr_gap = dwords * 4 + 2 * remove_pad;
    if frame.len() < hdr_gap + FRAME_MIN {
        return Err(Drop::Short80211);
    }
    // MT_CIPHER_AES_CCMP, MT_CIPHER_CCMP_CCX, MT_CIPHER_CCMP_256.
    let ccmp = matches!(sec_mode, 4 | 9 | 10);
    Ok(RxInfo {
        rxd,
        hdr_gap,
        channel: ((rxd3 & RXD3_CH_FREQ_MASK) >> RXD3_CH_FREQ_SHIFT) as u8,
        band: ((rxd1 & RXD1_BAND_IDX_MASK) >> RXD1_BAND_IDX_SHIFT) as u8,
        unicast: rxd3 & RXD3_ADDR_TYPE_MASK == RXD3_U2M,
        wlan_idx: (rxd1 & RXD1_WLAN_IDX_MASK) as u16,
        hw_decrypted,
        ccmp_frag: hw_decrypted && ccmp && rxd2 & RXD2_FRAG != 0,
        key_id: ((rxd1 & RXD1_KEY_ID_MASK) >> RXD1_KEY_ID_SHIFT) as u8,
        amsdu: (rxd4 & RXD4_PAYLOAD_FORMAT_MASK) as u8,
        rate,
        rate_mode,
        rssi,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::vec::Vec;

    fn frame(rxd1: u32, rxd2: u32, rxd3: u32, extra_dwords: &[u32], payload: usize) -> Vec<u8> {
        let mut d = Vec::new();
        for w in [0x1234u32, rxd1, rxd2, rxd3, 0x3, 0, 0, 0] {
            d.extend_from_slice(&w.to_le_bytes());
        }
        for w in extra_dwords {
            d.extend_from_slice(&w.to_le_bytes());
        }
        d.resize(d.len() + payload, 0xEE);
        d
    }

    // RCPI 160, 140, 220, 0 → -30, -40, 0, -110 dBm
    const RCPI: u32 = 160 | 140 << 8 | 220 << 16;

    #[test]
    fn plain_frame() {
        let f = frame(0x805, 0, 36 << 8 | RXD3_U2M, &[], 24);
        let rx = parse(&f, 2, 3).unwrap();
        assert_eq!(
            (rx.hdr_gap, rx.channel, rx.unicast, rx.wlan_idx, rx.band),
            (32, 36, true, 0x805, 0)
        );
        assert_eq!((rx.rate, rx.rate_mode, rx.rssi), (0, 0, None));
        assert_eq!((rx.hw_decrypted, rx.amsdu), (false, 3));
    }

    #[test]
    fn band_one_is_not_dropped() {
        let f = frame(1 << RXD1_BAND_IDX_SHIFT, 0, 149 << 8, &[], 16);
        let rx = parse(&f, 2, 3).unwrap();
        assert_eq!((rx.band, rx.channel), (1, 149));
    }

    #[test]
    fn groups_and_padding() {
        let g = RXD1_GROUP_4 | RXD1_GROUP_1 | RXD1_GROUP_2 | RXD1_GROUP_3;
        let mut extra = std::vec![0u32; 12];
        extra.extend([0xAB, 0, 0xCD, RCPI]);
        // CCMP (4), decrypted, header offset 1.
        let f = frame(
            g | 2 << RXD1_KEY_ID_SHIFT,
            4 << 16 | 1 << 13 | RXD2_FRAG,
            0,
            &extra,
            18,
        );
        let rx = parse(&f, 2, 3).unwrap();
        assert_eq!(rx.hdr_gap, (8 + 16) * 4 + 2);
        assert_eq!((rx.rate, rx.rate_mode, rx.rssi), (0xAB, 0xCD, Some(-30)));
        assert!(rx.hw_decrypted && rx.ccmp_frag);
        assert_eq!(rx.key_id, 2);
    }

    #[test]
    fn cipher_mismatch_is_not_decrypted() {
        let f = frame(RXD1_CM, 4 << 16 | RXD2_FRAG, 0, &[], 16);
        let rx = parse(&f, 2, 3).unwrap();
        assert!(!rx.hw_decrypted && !rx.ccmp_frag);
    }

    #[test]
    fn group5_follows_prxv() {
        let g = RXD1_GROUP_3 | RXD1_GROUP_5;
        let mut extra = std::vec![0x77u32, 0, 0x88, RCPI];
        extra.extend([0xFFFF_FFFF; 24]);
        let f = frame(g, 0, 0, &extra, 16);
        let rx = parse(&f, 2, 3).unwrap();
        assert_eq!(
            (rx.rate, rx.rate_mode, rx.rssi, rx.hdr_gap),
            (0x77, 0x88, Some(-30), (8 + 28) * 4)
        );
    }

    #[test]
    fn short_groups_are_rejected_before_reading() {
        let f = frame(RXD1_GROUP_3 | RXD1_GROUP_5, 0, 0, &[0; 4], 0);
        assert_eq!(parse(&f, 2, 3), Err(Drop::ShortGroups));
        let f = frame(RXD1_GROUP_4, 0, 0, &[0; 3], 0);
        assert_eq!(parse(&f, 2, 3), Err(Drop::ShortGroups));
        assert_eq!(parse(&f[..31], 2, 3), Err(Drop::ShortRxd));
        let f = frame(0, 7 << 13, 0, &[], 16);
        assert_eq!(parse(&f, 2, 3), Err(Drop::Short80211));
    }

    #[test]
    fn error_bits() {
        let drop = |rxd1, rxd2, rxd3| parse(&frame(rxd1, rxd2, rxd3, &[], 16), 2, 3);
        assert_eq!(drop(0, RXD2_AMSDU_ERR, 0), Err(Drop::AmsduErr));
        assert_eq!(drop(0, RXD2_HDR_TRANS, 0), Err(Drop::HdrTrans));
        assert_eq!(drop(RXD1_ICV_ERR, 0, 0), Err(Drop::Icv));
        assert_eq!(drop(0, 0, RXD3_FCS_ERR), Err(Drop::Fcs));
        assert_eq!(drop(RXD1_TKIP_MIC_ERR, 0, 0), Err(Drop::TkipMic));
        assert_eq!(drop(0, RXD2_MAX_LEN_ERROR, 0), Err(Drop::MaxLen));
    }

    #[test]
    fn never_panics_on_truncation() {
        let g = RXD1_GROUP_4 | RXD1_GROUP_1 | RXD1_GROUP_2 | RXD1_GROUP_3 | RXD1_GROUP_5;
        let f = frame(g, 7 << 13, 0, &[0; 44], 30);
        for len in 0..f.len() {
            let _ = parse(&f[..len], 4, 0xf);
        }
    }
}
