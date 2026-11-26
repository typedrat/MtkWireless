//! Event payload parsers (`mt7925_mcu_uni_rx_unsolicited_event` and its
//! handlers, `mt7925_mcu_get_nic_capability`).
//!
//! Each takes [`super::Event::payload`]. Linux stops quietly at a TLV that
//! runs past the event or is too short for its struct; these parsers return
//! an error instead, so a truncated grant or scan-done is never mistaken for
//! an event without one.

use mtk_common::bytes::{le16_at, le32_at, slice_at};
use mtk_common::{Error, Result};

use super::{Event, Tlvs, eid};
use crate::connac2::capability::PhyCaps;

/// Bytes before the TLVs of an unsolicited event.
pub const UNI_EVENT_HDR: usize = 4;

/// Handler `mt7925_mcu_uni_rx_unsolicited_event` picks for an event.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unsolicited {
    HifCtrl,
    FwLog,
    Roc,
    Mbmc,
    ScanDone,
    TxDone,
    BeaconLoss,
    RssiMonitor,
    /// Firmware assert: the payload is a dump fragment, and the firmware is
    /// gone until a reset.
    Coredump,
    Nan,
    /// Not unsolicited, or an id Linux ignores.
    Other,
}

pub fn classify(e: &Event) -> Unsolicited {
    if !e.unsolicited() {
        return Unsolicited::Other;
    }
    match e.eid {
        eid::HIF_CTRL => Unsolicited::HifCtrl,
        eid::FW_LOG_2_HOST => Unsolicited::FwLog,
        eid::ROC => Unsolicited::Roc,
        eid::MBMC => Unsolicited::Mbmc,
        eid::SCAN_DONE => Unsolicited::ScanDone,
        eid::TX_DONE => Unsolicited::TxDone,
        eid::BSS_BEACON_LOSS => Unsolicited::BeaconLoss,
        eid::RSSI_MONITOR => Unsolicited::RssiMonitor,
        eid::COREDUMP => Unsolicited::Coredump,
        eid::NAN => Unsolicited::Nan,
        _ => Unsolicited::Other,
    }
}

/// Calls `f` for every TLV after `header` bytes; an error if the payload is
/// shorter than the header or a TLV is malformed.
fn walk<'a>(
    payload: &'a [u8],
    header: usize,
    mut f: impl FnMut(u16, &'a [u8]) -> Result<()>,
) -> Result<()> {
    let mut tlvs = Tlvs::new(payload, header);
    for (tag, tlv) in tlvs.by_ref() {
        f(tag, tlv)?;
    }
    if tlvs.malformed() {
        return Err(Error::Invalid("malformed event TLV"));
    }
    Ok(())
}

fn need(tlv: &[u8], len: usize) -> Result<()> {
    if tlv.len() < len {
        return Err(Error::Truncated {
            offset: 0,
            need: len,
        });
    }
    Ok(())
}

/// ROC event TLV tags (`UNI_EVENT_ROC_*`).
pub mod roc_tag {
    pub const GRANT: u16 = 0;
    pub const GRANT_SUB_LINK: u16 = 4;
}

const ROC_GRANT_LEN: usize = 20;

/// `struct mt7925_roc_grant_tlv`.
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RocGrant {
    pub bss_idx: u8,
    pub token_id: u8,
    pub status: u8,
    pub primary_channel: u8,
    pub rf_sco: u8,
    /// Firmware band code: 1 = 2.4, 2 = 5, 3 = 6 GHz.
    pub rf_band: u8,
    /// `roc::cbw` width the radio is on.
    pub channel_width: u8,
    pub center_seg1: u8,
    pub center_seg2: u8,
    /// `roc::req`. A JOIN grant moves the vif to `dbdc_band`.
    pub req_type: u8,
    pub dbdc_band: u8,
    /// Grant length; Linux expires the ROC after it.
    pub max_interval_ms: u32,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RocEvent {
    pub grant: Option<RocGrant>,
    /// An MLO sub-link grant was present (Linux ignores its contents).
    pub sub_link: bool,
}

/// `mt7925_mcu_uni_roc_event` / `mt7925_mcu_roc_handle_grant`.
pub fn parse_roc(payload: &[u8]) -> Result<RocEvent> {
    let mut ev = RocEvent::default();
    walk(payload, UNI_EVENT_HDR, |tag, t| {
        match tag {
            roc_tag::GRANT => {
                need(t, ROC_GRANT_LEN)?;
                ev.grant = Some(RocGrant {
                    bss_idx: t[4],
                    token_id: t[5],
                    status: t[6],
                    primary_channel: t[7],
                    rf_sco: t[8],
                    rf_band: t[9],
                    channel_width: t[10],
                    center_seg1: t[11],
                    center_seg2: t[12],
                    req_type: t[13],
                    dbdc_band: t[14],
                    max_interval_ms: le32_at(t, 16)?,
                });
            }
            roc_tag::GRANT_SUB_LINK => ev.sub_link = true,
            _ => {}
        }
        Ok(())
    })?;
    Ok(ev)
}

/// Scan-done TLV tags (`UNI_EVENT_SCAN_DONE_*`).
pub mod scan_tag {
    pub const BASIC: u16 = 0;
    pub const CHNLINFO: u16 = 2;
    pub const NLO: u16 = 3;
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ScanDone {
    /// The 4 bytes before the TLVs. Linux does not read them, so no scan
    /// sequence or scheduled-scan id is decoded from them here.
    pub header: [u8; 4],
    /// The one-shot scan finished.
    pub done: bool,
    /// Country the firmware's channel survey found (`alpha2`, then a NUL
    /// or environment byte), for the regulatory update.
    pub country: Option<[u8; 3]>,
    pub country_channels: u8,
    /// Scheduled-scan results are ready (NLO).
    pub sched_results: bool,
}

/// `mt7925_scan_work`'s walk of a SCAN_DONE event.
pub fn parse_scan_done(payload: &[u8]) -> Result<ScanDone> {
    let head = slice_at(payload, 0, UNI_EVENT_HDR)?;
    let mut ev = ScanDone {
        header: [head[0], head[1], head[2], head[3]],
        ..Default::default()
    };
    walk(payload, UNI_EVENT_HDR, |tag, t| {
        match tag {
            scan_tag::BASIC => ev.done = true,
            scan_tag::CHNLINFO => {
                need(t, 8)?;
                ev.country_channels = t[4];
                ev.country = Some([t[5], t[6], t[7]]);
            }
            scan_tag::NLO => ev.sched_results = true,
            _ => {}
        }
        Ok(())
    })?;
    Ok(ev)
}

/// `HIF_TRAFFIC_IDLE`.
pub const HIF_TRAFFIC_IDLE: u8 = 2;
const HIF_CTRL_BASIC_LEN: usize = 20;

/// `struct mt7925_mcu_hif_ctrl_basic_tlv`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct HifCtrl {
    pub cid: u8,
    pub status: u32,
    pub hif_type: u8,
    pub tx_traffic: u8,
    pub rx_traffic: u8,
    /// Host interface suspended (else: resumed).
    pub suspended: bool,
}

impl HifCtrl {
    /// Both directions idle; Linux only logs a suspend that is not.
    pub fn traffic_idle(&self) -> bool {
        self.tx_traffic == HIF_TRAFFIC_IDLE && self.rx_traffic == HIF_TRAFFIC_IDLE
    }
}

/// `mt7925_mcu_uni_hif_ctrl_event`: the BASIC TLV, `None` without one.
pub fn parse_hif_ctrl(payload: &[u8]) -> Result<Option<HifCtrl>> {
    let mut out = None;
    walk(payload, UNI_EVENT_HDR, |tag, t| {
        if tag == 0 {
            need(t, HIF_CTRL_BASIC_LEN)?;
            out = Some(HifCtrl {
                cid: t[4],
                status: le32_at(t, 8)?,
                hif_type: t[12],
                tx_traffic: t[13],
                rx_traffic: t[14],
                suspended: t[15] != 0,
            });
        }
        Ok(())
    })?;
    Ok(out)
}

/// TX-done TLV tags.
pub mod tx_done_tag {
    /// Parsed TX-done record; MT7928 only.
    pub const MSG: u16 = 0;
    /// A TXS record, as on the TXS ring.
    pub const RAW: u16 = 1;
}

/// One RAW TX-done TLV.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TxsRaw<'a> {
    pub ver: u8,
    /// TXS dwords, for `connac3::event::parse_txs`.
    pub txs: &'a [u8],
}

/// A validated TX_DONE event.
#[derive(Debug, Clone, Copy)]
pub struct TxDone<'a> {
    payload: &'a [u8],
}

/// `mt7925_mcu_tx_done_event`. MSG TLVs are skipped (MT7928's format).
pub fn parse_tx_done(payload: &[u8]) -> Result<TxDone<'_>> {
    walk(payload, UNI_EVENT_HDR, |tag, t| {
        if tag == tx_done_tag::RAW {
            need(t, 8)?;
        }
        Ok(())
    })?;
    Ok(TxDone { payload })
}

impl<'a> TxDone<'a> {
    pub fn raw(&self) -> impl Iterator<Item = TxsRaw<'a>> + 'a {
        Tlvs::new(self.payload, UNI_EVENT_HDR)
            .filter(|&(tag, _)| tag == tx_done_tag::RAW)
            .filter_map(|(_, t)| {
                Some(TxsRaw {
                    ver: *t.get(4)?,
                    txs: t.get(8..)?,
                })
            })
    }
}

/// `struct mt7925_uni_beacon_loss_event`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct BeaconLoss {
    pub bss_idx: u8,
    /// From the first TLV, whatever its tag; Linux reads only `bss_idx`.
    pub reason: Option<u8>,
    pub nr_btolink: u8,
}

/// `mt7925_mcu_connection_loss_event`: the station on `bss_idx` lost its
/// AP's beacons.
pub fn parse_beacon_loss(payload: &[u8]) -> Result<BeaconLoss> {
    let head = slice_at(payload, 0, UNI_EVENT_HDR)?;
    let mut ev = BeaconLoss {
        bss_idx: head[0],
        ..Default::default()
    };
    walk(payload, UNI_EVENT_HDR, |_, t| {
        need(t, 8)?;
        if ev.reason.is_none() {
            ev.reason = Some(t[4]);
            ev.nr_btolink = t[5];
        }
        Ok(())
    })?;
    Ok(ev)
}

/// MBMC TLV tags (`UNI_MBMC_*`).
pub mod mbmc_tag {
    pub const SETTING: u16 = 0;
    pub const NO_RESP_SETTING: u16 = 1;
}

/// `struct mbmc_conf_tlv`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Mbmc {
    pub tag: u16,
    pub enabled: u8,
    pub band: u8,
}

/// `mt7925_mcu_handle_mbmc_event`: the first SETTING or NO_RESP_SETTING
/// TLV. Linux stops at any TLV shorter than `mbmc_conf_tlv`; that is an
/// error here.
pub fn parse_mbmc(payload: &[u8]) -> Result<Option<Mbmc>> {
    let mut out = None;
    walk(payload, UNI_EVENT_HDR, |tag, t| {
        need(t, 8)?;
        if out.is_none() && matches!(tag, mbmc_tag::SETTING | mbmc_tag::NO_RESP_SETTING) {
            out = Some(Mbmc {
                tag,
                enabled: t[4],
                band: t[5],
            });
        }
        Ok(())
    })?;
    Ok(out)
}

/// `mt7925_mcu_rssi_monitor_event`: the RSSI (dBm) of the INFO TLV, which
/// the firmware sends when it crosses the configured threshold.
pub fn parse_rssi_monitor(payload: &[u8]) -> Result<Option<i32>> {
    let mut out = None;
    walk(payload, UNI_EVENT_HDR, |tag, t| {
        if tag == 0 {
            need(t, 8)?;
            out = Some(le32_at(t, 4)? as i32);
        }
        Ok(())
    })?;
    Ok(out)
}

/// NIC capability TLV tags (`MT_NIC_CAP_*`).
pub mod nic_tag {
    pub const TX_RESOURCE: u16 = 0x00;
    pub const TX_EFUSE_ADDR: u16 = 0x01;
    pub const COEX: u16 = 0x02;
    pub const SINGLE_SKU: u16 = 0x03;
    pub const CSUM_OFFLOAD: u16 = 0x04;
    pub const HW_VER: u16 = 0x05;
    pub const SW_VER: u16 = 0x06;
    pub const MAC_ADDR: u16 = 0x07;
    pub const PHY: u16 = 0x08;
    pub const MAC: u16 = 0x09;
    pub const FRAME_BUF: u16 = 0x0a;
    pub const BEAM_FORM: u16 = 0x0b;
    pub const LOCATION: u16 = 0x0c;
    pub const MUMIMO: u16 = 0x0d;
    pub const BUFFER_MODE_INFO: u16 = 0x0e;
    pub const HW_ADIE_VERSION: u16 = 0x14;
    pub const ANTSWP: u16 = 0x16;
    pub const WFDMA_REALLOC: u16 = 0x17;
    pub const CAP_6G: u16 = 0x18;
    pub const CHIP_CAP: u16 = 0x20;
    pub const EML_CAP: u16 = 0x22;
}

/// `chip_cap` bits (`MT792x_CHIP_CAP_*`). Whether the firmware offloads
/// CNM is not here: it is the RAM image's release feature
/// (`connac2::fw::FW_CAP_CNM`).
pub mod chip_cap {
    pub const CLC_EVT_EN: u64 = 1 << 0;
    pub const RSSI_NOTIFY_EVT_EN: u64 = 1 << 1;
    pub const WF_RF_PIN_CTRL_EVT_EN: u64 = 1 << 3;
    pub const D11_EN: u64 = 1 << 4;
    pub const REGD_EN: u64 = 1 << 5;
    pub const MLO_EN: u64 = 1 << 8;
    pub const MLO_EML_EN: u64 = 1 << 9;
}

/// What `mt7925_mcu_get_nic_capability` keeps. The PHY TLV is
/// `mt7925_mcu_phy_cap`: Connac2's 12 bytes plus an EHT byte.
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct NicCaps {
    pub has_mac_addr: bool,
    pub mac_addr: [u8; 6],
    pub has_phy: bool,
    pub phy: PhyCaps,
    pub has_phy_eht: bool,
    pub phy_eht: u8,
    /// A 6G TLV was present, and its first byte was non-zero.
    pub has_6ghz_tlv: bool,
    pub has_6ghz: bool,
    pub has_eml_cap: bool,
    pub eml_cap: u16,
    pub has_chip_cap: bool,
    pub chip_cap: u64,
}

impl NicCaps {
    /// `BIT(nss) - 1` in Linux's u8 antenna mask.
    pub fn antenna_mask(&self) -> u8 {
        if self.phy.nss >= 8 {
            0xff
        } else {
            (1u8 << self.phy.nss) - 1
        }
    }

    pub fn has_2ghz(&self) -> bool {
        self.phy.hw_path & 1 != 0
    }

    pub fn has_5ghz(&self) -> bool {
        self.phy.hw_path & 2 != 0
    }
}

/// The CHIP_CONFIG NIC_CAPA response: `n_element` (LE16), 2 reserved
/// bytes, then that many TLVs. Fewer TLVs than announced, or one too short
/// for the fields read, is an error; later duplicates win, as in Linux.
pub fn parse_nic_capability(payload: &[u8]) -> Result<NicCaps> {
    let n = le16_at(payload, 0)? as usize;
    let mut caps = NicCaps::default();
    let mut tlvs = Tlvs::new(payload, 4);
    for _ in 0..n {
        let (tag, t) = tlvs
            .next()
            .ok_or(Error::Invalid("NIC capability TLV missing or malformed"))?;
        let data = &t[4..];
        match tag {
            nic_tag::CAP_6G => {
                need(data, 1)?;
                caps.has_6ghz_tlv = true;
                caps.has_6ghz = data[0] != 0;
            }
            nic_tag::MAC_ADDR => {
                need(data, 6)?;
                caps.has_mac_addr = true;
                caps.mac_addr.copy_from_slice(&data[..6]);
            }
            nic_tag::PHY => {
                caps.phy = PhyCaps::parse(data)?;
                caps.has_phy = true;
                caps.has_phy_eht = data.len() > 12;
                caps.phy_eht = data.get(12).copied().unwrap_or(0);
            }
            nic_tag::CHIP_CAP => {
                need(data, 8)?;
                caps.has_chip_cap = true;
                caps.chip_cap = le32_at(data, 0)? as u64 | (le32_at(data, 4)? as u64) << 32;
            }
            nic_tag::EML_CAP => {
                need(data, 6)?;
                caps.has_eml_cap = true;
                caps.eml_cap = le16_at(data, 4)?;
            }
            _ => {}
        }
    }
    Ok(caps)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::vec::Vec;

    fn tlv(tag: u16, body: &[u8]) -> Vec<u8> {
        let mut t = tag.to_le_bytes().to_vec();
        t.extend_from_slice(&((4 + body.len()) as u16).to_le_bytes());
        t.extend_from_slice(body);
        t
    }

    /// A payload from a header and TLVs, with the TLV boundaries.
    fn payload(header: &[u8], tlvs: &[Vec<u8>]) -> (Vec<u8>, Vec<usize>) {
        let mut p = header.to_vec();
        let mut ends = std::vec![p.len()];
        for t in tlvs {
            p.extend_from_slice(t);
            ends.push(p.len());
        }
        (p, ends)
    }

    /// Every prefix that cuts a TLV or the header must fail; every one that
    /// ends on a boundary must parse. Never panics either way.
    fn fuzz_prefixes<T>(p: &[u8], ends: &[usize], parse: impl Fn(&[u8]) -> Result<T>) {
        for len in 0..=p.len() {
            let r = parse(&p[..len]);
            if ends.contains(&len) {
                assert!(r.is_ok(), "prefix {len} should parse");
            } else {
                assert!(r.is_err(), "prefix {len} should fail");
            }
        }
    }

    /// A TLV whose length runs past the payload, or is below 4, fails.
    fn bad_lengths<T>(p: &[u8], at: usize, parse: impl Fn(&[u8]) -> Result<T>) {
        for len in [0u16, 3, (p.len() - at + 1) as u16, 0xffff] {
            let mut q = p.to_vec();
            q[at + 2..at + 4].copy_from_slice(&len.to_le_bytes());
            assert!(parse(&q).is_err(), "length {len}");
        }
    }

    fn grant_body() -> Vec<u8> {
        let mut b = std::vec![1, 0x42, 0, 36, 1, 2, 2, 42, 0, 1, 0, 0];
        b.extend_from_slice(&300u32.to_le_bytes());
        b
    }

    #[test]
    fn roc_grant() {
        let (p, ends) = payload(
            &[0; 4],
            &[tlv(9, &[1, 2]), tlv(0, &grant_body()), tlv(4, &[0; 16])],
        );
        let ev = parse_roc(&p).unwrap();
        assert_eq!(
            ev.grant,
            Some(RocGrant {
                bss_idx: 1,
                token_id: 0x42,
                status: 0,
                primary_channel: 36,
                rf_sco: 1,
                rf_band: 2,
                channel_width: 2,
                center_seg1: 42,
                center_seg2: 0,
                req_type: 1,
                dbdc_band: 0,
                max_interval_ms: 300,
            })
        );
        assert!(ev.sub_link);
        fuzz_prefixes(&p, &ends, parse_roc);
        bad_lengths(&p, 10, parse_roc);
        // A grant TLV shorter than its struct.
        let (short, _) = payload(&[0; 4], &[tlv(0, &grant_body()[..15])]);
        assert!(parse_roc(&short).is_err());
        assert_eq!(parse_roc(&[0; 4]), Ok(RocEvent::default()));
    }

    #[test]
    fn scan_done() {
        let (p, ends) = payload(
            &[7, 1, 0, 0],
            &[tlv(0, &[0; 4]), tlv(2, &[5, b'U', b'S', 0]), tlv(3, &[])],
        );
        let ev = parse_scan_done(&p).unwrap();
        assert_eq!(
            ev,
            ScanDone {
                header: [7, 1, 0, 0],
                done: true,
                country: Some(*b"US\0"),
                country_channels: 5,
                sched_results: true,
            }
        );
        fuzz_prefixes(&p, &ends, parse_scan_done);
        bad_lengths(&p, 4, parse_scan_done);
        let (short, _) = payload(&[0; 4], &[tlv(2, &[5, b'U', b'S'])]);
        assert!(parse_scan_done(&short).is_err());
    }

    #[test]
    fn hif_ctrl() {
        let mut basic = std::vec![7, 0, 0, 0];
        basic.extend_from_slice(&0x1234u32.to_le_bytes());
        basic.extend_from_slice(&[1, 2, 2, 1, 0, 0, 0, 0]);
        let (p, ends) = payload(&[0; 4], &[tlv(5, &[]), tlv(0, &basic)]);
        let h = parse_hif_ctrl(&p).unwrap().unwrap();
        assert_eq!(
            h,
            HifCtrl {
                cid: 7,
                status: 0x1234,
                hif_type: 1,
                tx_traffic: 2,
                rx_traffic: 2,
                suspended: true,
            }
        );
        assert!(h.traffic_idle());
        fuzz_prefixes(&p, &ends, parse_hif_ctrl);
        bad_lengths(&p, 8, parse_hif_ctrl);
        let (short, _) = payload(&[0; 4], &[tlv(0, &basic[..15])]);
        assert!(parse_hif_ctrl(&short).is_err());
        assert_eq!(parse_hif_ctrl(&[0; 4]), Ok(None));
    }

    #[test]
    fn tx_done() {
        let txs: Vec<u8> = (0..48).collect();
        let mut raw = std::vec![2, 0, 0, 0];
        raw.extend_from_slice(&txs);
        let (p, ends) = payload(
            &[0; 4],
            &[tlv(0, &[0; 40]), tlv(1, &raw), tlv(1, &[3, 0, 0, 0])],
        );
        let ev = parse_tx_done(&p).unwrap();
        let got: Vec<_> = ev.raw().collect();
        assert_eq!(
            got,
            [TxsRaw { ver: 2, txs: &txs }, TxsRaw { ver: 3, txs: &[] }]
        );
        assert!(crate::connac3::event::parse_txs(got[0].txs).is_ok());
        fuzz_prefixes(&p, &ends, |b| parse_tx_done(b).map(|_| ()));
        bad_lengths(&p, 48, |b| parse_tx_done(b).map(|_| ()));
        let (short, _) = payload(&[0; 4], &[tlv(1, &[3, 0, 0])]);
        assert!(parse_tx_done(&short).is_err());
    }

    #[test]
    fn beacon_loss() {
        let (p, ends) = payload(&[3, 0, 0, 0], &[tlv(0, &[1, 2, 0, 0])]);
        assert_eq!(
            parse_beacon_loss(&p),
            Ok(BeaconLoss {
                bss_idx: 3,
                reason: Some(1),
                nr_btolink: 2,
            })
        );
        fuzz_prefixes(&p, &ends, parse_beacon_loss);
        bad_lengths(&p, 4, parse_beacon_loss);
        assert_eq!(parse_beacon_loss(&[3, 0, 0, 0]).unwrap().reason, None);
    }

    #[test]
    fn mbmc() {
        let (p, ends) = payload(
            &[0; 4],
            &[tlv(7, &[0; 4]), tlv(1, &[1, 2, 0, 0]), tlv(0, &[0; 4])],
        );
        assert_eq!(
            parse_mbmc(&p),
            Ok(Some(Mbmc {
                tag: 1,
                enabled: 1,
                band: 2,
            }))
        );
        fuzz_prefixes(&p, &ends, parse_mbmc);
        bad_lengths(&p, 12, parse_mbmc);
        let (short, _) = payload(&[0; 4], &[tlv(0, &[1, 2])]);
        assert!(parse_mbmc(&short).is_err());
    }

    #[test]
    fn rssi_monitor() {
        let (p, ends) = payload(&[0; 4], &[tlv(0, &(-67i32).to_le_bytes())]);
        assert_eq!(parse_rssi_monitor(&p), Ok(Some(-67)));
        fuzz_prefixes(&p, &ends, parse_rssi_monitor);
        bad_lengths(&p, 4, parse_rssi_monitor);
        let (short, _) = payload(&[0; 4], &[tlv(0, &[1, 2])]);
        assert!(parse_rssi_monitor(&short).is_err());
    }

    fn event(eid: u8, option: u8) -> Vec<u8> {
        let mut p = std::vec![0u8; 32];
        p.extend_from_slice(&12u16.to_le_bytes());
        p.extend_from_slice(&[0, 0, eid, 0, option, 0, 0, 0, 0, 0]);
        p
    }

    #[test]
    fn classifies_unsolicited_events() {
        for (id, kind) in [
            (eid::HIF_CTRL, Unsolicited::HifCtrl),
            (eid::ROC, Unsolicited::Roc),
            (eid::SCAN_DONE, Unsolicited::ScanDone),
            (eid::COREDUMP, Unsolicited::Coredump),
            (eid::BSS_BEACON_LOSS, Unsolicited::BeaconLoss),
            (eid::TX_DONE, Unsolicited::TxDone),
            (eid::MBMC, Unsolicited::Mbmc),
            (eid::RSSI_MONITOR, Unsolicited::RssiMonitor),
            (0x99, Unsolicited::Other),
        ] {
            let p = event(id, super::super::OPTION_UNSOLICITED);
            assert_eq!(classify(&Event::parse(&p).unwrap()), kind);
        }
        let p = event(eid::COREDUMP, 0);
        assert_eq!(classify(&Event::parse(&p).unwrap()), Unsolicited::Other);
    }

    fn nic_payload() -> (Vec<u8>, Vec<usize>) {
        let phy = [1, 1, 1, 2, 2, 0, 1, 1, 1, 1, 3, 1, 1];
        let mut eml = std::vec![0; 12];
        eml[4..6].copy_from_slice(&0x1a2bu16.to_le_bytes());
        let tlvs = [
            tlv(nic_tag::MAC_ADDR, &[0x00, 0x0c, 0x43, 1, 2, 3, 0, 0]),
            tlv(nic_tag::PHY, &phy),
            tlv(nic_tag::HW_VER, &[9; 8]),
            tlv(nic_tag::CAP_6G, &[1, 0, 0, 0]),
            tlv(nic_tag::CHIP_CAP, &0x0000_0001_0000_0321u64.to_le_bytes()),
            tlv(nic_tag::EML_CAP, &eml),
        ];
        payload(&[tlvs.len() as u8, 0, 0, 0], &tlvs)
    }

    #[test]
    fn nic_capability() {
        let (p, _) = nic_payload();
        let c = parse_nic_capability(&p).unwrap();
        assert_eq!(c.mac_addr, [0x00, 0x0c, 0x43, 1, 2, 3]);
        assert!(c.has_mac_addr && c.has_phy && c.has_phy_eht && c.has_6ghz_tlv && c.has_6ghz);
        assert_eq!(
            (c.phy.nss, c.phy.hw_path, c.phy.he, c.phy_eht),
            (2, 3, 1, 1)
        );
        assert_eq!(
            (c.antenna_mask(), c.has_2ghz(), c.has_5ghz()),
            (3, true, true)
        );
        assert_eq!(c.chip_cap, 0x0000_0001_0000_0321);
        assert_ne!(c.chip_cap & chip_cap::MLO_EML_EN, 0);
        assert_eq!(c.chip_cap & chip_cap::RSSI_NOTIFY_EVT_EN, 0);
        assert_eq!(c.eml_cap, 0x1a2b);
        for nss in [0, 1, 4, 7, 8, 200] {
            let mut d = c;
            d.phy.nss = nss;
            let linux = ((1u64 << nss.min(63)) - 1) as u8;
            assert_eq!(d.antenna_mask(), if nss >= 8 { 0xff } else { linux });
        }
    }

    #[test]
    fn nic_capability_truncation() {
        // Only the announced TLVs count: the boundary after the last one
        // parses, every shorter prefix fails.
        let (p, ends) = nic_payload();
        for len in 0..=p.len() {
            assert_eq!(
                parse_nic_capability(&p[..len]).is_ok(),
                len == p.len(),
                "{len}"
            );
        }
        // Extra TLVs past n_element are ignored.
        let mut more = p.clone();
        more.extend_from_slice(&[0xff; 3]);
        assert!(parse_nic_capability(&more).is_ok());
        // A shorter announced count parses a boundary prefix.
        let mut fewer = p.clone();
        fewer[0] = 2;
        assert!(parse_nic_capability(&fewer[..ends[2]]).is_ok());
        bad_lengths(&p, 4, parse_nic_capability);
        // Known tags too short for the fields read.
        for (tag, len) in [
            (nic_tag::MAC_ADDR, 5),
            (nic_tag::PHY, 11),
            (nic_tag::CAP_6G, 0),
            (nic_tag::CHIP_CAP, 7),
            (nic_tag::EML_CAP, 5),
        ] {
            let (q, _) = payload(&[1, 0, 0, 0], &[tlv(tag, &std::vec![1; len])]);
            assert!(parse_nic_capability(&q).is_err(), "tag {tag:#x}");
        }
        let (q, _) = payload(&[1, 0, 0, 0], &[tlv(nic_tag::PHY, &[1; 12])]);
        let c = parse_nic_capability(&q).unwrap();
        assert!(c.has_phy && !c.has_phy_eht);
    }

    /// `mt7925_mcu_phy_cap` is Connac2's `mt76_connac_phy_cap` with `eht`
    /// appended: the same field at the same offset for the first 12 bytes.
    #[test]
    fn phy_cap_layout_matches_connac2() {
        use core::mem::offset_of;
        // Linux field order of mt7925_mcu_phy_cap (all u8, packed).
        let linux = [
            "ht", "vht", "_5g", "max_bw", "nss", "dbdc", "tx_ldpc", "rx_ldpc", "tx_stbc",
            "rx_stbc", "hw_path", "he", "eht",
        ];
        let ours = [
            offset_of!(PhyCaps, ht),
            offset_of!(PhyCaps, vht),
            offset_of!(PhyCaps, band_5ghz),
            offset_of!(PhyCaps, max_bw),
            offset_of!(PhyCaps, nss),
            offset_of!(PhyCaps, dbdc),
            offset_of!(PhyCaps, tx_ldpc),
            offset_of!(PhyCaps, rx_ldpc),
            offset_of!(PhyCaps, tx_stbc),
            offset_of!(PhyCaps, rx_stbc),
            offset_of!(PhyCaps, hw_path),
            offset_of!(PhyCaps, he),
        ];
        for (i, off) in ours.iter().enumerate() {
            assert_eq!(*off, i, "{}", linux[i]);
        }
        assert_eq!(linux.len(), ours.len() + 1);
        let bytes: Vec<u8> = (0x80..0x8d).collect();
        let (p, _) = payload(&[1, 0, 0, 0], &[tlv(nic_tag::PHY, &bytes)]);
        let c = parse_nic_capability(&p).unwrap();
        assert_eq!(c.phy, PhyCaps::parse(&bytes[..12]).unwrap());
        assert_eq!((c.phy.hw_path, c.phy.he, c.phy_eht), (0x8a, 0x8b, 0x8c));
    }
}
