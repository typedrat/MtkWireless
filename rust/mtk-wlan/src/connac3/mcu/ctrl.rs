//! Device-wide control commands (`mt7925/mcu.c`,
//! `mt76_connac_mcu_set_hif_suspend`).
//!
//! Each body starts with a 4-byte header (a band or HIF index, or
//! reserved) followed by a single TLV. Linux's use of them:
//!
//! - Init: [`eeprom_efuse`], DBDC on (MT7927 only, a failure only warns),
//!   [`fw_log`] after firmware start, [`THERMAL_PROTECT`], deep sleep,
//!   then RTS threshold [`RTS_THRESH_DEFAULT`] at start.
//! - Beacon filter on (association, runtime PM): `bss::bss_bcnft`, then
//!   [`rx_filter_bits`] with [`BIT_OP_SET`] and [`RFCR_DROP_OTHER_BEACON`];
//!   off: `bss::bss_pm_disable`, then the same with [`BIT_OP_CLR`].
//! - PCIe suspend: deep sleep on, [`hif_ctrl`]`(true)`, then wait up to 3 s
//!   for the HIF_CTRL event ([`parse_hif_ctrl_event`]) reporting suspend;
//!   resume: deep sleep restored, [`hif_ctrl`]`(false)`, wait likewise.

use mtk_common::bytes::{Writer, le32_at};
use mtk_common::{Error, Result};

use super::bss::{Band, Width, sco};
use super::{Tlvs, block, cid, tlv};

/// TXD `option` bits of a unified command.
pub const OPTION_ACK: u8 = 1 << 0;
pub const OPTION_UNI: u8 = 1 << 1;
pub const OPTION_SET: u8 = 1 << 2;

/// TXD `option` for a unified command (`mt7925_mcu_fill_message`): the
/// firmware never acknowledges HIF_CTRL or CHIP_CONFIG, so the ACK bit is
/// cleared for them.
pub fn uni_option(cid: u16, query: bool) -> u8 {
    let mut option = OPTION_ACK | OPTION_UNI;
    if !query {
        option |= OPTION_SET;
    }
    if !expects_response(cid) {
        option &= !OPTION_ACK;
    }
    option
}

/// Whether the HAL waits for a response to `cid`. Linux sends HIF_CTRL
/// and CHIP_CONFIG without waiting; HIF_CTRL completes through an
/// unsolicited event instead.
pub fn expects_response(cid: u16) -> bool {
    !matches!(cid, cid::HIF_CTRL | cid::CHIP_CONFIG)
}

const HDR: usize = 4;

fn written(w: &Writer, start: usize) -> Result<usize> {
    Ok(w.len() - start)
}

/// SET_DBDC_PARMS body of `mt7925_mcu_set_dbdc` (tag `UNI_MBMC_SETTING`).
pub fn dbdc(w: &mut Writer, enable: bool) -> Result<usize> {
    let start = w.len();
    block(w, HDR, |_| Ok(()))?;
    tlv(w, 0, 8, |f| f.u8(4, enable as u8))?;
    written(w, start)
}

/// Sniffer `band_idx` (`mt7925_mcu_set_sniffer`): MT7927 names the band
/// of the current channel, MT7925 always uses 0.
pub fn sniffer_band_idx(mt7927: bool, band: Option<Band>) -> u8 {
    match band {
        Some(b) if mt7927 => b.mt7927_band_idx(),
        _ => 0,
    }
}

/// SNIFFER body of `mt7925_mcu_set_sniffer` (tag `UNI_SNIFFER_ENABLE`).
/// `band_idx` from [`sniffer_band_idx`].
pub fn sniffer_enable(w: &mut Writer, band_idx: u8, enable: bool) -> Result<usize> {
    let start = w.len();
    block(w, HDR, |f| f.u8(0, band_idx))?;
    tlv(w, 0, 8, |f| f.u8(4, enable as u8))?;
    written(w, start)
}

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SnifferParams {
    pub mt7927: bool,
    /// A [`Band`] value.
    pub band: u8,
    /// A [`Width`] value.
    pub width: u8,
    pub control_channel: u8,
    pub center_channel: u8,
    /// Second segment center, 0 when none.
    pub center_channel2: u8,
}

/// SNIFFER body of `mt7925_mcu_config_sniffer` (tag `UNI_SNIFFER_CONFIG`):
/// monitor channel, dropping frames with errors.
pub fn sniffer_config(w: &mut Writer, p: &SnifferParams) -> Result<usize> {
    let band = Band::from_raw(p.band)?;
    let width = Width::from_raw(p.width)?;
    let start = w.len();
    block(w, HDR, |f| f.u8(0, sniffer_band_idx(p.mt7927, Some(band))))?;
    tlv(w, 1, 16, |f| {
        f.u8(6, band as u8)?;
        f.u8(7, width.sniffer_bw())?;
        f.u8(8, p.control_channel)?;
        f.u8(9, sco(p.control_channel, p.center_channel))?;
        f.u8(10, p.center_channel)?;
        f.u8(11, p.center_channel2)?;
        f.u8(12, 1) // drop_err
    })?;
    written(w, start)
}

/// `fif` bits of [`rx_filter`] (`mt7925_configure_filter`).
pub mod fif {
    pub const FCSFAIL: u32 = 1 << 2;
    pub const CONTROL: u32 = 1 << 5;
    pub const OTHER_BSS: u32 = 1 << 6;
    /// Always set by Linux in the flags form.
    pub const ENABLE: u32 = 1 << 31;
}

pub const BIT_OP_SET: u8 = 1 << 0;
pub const BIT_OP_CLR: u8 = 1 << 1;
/// `MT_WF_RFCR_DROP_OTHER_BEACON`, a bit of the RX filter register.
pub const RFCR_DROP_OTHER_BEACON: u32 = 1 << 11;

const BAND_CONFIG_RADIO_ENABLE: u16 = 0x00;
const BAND_CONFIG_RTS_THRESHOLD: u16 = 0x08;
const BAND_CONFIG_RX_FILTER: u16 = 0x0c;

/// BAND_CONFIG body of `mt7925_mcu_set_rxfilter`. With `fif` nonzero the
/// firmware applies the [`fif`] flags; with 0 it sets or clears
/// `bit_map` register bits per `bit_op`. `band_idx` is the PHY's band
/// index (0 on mt7925, which has one PHY).
pub fn rx_filter(
    w: &mut Writer,
    band_idx: u8,
    fif: u32,
    bit_op: u8,
    bit_map: u32,
) -> Result<usize> {
    let start = w.len();
    block(w, HDR, |f| f.u8(0, band_idx))?;
    tlv(w, BAND_CONFIG_RX_FILTER, 68, |f| {
        f.u8(4, (fif == 0) as u8)?;
        f.le32(8, fif)?;
        f.le32(12, bit_map)?;
        f.u8(16, bit_op)
    })?;
    written(w, start)
}

/// The register-bit form of [`rx_filter`], as the beacon filter uses it.
pub fn rx_filter_bits(w: &mut Writer, band_idx: u8, bit_op: u8, bit_map: u32) -> Result<usize> {
    rx_filter(w, band_idx, 0, bit_op, bit_map)
}

/// RTS length threshold Linux sets at start (`__mt7925_start`).
pub const RTS_THRESH_DEFAULT: u32 = 0x92b;

/// BAND_CONFIG body of `mt7925_mcu_set_rts_thresh`: RTS for frames of
/// `len_thresh` bytes or more; the packet threshold is fixed at 2.
pub fn rts_thresh(w: &mut Writer, band_idx: u8, len_thresh: u32) -> Result<usize> {
    let start = w.len();
    block(w, HDR, |f| f.u8(0, band_idx))?;
    tlv(w, BAND_CONFIG_RTS_THRESHOLD, 12, |f| {
        f.le32(4, len_thresh)?;
        f.le32(8, 2)
    })?;
    written(w, start)
}

/// BAND_CONFIG body of `mt7925_mcu_set_radio_en` (declared by mt7925,
/// not called there).
pub fn radio_enable(w: &mut Writer, band_idx: u8, enable: bool) -> Result<usize> {
    let start = w.len();
    block(w, HDR, |f| f.u8(0, band_idx))?;
    tlv(w, BAND_CONFIG_RADIO_ENABLE, 8, |f| f.u8(4, enable as u8))?;
    written(w, start)
}

const CHIP_CONFIG_CHIP_CFG: u16 = 0x2;
/// `struct mt76_connac_config`: id, type, resp_type, data_size, resv,
/// then the command string.
const CHIP_CONFIG_TLV: usize = 4 + 8 + CHIP_CONFIG_DATA;
const CHIP_CONFIG_DATA: usize = 320;

/// CHIP_CONFIG body of `mt7925_mcu_chip_config`: a firmware text command,
/// sent NUL-terminated. Not acknowledged ([`expects_response`]).
pub fn chip_config(w: &mut Writer, cmd: &[u8]) -> Result<usize> {
    if cmd.len() >= CHIP_CONFIG_DATA || cmd.contains(&0) {
        return Err(Error::Invalid("chip config command"));
    }
    let start = w.len();
    block(w, HDR, |_| Ok(()))?;
    tlv(w, CHIP_CONFIG_CHIP_CFG, CHIP_CONFIG_TLV, |f| {
        f.le16(8, cmd.len() as u16 + 1)?;
        f.bytes(12, cmd)
    })?;
    written(w, start)
}

/// `mt7925_mcu_set_deep_sleep`: chip config "KeepFullPwr 0" to allow deep
/// sleep, "KeepFullPwr 1" to forbid it.
pub fn deep_sleep(w: &mut Writer, enable: bool) -> Result<usize> {
    let cmd: &[u8] = if enable {
        b"KeepFullPwr 0"
    } else {
        b"KeepFullPwr 1"
    };
    chip_config(w, cmd)
}

/// `mt7925_mcu_set_thermal_protect`: two chip config commands (2.4 GHz,
/// then 5 GHz), each sent with [`chip_config`].
pub const THERMAL_PROTECT: [&[u8]; 2] = [
    b"ThermalProtGband 0 100 90 80 30 1 1 115 105 5",
    b"ThermalProtAband 1 100 90 80 30 1 1 115 105 5",
];

/// `hif_type` of [`hif_ctrl`].
pub mod hif {
    pub const SDIO: u8 = 0;
    pub const USB: u8 = 1;
    pub const PCIE: u8 = 2;
}

/// HIF_CTRL body of `mt76_connac_mcu_set_hif_suspend` (tag
/// `UNI_HIF_CTRL_BASIC`). Not acknowledged; completion arrives as a
/// HIF_CTRL event.
pub fn hif_ctrl(w: &mut Writer, hif_type: u8, suspend: bool) -> Result<usize> {
    let start = w.len();
    block(w, HDR, |f| f.u8(0, hif_type))?;
    tlv(w, 0, 12, |f| f.u8(4, suspend as u8))?;
    written(w, start)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HifCtrlEvent {
    pub status: u32,
    pub hif_type: u8,
    /// Set: suspend done (Linux `hif_idle`); clear: resume done.
    pub suspended: bool,
    /// Both directions idle at suspend (`HIF_TRAFFIC_IDLE`); Linux only
    /// logs when they are not.
    pub traffic_idle: bool,
}

const HIF_TRAFFIC_IDLE: u8 = 0x2;
const HIF_CTRL_BASIC_LEN: usize = 20;

/// HIF_CTRL event (`mt7925_mcu_uni_hif_ctrl_event`): the last basic TLV
/// in the payload of an `eid::HIF_CTRL` event, `None` when there is none.
/// TLVs start after 4 reserved bytes; shorter basic TLVs are skipped as
/// Linux does.
pub fn parse_hif_ctrl_event(payload: &[u8]) -> Option<HifCtrlEvent> {
    let mut last = None;
    for (tag, t) in Tlvs::new(payload, 4) {
        if tag != 0 || t.len() < HIF_CTRL_BASIC_LEN {
            continue;
        }
        let Ok(status) = le32_at(t, 8) else { continue };
        last = Some(HifCtrlEvent {
            status,
            hif_type: t[12],
            suspended: t[15] != 0,
            traffic_idle: t[13] == HIF_TRAFFIC_IDLE && t[14] == HIF_TRAFFIC_IDLE,
        });
    }
    last
}

/// WSYS_CONFIG body of `mt7925_mcu_fw_log_2_host` (tag
/// `UNI_WSYS_CONFIG_FW_LOG_CTRL`). Linux sends 1 (to host) after
/// firmware start; debugfs may set other values.
pub fn fw_log(w: &mut Writer, ctrl: u8) -> Result<usize> {
    let start = w.len();
    block(w, HDR, |_| Ok(()))?;
    tlv(w, 0, 8, |f| f.u8(4, ctrl))?;
    written(w, start)
}

const EFUSE_BUFFER_MODE: u16 = 2;
const EE_MODE_EFUSE: u8 = 0;
const EE_FORMAT_WHOLE: u8 = 1;

/// EFUSE_CTRL body of `mt7925_mcu_set_eeprom`: calibration from the chip's
/// efuse, whole format, no host buffer.
pub fn eeprom_efuse(w: &mut Writer) -> Result<usize> {
    let start = w.len();
    block(w, HDR, |_| Ok(()))?;
    tlv(w, EFUSE_BUFFER_MODE, 8, |f| {
        f.u8(4, EE_MODE_EFUSE)?;
        f.u8(5, EE_FORMAT_WHOLE)
    })?;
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

    #[test]
    fn options_and_responses() {
        assert_eq!(uni_option(cid::BSS_INFO_UPDATE, false), 0x7);
        assert_eq!(uni_option(cid::BSS_INFO_UPDATE, true), 0x3);
        assert_eq!(uni_option(cid::HIF_CTRL, false), 0x6);
        assert_eq!(uni_option(cid::CHIP_CONFIG, false), 0x6);
        assert!(!expects_response(cid::HIF_CTRL));
        assert!(!expects_response(cid::CHIP_CONFIG));
        assert!(expects_response(cid::SET_DBDC_PARMS));
    }

    #[test]
    fn dbdc_layout() {
        assert_eq!(
            build(|w| dbdc(w, true)),
            [0, 0, 0, 0, 0, 0, 8, 0, 1, 0, 0, 0]
        );
        assert_eq!(build(|w| dbdc(w, false))[8], 0);
    }

    #[test]
    fn sniffer_layouts() {
        assert_eq!(sniffer_band_idx(false, Some(Band::Ghz5)), 0);
        assert_eq!(sniffer_band_idx(true, Some(Band::Ghz5)), 1);
        assert_eq!(sniffer_band_idx(true, Some(Band::Ghz2)), 0);
        assert_eq!(sniffer_band_idx(true, None), 0);
        assert_eq!(
            build(|w| sniffer_enable(w, 1, true)),
            [1, 0, 0, 0, 0, 0, 8, 0, 1, 0, 0, 0]
        );

        let p = SnifferParams {
            mt7927: true,
            band: Band::Ghz5 as u8,
            width: Width::Mhz80 as u8,
            control_channel: 44,
            center_channel: 42,
            center_channel2: 0,
        };
        assert_eq!(
            build(|w| sniffer_config(w, &p)),
            [
                1, 0, 0, 0, 1, 0, 16, 0, 0, 0, 2, 1, 44, 3, 42, 0, 1, 0, 0, 0
            ]
        );
        let p = SnifferParams {
            mt7927: false,
            band: Band::Ghz2 as u8,
            width: Width::Mhz40 as u8,
            control_channel: 1,
            center_channel: 3,
            center_channel2: 7,
        };
        assert_eq!(
            build(|w| sniffer_config(w, &p)),
            [0, 0, 0, 0, 1, 0, 16, 0, 0, 0, 1, 0, 1, 1, 3, 7, 1, 0, 0, 0]
        );
        let mut buf = [0u8; 64];
        let bad = SnifferParams { width: 9, ..p };
        assert!(sniffer_config(&mut Writer::new(&mut buf), &bad).is_err());
    }

    #[test]
    fn band_config_layouts() {
        let got = build(|w| rx_filter(w, 0, fif::ENABLE | fif::OTHER_BSS, 0, 0));
        let mut e = std::vec![0u8; 72];
        e[4..8].copy_from_slice(&[0x0c, 0, 68, 0]);
        e[12..16].copy_from_slice(&(0x8000_0040u32).to_le_bytes());
        assert_eq!(got, e);

        let got = build(|w| rx_filter_bits(w, 0, BIT_OP_SET, RFCR_DROP_OTHER_BEACON));
        let mut e = std::vec![0u8; 72];
        e[4..9].copy_from_slice(&[0x0c, 0, 68, 0, 1]);
        e[16..21].copy_from_slice(&[0, 0x08, 0, 0, 1]);
        assert_eq!(got, e);

        assert_eq!(
            build(|w| rts_thresh(w, 0, RTS_THRESH_DEFAULT)),
            [0, 0, 0, 0, 8, 0, 12, 0, 0x2b, 0x09, 0, 0, 2, 0, 0, 0]
        );
        assert_eq!(
            build(|w| radio_enable(w, 1, true)),
            [1, 0, 0, 0, 0, 0, 8, 0, 1, 0, 0, 0]
        );
    }

    #[test]
    fn chip_config_layout() {
        let got = build(|w| deep_sleep(w, true));
        assert_eq!(got.len(), 336);
        assert_eq!(&got[..12], &[0, 0, 0, 0, 2, 0, 0x4c, 0x01, 0, 0, 0, 0]);
        assert_eq!(&got[12..16], &[14, 0, 0, 0]);
        assert_eq!(&got[16..30], b"KeepFullPwr 0\0");
        assert!(got[30..].iter().all(|&b| b == 0));
        assert_eq!(&build(|w| deep_sleep(w, false))[16..30], b"KeepFullPwr 1\0");

        let got = build(|w| chip_config(w, THERMAL_PROTECT[1]));
        assert_eq!(got[12], THERMAL_PROTECT[1].len() as u8 + 1);
        assert_eq!(&got[16..16 + 17], b"ThermalProtAband ");

        let mut buf = [0u8; 400];
        assert!(chip_config(&mut Writer::new(&mut buf), &[b'a'; 320]).is_err());
        assert!(chip_config(&mut Writer::new(&mut buf), b"a\0b").is_err());
        assert!(chip_config(&mut Writer::new(&mut buf), &[b'a'; 319]).is_ok());
    }

    #[test]
    fn hif_ctrl_layout_and_event() {
        assert_eq!(
            build(|w| hif_ctrl(w, hif::PCIE, true)),
            [2, 0, 0, 0, 0, 0, 12, 0, 1, 0, 0, 0, 0, 0, 0, 0]
        );
        assert_eq!(build(|w| hif_ctrl(w, hif::PCIE, false))[8], 0);

        let mut p = std::vec![0u8; 4];
        // An unknown TLV, then the basic one.
        p.extend_from_slice(&[9, 0, 4, 0]);
        p.extend_from_slice(&[0, 0, 20, 0, 7, 0, 0, 0, 1, 0, 0, 0, 2, 2, 2, 1, 0, 0, 0, 0]);
        let e = parse_hif_ctrl_event(&p).unwrap();
        assert_eq!(
            e,
            HifCtrlEvent {
                status: 1,
                hif_type: 2,
                suspended: true,
                traffic_idle: true
            }
        );
        p[4 + 4 + 13] = 1;
        p[4 + 4 + 15] = 0;
        let e = parse_hif_ctrl_event(&p).unwrap();
        assert!(!e.suspended && !e.traffic_idle);
        // Short basic TLV and truncated payloads yield nothing.
        assert_eq!(
            parse_hif_ctrl_event(&[0, 0, 0, 0, 0, 0, 8, 0, 0, 0, 0, 0]),
            None
        );
        assert_eq!(parse_hif_ctrl_event(&p[..20]), None);
        assert_eq!(parse_hif_ctrl_event(&[]), None);
    }

    #[test]
    fn fw_log_and_eeprom_layouts() {
        assert_eq!(
            build(|w| fw_log(w, 1)),
            [0, 0, 0, 0, 0, 0, 8, 0, 1, 0, 0, 0]
        );
        assert_eq!(build(eeprom_efuse), [0, 0, 0, 0, 2, 0, 8, 0, 0, 1, 0, 0]);
    }
}
