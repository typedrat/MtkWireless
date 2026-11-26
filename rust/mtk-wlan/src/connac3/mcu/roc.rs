//! ROC (remain-on-channel) bodies: `mt7925_mcu_set_roc`,
//! `mt7925_mcu_abort_roc`. The grant arrives as an unsolicited ROC event
//! (`events::RocGrant`).
//!
//! Linux always asks for 20 MHz on the control channel. Here the caller
//! also passes a center channel and width, so a ROC on the AP's own channel
//! can keep the BSS's 40/80 MHz instead of narrowing the radio for every
//! AWDL window.
//!
//! `mt7925_mcu_set_mlo_roc` is not ported: it sends two acquire TLVs, the
//! primary link's tagged ACQUIRE and the other tagged SUB_LINK, each on its
//! link's channel at 20 MHz, with request type JOIN and dbdcband 0xfe (both
//! bands) when the links run simultaneously, else MLSR_AG/MLSR_AA (2.4+5 or
//! 5+5 GHz) and dbdcband 0xff.

use mtk_common::{Error, Result, Writer};

use super::scan::fw_band;
use super::{block, tlv};

/// ROC TLV tags (`UNI_ROC_*`).
pub mod tag {
    pub const ACQUIRE: u16 = 0;
    pub const ABORT: u16 = 1;
    pub const SUB_LINK: u16 = 3;
}

/// Request types (`enum mt7925_roc_req`). A JOIN grant also tells the
/// driver which band the vif landed on (`dbdcband`).
pub mod req {
    pub const JOIN: u8 = 0;
    pub const ROC: u8 = 1;
    pub const SUB_LINK: u8 = 2;
    pub const MLSR_AG: u8 = 10;
    pub const MLSR_AA: u8 = 11;
}

/// `dbdcband`: let the firmware pick the band.
pub const DBDC_AUTO: u8 = 0xff;
/// `dbdcband`: both bands with DBDC enabled (simultaneous MLO links).
pub const DBDC_ALL: u8 = 0xfe;

/// Channel widths (`CMD_CBW_*`).
pub mod cbw {
    pub const W20: u8 = 0;
    pub const W40: u8 = 1;
    pub const W80: u8 = 2;
    pub const W160: u8 = 3;
    pub const W10: u8 = 4;
    pub const W5: u8 = 5;
    pub const W8080: u8 = 6;
    pub const W320: u8 = 7;
}

/// Secondary channel offset (`sco`) codes.
pub const SCO_NONE: u8 = 0;
pub const SCO_ABOVE: u8 = 1;
pub const SCO_BELOW: u8 = 3;

const HDR_LEN: usize = 4;
const ACQUIRE_LEN: usize = 24;
const ABORT_LEN: usize = 12;

/// Body sizes of [`set_roc`] and [`abort_roc`].
pub const SET_ROC_LEN: usize = HDR_LEN + ACQUIRE_LEN;
pub const ABORT_ROC_LEN: usize = HDR_LEN + ABORT_LEN;

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RocParams {
    pub bss_idx: u8,
    /// Echoed in the grant; pass the same one to [`abort_roc`].
    pub token_id: u8,
    /// `scan::BAND_*`.
    pub band: u8,
    pub control_channel: u8,
    /// Equal to `control_channel` for 20 MHz.
    pub center_channel: u8,
    /// `cbw::W20`, `W40`, `W80` or `W160`.
    pub width: u8,
    /// `req::*`.
    pub req_type: u8,
    /// [`DBDC_AUTO`] in every single-link ROC Linux sends.
    pub dbdc_band: u8,
    pub max_interval_ms: u32,
}

/// `sco` for a control channel inside a channel centered on `center`, as
/// Linux derives it for BSS RLM: above when the control channel is the
/// lower one, below when it is the upper one.
pub fn sco(control: u8, center: u8) -> u8 {
    match control.cmp(&center) {
        core::cmp::Ordering::Less => SCO_ABOVE,
        core::cmp::Ordering::Greater => SCO_BELOW,
        core::cmp::Ordering::Equal => SCO_NONE,
    }
}

/// Control channel offsets from the center a width allows (20 MHz steps
/// are 4 channel numbers, so a 40 MHz control channel sits 2 away).
fn center_fits(width: u8, control: u8, center: u8) -> bool {
    let d = control.abs_diff(center);
    match width {
        cbw::W20 => d == 0,
        cbw::W40 => d == 2,
        cbw::W80 => matches!(d, 2 | 6),
        cbw::W160 => matches!(d, 2 | 6 | 10 | 14),
        _ => false,
    }
}

/// ROC acquire. For a wide ROC on the AP's channel, `bw`/`center_chan`
/// (what the radio tunes to) and `bw_from_ap`/`center_chan_from_ap` (the
/// AP's operating channel) are the same channel, so both pairs get the
/// requested width and center; `center_chan2*` stay 0 (no 80+80/320).
pub fn set_roc(w: &mut Writer, p: &RocParams) -> Result<usize> {
    let band = fw_band(p.band)?;
    if !center_fits(p.width, p.control_channel, p.center_channel) {
        return Err(Error::Invalid("ROC center channel does not fit its width"));
    }
    if !matches!(
        p.req_type,
        req::JOIN | req::ROC | req::SUB_LINK | req::MLSR_AG | req::MLSR_AA
    ) {
        return Err(Error::Invalid("ROC request type"));
    }
    let start = w.len();
    block(w, HDR_LEN, |_| Ok(()))?;
    tlv(w, tag::ACQUIRE, ACQUIRE_LEN, |f| {
        f.u8(4, p.bss_idx)?;
        f.u8(5, p.token_id)?;
        f.u8(6, p.control_channel)?;
        f.u8(7, sco(p.control_channel, p.center_channel))?;
        f.u8(8, band)?;
        f.u8(9, p.width)?;
        f.u8(10, p.center_channel)?;
        f.u8(12, p.width)?;
        f.u8(13, p.center_channel)?;
        f.u8(15, p.req_type)?;
        f.le32(16, p.max_interval_ms)?;
        f.u8(20, p.dbdc_band)
    })?;
    Ok(w.len() - start)
}

/// ROC abort for `token_id`, which the firmware also accepts before the
/// grant arrived.
pub fn abort_roc(w: &mut Writer, bss_idx: u8, token_id: u8, dbdc_band: u8) -> Result<usize> {
    let start = w.len();
    block(w, HDR_LEN, |_| Ok(()))?;
    tlv(w, tag::ABORT, ABORT_LEN, |f| {
        f.u8(4, bss_idx)?;
        f.u8(5, token_id)?;
        f.u8(6, dbdc_band)
    })?;
    Ok(w.len() - start)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::connac3::mcu::scan::{BAND_2GHZ, BAND_5GHZ, BAND_6GHZ};

    fn roc(p: &RocParams) -> Result<[u8; SET_ROC_LEN]> {
        let mut buf = [0u8; SET_ROC_LEN];
        let mut w = Writer::new(&mut buf);
        assert_eq!(set_roc(&mut w, p)?, SET_ROC_LEN);
        Ok(buf)
    }

    fn base() -> RocParams {
        RocParams {
            bss_idx: 0,
            token_id: 0,
            band: BAND_2GHZ,
            control_channel: 6,
            center_channel: 6,
            width: cbw::W20,
            req_type: req::ROC,
            dbdc_band: DBDC_AUTO,
            max_interval_ms: 0,
        }
    }

    #[test]
    fn eighty_mhz_on_36() {
        let p = RocParams {
            bss_idx: 1,
            token_id: 0x42,
            band: BAND_5GHZ,
            control_channel: 36,
            center_channel: 42,
            width: cbw::W80,
            req_type: req::ROC,
            dbdc_band: DBDC_AUTO,
            max_interval_ms: 300,
        };
        assert_eq!(
            roc(&p).unwrap(),
            [
                0,
                0,
                0,
                0, // header
                0,
                0,
                24,
                0, // ACQUIRE, 24 bytes
                1,
                0x42,
                36,
                SCO_ABOVE,
                2,
                cbw::W80,
                42,
                0, // bss tok ch sco band bw center center2
                cbw::W80,
                42,
                0,
                req::ROC, // bw/center from AP, center2 from AP, reqtype
                0x2c,
                0x01,
                0,
                0, // maxinterval 300
                0xff,
                0,
                0,
                0, // dbdcband auto
            ]
        );
    }

    #[test]
    fn twenty_mhz_matches_linux_and_bands_encode() {
        let b = roc(&RocParams {
            token_id: 3,
            req_type: req::JOIN,
            max_interval_ms: 4000,
            ..base()
        })
        .unwrap();
        assert_eq!(&b[4..8], &[0, 0, 24, 0]);
        assert_eq!(
            &b[8..20],
            &[0, 3, 6, SCO_NONE, 1, 0, 6, 0, 0, 6, 0, req::JOIN]
        );
        assert_eq!(&b[20..24], &4000u32.to_le_bytes());
        assert_eq!(b[24], 0xff);
        let six = roc(&RocParams {
            band: BAND_6GHZ,
            control_channel: 37,
            center_channel: 37,
            ..base()
        })
        .unwrap();
        assert_eq!((six[10], six[12]), (37, 3));
    }

    #[test]
    fn sco_and_width_checks() {
        assert_eq!(sco(40, 38), SCO_BELOW);
        assert_eq!(sco(44, 46), SCO_ABOVE);
        assert_eq!(sco(149, 155), SCO_ABOVE);
        assert_eq!(sco(161, 155), SCO_BELOW);
        let b = roc(&RocParams {
            band: BAND_5GHZ,
            control_channel: 48,
            center_channel: 42,
            width: cbw::W80,
            ..base()
        })
        .unwrap();
        assert_eq!((b[11], b[13], b[14]), (SCO_BELOW, cbw::W80, 42));
        let b = roc(&RocParams {
            control_channel: 1,
            center_channel: 3,
            width: cbw::W40,
            ..base()
        })
        .unwrap();
        assert_eq!((b[11], b[13], b[14], b[16], b[17]), (SCO_ABOVE, 1, 3, 1, 3));
        for p in [
            RocParams {
                center_channel: 8,
                ..base()
            },
            RocParams {
                width: cbw::W40,
                ..base()
            },
            RocParams {
                width: cbw::W80,
                center_channel: 10,
                ..base()
            },
            RocParams {
                width: cbw::W8080,
                ..base()
            },
            RocParams { band: 3, ..base() },
            RocParams {
                req_type: 5,
                ..base()
            },
        ] {
            let mut buf = [0u8; SET_ROC_LEN];
            let mut w = Writer::new(&mut buf);
            assert!(set_roc(&mut w, &p).is_err(), "{p:?}");
            assert!(w.is_empty());
        }
        let mut short = [0u8; SET_ROC_LEN - 1];
        assert!(set_roc(&mut Writer::new(&mut short), &base()).is_err());
    }

    #[test]
    fn abort_layout() {
        let mut buf = [0u8; ABORT_ROC_LEN];
        let mut w = Writer::new(&mut buf);
        assert_eq!(abort_roc(&mut w, 2, 9, DBDC_AUTO), Ok(16));
        assert_eq!(
            w.written(),
            &[0, 0, 0, 0, 1, 0, 12, 0, 2, 9, 0xff, 0, 0, 0, 0, 0]
        );
    }

    #[test]
    fn constants_match_linux() {
        assert_eq!(
            [
                req::JOIN,
                req::ROC,
                req::SUB_LINK,
                req::MLSR_AG,
                req::MLSR_AA
            ],
            [0, 1, 2, 10, 11]
        );
        assert_eq!([tag::ACQUIRE, tag::ABORT, tag::SUB_LINK], [0, 1, 3]);
        assert_eq!(
            [cbw::W160, cbw::W10, cbw::W5, cbw::W8080, cbw::W320],
            [3, 4, 5, 6, 7]
        );
        assert_eq!(core::mem::size_of::<RocParams>(), 12);
    }
}
