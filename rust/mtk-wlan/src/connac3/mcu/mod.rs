//! Connac3 MCU messages: unified (UNI) command bodies and event parsing
//! (`mt7925/mcu.c`, `mt76_connac_mcu.h`).
//!
//! The HAL frames a command (the 0x30-byte unified TXD it already builds
//! for Connac2 UNI commands) and sends the body built here under the
//! command id in [`cid`]. Bodies are a fixed header followed by TLVs; every
//! TLV is written zero-filled at its Linux struct size and its fields are
//! set by offset, so a layout is reviewable against the Linux struct.

pub mod events;
pub mod power;
pub mod roc;
pub mod scan;

use mtk_common::bytes::{le16_at, Reader, Writer};
use mtk_common::{Error, Result};

pub mod bss;
pub mod ctrl;
pub mod sta;

/// Unified command ids (`MCU_UNI_CMD_*`).
pub mod cid {
    pub const DEV_INFO_UPDATE: u16 = 0x01;
    pub const BSS_INFO_UPDATE: u16 = 0x02;
    pub const STA_REC_UPDATE: u16 = 0x03;
    pub const EDCA_UPDATE: u16 = 0x04;
    pub const SUSPEND: u16 = 0x05;
    pub const OFFLOAD: u16 = 0x06;
    pub const HIF_CTRL: u16 = 0x07;
    pub const BAND_CONFIG: u16 = 0x08;
    pub const WSYS_CONFIG: u16 = 0x0b;
    pub const REG_ACCESS: u16 = 0x0d;
    pub const CHIP_CONFIG: u16 = 0x0e;
    pub const POWER_CTRL: u16 = 0x0f;
    pub const SET_DOMAIN_INFO: u16 = 0x15;
    pub const SCAN_REQ: u16 = 0x16;
    pub const SNIFFER: u16 = 0x24;
    pub const ROC: u16 = 0x27;
    pub const SET_DBDC_PARMS: u16 = 0x28;
    pub const TXPOWER: u16 = 0x2b;
    pub const SET_POWER_LIMIT: u16 = 0x2c;
    pub const EFUSE_CTRL: u16 = 0x2d;
    pub const THERMAL: u16 = 0x35;
    pub const RSSI_MONITOR: u16 = 0x41;
    pub const RADIO_STATUS: u16 = 0x80;
}

/// Cipher ids (`enum connac3_mcu_cipher_type`).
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

/// Unified event ids (`MCU_UNI_EVENT_*`), the `eid` of an event.
pub mod eid {
    pub const RESULT: u8 = 0x01;
    pub const HIF_CTRL: u8 = 0x03;
    pub const FW_LOG_2_HOST: u8 = 0x04;
    pub const ACCESS_REG: u8 = 0x06;
    pub const IE_COUNTDOWN: u8 = 0x09;
    pub const COREDUMP: u8 = 0x0a;
    pub const BSS_BEACON_LOSS: u8 = 0x0c;
    pub const SCAN_DONE: u8 = 0x0e;
    pub const RDD_REPORT: u8 = 0x11;
    pub const ROC: u8 = 0x27;
    pub const MBMC: u8 = 0x28;
    pub const TX_DONE: u8 = 0x2d;
    pub const THERMAL: u8 = 0x35;
    pub const RSSI_MONITOR: u8 = 0x41;
    pub const NIC_CAPAB: u8 = 0x43;
    pub const NAN: u8 = 0x56;
    pub const WED_RRO: u8 = 0x57;
    pub const PER_STA_INFO: u8 = 0x6d;
    pub const ALL_STA_INFO: u8 = 0x6e;
}

/// Writes a zero-filled TLV of `len` bytes (header included) and lets
/// `fill` set its fields by offset from the start of the TLV.
pub fn tlv(
    w: &mut Writer,
    tag: u16,
    len: usize,
    fill: impl FnOnce(&mut Fields) -> Result<()>,
) -> Result<()> {
    let len16 = u16::try_from(len).map_err(|_| Error::Invalid("TLV too long"))?;
    if len < 4 {
        return Err(Error::Invalid("TLV shorter than its header"));
    }
    let buf = w.reserve(len)?;
    let mut f = Fields(buf);
    f.le16(0, tag)?;
    f.le16(2, len16)?;
    fill(&mut f)
}

/// Writes a zero-filled block of `len` bytes (a command header) and lets
/// `fill` set its fields.
pub fn block(
    w: &mut Writer,
    len: usize,
    fill: impl FnOnce(&mut Fields) -> Result<()>,
) -> Result<()> {
    fill(&mut Fields(w.reserve(len)?))
}

/// Field setters over a reserved TLV or header. Offsets are layout
/// constants; an out-of-range offset is a bug reported as an error, never a
/// panic.
pub struct Fields<'a>(&'a mut [u8]);

impl Fields<'_> {
    pub fn bytes(&mut self, offset: usize, v: &[u8]) -> Result<()> {
        let room = self.0.len();
        let dst = offset
            .checked_add(v.len())
            .and_then(|end| self.0.get_mut(offset..end))
            .ok_or(Error::Overflow {
                need: offset.saturating_add(v.len()),
                room,
            })?;
        dst.copy_from_slice(v);
        Ok(())
    }

    pub fn u8(&mut self, offset: usize, v: u8) -> Result<()> {
        self.bytes(offset, &[v])
    }

    pub fn le16(&mut self, offset: usize, v: u16) -> Result<()> {
        self.bytes(offset, &v.to_le_bytes())
    }

    pub fn le32(&mut self, offset: usize, v: u32) -> Result<()> {
        self.bytes(offset, &v.to_le_bytes())
    }
}

/// Bytes of the event RX descriptor (`struct mt7925_mcu_rxd`): eight RXD
/// dwords, then len, pkt_type_id, eid, seq, option, ext_eid, s2d_index.
pub const EVENT_HEADER: usize = 8 * 4 + 12;

/// `option` bit marking an unsolicited event (not a command response).
pub const OPTION_UNSOLICITED: u8 = 1 << 2;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Event<'a> {
    pub eid: u8,
    pub ext_eid: u8,
    pub seq: u8,
    pub option: u8,
    pub s2d_index: u8,
    /// Bytes after the event header, clamped to the header's length field
    /// when that is shorter than the packet.
    pub payload: &'a [u8],
}

impl<'a> Event<'a> {
    pub fn parse(packet: &'a [u8]) -> Result<Self> {
        let mut r = Reader::new(packet);
        r.skip(8 * 4)?;
        let len = r.le16()? as usize;
        let _pkt_type_id = r.le16()?;
        let eid = r.u8()?;
        let seq = r.u8()?;
        let option = r.u8()?;
        r.skip(1)?;
        let ext_eid = r.u8()?;
        r.skip(2)?;
        let s2d_index = r.u8()?;
        // `len` counts from the end of the RXD dwords.
        let end = (8 * 4 + len).clamp(EVENT_HEADER, packet.len());
        Ok(Self {
            eid,
            ext_eid,
            seq,
            option,
            s2d_index,
            payload: &packet[EVENT_HEADER..end],
        })
    }

    pub fn unsolicited(&self) -> bool {
        self.option & OPTION_UNSOLICITED != 0
    }

    /// Status of a DEV_INFO/BSS_INFO/STA_REC/OFFLOAD/SUSPEND response
    /// (`struct mt7925_mcu_uni_event`): `None` when the response names
    /// another command, which Linux treats as a stale event.
    pub fn uni_status(&self, cid: u16) -> Result<Option<u32>> {
        let mut r = Reader::new(self.payload);
        let event_cid = r.u8()?;
        r.skip(3)?;
        let status = r.le32()?;
        Ok((event_cid as u16 == cid).then_some(status))
    }
}

/// TLVs in an event payload after a fixed `header` of bytes. Stops at the
/// first malformed TLV (shorter than 4 bytes or running past the payload);
/// [`Tlvs::malformed`] then reports it.
pub struct Tlvs<'a> {
    data: &'a [u8],
    offset: usize,
    malformed: bool,
}

impl<'a> Tlvs<'a> {
    pub fn new(payload: &'a [u8], header: usize) -> Self {
        Self {
            data: payload,
            offset: header,
            malformed: header > payload.len(),
        }
    }

    pub fn malformed(&self) -> bool {
        self.malformed
    }
}

impl<'a> Iterator for Tlvs<'a> {
    /// Tag and the whole TLV, header included (field offsets match the
    /// Linux structs).
    type Item = (u16, &'a [u8]);

    fn next(&mut self) -> Option<Self::Item> {
        if self.malformed || self.offset >= self.data.len() {
            return None;
        }
        let tag = le16_at(self.data, self.offset);
        let len = le16_at(self.data, self.offset + 2);
        let (Ok(tag), Ok(len)) = (tag, len) else {
            self.malformed = true;
            return None;
        };
        let len = len as usize;
        let Some(tlv) = self.data.get(self.offset..self.offset + len).filter(|_| len >= 4) else {
            self.malformed = true;
            return None;
        };
        self.offset += len;
        Some((tag, tlv))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::vec::Vec;

    #[test]
    fn tlv_header_and_fields() {
        let mut buf = [0xffu8; 16];
        let mut w = Writer::new(&mut buf);
        tlv(&mut w, 0x1234, 8, |f| {
            f.u8(4, 7)?;
            f.le16(6, 0xbeef)
        })
        .unwrap();
        assert_eq!(w.written(), &[0x34, 0x12, 8, 0, 7, 0, 0xef, 0xbe]);
        // Field past the TLV: an error, and nothing beyond it is touched.
        assert!(tlv(&mut w, 1, 4, |f| f.u8(4, 1)).is_err());
        assert!(tlv(&mut w, 1, 3, |_| Ok(())).is_err());
        assert!(tlv(&mut w, 1, 0x10000, |_| Ok(())).is_err());
        let mut w = Writer::new(&mut buf[..6]);
        assert!(tlv(&mut w, 1, 8, |_| Ok(())).is_err());
    }

    fn event(eid: u8, option: u8, payload: &[u8]) -> Vec<u8> {
        let mut p = std::vec![0u8; 32];
        p.extend_from_slice(&((12 + payload.len()) as u16).to_le_bytes());
        p.extend_from_slice(&[0, 0, eid, 5, option, 0, 0x21, 0, 0, 2]);
        p.extend_from_slice(payload);
        p
    }

    #[test]
    fn parses_event_header() {
        let p = event(eid::ROC, OPTION_UNSOLICITED, &[1, 2, 3]);
        let e = Event::parse(&p).unwrap();
        assert_eq!((e.eid, e.seq, e.ext_eid, e.s2d_index), (eid::ROC, 5, 0x21, 2));
        assert!(e.unsolicited());
        assert_eq!(e.payload, &[1, 2, 3]);
        // Trailing DMA padding beyond the length field is not payload.
        let mut padded = p.clone();
        padded.extend_from_slice(&[0xee; 4]);
        assert_eq!(Event::parse(&padded).unwrap().payload, &[1, 2, 3]);
        // A length field beyond the packet is clamped to the packet.
        let mut long = p.clone();
        long[32] = 0xff;
        assert_eq!(Event::parse(&long).unwrap().payload, &[1, 2, 3]);
        assert!(Event::parse(&p[..EVENT_HEADER - 1]).is_err());
    }

    #[test]
    fn uni_status_checks_cid() {
        let p = event(eid::RESULT, 0, &[3, 0, 0, 0, 7, 0, 0, 0]);
        let e = Event::parse(&p).unwrap();
        assert_eq!(e.uni_status(cid::STA_REC_UPDATE), Ok(Some(7)));
        assert_eq!(e.uni_status(cid::BSS_INFO_UPDATE), Ok(None));
        let short = event(eid::RESULT, 0, &[3, 0, 0]);
        assert!(Event::parse(&short).unwrap().uni_status(3).is_err());
    }

    #[test]
    fn walks_tlvs() {
        let payload = [9, 9, 9, 9, 1, 0, 6, 0, 0xaa, 0xbb, 2, 0, 4, 0];
        let got: Vec<_> = Tlvs::new(&payload, 4).collect();
        assert_eq!(got, [(1, &payload[4..10]), (2, &payload[10..14])]);
        for bad in [&[1u8, 0, 9, 0, 0][..], &[1, 0, 2, 0], &[1, 0]] {
            let mut it = Tlvs::new(bad, 0);
            assert_eq!(it.next(), None);
            assert!(it.malformed());
        }
        assert!(Tlvs::new(&payload, 20).malformed());
    }
}
