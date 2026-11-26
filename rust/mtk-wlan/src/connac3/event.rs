//! Packets on the RX rings that are not plain 802.11 frames
//! (`mt7925_rx_check`, `mt7925_queue_rx_skb`): classification, TX status
//! and TX-free reports.

use mtk_common::bytes::le32_at;
use mtk_common::{Error, Result};

pub use crate::connac2::event::{
    Class, PKT_TYPE_NORMAL, PKT_TYPE_NORMAL_MCU, PKT_TYPE_RX_EVENT, PKT_TYPE_TXRX_NOTIFY,
    PKT_TYPE_TXS, TxStatus,
};

const RXD0_PKT_TYPE_MASK: u32 = 0xf800_0000;
const RXD0_PKT_TYPE_SHIFT: u32 = 27;
const RXD0_PKT_FLAG_MASK: u32 = 0x000f_0000;
const RXD0_PKT_FLAG_SHIFT: u32 = 16;
const RXD0_SW_PKT_TYPE_SHIFT: u32 = 16;
const SW_PKT_TYPE_MAP: u32 = 0x380f;
const SW_PKT_TYPE_FRAME: u32 = 0x3801;

/// Packet type from the first dword. A frame the MCU forwards carries the
/// software type 0x3801 in the upper half (which includes RX event with
/// flag 1) and is an ordinary RX frame, reported as NORMAL_MCU. `None`
/// when the packet is shorter than a dword.
pub fn classify(packet: &[u8]) -> Option<Class> {
    let rxd0 = le32_at(packet, 0).ok()?;
    let mut kind = (rxd0 & RXD0_PKT_TYPE_MASK) >> RXD0_PKT_TYPE_SHIFT;
    let flag = (rxd0 & RXD0_PKT_FLAG_MASK) >> RXD0_PKT_FLAG_SHIFT;
    if kind != PKT_TYPE_NORMAL
        && (rxd0 >> RXD0_SW_PKT_TYPE_SHIFT) & SW_PKT_TYPE_MAP == SW_PKT_TYPE_FRAME
    {
        kind = PKT_TYPE_NORMAL_MCU;
    }
    Some(Class { kind, flag, rxd0 })
}

/// A PCIe TXS packet is a 4-dword header followed by 12-dword records.
pub const TXS_HEADER: usize = 4 * 4;
pub const TXS_RECORD: usize = 12 * 4;

/// Number of TX status records in a TXS packet of `len` bytes.
pub fn txs_records(len: usize) -> usize {
    len.saturating_sub(TXS_HEADER) / TXS_RECORD
}

/// Diagnostic fields of one TXS record; `raw` keeps its first 8 dwords
/// (the MPDU/PPDU counters). Like Connac2, this is not a DMA completion:
/// WCID/sequence/PID recur across peers and sessions.
pub fn parse_txs(record: &[u8]) -> Result<TxStatus> {
    if record.len() < TXS_RECORD {
        return Err(Error::Truncated {
            offset: 0,
            need: TXS_RECORD,
        });
    }
    let mut raw = [0; 8];
    for (i, word) in raw.iter_mut().enumerate() {
        *word = le32_at(record, i * 4)?;
    }
    Ok(TxStatus {
        errors: raw[0] & 0x0007_0000,
        rate: (raw[0] & 0x3fff) as u16,
        wcid: ((raw[2] >> 16) & 0xfff) as u16,
        sequence: (raw[1] >> 20) as u16,
        pid: (raw[3] >> 24) as u8,
        format: ((raw[0] >> 23) & 3) as u8,
        raw,
    })
}

const TX_FREE0_MSDU_CNT_MASK: u32 = 0x03ff_0000;
const TX_FREE0_MSDU_CNT_SHIFT: u32 = 16;
const TX_FREE1_VER_MASK: u32 = 0x000f_0000;
const TX_FREE1_VER_SHIFT: u32 = 16;
const TX_FREE_MIN_VERSION: u32 = 4;
const TX_FREE_PAIR: u32 = 1 << 31;
const TX_FREE_HEADER: u32 = 1 << 30;
const TX_FREE_WLAN_ID_MASK: u32 = 0x00ff_f000;
const TX_FREE_WLAN_ID_SHIFT: u32 = 12;
const TX_FREE_MSDU_ID: u32 = 0x7fff;
const TX_FREE_COUNT_MASK: u32 = 0x0f00_0000;
const TX_FREE_COUNT_SHIFT: u32 = 24;
const TX_FREE_STAT_MASK: u32 = 0x3000_0000;
const TX_FREE_STAT_SHIFT: u32 = 28;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TxFreed {
    /// TXWI token. Callers must still range-check it against their table.
    pub msdu: u16,
    /// Station of the last PAIR word, 0xffff before any.
    pub wcid: u16,
    /// Status of the last HEADER word for this station: 0 = acknowledged.
    pub status: u8,
    /// Transmissions from the last HEADER word, 0 before any.
    pub count: u8,
    /// The dword the MSDU id came from.
    pub raw: u32,
}

/// MSDUs released by a version-4 TXRX_NOTIFY packet: two header dwords,
/// then PAIR (station), HEADER (retry count and status) and MSDU dwords.
/// An MSDU dword holds two 15-bit token ids, 0x7fff marking an empty slot;
/// the header's count is the number of tokens, not dwords. Never reads
/// beyond the packet, and yields nothing for older report versions.
#[derive(Debug, Clone)]
pub struct TxFree<'a> {
    words: &'a [u8],
    cursor: Cursor,
}

/// Iteration state, `repr(C)` so a C caller can keep it between calls
/// ([`TxFree::into_parts`], [`TxFree::from_parts`]).
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Cursor {
    pub offset: usize,
    pub remaining: usize,
    pub wcid: u16,
    pub status: u8,
    pub count: u8,
    /// Second token of the current MSDU dword, not yet yielded.
    pub pending: bool,
    pub pending_msdu: u16,
    pub pending_raw: u32,
}

impl<'a> TxFree<'a> {
    pub fn new(packet: &'a [u8]) -> Self {
        let mut it = Self {
            words: &[],
            cursor: Cursor {
                wcid: 0xffff,
                ..Cursor::default()
            },
        };
        let (Ok(header), Ok(version), Some(words)) =
            (le32_at(packet, 0), le32_at(packet, 4), packet.get(8..))
        else {
            return it;
        };
        if (version & TX_FREE1_VER_MASK) >> TX_FREE1_VER_SHIFT < TX_FREE_MIN_VERSION {
            return it;
        }
        it.words = words;
        it.cursor.remaining =
            ((header & TX_FREE0_MSDU_CNT_MASK) >> TX_FREE0_MSDU_CNT_SHIFT) as usize;
        it
    }

    /// Payload words and cursor, for callers that cannot hold the iterator.
    pub fn into_parts(self) -> (&'a [u8], Cursor) {
        (self.words, self.cursor)
    }

    /// Rebuilds an iterator from [`TxFree::into_parts`]. A cursor that does
    /// not belong to `words` still never reads beyond them.
    pub fn from_parts(words: &'a [u8], cursor: Cursor) -> Self {
        Self { words, cursor }
    }

    fn token(&mut self, msdu: u16, raw: u32) -> TxFreed {
        let c = &mut self.cursor;
        c.remaining -= 1;
        TxFreed {
            msdu,
            wcid: c.wcid,
            status: c.status,
            count: c.count,
            raw,
        }
    }
}

impl Iterator for TxFree<'_> {
    type Item = TxFreed;

    fn next(&mut self) -> Option<TxFreed> {
        if self.cursor.remaining == 0 {
            return None;
        }
        if self.cursor.pending {
            self.cursor.pending = false;
            let (msdu, raw) = (self.cursor.pending_msdu, self.cursor.pending_raw);
            return Some(self.token(msdu, raw));
        }
        while self.cursor.remaining > 0 {
            let raw = le32_at(self.words, self.cursor.offset).ok()?;
            let c = &mut self.cursor;
            c.offset += 4;
            if raw & TX_FREE_PAIR != 0 {
                c.wcid = ((raw & TX_FREE_WLAN_ID_MASK) >> TX_FREE_WLAN_ID_SHIFT) as u16;
                c.status = 0;
                c.count = 0;
                continue;
            }
            if raw & TX_FREE_HEADER != 0 {
                c.status = ((raw & TX_FREE_STAT_MASK) >> TX_FREE_STAT_SHIFT) as u8;
                c.count = ((raw & TX_FREE_COUNT_MASK) >> TX_FREE_COUNT_SHIFT) as u8;
                continue;
            }
            let ids = [raw & TX_FREE_MSDU_ID, (raw >> 15) & TX_FREE_MSDU_ID];
            let mut valid = ids.into_iter().filter(|&id| id != TX_FREE_MSDU_ID);
            let Some(first) = valid.next() else {
                continue;
            };
            if let Some(second) = valid.next() {
                c.pending = true;
                c.pending_msdu = second as u16;
                c.pending_raw = raw;
            }
            return Some(self.token(first as u16, raw));
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::vec::Vec;

    fn packet(words: &[u32]) -> Vec<u8> {
        words.iter().flat_map(|w| w.to_le_bytes()).collect()
    }

    #[test]
    fn classifies() {
        let ev = |t: u32, f: u32| packet(&[t << 27 | f << 16]);
        assert_eq!(classify(&ev(7, 0)).unwrap().kind, PKT_TYPE_RX_EVENT);
        assert_eq!(classify(&ev(7, 1)).unwrap().kind, PKT_TYPE_NORMAL_MCU);
        assert_eq!(classify(&ev(6, 0)).unwrap().kind, PKT_TYPE_TXRX_NOTIFY);
        // The software frame type also matches hardware types 15/23/31.
        assert_eq!(classify(&ev(15, 1)).unwrap().kind, PKT_TYPE_NORMAL_MCU);
        assert_eq!(classify(&ev(15, 2)).unwrap().kind, 15);
        assert_eq!(classify(&ev(2, 1)).unwrap().kind, PKT_TYPE_NORMAL);
        assert_eq!(classify(&[1, 2, 3]), None);
    }

    #[test]
    fn txs_records_and_fields() {
        assert_eq!(txs_records(TXS_HEADER + 2 * TXS_RECORD + 4), 2);
        assert_eq!(txs_records(TXS_HEADER + TXS_RECORD - 1), 0);
        assert_eq!(txs_records(3), 0);
        let mut words = std::vec![0xd987_abcdu32, 0xfff0_1234, 0x0fff_0000, 0xfd01_0203];
        words.extend([0x11; 8]);
        let p = packet(&words);
        let got = parse_txs(&p).unwrap();
        assert_eq!((got.rate, got.errors), (0x2bcd, 0x70000));
        assert_eq!(
            (got.wcid, got.sequence, got.pid, got.format),
            (0xfff, 4095, 253, 3)
        );
        assert_eq!(&got.raw[..4], &words[..4]);
        for len in 0..TXS_RECORD {
            assert!(parse_txs(&p[..len]).is_err(), "truncated at {len}");
        }
    }

    fn pair(wcid: u32) -> u32 {
        TX_FREE_PAIR | wcid << TX_FREE_WLAN_ID_SHIFT
    }
    fn header(stat: u32, count: u32) -> u32 {
        TX_FREE_HEADER | stat << TX_FREE_STAT_SHIFT | count << TX_FREE_COUNT_SHIFT
    }
    fn msdus(a: u32, b: u32) -> u32 {
        a | b << 15
    }

    #[test]
    fn tx_free_v4_tokens() {
        let p = packet(&[
            4 << 16,
            4 << 16,
            pair(5),
            header(0, 1),
            msdus(10, 11),
            pair(7),
            header(2, 15),
            msdus(0x7fff, 12),
            msdus(13, 0x7fff),
        ]);
        let got: Vec<_> = TxFree::new(&p)
            .map(|f| (f.msdu, f.wcid, f.status, f.count))
            .collect();
        assert_eq!(
            got,
            [(10, 5, 0, 1), (11, 5, 0, 1), (12, 7, 2, 15), (13, 7, 2, 15)]
        );
    }

    #[test]
    fn tx_free_stops_at_count_and_bounds() {
        let p = packet(&[1 << 16, 4 << 16, msdus(1, 2)]);
        assert_eq!(TxFree::new(&p).map(|f| f.msdu).collect::<Vec<_>>(), [1]);
        // Count beyond the packet: only what is present.
        let p = packet(&[9 << 16, 4 << 16, msdus(1, 2), pair(3)]);
        assert_eq!(TxFree::new(&p).count(), 2);
        // Old report versions are not parsed.
        let p = packet(&[1 << 16, 3 << 16, msdus(1, 0x7fff)]);
        assert_eq!(TxFree::new(&p).count(), 0);
        assert_eq!(TxFree::new(&packet(&[1 << 16])).count(), 0);
        // Only empty slots: nothing yielded, no endless loop.
        let p = packet(&[2 << 16, 4 << 16, msdus(0x7fff, 0x7fff)]);
        assert_eq!(TxFree::new(&p).count(), 0);
    }
}
