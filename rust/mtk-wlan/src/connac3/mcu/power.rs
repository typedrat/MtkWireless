//! SET_POWER_LIMIT bodies: per-channel rate power limits
//! (`mt7925_mcu_set_rate_txpower`, `mt7925_mcu_rate_txpower_band`,
//! `mt7925_mcu_build_sku`) and the CLC regulatory tables
//! (`mt7925_load_clc`, `mt7925_mcu_set_clc`).
//!
//! Both are sent one message at a time from a caller buffer: a band's
//! limits are split three channels per message (1402 bytes at most), a CLC
//! table into one message per matching country rule.

use mtk_common::bytes::{le32_at, slice_at};
use mtk_common::{Error, Result, Writer};

use super::scan::{BAND_2GHZ, BAND_5GHZ, BAND_6GHZ, fw_band};
use super::{block, tlv};
use crate::connac2::fw::RamImage;

/// Bytes of one channel's rate limits (`MT_CONNAC3_SKU_POWER_LIMIT`).
pub const SKU_POWER_LIMIT: usize = 449;
/// `struct mt7925_sku_tlv`: channel, then the limits.
const SKU_LEN: usize = 1 + SKU_POWER_LIMIT;
/// `struct mt7925_tx_power_limit_tlv` before its channel entries.
const LIMIT_HDR_LEN: usize = 52;
/// Channels per SET_POWER_LIMIT message.
pub const CHANNELS_PER_MSG: usize = 3;
/// Largest rate power limit message.
pub const POWER_LIMIT_MSG_MAX: usize = LIMIT_HDR_LEN + CHANNELS_PER_MSG * SKU_LEN;

/// Unlimited, in the firmware's half-dB units.
pub const NO_LIMIT: i8 = 127;

const CHANNELS_2GHZ: [u8; 14] = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14];
const CHANNELS_5GHZ: [u8; 46] = [
    36, 38, 40, 42, 44, 46, 48, 50, 52, 54, 56, 58, 60, 62, 64, 100, 102, 104, 106, 108, 110, 112,
    114, 116, 118, 120, 122, 124, 126, 128, 132, 134, 136, 138, 140, 142, 144, 149, 151, 153, 155,
    157, 159, 161, 165, 167,
];
const CHANNELS_6GHZ: [u8; 109] = [
    1, 3, 5, 7, 9, 11, 13, 15, 17, 19, 21, 23, 25, 27, 29, 33, 35, 37, 39, 41, 43, 45, 47, 49, 51,
    53, 55, 57, 59, 61, 65, 67, 69, 71, 73, 75, 77, 79, 81, 83, 85, 87, 89, 91, 93, 97, 99, 101,
    103, 105, 107, 109, 111, 113, 115, 117, 119, 121, 123, 125, 129, 131, 133, 135, 137, 139, 141,
    143, 145, 147, 149, 151, 153, 155, 157, 161, 163, 165, 167, 169, 171, 173, 175, 177, 179, 181,
    183, 185, 187, 189, 193, 195, 197, 199, 201, 203, 205, 207, 209, 211, 213, 215, 217, 219, 221,
    225, 227, 229, 233,
];

/// Per-rate limits for one channel in half-dB (`struct mt76_power_limits`
/// without the per-path tables, which the SKU does not carry).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PowerLimits {
    pub cck: [i8; 4],
    pub ofdm: [i8; 8],
    /// HT/VHT MCS 0-9 for 20, 40, 80, 160 MHz.
    pub mcs: [[i8; 10]; 4],
    /// HE RU 26, 52, 106, 242, 484, 996, 2x996.
    pub ru: [[i8; 12]; 7],
    pub eht: [[i8; 16]; 16],
}

impl PowerLimits {
    /// Every rate at `limit`, the flat table the Connac2 HAL uses.
    pub const fn flat(limit: i8) -> Self {
        Self {
            cck: [limit; 4],
            ofdm: [limit; 8],
            mcs: [[limit; 10]; 4],
            ru: [[limit; 12]; 7],
            eht: [[limit; 16]; 16],
        }
    }
}

/// Channels Linux programs limits for in `band` (`scan::BAND_*`).
pub fn limit_channels(band: u8) -> Result<&'static [u8]> {
    match band {
        BAND_2GHZ => Ok(&CHANNELS_2GHZ),
        BAND_5GHZ => Ok(&CHANNELS_5GHZ),
        BAND_6GHZ => Ok(&CHANNELS_6GHZ),
        _ => Err(Error::Invalid("unknown band")),
    }
}

/// Messages [`build_power_limit_msg`] splits `band` into.
pub fn power_limit_msgs(band: u8) -> Result<usize> {
    Ok(limit_channels(band)?.len().div_ceil(CHANNELS_PER_MSG))
}

/// Writes the SKU for `limits` at `at` (`mt7925_mcu_build_sku`). Gaps are
/// rates the firmware has slots for but the driver does not set: four more
/// OFDM groups, VHT MCS 10/11.
fn build_sku(f: &mut super::Fields, at: usize, limits: &PowerLimits, band: u8) -> Result<()> {
    const UNLIMITED: [u8; SKU_POWER_LIMIT] = [NO_LIMIT as u8; SKU_POWER_LIMIT];
    f.bytes(at, &UNLIMITED)?;
    let mut put = |off: usize, v: &[i8]| -> Result<()> {
        for (i, &x) in v.iter().enumerate() {
            f.u8(at + off + i, x as u8)?;
        }
        Ok(())
    };
    if band == BAND_2GHZ {
        put(0, &limits.cck)?;
    }
    put(4, &limits.ofdm)?;
    let mut off = 4 + 8 * 5;
    for mcs in &limits.mcs[..2] {
        put(off, &mcs[..8])?;
        off += 8;
    }
    put(off, &limits.mcs[0][..1])?;
    off += 1;
    for mcs in &limits.mcs {
        put(off, mcs)?;
        off += 12;
    }
    for ru in &limits.ru {
        put(off, ru)?;
        off += ru.len();
    }
    for eht in &limits.eht {
        put(off, eht)?;
        off += eht.len();
    }
    debug_assert_eq!(off, SKU_POWER_LIMIT);
    Ok(())
}

/// Message `msg` of `band`'s rate power limits; `limits` gives each
/// channel's limits (regulatory and SAR already applied). `alpha2` is the
/// country the limits are for, "00" for world.
pub fn build_power_limit_msg(
    w: &mut Writer,
    band: u8,
    alpha2: [u8; 2],
    msg: usize,
    limits: &mut impl FnMut(u8) -> Result<PowerLimits>,
) -> Result<usize> {
    let chans = limit_channels(band)?;
    let fw = fw_band(band)?;
    let first = msg
        .checked_mul(CHANNELS_PER_MSG)
        .filter(|&i| i < chans.len())
        .ok_or(Error::Invalid("power limit message index"))?;
    let chans = &chans[first..chans.len().min(first + CHANNELS_PER_MSG)];
    let last = first + chans.len() == limit_channels(band)?.len();
    let start = w.len();
    block(w, 4, |_| Ok(()))?;
    tlv(w, 1, LIMIT_HDR_LEN - 4 + chans.len() * SKU_LEN, |f| {
        f.u8(8, chans.len() as u8)?;
        f.u8(9, fw)?;
        f.u8(10, last as u8)?;
        f.bytes(12, &alpha2)?;
        for (i, &ch) in chans.iter().enumerate() {
            let at = LIMIT_HDR_LEN - 4 + i * SKU_LEN;
            f.u8(at, ch)?;
            build_sku(f, at + 1, &limits(ch)?, band)?;
        }
        Ok(())
    })?;
    Ok(w.len() - start)
}

/// `mt7925_mcu_rate_txpower_band`: every message of `band`, each built in
/// `buf` (at least [`POWER_LIMIT_MSG_MAX`] bytes) and handed to `send`.
pub fn rate_txpower_band(
    band: u8,
    alpha2: [u8; 2],
    buf: &mut [u8],
    mut limits: impl FnMut(u8) -> Result<PowerLimits>,
    mut send: impl FnMut(&[u8]) -> Result<()>,
) -> Result<()> {
    for msg in 0..power_limit_msgs(band)? {
        let mut w = Writer::new(buf);
        build_power_limit_msg(&mut w, band, alpha2, msg, &mut limits)?;
        send(w.written())?;
    }
    Ok(())
}

/// Bands `mt7925_mcu_set_rate_txpower` programs: those the NIC reports,
/// and 6 GHz only while the CLC allows it (`clc_chan_conf` non-zero).
pub fn rate_txpower_bands(
    has_2ghz: bool,
    has_5ghz: bool,
    has_6ghz: bool,
    clc_chan_conf: u8,
) -> impl Iterator<Item = u8> {
    [
        (has_2ghz, BAND_2GHZ),
        (has_5ghz, BAND_5GHZ),
        (has_6ghz && clc_chan_conf != 0, BAND_6GHZ),
    ]
    .into_iter()
    .filter_map(|(on, band)| on.then_some(band))
}

/// CLC table indices (`MT792x_CLC_*`).
pub mod clc_idx {
    pub const POWER: u8 = 0;
    pub const POWER_EXT: u8 = 1;
    pub const BE_CTRL: u8 = 2;
    pub const REGD: u8 = 3;
    pub const MAX: usize = 4;
}

/// `environment_cap` from the country IE.
pub mod environ {
    pub const ANY: u8 = 0;
    pub const INDOOR: u8 = 1;
    pub const OUTDOOR: u8 = 2;
}

/// `MT_EE_HW_TYPE`: EEPROM byte whose bits 1:0 (`MT_EE_HW_TYPE_ENCAP`)
/// select which CLC tables apply to this board.
pub const EE_HW_TYPE: u32 = 0xa71;
pub const EE_HW_TYPE_ENCAP: u8 = 0x03;

/// `struct mt7925_clc` before `data`.
const CLC_HDR_LEN: usize = 16;
const CLC_SEGMENT_LEN: usize = 16;
const CLC_RULE_LEN: usize = 8;
/// SET_POWER_LIMIT CLC request before the segment bytes.
const CLC_REQ_LEN: usize = 84;

/// One table of the CLC region (`struct mt7925_clc`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Clc<'a> {
    pub idx: u8,
    pub ver: u8,
    /// Type byte of the type-2 header (BE_CTRL) and of the type-0 header.
    pub t2_type: u8,
    pub t0_type: u8,
    pub nr_seg: u8,
    /// Bytes after the 16-byte header: segment table, rules, segments.
    pub data: &'a [u8],
}

/// Tables by [`clc_idx`]; `None` when the image has none for this board.
pub type ClcTable<'a> = [Option<Clc<'a>>; clc_idx::MAX];

/// The CLC tables in a RAM image: the first non-downloaded region of type
/// CLC. `hw_encap` is `EE_HW_TYPE & EE_HW_TYPE_ENCAP` from EEPROM. No CLC
/// region gives an empty table.
pub fn load_clc<'a>(image: &RamImage<'a>, hw_encap: u8) -> Result<ClcTable<'a>> {
    match image.clc()? {
        Some(region) => parse_clc_region(region.data, hw_encap),
        None => Ok([None; clc_idx::MAX]),
    }
}

/// Splits a CLC region into tables, keeping the first per index whose
/// encapsulation type matches `hw_encap`. An index past the table ends the
/// walk as in Linux; a table running past the region is an error.
pub fn parse_clc_region(region: &[u8], hw_encap: u8) -> Result<ClcTable<'_>> {
    let mut table: ClcTable = [None; clc_idx::MAX];
    let mut offset = 0;
    while offset < region.len() {
        let head = slice_at(region, offset, CLC_HDR_LEN)?;
        let len = le32_at(head, 0)? as usize;
        if len < CLC_HDR_LEN {
            return Err(Error::Invalid("CLC table shorter than its header"));
        }
        let raw = slice_at(region, offset, len)?;
        let clc = Clc {
            idx: raw[4],
            ver: raw[5],
            t2_type: raw[6],
            t0_type: raw[7],
            nr_seg: raw[8],
            data: &raw[CLC_HDR_LEN..],
        };
        let Some(slot) = table.get_mut(clc.idx as usize) else {
            break;
        };
        offset += len;
        let encap_ok = clc.t0_type & EE_HW_TYPE_ENCAP == hw_encap
            && (clc.idx != clc_idx::BE_CTRL || clc.t2_type & EE_HW_TYPE_ENCAP == hw_encap);
        if slot.is_none() && encap_ok {
            *slot = Some(clc);
        }
    }
    Ok(table)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClcRule {
    pub alpha2: [u8; 2],
    pub kind: [u8; 2],
    /// 1-based index into the segment table.
    pub seg_idx: u8,
    /// UNII-4..8 control flags.
    pub flag: u8,
}

/// A rule for the requested country and the segment it sends.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClcCommand<'a> {
    pub rule: ClcRule,
    pub segment: &'a [u8],
}

impl<'a> Clc<'a> {
    /// `clc_chan_conf` after sending `rule`: version-1 tables carry no
    /// UNII-4..8 flags and allow everything.
    pub fn chan_conf(&self, rule: &ClcRule) -> u8 {
        if self.ver == 1 { 0xff } else { rule.flag }
    }

    /// Rules for `alpha2` in table order, each with its segment. The rules
    /// sit between the segment table and the first segment's data.
    pub fn commands(&self, alpha2: [u8; 2]) -> ClcCommands<'a> {
        let start = self.nr_seg as usize * CLC_SEGMENT_LEN;
        let end = le32_at(self.data, 4).map(|e| e as usize);
        ClcCommands {
            clc: *self,
            alpha2,
            pos: start,
            end,
        }
    }
}

/// Iterator from [`Clc::commands`]; yields an error, then stops, at the
/// first rule or segment outside the table.
pub struct ClcCommands<'a> {
    clc: Clc<'a>,
    alpha2: [u8; 2],
    pos: usize,
    end: Result<usize>,
}

impl<'a> ClcCommands<'a> {
    fn segment(&self, seg_idx: u8) -> Result<&'a [u8]> {
        let seg = (seg_idx as usize)
            .checked_sub(1)
            .filter(|&i| i < self.clc.nr_seg as usize)
            .ok_or(Error::Invalid("CLC rule segment index"))?;
        let s = slice_at(self.clc.data, seg * CLC_SEGMENT_LEN, CLC_SEGMENT_LEN)?;
        let offset = le32_at(s, 4)? as usize;
        let len = le32_at(s, 8)? as usize;
        slice_at(self.clc.data, offset, len)
    }
}

impl<'a> Iterator for ClcCommands<'a> {
    type Item = Result<ClcCommand<'a>>;

    fn next(&mut self) -> Option<Self::Item> {
        let end = match self.end {
            Ok(end) => end,
            Err(e) => {
                self.pos = usize::MAX;
                self.end = Ok(0);
                return Some(Err(e));
            }
        };
        while self.pos < end {
            let rule = match slice_at(self.clc.data, self.pos, CLC_RULE_LEN) {
                Ok(r) if self.pos + CLC_RULE_LEN <= end => r,
                _ => {
                    self.pos = usize::MAX;
                    return Some(Err(Error::Invalid("CLC rule past the rule table")));
                }
            };
            self.pos += CLC_RULE_LEN;
            if rule[..2] != self.alpha2 {
                continue;
            }
            let rule = ClcRule {
                alpha2: [rule[0], rule[1]],
                kind: [rule[2], rule[3]],
                seg_idx: rule[4],
                flag: rule[5],
            };
            let item = self
                .segment(rule.seg_idx)
                .map(|segment| ClcCommand { rule, segment });
            if item.is_err() {
                self.pos = usize::MAX;
            }
            return Some(item);
        }
        None
    }
}

/// One CLC SET_POWER_LIMIT message (`__mt7925_mcu_set_clc`) for table
/// index `idx`; `env` is an [`environ`] value.
pub fn build_clc(w: &mut Writer, clc: &Clc, idx: u8, env: u8, cmd: &ClcCommand) -> Result<usize> {
    let size = u16::try_from(cmd.segment.len()).map_err(|_| Error::Invalid("CLC segment size"))?;
    let start = w.len();
    block(w, 4, |_| Ok(()))?;
    tlv(w, 3, CLC_REQ_LEN - 4 + cmd.segment.len(), |f| {
        f.u8(4, clc.ver)?;
        f.le16(6, size)?;
        f.u8(8, idx)?;
        f.u8(9, env)?;
        f.bytes(12, &cmd.rule.alpha2)?;
        f.bytes(14, &cmd.rule.kind)?;
        f.bytes(CLC_REQ_LEN - 4, cmd.segment)
    })?;
    Ok(w.len() - start)
}

/// `mt7925_mcu_set_clc`: sends every POWER and POWER_EXT rule for `alpha2`
/// (falling back to "00" indoor when a table has none) through `send`, one
/// message per rule built in `buf`, and updates `chan_conf` as each is
/// sent. A table with neither country is an error.
pub fn set_clc(
    table: &ClcTable,
    alpha2: [u8; 2],
    env: u8,
    buf: &mut [u8],
    chan_conf: &mut u8,
    mut send: impl FnMut(&[u8]) -> Result<()>,
) -> Result<()> {
    for idx in [clc_idx::POWER, clc_idx::POWER_EXT] {
        let Some(clc) = &table[idx as usize] else {
            continue;
        };
        let mut sent = false;
        for (alpha2, env) in [(alpha2, env), (*b"00", environ::INDOOR)] {
            for cmd in clc.commands(alpha2) {
                let cmd = cmd?;
                let mut w = Writer::new(buf);
                build_clc(&mut w, clc, idx, env, &cmd)?;
                *chan_conf = clc.chan_conf(&cmd.rule);
                send(w.written())?;
                sent = true;
            }
            if sent {
                break;
            }
            *chan_conf = 0xff;
        }
        if !sent {
            return Err(Error::Invalid("no CLC rule for the country or world"));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::vec::Vec;

    #[test]
    fn channel_lists_split_like_linux() {
        assert_eq!(
            [
                CHANNELS_2GHZ.len(),
                CHANNELS_5GHZ.len(),
                CHANNELS_6GHZ.len()
            ],
            [14, 46, 109]
        );
        // Linux sizes the last message n % 3, which only works because no
        // list is a multiple of three; div_ceil gives the same split.
        for band in [BAND_2GHZ, BAND_5GHZ, BAND_6GHZ] {
            let n = limit_channels(band).unwrap().len();
            assert_ne!(n % CHANNELS_PER_MSG, 0);
            assert_eq!(power_limit_msgs(band).unwrap(), n.div_ceil(3));
        }
        assert_eq!(POWER_LIMIT_MSG_MAX, 1402);
    }

    fn distinct() -> PowerLimits {
        let mut l = PowerLimits::flat(0);
        let mut v = 1i8;
        let mut next = || {
            let x = v;
            v = if v == 120 { 1 } else { v + 1 };
            x
        };
        l.cck.iter_mut().for_each(|x| *x = next());
        l.ofdm.iter_mut().for_each(|x| *x = next());
        l.mcs.iter_mut().flatten().for_each(|x| *x = next());
        l.ru.iter_mut().flatten().for_each(|x| *x = next());
        l.eht.iter_mut().flatten().for_each(|x| *x = next());
        l
    }

    fn msg(band: u8, n: usize, limits: PowerLimits) -> Vec<u8> {
        let mut buf = [0u8; POWER_LIMIT_MSG_MAX];
        let mut w = Writer::new(&mut buf);
        let len = build_power_limit_msg(&mut w, band, *b"US", n, &mut |_| Ok(limits)).unwrap();
        assert_eq!(len, w.len());
        w.written().to_vec()
    }

    #[test]
    fn power_limit_header_and_sku_layout() {
        let l = distinct();
        let b = msg(BAND_2GHZ, 0, l);
        assert_eq!(b.len(), 52 + 3 * 450);
        assert_eq!(&b[..4], &[0; 4]);
        assert_eq!(&b[4..8], &[1, 0, 0x76, 0x05]); // tag 1, len 1398
        assert_eq!(&b[8..12], &[0; 4]); // ver, pad, rsv
        assert_eq!(&b[12..16], &[3, 1, 0, 0]); // n_chan, band 2.4, not last, limit type
        assert_eq!(&b[16..20], b"US\0\0");
        assert!(b[20..52].iter().all(|&x| x == 0));
        assert_eq!([b[52], b[502], b[952]], [1, 2, 3]);

        let sku = &b[53..53 + SKU_POWER_LIMIT];
        let i8s = |v: &[i8]| v.iter().map(|&x| x as u8).collect::<Vec<_>>();
        assert_eq!(&sku[0..4], &i8s(&l.cck)[..]);
        assert_eq!(&sku[4..12], &i8s(&l.ofdm)[..]);
        assert!(sku[12..44].iter().all(|&x| x == 127));
        assert_eq!(&sku[44..52], &i8s(&l.mcs[0][..8])[..]);
        assert_eq!(&sku[52..60], &i8s(&l.mcs[1][..8])[..]);
        assert_eq!(sku[60], l.mcs[0][0] as u8);
        for i in 0..4 {
            let at = 61 + 12 * i;
            assert_eq!(&sku[at..at + 10], &i8s(&l.mcs[i])[..]);
            assert_eq!(&sku[at + 10..at + 12], &[127, 127]);
        }
        for i in 0..7 {
            assert_eq!(&sku[109 + 12 * i..121 + 12 * i], &i8s(&l.ru[i])[..]);
        }
        for i in 0..16 {
            assert_eq!(&sku[193 + 16 * i..209 + 16 * i], &i8s(&l.eht[i])[..]);
        }

        // CCK stays unlimited outside 2.4 GHz.
        let b = msg(BAND_5GHZ, 0, l);
        assert_eq!(&b[53..57], &[127; 4]);
        assert_eq!(b[13], 2);
        assert_eq!([b[52], b[502], b[952]], [36, 38, 40]);
    }

    #[test]
    fn last_message_and_bounds() {
        let b = msg(BAND_2GHZ, 4, PowerLimits::flat(40));
        assert_eq!(b.len(), 52 + 2 * 450);
        assert_eq!(&b[12..15], &[2, 1, 1]);
        assert_eq!([b[52], b[502]], [13, 14]);
        let b = msg(BAND_6GHZ, 36, PowerLimits::flat(40));
        assert_eq!(&b[12..15], &[1, 3, 1]);
        assert_eq!(b[52], 233);
        assert_eq!(b[53 + 4], 40);

        let mut buf = [0u8; POWER_LIMIT_MSG_MAX];
        let mut flat = |_: u8| Ok(PowerLimits::flat(0));
        for (band, n) in [(BAND_2GHZ, 5), (BAND_5GHZ, 16), (BAND_6GHZ, 37), (3, 0)] {
            assert!(
                build_power_limit_msg(&mut Writer::new(&mut buf), band, *b"00", n, &mut flat)
                    .is_err()
            );
        }
        assert!(
            build_power_limit_msg(
                &mut Writer::new(&mut buf[..1401]),
                BAND_2GHZ,
                *b"00",
                0,
                &mut flat
            )
            .is_err()
        );
        let mut failing = |ch: u8| {
            if ch == 2 {
                Err(Error::Invalid("x"))
            } else {
                Ok(PowerLimits::flat(0))
            }
        };
        assert!(
            build_power_limit_msg(
                &mut Writer::new(&mut buf),
                BAND_2GHZ,
                *b"00",
                0,
                &mut failing
            )
            .is_err()
        );
    }

    #[test]
    fn rate_txpower_sends_every_channel_once() {
        let mut buf = std::vec![0u8; POWER_LIMIT_MSG_MAX];
        let mut channels = Vec::new();
        let mut lasts = Vec::new();
        for band in rate_txpower_bands(true, true, true, 1) {
            rate_txpower_band(
                band,
                *b"00",
                &mut buf,
                |_| Ok(PowerLimits::flat(30)),
                |m| {
                    for i in 0..m[12] as usize {
                        channels.push((m[13], m[52 + i * 450]));
                    }
                    lasts.push(m[14]);
                    Ok(())
                },
            )
            .unwrap();
        }
        assert_eq!(channels.len(), 14 + 46 + 109);
        assert_eq!(lasts.iter().filter(|&&l| l == 1).count(), 3);
        assert_eq!(
            rate_txpower_bands(true, true, true, 0).collect::<Vec<_>>(),
            [0, 1]
        );
        assert_eq!(
            rate_txpower_bands(false, true, false, 0xff).collect::<Vec<_>>(),
            [1]
        );
    }

    /// A CLC table: nr_seg segments, rules, then the segment bytes.
    fn clc(idx: u8, ver: u8, ty: u8, rules: &[[u8; 8]], segs: &[&[u8]]) -> Vec<u8> {
        let mut data = Vec::new();
        let rules_at = segs.len() * 16;
        let mut seg_at = rules_at + rules.len() * 8;
        for (i, s) in segs.iter().enumerate() {
            let mut e = [0u8; 16];
            e[0] = i as u8 + 1;
            e[4..8].copy_from_slice(&(seg_at as u32).to_le_bytes());
            e[8..12].copy_from_slice(&(s.len() as u32).to_le_bytes());
            data.extend_from_slice(&e);
            seg_at += s.len();
        }
        for r in rules {
            data.extend_from_slice(r);
        }
        for s in segs {
            data.extend_from_slice(s);
        }
        let mut out = ((16 + data.len()) as u32).to_le_bytes().to_vec();
        out.extend_from_slice(&[idx, ver, ty, ty, segs.len() as u8, 0, 0, 0, 0, 0, 0, 0]);
        out.extend_from_slice(&data);
        out
    }

    fn rule(alpha2: &[u8; 2], kind: u8, seg: u8, flag: u8) -> [u8; 8] {
        [alpha2[0], alpha2[1], kind, 0, seg, flag, 0, 0]
    }

    #[test]
    fn clc_region_tables_and_encap() {
        let mut region = clc(0, 2, 0x01, &[rule(b"US", 1, 1, 5)], &[&[0xaa; 3]]);
        region.extend(clc(0, 2, 0x01, &[], &[])); // repeat: first wins
        region.extend(clc(1, 2, 0x02, &[], &[])); // other board's table
        region.extend(clc(2, 2, 0x01, &[], &[]));
        region.extend(clc(9, 2, 0x01, &[], &[])); // ends the walk
        region.extend_from_slice(&[0xee; 3]);
        let t = parse_clc_region(&region, 1).unwrap();
        assert_eq!(t[0].map(|c| c.data.len()), Some(16 + 8 + 3));
        assert!(t[1].is_none());
        assert_eq!(t[2].map(|c| c.idx), Some(2));
        assert!(t[3].is_none());

        // Truncated headers and lengths below the header or past the region.
        let one = clc(0, 2, 1, &[], &[]);
        for len in 1..one.len() {
            assert!(parse_clc_region(&one[..len], 1).is_err(), "{len}");
        }
        let mut zero = one.clone();
        zero[..4].copy_from_slice(&0u32.to_le_bytes());
        assert!(parse_clc_region(&zero, 1).is_err());
        assert_eq!(parse_clc_region(&[], 1), Ok([None; 4]));
    }

    #[test]
    fn clc_message_layout() {
        let seg = [0x11, 0x22, 0x33, 0x44, 0x55];
        let region = clc(
            1,
            2,
            0,
            &[rule(b"DE", 7, 2, 0x0c), rule(b"US", 1, 1, 3)],
            &[&[9; 2], &seg],
        );
        let t = parse_clc_region(&region, 0).unwrap();
        let c = t[1].unwrap();
        let cmds: Vec<_> = c.commands(*b"DE").collect::<Result<_>>().unwrap();
        assert_eq!(cmds.len(), 1);
        assert_eq!(cmds[0].segment, &seg);
        assert_eq!(c.chan_conf(&cmds[0].rule), 0x0c);
        let mut buf = [0u8; 128];
        let mut w = Writer::new(&mut buf);
        assert_eq!(
            build_clc(&mut w, &c, 1, environ::OUTDOOR, &cmds[0]),
            Ok(84 + 5)
        );
        let b = w.written();
        assert_eq!(&b[..4], &[0; 4]);
        assert_eq!(&b[4..8], &[3, 0, 85, 0]); // tag 3, len 80 + 5
        assert_eq!(&b[8..20], &[2, 0, 5, 0, 1, 2, 0, 0, b'D', b'E', 7, 0]);
        assert!(b[20..84].iter().all(|&x| x == 0));
        assert_eq!(&b[84..], &seg);
    }

    #[test]
    fn set_clc_falls_back_to_world() {
        let p = clc(
            0,
            1,
            0,
            &[
                rule(b"00", 0, 1, 0),
                rule(b"FR", 2, 1, 0),
                rule(b"FR", 3, 1, 0),
            ],
            &[&[1, 2]],
        );
        let e = clc(1, 2, 0, &[rule(b"00", 5, 1, 0x07)], &[&[3]]);
        let mut region = p;
        region.extend(e);
        let t = parse_clc_region(&region, 0).unwrap();
        let mut buf = [0u8; 128];
        let mut sent = Vec::new();
        let mut conf = 0;
        set_clc(&t, *b"FR", environ::ANY, &mut buf, &mut conf, |m| {
            sent.push((m[12], m[13], [m[16], m[17]], m[18]));
            Ok(())
        })
        .unwrap();
        assert_eq!(
            sent,
            [
                (0, environ::ANY, *b"FR", 2),
                (0, environ::ANY, *b"FR", 3),
                (1, environ::INDOOR, *b"00", 5),
            ]
        );
        assert_eq!(conf, 0x07);

        let jp = clc(0, 2, 0, &[rule(b"JP", 0, 1, 0)], &[&[1]]);
        let none = parse_clc_region(&jp, 0).unwrap();
        let mut conf = 3;
        assert!(set_clc(&none, *b"FR", 0, &mut buf, &mut conf, |_| Ok(())).is_err());
        assert_eq!(conf, 0xff);
        let mut conf = 3;
        assert!(set_clc(&[None; 4], *b"FR", 0, &mut buf, &mut conf, |_| Ok(())).is_ok());
        assert_eq!(conf, 3);
    }

    #[test]
    fn clc_rules_reject_bad_indices_and_ranges() {
        for r in [rule(b"US", 0, 0, 0), rule(b"US", 0, 2, 0)] {
            let region = clc(0, 2, 0, &[r], &[&[1]]);
            let t = parse_clc_region(&region, 0).unwrap();
            let got: Vec<_> = t[0].unwrap().commands(*b"US").collect();
            assert_eq!(got.len(), 1);
            assert!(got[0].is_err());
        }
        // Segment data outside the table.
        let mut region = clc(0, 2, 0, &[rule(b"US", 0, 1, 0)], &[&[1]]);
        region[16 + 8..16 + 12].copy_from_slice(&1000u32.to_le_bytes());
        let t = parse_clc_region(&region, 0).unwrap();
        assert!(t[0].unwrap().commands(*b"US").next().unwrap().is_err());
        // Rule table end past the data.
        let mut region = clc(0, 2, 0, &[rule(b"US", 0, 1, 0)], &[&[1]]);
        region[16 + 4..16 + 8].copy_from_slice(&1000u32.to_le_bytes());
        let t = parse_clc_region(&region, 0).unwrap();
        let mut it = t[0].unwrap().commands(*b"XX");
        assert!(it.next().unwrap().is_err());
        assert!(it.next().is_none());
        // Every truncation of the data either parses fewer tables or fails.
        let full = clc(0, 2, 0, &[rule(b"US", 0, 1, 0)], &[&[1, 2, 3]]);
        for len in 0..full.len() {
            let _ =
                parse_clc_region(&full[..len], 0).map(|t| t[0].map(|c| c.commands(*b"US").count()));
        }
    }

    #[test]
    fn shipped_images_have_a_clc_region() {
        for name in ["mwx-mt7961_ram_code_1", "mwx-mt7922_ram_code_1"] {
            let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../../firmware/wifi")
                .join(name);
            let data = std::fs::read(path).unwrap();
            let img = RamImage::parse(&data).unwrap();
            let region = img.clc().unwrap().unwrap();
            assert!(!region.download);
            // Connac2 CLC tables share the length/index header; the walk
            // succeeds (the per-index layout after it is Connac2's own).
            let t = parse_clc_region(region.data, 0).unwrap();
            assert!(t[0].is_some(), "{name}");
        }
    }
}
