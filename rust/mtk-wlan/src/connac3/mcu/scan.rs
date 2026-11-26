//! SCAN_REQ and SET_DOMAIN_INFO bodies (`mt7925_mcu_hw_scan`,
//! `mt7925_mcu_cancel_hw_scan`, `mt7925_mcu_set_channel_domain`).
//!
//! Scheduled scans (`mt7925_mcu_sched_scan_req` / `_enable`, tags
//! SCHED_REQ, SCHED_ENABLE and SSID_MATCH_SETS) are not built here: net80211
//! has no offloaded PNO to drive them.

use mtk_common::{Error, Result, Writer};

use super::{block, tlv};

/// SCAN_REQ TLV tags (`UNI_SCAN_*`).
pub mod tag {
    pub const REQ: u16 = 1;
    pub const CANCEL: u16 = 2;
    pub const SCHED_REQ: u16 = 3;
    pub const SCHED_ENABLE: u16 = 4;
    pub const SSID: u16 = 10;
    pub const BSSID: u16 = 11;
    pub const CHANNEL: u16 = 12;
    pub const IE: u16 = 13;
    pub const MISC: u16 = 14;
    pub const SSID_MATCH_SETS: u16 = 15;
}

/// `scan_req_tlv.scan_func` bits.
pub const SCAN_FUNC_RANDOM_MAC: u8 = 1 << 0;
pub const SCAN_FUNC_RNR_SCAN: u8 = 1 << 3;
pub const SCAN_FUNC_SPLIT_SCAN: u8 = 1 << 5;

/// SSIDs, and 6 GHz RNR BSSIDs, one scan carries (`MT7925_RNR_SCAN_MAX_BSSIDS`).
pub const MAX_SSIDS: usize = 10;
pub const MAX_RNR_BSSIDS: usize = 10;
/// Entries in `scan_chan_info_tlv.channels`.
pub const MAX_CHANNELS: usize = 64;
/// Probe IE bytes all IE TLVs share, headers excluded once
/// (`MT76_CONNAC_SCAN_IE_LEN`).
pub const SCAN_IE_LEN: usize = 600;

const HDR_LEN: usize = 4;
const REQ_LEN: usize = 20;
const SSID_ENTRY_LEN: usize = 36;
const SSID_LEN: usize = 8 + MAX_SSIDS * SSID_ENTRY_LEN;
const BSSID_LEN: usize = 16;
const CHANNEL_LEN: usize = 8 + MAX_CHANNELS * 2;
const IE_HDR_LEN: usize = 8;
const MISC_LEN: usize = 12;
const CANCEL_LEN: usize = 8;

/// Largest SCAN_REQ body [`hw_scan`] writes, as Linux sizes its message.
pub const HW_SCAN_MAX_LEN: usize = HDR_LEN
    + REQ_LEN
    + SSID_LEN
    + BSSID_LEN * MAX_RNR_BSSIDS
    + CHANNEL_LEN
    + MISC_LEN
    + IE_HDR_LEN
    + SCAN_IE_LEN;

/// net80211-level bands, numbered as `enum nl80211_band` (no 60 GHz).
pub const BAND_2GHZ: u8 = 0;
pub const BAND_5GHZ: u8 = 1;
pub const BAND_6GHZ: u8 = 2;

/// Firmware band code (1 = 2.4, 2 = 5, 3 = 6 GHz) used by scan channels,
/// probe IEs, ROC and power limits.
pub fn fw_band(band: u8) -> Result<u8> {
    match band {
        BAND_2GHZ => Ok(1),
        BAND_5GHZ => Ok(2),
        BAND_6GHZ => Ok(3),
        _ => Err(Error::Invalid("unknown band")),
    }
}

/// `scan_chan_info_tlv.channel_type` when no channel list is given.
pub mod channel_type {
    pub const FULL: u8 = 0;
    pub const ONLY_2GHZ: u8 = 1;
    pub const ONLY_5GHZ: u8 = 2;
    pub const P2P_SOCIAL: u8 = 3;
    /// Set whenever the request lists channels.
    pub const SPECIFIED: u8 = 4;
}

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ssid {
    /// 0 is the wildcard SSID: it makes the scan active but is not sent.
    pub len: u8,
    pub ssid: [u8; 32],
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ScanChannel {
    /// `BAND_*`.
    pub band: u8,
    /// IEEE channel number; 6 GHz channels by their 6 GHz number.
    pub channel: u8,
}

/// A 6 GHz BSSID learnt from a reduced neighbor report.
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RnrBssid {
    pub bssid: [u8; 6],
    pub channel: u8,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScanParams {
    /// 7-bit scan sequence number; the caller advances it per request and
    /// passes the same one to [`cancel_hw_scan`].
    pub seq_num: u8,
    /// The vif's band index. Only bit 0 reaches the header (bit 7 of
    /// `seq_num`), so 0xff ("auto", the MT7925 value until a JOIN grant
    /// names a band) sets it, as in Linux.
    pub band_idx: u8,
    pub bss_idx: u8,
    /// Entries in `ssids`, wildcards included: any entry makes the scan
    /// active with two probe requests per SSID.
    pub n_ssids: u8,
    pub ssids: [Ssid; MAX_SSIDS],
    /// 0 scans `all_channels_type`.
    pub n_channels: u8,
    pub channels: [ScanChannel; MAX_CHANNELS],
    pub all_channels_type: u8,
    /// BSSID filter; broadcast for any. Ignored when `n_rnr` is non-zero.
    pub bssid: [u8; 6],
    pub n_rnr: u8,
    pub rnr: [RnrBssid; MAX_RNR_BSSIDS],
    /// Probe from `mac`, which the caller has already randomised under its
    /// mask; the firmware does not randomise it.
    pub random_mac: bool,
    pub mac: [u8; 6],
    /// Firmware defaults when 0, which is all Linux ever sends.
    pub min_dwell_ms: u16,
    pub dwell_ms: u16,
    pub timeout_ms: u16,
    pub probe_delay_ms: u16,
}

impl Default for ScanParams {
    fn default() -> Self {
        Self {
            seq_num: 0,
            band_idx: 0,
            bss_idx: 0,
            n_ssids: 0,
            ssids: [Ssid {
                len: 0,
                ssid: [0; 32],
            }; MAX_SSIDS],
            n_channels: 0,
            channels: [ScanChannel::default(); MAX_CHANNELS],
            all_channels_type: channel_type::FULL,
            bssid: [0xff; 6],
            n_rnr: 0,
            rnr: [RnrBssid::default(); MAX_RNR_BSSIDS],
            random_mac: false,
            mac: [0; 6],
            min_dwell_ms: 0,
            dwell_ms: 0,
            timeout_ms: 0,
            probe_delay_ms: 0,
        }
    }
}

/// Probe request IEs per band; empty for none.
#[derive(Debug, Clone, Copy, Default)]
pub struct ProbeIes<'a> {
    pub band_2g: &'a [u8],
    pub band_5g: &'a [u8],
    pub band_6g: &'a [u8],
}

fn checked<'a, T>(n: u8, max: usize, list: &'a [T], what: &'static str) -> Result<&'a [T]> {
    list.get(..n as usize)
        .filter(|_| n as usize <= max)
        .ok_or(Error::Invalid(what))
}

/// SCAN_REQ for a one-shot scan. Rejects every bad count, SSID length or
/// band before writing anything. Probe IEs that do not fit the 600-byte
/// budget are an error; Linux silently drops them, which would change what
/// goes on the air.
pub fn hw_scan(w: &mut Writer, p: &ScanParams, ies: &ProbeIes) -> Result<usize> {
    let start = w.len();
    let ssids = checked(p.n_ssids, MAX_SSIDS, &p.ssids, "too many SSIDs")?;
    let channels = checked(p.n_channels, MAX_CHANNELS, &p.channels, "too many channels")?;
    let rnr = checked(p.n_rnr, MAX_RNR_BSSIDS, &p.rnr, "too many RNR BSSIDs")?;
    if ssids.iter().any(|s| s.len as usize > s.ssid.len()) {
        return Err(Error::Invalid("SSID longer than 32 bytes"));
    }
    for c in channels {
        fw_band(c.band)?;
    }
    if p.n_channels == 0 && p.all_channels_type > channel_type::P2P_SOCIAL {
        return Err(Error::Invalid("scan channel type"));
    }
    let mut ie_budget = IE_HDR_LEN + SCAN_IE_LEN;
    for ie in [ies.band_2g, ies.band_5g, ies.band_6g] {
        if ie.is_empty() {
            continue;
        }
        ie_budget = ie_budget
            .checked_sub(IE_HDR_LEN + ie.len())
            .ok_or(Error::Invalid("probe IEs exceed the scan IE budget"))?;
    }

    block(w, HDR_LEN, |f| {
        f.u8(0, (p.seq_num & 0x7f) | (p.band_idx & 1) << 7)?;
        f.u8(1, p.bss_idx)
    })?;

    let mut scan_func = SCAN_FUNC_SPLIT_SCAN;
    if !rnr.is_empty() {
        scan_func |= SCAN_FUNC_RNR_SCAN;
    }
    if p.random_mac {
        scan_func |= SCAN_FUNC_RANDOM_MAC;
    }
    tlv(w, tag::REQ, REQ_LEN, |f| {
        if !ssids.is_empty() {
            f.u8(4, 1)?; // active
            f.u8(5, 2)?; // probe requests per SSID
        }
        f.u8(6, scan_func)?;
        f.le16(8, p.min_dwell_ms)?;
        f.le16(10, p.dwell_ms)?;
        f.le16(12, p.timeout_ms)?;
        f.le16(14, p.probe_delay_ms)
    })?;

    tlv(w, tag::SSID, SSID_LEN, |f| {
        let mut n = 0;
        for s in ssids.iter().filter(|s| s.len != 0) {
            let at = 8 + n * SSID_ENTRY_LEN;
            f.le32(at, s.len as u32)?;
            f.bytes(at + 4, &s.ssid[..s.len as usize])?;
            n += 1;
        }
        // BIT(2): the listed SSIDs and the wildcard; BIT(0): wildcard only.
        f.u8(4, if n != 0 { 1 << 2 } else { 1 << 0 })?;
        f.u8(5, n as u8)
    })?;

    if rnr.is_empty() {
        tlv(w, tag::BSSID, BSSID_LEN, |f| f.bytes(4, &p.bssid))?;
    } else {
        for (i, r) in rnr.iter().enumerate() {
            // Linux keeps the first entry of a repeated BSSID.
            if rnr[..i].iter().any(|o| o.bssid == r.bssid) {
                continue;
            }
            tlv(w, tag::BSSID, BSSID_LEN, |f| {
                f.bytes(4, &r.bssid)?;
                f.u8(10, r.channel)?;
                // No SSID / short SSID to match.
                f.u8(11, MAX_RNR_BSSIDS as u8)?;
                f.u8(13, MAX_RNR_BSSIDS as u8)
            })?;
        }
    }

    tlv(w, tag::CHANNEL, CHANNEL_LEN, |f| {
        let kind = if channels.is_empty() {
            p.all_channels_type
        } else {
            channel_type::SPECIFIED
        };
        f.u8(4, kind)?;
        f.u8(5, channels.len() as u8)?;
        for (i, c) in channels.iter().enumerate() {
            f.u8(8 + 2 * i, fw_band(c.band)?)?;
            f.u8(9 + 2 * i, c.channel)?;
        }
        Ok(())
    })?;

    tlv(w, tag::MISC, MISC_LEN, |f| {
        if p.random_mac {
            f.bytes(4, &p.mac)?;
        }
        Ok(())
    })?;

    // Probe IEs go last: their TLVs are not padded to 4 bytes.
    for (band, ie) in [
        (BAND_2GHZ, ies.band_2g),
        (BAND_5GHZ, ies.band_5g),
        (BAND_6GHZ, ies.band_6g),
    ] {
        if ie.is_empty() {
            continue;
        }
        tlv(w, tag::IE, IE_HDR_LEN + ie.len(), |f| {
            f.le16(4, ie.len() as u16)?;
            f.u8(6, fw_band(band)?)?;
            f.bytes(8, ie)
        })?;
    }
    Ok(w.len() - start)
}

/// SCAN_REQ cancelling the scan `seq_num` (without the band bit) on
/// `bss_idx`. The firmware sends no SCAN_DONE for it; the caller completes
/// the scan as aborted.
pub fn cancel_hw_scan(w: &mut Writer, seq_num: u8, bss_idx: u8) -> Result<usize> {
    let start = w.len();
    block(w, HDR_LEN, |f| {
        f.u8(0, seq_num)?;
        f.u8(1, bss_idx)
    })?;
    tlv(w, tag::CANCEL, CANCEL_LEN, |_| Ok(()))?;
    Ok(w.len() - start)
}

/// Linux `enum ieee80211_channel_flags` bits the firmware reads from
/// SET_DOMAIN_INFO.
pub mod chan_flags {
    pub const DISABLED: u32 = 1 << 0;
    pub const NO_IR: u32 = 1 << 1;
    pub const PSD: u32 = 1 << 2;
    pub const RADAR: u32 = 1 << 3;
    pub const NO_HT40PLUS: u32 = 1 << 4;
    pub const NO_HT40MINUS: u32 = 1 << 5;
    pub const NO_OFDM: u32 = 1 << 6;
    pub const NO_80MHZ: u32 = 1 << 7;
    pub const NO_160MHZ: u32 = 1 << 8;
}

/// SET_DOMAIN_INFO per-band bandwidth codes.
pub mod domain_bw {
    pub const BW_20_40: u8 = 0;
    pub const BW_20: u8 = 1;
    pub const BW_20_40_80: u8 = 2;
    pub const BW_20_40_80_160: u8 = 3;
    pub const BW_20_40_80_8080: u8 = 4;
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DomainChannel {
    /// `BAND_*`.
    pub band: u8,
    pub channel: u8,
    /// `chan_flags`. The DFS channels 52-64 and 100-144 carry `RADAR`,
    /// which the firmware treats as passive-only.
    pub flags: u32,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DomainParams {
    /// ISO country code, "00" for world.
    pub alpha2: [u8; 2],
    pub bw_2g: u8,
    pub bw_5g: u8,
    pub bw_6g: u8,
}

impl Default for DomainParams {
    /// The widths Linux always sends.
    fn default() -> Self {
        Self {
            alpha2: *b"00",
            bw_2g: domain_bw::BW_20_40,
            bw_5g: domain_bw::BW_20_40_80_160,
            bw_6g: domain_bw::BW_20_40_80_160,
        }
    }
}

const DOMAIN_HDR_LEN: usize = 8;
const DOMAIN_TLV_HDR_LEN: usize = 8;
const DOMAIN_CHAN_LEN: usize = 8;

/// SET_DOMAIN_INFO: `channels` in any order; the body lists them 2.4, then
/// 5, then 6 GHz and drops the `DISABLED` ones.
pub fn set_channel_domain(
    w: &mut Writer,
    p: &DomainParams,
    channels: &[DomainChannel],
) -> Result<usize> {
    let start = w.len();
    let mut counts = [0usize; 3];
    for c in channels {
        fw_band(c.band)?;
        if c.flags & chan_flags::DISABLED == 0 {
            counts[c.band as usize] += 1;
        }
    }
    if counts.iter().any(|&n| n > u8::MAX as usize) {
        return Err(Error::Invalid("too many domain channels"));
    }
    let n: usize = counts.iter().sum();
    let len = DOMAIN_TLV_HDR_LEN + n * DOMAIN_CHAN_LEN;

    block(w, DOMAIN_HDR_LEN, |f| {
        f.bytes(0, &p.alpha2)?;
        f.u8(4, p.bw_2g)?;
        f.u8(5, p.bw_5g)?;
        f.u8(6, p.bw_6g)
    })?;
    tlv(w, 2, len, |f| {
        f.u8(4, counts[0] as u8)?;
        f.u8(5, counts[1] as u8)?;
        f.u8(6, counts[2] as u8)?;
        let mut at = DOMAIN_TLV_HDR_LEN;
        for band in [BAND_2GHZ, BAND_5GHZ, BAND_6GHZ] {
            for c in channels
                .iter()
                .filter(|c| c.band == band && c.flags & chan_flags::DISABLED == 0)
            {
                f.le16(at, c.channel as u16)?;
                f.le32(at + 4, c.flags)?;
                at += DOMAIN_CHAN_LEN;
            }
        }
        Ok(())
    })?;
    Ok(w.len() - start)
}

/// Flags this project sends for a channel without a regulatory database:
/// `RADAR` on the 5 GHz DFS channels.
pub fn default_chan_flags(band: u8, channel: u8) -> u32 {
    if band == BAND_5GHZ && matches!(channel, 52..=64 | 100..=144) {
        chan_flags::RADAR
    } else {
        0
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::vec::Vec;

    fn ssid(s: &[u8]) -> Ssid {
        let mut out = Ssid {
            len: s.len() as u8,
            ssid: [0; 32],
        };
        out.ssid[..s.len()].copy_from_slice(s);
        out
    }

    fn build(p: &ScanParams, ies: &ProbeIes) -> Result<Vec<u8>> {
        let mut buf = std::vec![0u8; HW_SCAN_MAX_LEN];
        let mut w = Writer::new(&mut buf);
        let n = hw_scan(&mut w, p, ies)?;
        assert_eq!(n, w.len());
        Ok(w.written().to_vec())
    }

    fn le16(b: &[u8], at: usize) -> u16 {
        u16::from_le_bytes([b[at], b[at + 1]])
    }

    /// Asserts a TLV header and returns the TLV.
    fn tlv_at(b: &[u8], at: usize, tag: u16, len: usize) -> &[u8] {
        assert_eq!(
            (le16(b, at), le16(b, at + 2) as usize),
            (tag, len),
            "TLV at {at}"
        );
        &b[at..at + len]
    }

    #[test]
    fn struct_sizes_match_linux() {
        // scan_hdr_tlv 4, scan_req_tlv 20, scan_ssid_tlv 8 + 10 * 36,
        // scan_bssid_tlv 16, scan_chan_info_tlv 8 + 64 * 2, scan_ie_tlv 8,
        // scan_misc_tlv 12.
        assert_eq!(
            [
                HDR_LEN,
                REQ_LEN,
                SSID_LEN,
                BSSID_LEN,
                CHANNEL_LEN,
                IE_HDR_LEN,
                MISC_LEN
            ],
            [4, 20, 368, 16, 136, 8, 12]
        );
        assert_eq!(HW_SCAN_MAX_LEN, 1308);
    }

    #[test]
    fn full_scan_two_ssids_four_channels() {
        let mut p = ScanParams {
            seq_num: 5,
            band_idx: 0,
            bss_idx: 1,
            n_ssids: 2,
            n_channels: 4,
            ..Default::default()
        };
        p.ssids[0] = ssid(b"home");
        p.ssids[1] = ssid(b"guest-net");
        for (i, (band, ch)) in [
            (BAND_2GHZ, 1),
            (BAND_2GHZ, 6),
            (BAND_5GHZ, 36),
            (BAND_5GHZ, 149),
        ]
        .into_iter()
        .enumerate()
        {
            p.channels[i] = ScanChannel { band, channel: ch };
        }
        let ie2 = [0x01, 0x02, 0x82, 0x84];
        let ie5 = [0x01, 0x01, 0x8c];
        let b = build(
            &p,
            &ProbeIes {
                band_2g: &ie2,
                band_5g: &ie5,
                band_6g: &[],
            },
        )
        .unwrap();
        let mut want = std::vec![0u8; 4 + 20 + 368 + 16 + 136 + 12 + 12 + 11];
        // Header: seq 5, band bit clear, bss 1.
        want[0] = 5;
        want[1] = 1;
        // scan_req_tlv at 4: active, 2 probes, split scan.
        want[4..8].copy_from_slice(&[1, 0, 20, 0]);
        want[8] = 1;
        want[9] = 2;
        want[10] = SCAN_FUNC_SPLIT_SCAN;
        // scan_ssid_tlv at 24.
        want[24..28].copy_from_slice(&[10, 0, 0x70, 0x01]);
        want[28] = 1 << 2;
        want[29] = 2;
        want[32] = 4;
        want[36..40].copy_from_slice(b"home");
        want[68] = 9;
        want[72..81].copy_from_slice(b"guest-net");
        // scan_bssid_tlv at 392: broadcast.
        want[392..396].copy_from_slice(&[11, 0, 16, 0]);
        want[396..402].copy_from_slice(&[0xff; 6]);
        // scan_chan_info_tlv at 408.
        want[408..412].copy_from_slice(&[12, 0, 136, 0]);
        want[412] = 4;
        want[413] = 4;
        want[416..424].copy_from_slice(&[1, 1, 1, 6, 2, 36, 2, 149]);
        // scan_misc_tlv at 544, no random MAC.
        want[544..548].copy_from_slice(&[14, 0, 12, 0]);
        // 2.4 GHz IEs at 556, 5 GHz IEs at 568.
        want[556..564].copy_from_slice(&[13, 0, 12, 0, 4, 0, 1, 0]);
        want[564..568].copy_from_slice(&ie2);
        want[568..576].copy_from_slice(&[13, 0, 11, 0, 3, 0, 2, 0]);
        want[576..579].copy_from_slice(&ie5);
        assert_eq!(b, want);
    }

    #[test]
    fn passive_wildcard_and_random_mac() {
        // Passive scan of every channel.
        let b = build(&ScanParams::default(), &ProbeIes::default()).unwrap();
        assert_eq!(b.len(), 4 + 20 + 368 + 16 + 136 + 12);
        let req = tlv_at(&b, 4, tag::REQ, 20);
        assert_eq!(&req[4..8], &[0, 0, SCAN_FUNC_SPLIT_SCAN, 0]);
        let ssids = tlv_at(&b, 24, tag::SSID, 368);
        assert_eq!(&ssids[4..6], &[1, 0]);
        let chan = tlv_at(&b, 408, tag::CHANNEL, 136);
        assert_eq!(&chan[4..6], &[channel_type::FULL, 0]);

        // A wildcard SSID makes the scan active without listing it; band
        // index 0xff sets the header's band bit.
        let mut p = ScanParams {
            seq_num: 0x7f,
            band_idx: 0xff,
            n_ssids: 1,
            random_mac: true,
            mac: [0x02, 1, 2, 3, 4, 5],
            min_dwell_ms: 20,
            dwell_ms: 40,
            timeout_ms: 0x1234,
            probe_delay_ms: 3,
            ..Default::default()
        };
        p.ssids[0] = ssid(b"");
        let b = build(&p, &ProbeIes::default()).unwrap();
        assert_eq!(b[0], 0xff);
        let req = tlv_at(&b, 4, tag::REQ, 20);
        assert_eq!(
            &req[4..20],
            &[
                1,
                2,
                SCAN_FUNC_SPLIT_SCAN | SCAN_FUNC_RANDOM_MAC,
                0,
                20,
                0,
                40,
                0,
                0x34,
                0x12,
                3,
                0,
                0,
                0,
                0,
                0
            ]
        );
        assert_eq!(&tlv_at(&b, 24, tag::SSID, 368)[4..6], &[1, 0]);
        assert_eq!(
            &tlv_at(&b, 544, tag::MISC, 12)[4..12],
            &[2, 1, 2, 3, 4, 5, 0, 0]
        );
    }

    #[test]
    fn rnr_bssids_and_6ghz_channels() {
        let mut p = ScanParams {
            n_rnr: 3,
            n_channels: 2,
            ..Default::default()
        };
        p.rnr[0] = RnrBssid {
            bssid: [1; 6],
            channel: 37,
        };
        p.rnr[1] = RnrBssid {
            bssid: [1; 6],
            channel: 5,
        };
        p.rnr[2] = RnrBssid {
            bssid: [2; 6],
            channel: 5,
        };
        p.channels[0] = ScanChannel {
            band: BAND_6GHZ,
            channel: 37,
        };
        p.channels[1] = ScanChannel {
            band: BAND_6GHZ,
            channel: 5,
        };
        let ie6 = [0xff, 0x01, 0x23];
        let b = build(
            &p,
            &ProbeIes {
                band_6g: &ie6,
                ..Default::default()
            },
        )
        .unwrap();
        let req = tlv_at(&b, 4, tag::REQ, 20);
        assert_eq!(req[6], SCAN_FUNC_SPLIT_SCAN | SCAN_FUNC_RNR_SCAN);
        // The repeated BSSID is dropped: two BSSID TLVs.
        let a = tlv_at(&b, 392, tag::BSSID, 16);
        assert_eq!(&a[4..16], &[1, 1, 1, 1, 1, 1, 37, 10, 0, 10, 0, 0]);
        let c = tlv_at(&b, 408, tag::BSSID, 16);
        assert_eq!(&c[4..16], &[2, 2, 2, 2, 2, 2, 5, 10, 0, 10, 0, 0]);
        let chan = tlv_at(&b, 424, tag::CHANNEL, 136);
        assert_eq!(&chan[4..12], &[4, 2, 0, 0, 3, 37, 3, 5]);
        let ie = tlv_at(&b, 572, tag::IE, 11);
        assert_eq!(&ie[4..], &[3, 0, 3, 0, 0xff, 0x01, 0x23]);
        assert_eq!(b.len(), 583);
    }

    #[test]
    fn ie_budget_and_maximum_size() {
        let mut p = ScanParams {
            n_ssids: 10,
            n_channels: 64,
            n_rnr: 10,
            ..Default::default()
        };
        for (i, s) in p.ssids.iter_mut().enumerate() {
            *s = ssid(&[b'a' + i as u8; 32]);
        }
        for (i, r) in p.rnr.iter_mut().enumerate() {
            r.bssid = [i as u8; 6];
        }
        for (i, c) in p.channels.iter_mut().enumerate() {
            *c = ScanChannel {
                band: BAND_5GHZ,
                channel: i as u8,
            };
        }
        let ie = [0u8; SCAN_IE_LEN];
        let b = build(
            &p,
            &ProbeIes {
                band_5g: &ie,
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(b.len(), HW_SCAN_MAX_LEN);
        // A second IE TLV costs its own 8-byte header from the budget.
        assert!(
            build(
                &p,
                &ProbeIes {
                    band_2g: &ie[..1],
                    band_5g: &ie,
                    ..Default::default()
                }
            )
            .is_err()
        );
        let ok = ProbeIes {
            band_2g: &ie[..296],
            band_5g: &ie[..296],
            ..Default::default()
        };
        assert!(build(&p, &ok).is_ok());
        let over = ProbeIes {
            band_2g: &ie[..296],
            band_5g: &ie[..297],
            ..Default::default()
        };
        assert!(build(&p, &over).is_err());
        // Too small an output buffer fails, never panics.
        let mut small = [0u8; 100];
        assert!(hw_scan(&mut Writer::new(&mut small), &p, &ProbeIes::default()).is_err());
    }

    #[test]
    fn rejects_bad_params_before_writing() {
        let base = ScanParams::default();
        let mut bad_band = ScanParams {
            n_channels: 1,
            ..base
        };
        bad_band.channels[0] = ScanChannel {
            band: 3,
            channel: 1,
        };
        let mut long_ssid = ScanParams { n_ssids: 1, ..base };
        long_ssid.ssids[0].len = 33;
        for p in [
            ScanParams {
                n_ssids: 11,
                ..base
            },
            ScanParams {
                n_channels: 65,
                ..base
            },
            ScanParams { n_rnr: 11, ..base },
            ScanParams {
                all_channels_type: 4,
                ..base
            },
            bad_band,
            long_ssid,
        ] {
            let mut buf = [0u8; HW_SCAN_MAX_LEN];
            let mut w = Writer::new(&mut buf);
            assert!(hw_scan(&mut w, &p, &ProbeIes::default()).is_err());
            assert!(w.is_empty());
        }
    }

    #[test]
    fn cancel_layout() {
        let mut buf = [0u8; 16];
        let mut w = Writer::new(&mut buf);
        assert_eq!(cancel_hw_scan(&mut w, 0x15, 2), Ok(12));
        assert_eq!(w.written(), &[0x15, 2, 0, 0, 2, 0, 8, 0, 0, 0, 0, 0]);
    }

    #[test]
    fn channel_domain_layout() {
        let chans = [
            DomainChannel {
                band: BAND_5GHZ,
                channel: 36,
                flags: 0,
            },
            DomainChannel {
                band: BAND_6GHZ,
                channel: 1,
                flags: chan_flags::NO_IR,
            },
            DomainChannel {
                band: BAND_2GHZ,
                channel: 1,
                flags: 0,
            },
            DomainChannel {
                band: BAND_5GHZ,
                channel: 52,
                flags: default_chan_flags(BAND_5GHZ, 52),
            },
            DomainChannel {
                band: BAND_2GHZ,
                channel: 14,
                flags: chan_flags::DISABLED,
            },
        ];
        let p = DomainParams {
            alpha2: *b"US",
            ..Default::default()
        };
        let mut buf = [0u8; 64];
        let mut w = Writer::new(&mut buf);
        assert_eq!(set_channel_domain(&mut w, &p, &chans), Ok(8 + 8 + 4 * 8));
        let want: &[u8] = &[
            b'U', b'S', 0, 0, 0, 3, 3, 0, // header
            2, 0, 40, 0, 1, 2, 1, 0, // n_chan TLV: 1 + 2 + 1 channels
            1, 0, 0, 0, 0, 0, 0, 0, // 2.4 GHz 1
            36, 0, 0, 0, 0, 0, 0, 0, // 5 GHz 36
            52, 0, 0, 0, 8, 0, 0, 0, // 5 GHz 52, RADAR
            1, 0, 0, 0, 2, 0, 0, 0, // 6 GHz 1, NO_IR
        ];
        assert_eq!(w.written(), want);
        assert_eq!(chan_flags::RADAR, 8);
        for (band, ch, radar) in [
            (BAND_5GHZ, 48, false),
            (BAND_5GHZ, 64, true),
            (BAND_5GHZ, 96, false),
            (BAND_5GHZ, 100, true),
            (BAND_5GHZ, 144, true),
            (BAND_5GHZ, 149, false),
            (BAND_6GHZ, 53, false),
        ] {
            assert_eq!(
                default_chan_flags(band, ch) == chan_flags::RADAR,
                radar,
                "{ch}"
            );
        }
        let bad = [DomainChannel {
            band: 7,
            channel: 1,
            flags: 0,
        }];
        assert!(set_channel_domain(&mut Writer::new(&mut buf), &p, &bad).is_err());
        assert!(set_channel_domain(&mut Writer::new(&mut buf[..40]), &p, &chans).is_err());
    }

    #[test]
    fn param_layouts_are_ffi_stable() {
        use core::mem::size_of;
        assert_eq!(size_of::<Ssid>(), 33);
        assert_eq!(size_of::<ScanChannel>(), 2);
        assert_eq!(size_of::<RnrBssid>(), 7);
        assert_eq!(size_of::<DomainChannel>(), 8);
        assert_eq!(size_of::<DomainParams>(), 5);
    }
}
