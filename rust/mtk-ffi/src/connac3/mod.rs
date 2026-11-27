//! C ABI of the Connac3 (MT7925 / MT7927) descriptor and MCU event code.
//! Header: the `mtk_wlan_c3_*` section of `kext/Wifi/mtk_wlan.h`.

mod mcu_ffi;

use mtk_wlan::connac2::event::TxStatus;
use mtk_wlan::connac3::{event, mcu, rxd, txd};

const EINVAL: i32 = 22;

/// # Safety
/// `data` is NULL or points to `len` readable bytes that outlive the slice.
unsafe fn bytes<'a>(data: *const u8, len: usize) -> &'a [u8] {
    if data.is_null() || len == 0 {
        &[]
    } else {
        // SAFETY: the caller passes a buffer of `len` bytes.
        unsafe { core::slice::from_raw_parts(data, len) }
    }
}

#[repr(C)]
#[derive(Default)]
pub struct MtkWlanC3RxInfo {
    pub rxd: [u32; 8],
    pub hdr_gap: usize,
    pub rate: u32,
    pub rate_mode: u32,
    pub wlan_idx: u16,
    pub channel: u8,
    pub band: u8,
    pub amsdu: u8,
    pub key_id: u8,
    pub unicast: bool,
    pub hw_decrypted: bool,
    pub ccmp_frag: bool,
    pub has_rssi: bool,
    pub rssi: i8,
}

/// Parses the RX descriptor at the start of `frame`. Returns 0 or a drop
/// reason (`mtk_wlan_rx_drop`, same codes as Connac2). On a drop,
/// `info.rxd` holds whatever of the fixed part was present.
///
/// # Safety
/// `frame` points to `len` bytes; `info` is writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mtk_wlan_c3_rx_parse(
    frame: *const u8,
    len: usize,
    num_streams: u8,
    antenna_mask: u32,
    info: *mut MtkWlanC3RxInfo,
) -> u32 {
    let Some(info) = (unsafe { info.as_mut() }) else {
        return rxd::Drop::ShortRxd as u32;
    };
    let frame = unsafe { bytes(frame, len) };
    *info = MtkWlanC3RxInfo::default();
    for (i, w) in info.rxd.iter_mut().enumerate() {
        *w = mtk_common::bytes::le32_at(frame, i * 4).unwrap_or(0);
    }
    match rxd::parse(frame, num_streams, antenna_mask) {
        Ok(rx) => {
            info.hdr_gap = rx.hdr_gap;
            info.rate = rx.rate;
            info.rate_mode = rx.rate_mode;
            info.wlan_idx = rx.wlan_idx;
            info.channel = rx.channel;
            info.band = rx.band;
            info.amsdu = rx.amsdu;
            info.key_id = rx.key_id;
            info.unicast = rx.unicast;
            info.hw_decrypted = rx.hw_decrypted;
            info.ccmp_frag = rx.ccmp_frag;
            info.has_rssi = rx.rssi.is_some();
            info.rssi = rx.rssi.unwrap_or(0);
            0
        }
        Err(drop) => drop as u32,
    }
}

/// Packet class of an RX ring buffer; false for a packet shorter than one
/// dword.
///
/// # Safety
/// `packet` points to `len` bytes; nonnull outputs are writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mtk_wlan_c3_rx_classify(
    packet: *const u8,
    len: usize,
    kind: *mut u32,
    flag: *mut u32,
    rxd0: *mut u32,
) -> bool {
    let Some(class) = event::classify(unsafe { bytes(packet, len) }) else {
        return false;
    };
    unsafe {
        if let Some(k) = kind.as_mut() {
            *k = class.kind;
        }
        if let Some(f) = flag.as_mut() {
            *f = class.flag;
        }
        if let Some(r) = rxd0.as_mut() {
            *r = class.rxd0;
        }
    }
    true
}

/// TX status records in a TXS packet of `len` bytes; record `i` starts at
/// byte `MTK_WLAN_C3_TXS_HEADER + i * MTK_WLAN_C3_TXS_RECORD`.
#[unsafe(no_mangle)]
pub extern "C" fn mtk_wlan_c3_txs_records(len: usize) -> usize {
    event::txs_records(len)
}

/// # Safety
/// `record` points to `len` readable bytes; `out` is writable when nonnull.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mtk_wlan_c3_txs_parse(
    record: *const u8,
    len: usize,
    out: *mut TxStatus,
) -> bool {
    let Some(out) = (unsafe { out.as_mut() }) else {
        return false;
    };
    *out = TxStatus::default();
    match event::parse_txs(unsafe { bytes(record, len) }) {
        Ok(status) => {
            *out = status;
            true
        }
        Err(_) => false,
    }
}

#[repr(C)]
pub struct MtkWlanC3TxFreeIter {
    words: *const u8,
    len: usize,
    cursor: event::Cursor,
}

#[repr(C)]
pub struct MtkWlanC3TxFreed {
    pub msdu: u16,
    pub wcid: u16,
    pub status: u8,
    pub count: u8,
    pub raw: u32,
}

/// Starts iterating the tokens of a TXRX_NOTIFY packet. The packet must
/// stay valid while iterating.
///
/// # Safety
/// `packet` points to `len` bytes; `it` is writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mtk_wlan_c3_tx_free_begin(
    packet: *const u8,
    len: usize,
    it: *mut MtkWlanC3TxFreeIter,
) {
    let Some(it) = (unsafe { it.as_mut() }) else {
        return;
    };
    let (words, cursor) = event::TxFree::new(unsafe { bytes(packet, len) }).into_parts();
    *it = MtkWlanC3TxFreeIter {
        words: words.as_ptr(),
        len: words.len(),
        cursor,
    };
}

/// Next released token; false at the end.
///
/// # Safety
/// `it` was set up by `mtk_wlan_c3_tx_free_begin` and its packet is still
/// valid; `out` is writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mtk_wlan_c3_tx_free_next(
    it: *mut MtkWlanC3TxFreeIter,
    out: *mut MtkWlanC3TxFreed,
) -> bool {
    let (Some(it), Some(out)) = (unsafe { it.as_mut() }, unsafe { out.as_mut() }) else {
        return false;
    };
    let words = unsafe { bytes(it.words, it.len) };
    let mut iter = event::TxFree::from_parts(words, it.cursor);
    let next = iter.next();
    it.cursor = iter.into_parts().1;
    match next {
        Some(f) => {
            *out = MtkWlanC3TxFreed {
                msdu: f.msdu,
                wcid: f.wcid,
                status: f.status,
                count: f.count,
                raw: f.raw,
            };
            true
        }
        None => false,
    }
}

/// `txd::TxdParams` without `Option`/`usize`, for C.
#[repr(C)]
pub struct MtkWlanC3Txd {
    pub frame_len: u32,
    pub wlan_idx: u16,
    pub seq: u16,
    pub queue: u8,
    pub own_mac: u8,
    pub band: u8,
    pub hdr_len: u8,
    pub tid: u8,
    pub frame_type: u8,
    pub subtype: u8,
    pub fixed_rate: u8,
    pub pid: u8,
    pub tx_count: u8,
    pub has_fixed_rate: bool,
    pub has_seq: bool,
    pub protect: bool,
    pub bip: bool,
    pub no_ack: bool,
    pub multicast: bool,
    pub hw_amsdu: bool,
    pub ba_disable: bool,
    pub power_mgmt: bool,
    pub tx_status: bool,
    pub dis_mat: bool,
}

/// Packs the 8 TXD dwords (little-endian, ready to DMA) into `out`.
/// Returns EINVAL for an out-of-range field; `out` is then zeroed.
///
/// # Safety
/// `params` is readable; `out` points to 32 writable bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mtk_wlan_c3_txd_build(params: *const MtkWlanC3Txd, out: *mut u8) -> i32 {
    let Some(p) = (unsafe { params.as_ref() }) else {
        return EINVAL;
    };
    if out.is_null() {
        return EINVAL;
    }
    // SAFETY: the caller passes 32 writable bytes.
    let out = unsafe { core::slice::from_raw_parts_mut(out, txd::TXD_SIZE) };
    out.fill(0);
    let params = txd::TxdParams {
        frame_len: p.frame_len as usize,
        queue: p.queue,
        wlan_idx: p.wlan_idx,
        own_mac: p.own_mac,
        band: p.band,
        hdr_len: p.hdr_len as usize,
        tid: p.tid,
        frame_type: p.frame_type,
        subtype: p.subtype,
        fixed_rate: p.has_fixed_rate.then_some(p.fixed_rate),
        protect: p.protect,
        bip: p.bip,
        no_ack: p.no_ack,
        multicast: p.multicast,
        hw_amsdu: p.hw_amsdu,
        ba_disable: p.ba_disable,
        power_mgmt: p.power_mgmt,
        seq: p.has_seq.then_some(p.seq),
        pid: p.pid,
        tx_status: p.tx_status,
        dis_mat: p.dis_mat,
        tx_count: p.tx_count,
    };
    match txd::build(&params) {
        Ok(words) => {
            let mut w = mtk_common::Writer::new(out);
            for word in words {
                if w.le32(word).is_err() {
                    return EINVAL;
                }
            }
            0
        }
        Err(_) => EINVAL,
    }
}

#[repr(C)]
#[derive(Default)]
pub struct MtkWlanC3Event {
    pub eid: u8,
    pub ext_eid: u8,
    pub seq: u8,
    pub option: u8,
    pub s2d_index: u8,
    pub unsolicited: bool,
    /// Payload position inside the packet.
    pub payload_offset: usize,
    pub payload_len: usize,
}

/// Parses an MCU event header. EINVAL when the packet is shorter than the
/// header; `out` is then zeroed.
///
/// # Safety
/// `packet` points to `len` bytes; `out` is writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mtk_wlan_c3_event_parse(
    packet: *const u8,
    len: usize,
    out: *mut MtkWlanC3Event,
) -> i32 {
    let Some(out) = (unsafe { out.as_mut() }) else {
        return EINVAL;
    };
    *out = MtkWlanC3Event::default();
    match mcu::Event::parse(unsafe { bytes(packet, len) }) {
        Ok(e) => {
            *out = MtkWlanC3Event {
                eid: e.eid,
                ext_eid: e.ext_eid,
                seq: e.seq,
                option: e.option,
                s2d_index: e.s2d_index,
                unsolicited: e.unsolicited(),
                payload_offset: mcu::EVENT_HEADER,
                payload_len: e.payload.len(),
            };
            0
        }
        Err(_) => EINVAL,
    }
}

/// Status of a unified command response for `cid`: 0 with `*status` set,
/// EAGAIN (35) when the response names another command (a stale event),
/// EINVAL when malformed.
///
/// # Safety
/// `packet` points to `len` bytes; `status` is writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mtk_wlan_c3_uni_status(
    packet: *const u8,
    len: usize,
    cid: u16,
    status: *mut u32,
) -> i32 {
    let Some(status) = (unsafe { status.as_mut() }) else {
        return EINVAL;
    };
    *status = 0;
    let Ok(e) = mcu::Event::parse(unsafe { bytes(packet, len) }) else {
        return EINVAL;
    };
    match e.uni_status(cid) {
        Ok(Some(s)) => {
            *status = s;
            0
        }
        Ok(None) => 35,
        Err(_) => EINVAL,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::mem::{offset_of, size_of};

    // Mirrored by static_asserts in mtk_wlan.h.
    #[test]
    fn abi_layout() {
        assert_eq!(size_of::<MtkWlanC3RxInfo>(), 64);
        assert_eq!(offset_of!(MtkWlanC3RxInfo, hdr_gap), 32);
        assert_eq!(offset_of!(MtkWlanC3RxInfo, rate_mode), 44);
        assert_eq!(offset_of!(MtkWlanC3RxInfo, rssi), 58);
        assert_eq!(size_of::<event::Cursor>(), 32);
        assert_eq!(size_of::<MtkWlanC3TxFreeIter>(), 48);
        assert_eq!(size_of::<MtkWlanC3TxFreed>(), 12);
        assert_eq!(size_of::<MtkWlanC3Txd>(), 32);
        assert_eq!(offset_of!(MtkWlanC3Txd, has_fixed_rate), 18);
        assert_eq!(size_of::<MtkWlanC3Event>(), 24);
        assert_eq!(offset_of!(MtkWlanC3Event, payload_offset), 8);
    }

    #[test]
    fn txd_round_trip_and_errors() {
        let p = MtkWlanC3Txd {
            frame_len: 100,
            wlan_idx: 3,
            seq: 0,
            queue: 1,
            own_mac: 0,
            band: 1,
            hdr_len: 26,
            tid: 0,
            frame_type: 2,
            subtype: 8,
            fixed_rate: 0,
            pid: 0,
            tx_count: 15,
            has_fixed_rate: false,
            has_seq: false,
            protect: true,
            bip: false,
            no_ack: false,
            multicast: false,
            hw_amsdu: false,
            ba_disable: false,
            power_mgmt: false,
            tx_status: false,
            dis_mat: false,
        };
        let mut out = [0xffu8; 32];
        assert_eq!(unsafe { mtk_wlan_c3_txd_build(&p, out.as_mut_ptr()) }, 0);
        assert_eq!(&out[0..4], &(132u32 | 1 << 25).to_le_bytes());
        assert_eq!(
            &out[4..8],
            &(3u32 | 1 << 12 | 2 << 14 | 13 << 16).to_le_bytes()
        );
        let bad = MtkWlanC3Txd { hdr_len: 25, ..p };
        assert_eq!(
            unsafe { mtk_wlan_c3_txd_build(&bad, out.as_mut_ptr()) },
            EINVAL
        );
        assert_eq!(out, [0; 32]);
        assert_eq!(
            unsafe { mtk_wlan_c3_txd_build(core::ptr::null(), out.as_mut_ptr()) },
            EINVAL
        );
    }

    #[test]
    fn tx_free_through_the_c_iterator() {
        let words: [u32; 6] = [
            3 << 16,
            4 << 16,
            1 << 31 | 9 << 12,
            1 << 30 | 1 << 24,
            4 | 5 << 15,
            6,
        ];
        let p: std::vec::Vec<u8> = words.iter().flat_map(|w| w.to_le_bytes()).collect();
        let mut it = core::mem::MaybeUninit::<MtkWlanC3TxFreeIter>::uninit();
        unsafe { mtk_wlan_c3_tx_free_begin(p.as_ptr(), p.len(), it.as_mut_ptr()) };
        let mut it = unsafe { it.assume_init() };
        let mut got = std::vec::Vec::new();
        let mut f = MtkWlanC3TxFreed {
            msdu: 0,
            wcid: 0,
            status: 0,
            count: 0,
            raw: 0,
        };
        while unsafe { mtk_wlan_c3_tx_free_next(&mut it, &mut f) } {
            got.push((f.msdu, f.wcid, f.count));
        }
        assert_eq!(got, [(4, 9, 1), (5, 9, 1), (6, 9, 1)]);
    }

    #[test]
    fn rx_parse_reports_drop_with_raw_words() {
        let mut f = [0u8; 48];
        f[8..12].copy_from_slice(&(1u32 << 23).to_le_bytes()); // AMSDU_ERR
        let mut info = MtkWlanC3RxInfo::default();
        let drop = unsafe { mtk_wlan_c3_rx_parse(f.as_ptr(), f.len(), 2, 3, &mut info) };
        assert_eq!(drop, rxd::Drop::AmsduErr as u32);
        assert_eq!(info.rxd[2], 1 << 23);
        assert_eq!(info.hdr_gap, 0);
    }
}
