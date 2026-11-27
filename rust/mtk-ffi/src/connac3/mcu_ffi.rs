//! C ABI of the Connac3 MCU command builders and event payload parsers
//! (`mtk_wlan::connac3::mcu`).
//!
//! Builders write one command body into `buf[..cap]` and set `*written`.
//! They return 0, `ENOSPC` when `cap` is too small, or `EINVAL` for a NULL
//! or out-of-range argument; on error `*written` is 0 and `buf[..cap]` is
//! zeroed, so a partial body (possibly holding key bytes) never survives.
//! Enum-valued `u8` arguments are validated by the builders, never cast.

use core::cell::Cell;
use core::ffi::c_void;

use mtk_common::{Error, Result, Writer};
use mtk_wlan::connac2::fw::RamImage;
use mtk_wlan::connac3::mcu::bss::{
    self, Band, BssParams, ChannelParams, DevParams, EdcaParams, IfsParams,
};
use mtk_wlan::connac3::mcu::ctrl::{self, SnifferParams};
use mtk_wlan::connac3::mcu::events::{self, NicCaps, RocGrant, Unsolicited};
use mtk_wlan::connac3::mcu::power::{self, PowerLimits};
use mtk_wlan::connac3::mcu::roc::{self, RocParams};
use mtk_wlan::connac3::mcu::scan::{self, DomainChannel, DomainParams, ProbeIes, ScanParams};
use mtk_wlan::connac3::mcu::sta::{self, BaParams, KeyParams, StaRecParams, StaRemoveParams};
use mtk_wlan::connac3::mcu::{Event, Tlvs};

use super::{EINVAL, bytes};

const ENOSPC: i32 = 28;
const NULL_ARG: Error = Error::Invalid("NULL argument");

fn errno(e: Error) -> i32 {
    match e {
        Error::Overflow { .. } => ENOSPC,
        _ => EINVAL,
    }
}

/// # Safety
/// `p` is NULL or points to a readable `T`.
unsafe fn arg<'a, T>(p: *const T) -> Result<&'a T> {
    unsafe { p.as_ref() }.ok_or(NULL_ARG)
}

/// # Safety
/// `p` is NULL or points to `n` readable `T`s.
unsafe fn slice<'a, T>(p: *const T, n: usize) -> Result<&'a [T]> {
    if n == 0 {
        Ok(&[])
    } else if p.is_null() {
        Err(NULL_ARG)
    } else {
        // SAFETY: the caller passes `n` elements.
        Ok(unsafe { core::slice::from_raw_parts(p, n) })
    }
}

/// # Safety
/// `buf` is NULL or points to `cap` writable bytes.
unsafe fn out_buf<'a>(buf: *mut u8, cap: usize) -> Option<&'a mut [u8]> {
    if cap == 0 {
        Some(&mut [])
    } else if buf.is_null() {
        None
    } else {
        // SAFETY: the caller passes `cap` writable bytes.
        Some(unsafe { core::slice::from_raw_parts_mut(buf, cap) })
    }
}

/// Runs a builder on the caller's buffer with the module's error contract.
///
/// # Safety
/// `buf` is NULL or points to `cap` writable bytes; `written` is NULL or
/// writable.
unsafe fn build(
    buf: *mut u8,
    cap: usize,
    written: *mut usize,
    f: impl FnOnce(&mut Writer) -> Result<usize>,
) -> i32 {
    let Some(written) = (unsafe { written.as_mut() }) else {
        return EINVAL;
    };
    *written = 0;
    let Some(out) = (unsafe { out_buf(buf, cap) }) else {
        return EINVAL;
    };
    let result = f(&mut Writer::new(out));
    match result {
        Ok(n) => {
            *written = n;
            0
        }
        Err(e) => {
            out.fill(0);
            errno(e)
        }
    }
}

// --- ctrl ----------------------------------------------------------------

#[unsafe(no_mangle)]
pub extern "C" fn mtk_wlan_c3_uni_option(cid: u16, query: bool) -> u8 {
    ctrl::uni_option(cid, query)
}

#[unsafe(no_mangle)]
pub extern "C" fn mtk_wlan_c3_expects_response(cid: u16) -> bool {
    ctrl::expects_response(cid)
}

/// # Safety
/// Builder contract (module docs).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mtk_wlan_c3_dbdc(
    enable: bool,
    buf: *mut u8,
    cap: usize,
    written: *mut usize,
) -> i32 {
    unsafe { build(buf, cap, written, |w| ctrl::dbdc(w, enable)) }
}

/// `band` 0 means no channel (MT7927 then also uses band index 0).
///
/// # Safety
/// `out` is NULL or writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mtk_wlan_c3_sniffer_band_idx(mt7927: bool, band: u8, out: *mut u8) -> i32 {
    let Some(out) = (unsafe { out.as_mut() }) else {
        return EINVAL;
    };
    *out = 0;
    let band = match band {
        0 => None,
        b => match Band::from_raw(b) {
            Ok(b) => Some(b),
            Err(_) => return EINVAL,
        },
    };
    *out = ctrl::sniffer_band_idx(mt7927, band);
    0
}

/// # Safety
/// Builder contract (module docs).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mtk_wlan_c3_sniffer_enable(
    band_idx: u8,
    enable: bool,
    buf: *mut u8,
    cap: usize,
    written: *mut usize,
) -> i32 {
    unsafe {
        build(buf, cap, written, |w| {
            ctrl::sniffer_enable(w, band_idx, enable)
        })
    }
}

/// # Safety
/// Builder contract (module docs).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mtk_wlan_c3_sniffer_config(
    p: *const SnifferParams,
    buf: *mut u8,
    cap: usize,
    written: *mut usize,
) -> i32 {
    unsafe { build(buf, cap, written, |w| ctrl::sniffer_config(w, arg(p)?)) }
}

/// # Safety
/// Builder contract (module docs).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mtk_wlan_c3_rx_filter(
    band_idx: u8,
    fif: u32,
    bit_op: u8,
    bit_map: u32,
    buf: *mut u8,
    cap: usize,
    written: *mut usize,
) -> i32 {
    unsafe {
        build(buf, cap, written, |w| {
            ctrl::rx_filter(w, band_idx, fif, bit_op, bit_map)
        })
    }
}

/// # Safety
/// Builder contract (module docs).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mtk_wlan_c3_rx_filter_bits(
    band_idx: u8,
    bit_op: u8,
    bit_map: u32,
    buf: *mut u8,
    cap: usize,
    written: *mut usize,
) -> i32 {
    unsafe {
        build(buf, cap, written, |w| {
            ctrl::rx_filter_bits(w, band_idx, bit_op, bit_map)
        })
    }
}

/// # Safety
/// Builder contract (module docs).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mtk_wlan_c3_rts_thresh(
    band_idx: u8,
    len_thresh: u32,
    buf: *mut u8,
    cap: usize,
    written: *mut usize,
) -> i32 {
    unsafe {
        build(buf, cap, written, |w| {
            ctrl::rts_thresh(w, band_idx, len_thresh)
        })
    }
}

/// # Safety
/// Builder contract (module docs).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mtk_wlan_c3_radio_enable(
    band_idx: u8,
    enable: bool,
    buf: *mut u8,
    cap: usize,
    written: *mut usize,
) -> i32 {
    unsafe {
        build(buf, cap, written, |w| {
            ctrl::radio_enable(w, band_idx, enable)
        })
    }
}

/// `cmd` is the text without a terminating NUL.
///
/// # Safety
/// `cmd` is NULL or points to `cmd_len` bytes; builder contract.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mtk_wlan_c3_chip_config(
    cmd: *const u8,
    cmd_len: usize,
    buf: *mut u8,
    cap: usize,
    written: *mut usize,
) -> i32 {
    unsafe {
        build(buf, cap, written, |w| {
            ctrl::chip_config(w, slice(cmd, cmd_len)?)
        })
    }
}

/// # Safety
/// Builder contract (module docs).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mtk_wlan_c3_deep_sleep(
    enable: bool,
    buf: *mut u8,
    cap: usize,
    written: *mut usize,
) -> i32 {
    unsafe { build(buf, cap, written, |w| ctrl::deep_sleep(w, enable)) }
}

/// Chip config command `index` of `ctrl::THERMAL_PROTECT`.
///
/// # Safety
/// Builder contract (module docs).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mtk_wlan_c3_thermal_protect(
    index: u32,
    buf: *mut u8,
    cap: usize,
    written: *mut usize,
) -> i32 {
    unsafe {
        build(buf, cap, written, |w| {
            let cmd = ctrl::THERMAL_PROTECT
                .get(index as usize)
                .ok_or(Error::Invalid("thermal protect index"))?;
            ctrl::chip_config(w, cmd)
        })
    }
}

/// # Safety
/// Builder contract (module docs).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mtk_wlan_c3_hif_ctrl(
    hif_type: u8,
    suspend: bool,
    buf: *mut u8,
    cap: usize,
    written: *mut usize,
) -> i32 {
    unsafe { build(buf, cap, written, |w| ctrl::hif_ctrl(w, hif_type, suspend)) }
}

/// # Safety
/// Builder contract (module docs).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mtk_wlan_c3_fw_log(
    ctrl_value: u8,
    buf: *mut u8,
    cap: usize,
    written: *mut usize,
) -> i32 {
    unsafe { build(buf, cap, written, |w| ctrl::fw_log(w, ctrl_value)) }
}

/// # Safety
/// Builder contract (module docs).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mtk_wlan_c3_eeprom_efuse(
    buf: *mut u8,
    cap: usize,
    written: *mut usize,
) -> i32 {
    unsafe { build(buf, cap, written, ctrl::eeprom_efuse) }
}

/// `MT7925_EEPROM_BLOCK_SIZE`: an EFUSE_CTRL query returns one block.
const EEPROM_BLOCK: u32 = 16;
const EEPROM_READ_LEN: usize = 32;
/// Offset of the block data in the query response payload.
const EEPROM_READ_DATA: usize = 48;

/// EFUSE_CTRL query body of `mt7925_mcu_read_eeprom` (tag
/// `UNI_EFUSE_ACCESS`) for the block holding `offset`.
fn eeprom_read(w: &mut Writer, offset: u32) -> Result<usize> {
    let start = w.len();
    w.put(&[0; 4])?;
    w.le16(1)?;
    w.le16((EEPROM_READ_LEN - 4) as u16)?;
    w.le32(offset - offset % EEPROM_BLOCK)?;
    w.put(&[0; EEPROM_READ_LEN - 12])?;
    Ok(w.len() - start)
}

/// Byte `offset` from the response to [`eeprom_read`]`(offset)`.
fn parse_eeprom_read(payload: &[u8], offset: u32) -> Result<u8> {
    let at = EEPROM_READ_DATA + (offset % EEPROM_BLOCK) as usize;
    payload.get(at).copied().ok_or(Error::Truncated {
        offset: at,
        need: 1,
    })
}

/// # Safety
/// Builder contract (module docs).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mtk_wlan_c3_eeprom_read(
    offset: u32,
    buf: *mut u8,
    cap: usize,
    written: *mut usize,
) -> i32 {
    unsafe { build(buf, cap, written, |w| eeprom_read(w, offset)) }
}

/// # Safety
/// `payload` points to `len` bytes; `out` is NULL or writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mtk_wlan_c3_parse_eeprom_read(
    payload: *const u8,
    len: usize,
    offset: u32,
    out: *mut u8,
) -> i32 {
    unsafe { parse(payload, len, out, |p| parse_eeprom_read(p, offset)) }
}

// --- bss -----------------------------------------------------------------

/// # Safety
/// `out` is NULL or points to 2 writable `u16`s.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mtk_wlan_c3_add_dev_order(active: bool, out: *mut [u16; 2]) -> i32 {
    let Some(out) = (unsafe { out.as_mut() }) else {
        return EINVAL;
    };
    *out = bss::add_dev_order(active);
    0
}

/// # Safety
/// Builder contract (module docs).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mtk_wlan_c3_dev_info(
    p: *const DevParams,
    buf: *mut u8,
    cap: usize,
    written: *mut usize,
) -> i32 {
    unsafe { build(buf, cap, written, |w| bss::dev_info(w, arg(p)?)) }
}

/// # Safety
/// Builder contract (module docs).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mtk_wlan_c3_dev_bss_basic(
    p: *const DevParams,
    buf: *mut u8,
    cap: usize,
    written: *mut usize,
) -> i32 {
    unsafe { build(buf, cap, written, |w| bss::dev_bss_basic(w, arg(p)?)) }
}

/// # Safety
/// Builder contract (module docs).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mtk_wlan_c3_del_dev_bss_basic(
    p: *const DevParams,
    buf: *mut u8,
    cap: usize,
    written: *mut usize,
) -> i32 {
    unsafe { build(buf, cap, written, |w| bss::del_dev_bss_basic(w, arg(p)?)) }
}

/// # Safety
/// Builder contract (module docs).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mtk_wlan_c3_del_dev_info(
    p: *const DevParams,
    buf: *mut u8,
    cap: usize,
    written: *mut usize,
) -> i32 {
    unsafe { build(buf, cap, written, |w| bss::del_dev_info(w, arg(p)?)) }
}

/// Validates `band` (a firmware `Band` value), then hands it to `f`.
///
/// # Safety
/// `out` is NULL or writable.
unsafe fn with_band<T: Default>(band: u8, out: *mut T, f: impl FnOnce(Band) -> T) -> i32 {
    let Some(out) = (unsafe { out.as_mut() }) else {
        return EINVAL;
    };
    *out = T::default();
    match Band::from_raw(band) {
        Ok(b) => {
            *out = f(b);
            0
        }
        Err(_) => EINVAL,
    }
}

/// # Safety
/// `out` is NULL or writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mtk_wlan_c3_phy_mode(
    band: u8,
    ht: bool,
    vht: bool,
    he: bool,
    out: *mut u8,
) -> i32 {
    unsafe { with_band(band, out, |b| bss::phy_mode(b, ht, vht, he)) }
}

/// # Safety
/// `out` is NULL or writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mtk_wlan_c3_phy_mode_ext(
    band: u8,
    he_6ghz: bool,
    eht: bool,
    out: *mut u8,
) -> i32 {
    unsafe { with_band(band, out, |b| bss::phy_mode_ext(b, he_6ghz, eht)) }
}

/// # Safety
/// `out` is NULL or writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mtk_wlan_c3_slot_time(band: u8, short_slot: bool, out: *mut u16) -> i32 {
    unsafe { with_band(band, out, |b| bss::slot_time(b, short_slot)) }
}

/// # Safety
/// `out` is NULL or writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mtk_wlan_c3_initial_band_idx(band: u8, mt7927: bool, out: *mut u8) -> i32 {
    unsafe { with_band(band, out, |b| b.initial_band_idx(mt7927)) }
}

/// # Safety
/// Builder contract (module docs).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mtk_wlan_c3_bss_info(
    p: *const BssParams,
    buf: *mut u8,
    cap: usize,
    written: *mut usize,
) -> i32 {
    unsafe { build(buf, cap, written, |w| bss::bss_info(w, arg(p)?)) }
}

/// # Safety
/// Builder contract (module docs).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mtk_wlan_c3_chctx(
    bss_idx: u8,
    c: *const ChannelParams,
    buf: *mut u8,
    cap: usize,
    written: *mut usize,
) -> i32 {
    unsafe { build(buf, cap, written, |w| bss::chctx(w, bss_idx, arg(c)?)) }
}

/// # Safety
/// Builder contract (module docs).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mtk_wlan_c3_timing(
    bss_idx: u8,
    p: *const IfsParams,
    buf: *mut u8,
    cap: usize,
    written: *mut usize,
) -> i32 {
    unsafe { build(buf, cap, written, |w| bss::timing(w, bss_idx, arg(p)?)) }
}

/// # Safety
/// Builder contract (module docs).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mtk_wlan_c3_bss_ps(
    bss_idx: u8,
    state: u8,
    buf: *mut u8,
    cap: usize,
    written: *mut usize,
) -> i32 {
    unsafe { build(buf, cap, written, |w| bss::bss_ps(w, bss_idx, state)) }
}

/// # Safety
/// Builder contract (module docs).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mtk_wlan_c3_bss_bcnft(
    bss_idx: u8,
    beacon_interval: u16,
    dtim_period: u8,
    buf: *mut u8,
    cap: usize,
    written: *mut usize,
) -> i32 {
    unsafe {
        build(buf, cap, written, |w| {
            bss::bss_bcnft(w, bss_idx, beacon_interval, dtim_period)
        })
    }
}

/// # Safety
/// Builder contract (module docs).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mtk_wlan_c3_bss_pm_disable(
    bss_idx: u8,
    buf: *mut u8,
    cap: usize,
    written: *mut usize,
) -> i32 {
    unsafe { build(buf, cap, written, |w| bss::bss_pm_disable(w, bss_idx)) }
}

/// # Safety
/// Builder contract (module docs).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mtk_wlan_c3_edca(
    p: *const EdcaParams,
    buf: *mut u8,
    cap: usize,
    written: *mut usize,
) -> i32 {
    unsafe { build(buf, cap, written, |w| bss::edca(w, arg(p)?)) }
}

/// Index into `mtk_wlan_c3_edca_params.ac` of a net80211 `WME_AC_*`.
///
/// # Safety
/// `out` is NULL or writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mtk_wlan_c3_edca_queue(wme_ac: u8, out: *mut u8) -> i32 {
    let Some(out) = (unsafe { out.as_mut() }) else {
        return EINVAL;
    };
    *out = 0;
    match bss::ac::from_net80211(wme_ac) {
        Some(q) => {
            *out = q as u8;
            0
        }
        None => EINVAL,
    }
}

// --- sta -----------------------------------------------------------------

/// # Safety
/// Builder contract (module docs).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mtk_wlan_c3_sta_rec_update(
    p: *const StaRecParams,
    buf: *mut u8,
    cap: usize,
    written: *mut usize,
) -> i32 {
    unsafe { build(buf, cap, written, |w| sta::sta_rec_update(w, arg(p)?)) }
}

/// # Safety
/// Builder contract (module docs).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mtk_wlan_c3_sta_rec_remove(
    p: *const StaRemoveParams,
    buf: *mut u8,
    cap: usize,
    written: *mut usize,
) -> i32 {
    unsafe { build(buf, cap, written, |w| sta::sta_rec_remove(w, arg(p)?)) }
}

/// # Safety
/// Builder contract (module docs).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mtk_wlan_c3_sta_rec_ba(
    p: *const BaParams,
    buf: *mut u8,
    cap: usize,
    written: *mut usize,
) -> i32 {
    unsafe { build(buf, cap, written, |w| sta::sta_rec_ba(w, arg(p)?)) }
}

/// Reads the key in place: no copy of it is made on the Rust side, and on
/// error the buffer is zeroed.
///
/// # Safety
/// Builder contract (module docs).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mtk_wlan_c3_sta_rec_key(
    p: *const KeyParams,
    buf: *mut u8,
    cap: usize,
    written: *mut usize,
) -> i32 {
    unsafe { build(buf, cap, written, |w| sta::sta_rec_key(w, arg(p)?)) }
}

// --- scan ----------------------------------------------------------------

/// # Safety
/// `out` is NULL or writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mtk_wlan_c3_fw_band(band: u8, out: *mut u8) -> i32 {
    let Some(out) = (unsafe { out.as_mut() }) else {
        return EINVAL;
    };
    *out = 0;
    match scan::fw_band(band) {
        Ok(b) => {
            *out = b;
            0
        }
        Err(_) => EINVAL,
    }
}

/// `scan::ProbeIes` for C; a NULL pointer with length 0 is no IEs.
#[repr(C)]
pub struct MtkWlanC3ProbeIes {
    pub ie_2g: *const u8,
    pub len_2g: usize,
    pub ie_5g: *const u8,
    pub len_5g: usize,
    pub ie_6g: *const u8,
    pub len_6g: usize,
}

/// `ies` may be NULL for none.
///
/// # Safety
/// `p` is NULL or readable; `ies` is NULL or readable with valid buffers;
/// builder contract.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mtk_wlan_c3_hw_scan(
    p: *const ScanParams,
    ies: *const MtkWlanC3ProbeIes,
    buf: *mut u8,
    cap: usize,
    written: *mut usize,
) -> i32 {
    unsafe {
        build(buf, cap, written, |w| {
            let probe = match ies.as_ref() {
                None => ProbeIes::default(),
                Some(i) => ProbeIes {
                    band_2g: slice(i.ie_2g, i.len_2g)?,
                    band_5g: slice(i.ie_5g, i.len_5g)?,
                    band_6g: slice(i.ie_6g, i.len_6g)?,
                },
            };
            scan::hw_scan(w, arg(p)?, &probe)
        })
    }
}

/// # Safety
/// Builder contract (module docs).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mtk_wlan_c3_cancel_hw_scan(
    seq_num: u8,
    bss_idx: u8,
    buf: *mut u8,
    cap: usize,
    written: *mut usize,
) -> i32 {
    unsafe {
        build(buf, cap, written, |w| {
            scan::cancel_hw_scan(w, seq_num, bss_idx)
        })
    }
}

/// # Safety
/// `channels` is NULL or points to `n_channels` entries; builder contract.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mtk_wlan_c3_set_channel_domain(
    p: *const DomainParams,
    channels: *const DomainChannel,
    n_channels: usize,
    buf: *mut u8,
    cap: usize,
    written: *mut usize,
) -> i32 {
    unsafe {
        build(buf, cap, written, |w| {
            scan::set_channel_domain(w, arg(p)?, slice(channels, n_channels)?)
        })
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn mtk_wlan_c3_default_chan_flags(band: u8, channel: u8) -> u32 {
    scan::default_chan_flags(band, channel)
}

// --- roc -----------------------------------------------------------------

#[unsafe(no_mangle)]
pub extern "C" fn mtk_wlan_c3_sco(control: u8, center: u8) -> u8 {
    roc::sco(control, center)
}

/// # Safety
/// Builder contract (module docs).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mtk_wlan_c3_set_roc(
    p: *const RocParams,
    buf: *mut u8,
    cap: usize,
    written: *mut usize,
) -> i32 {
    unsafe { build(buf, cap, written, |w| roc::set_roc(w, arg(p)?)) }
}

/// # Safety
/// Builder contract (module docs).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mtk_wlan_c3_abort_roc(
    bss_idx: u8,
    token_id: u8,
    dbdc_band: u8,
    buf: *mut u8,
    cap: usize,
    written: *mut usize,
) -> i32 {
    unsafe {
        build(buf, cap, written, |w| {
            roc::abort_roc(w, bss_idx, token_id, dbdc_band)
        })
    }
}

// --- power ---------------------------------------------------------------

/// Called for every message, which points into the caller's `buf` and is
/// valid until the call returns. Nonzero stops the sequence and becomes the
/// builder's result.
pub type SendFn = unsafe extern "C" fn(ctx: *mut c_void, msg: *const u8, len: usize) -> i32;
/// Fills `out` with `channel`'s limits; nonzero stops the build and becomes
/// the builder's result.
pub type LimitsFn =
    unsafe extern "C" fn(ctx: *mut c_void, channel: u8, out: *mut PowerLimits) -> i32;

/// A callback's errno, carried through the Rust builder as an `Error`.
struct CallbackError(Cell<i32>);

impl CallbackError {
    fn check(&self, rc: i32) -> Result<()> {
        if rc == 0 {
            Ok(())
        } else {
            self.0.set(rc);
            Err(Error::Invalid("callback failed"))
        }
    }

    fn errno(&self, e: Error) -> i32 {
        match self.0.get() {
            0 => errno(e),
            rc => rc,
        }
    }
}

/// `limits` as a Rust closure; the table lives on the Rust stack only for
/// the duration of one channel.
fn limits_closure<'a>(
    limits: LimitsFn,
    ctx: *mut c_void,
    failed: &'a CallbackError,
) -> impl FnMut(u8) -> Result<PowerLimits> + 'a {
    move |ch| {
        let mut l = PowerLimits::flat(power::NO_LIMIT);
        failed.check(unsafe { limits(ctx, ch, &mut l) })?;
        Ok(l)
    }
}

/// # Safety
/// `count` is NULL or writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mtk_wlan_c3_power_limit_msgs(band: u8, count: *mut usize) -> i32 {
    let Some(count) = (unsafe { count.as_mut() }) else {
        return EINVAL;
    };
    *count = 0;
    match power::power_limit_msgs(band) {
        Ok(n) => {
            *count = n;
            0
        }
        Err(_) => EINVAL,
    }
}

/// Bit `n` set: program band `n` (`MTK_WLAN_C3_BAND_*`).
#[unsafe(no_mangle)]
pub extern "C" fn mtk_wlan_c3_rate_txpower_bands(
    has_2ghz: bool,
    has_5ghz: bool,
    has_6ghz: bool,
    clc_chan_conf: u8,
) -> u8 {
    power::rate_txpower_bands(has_2ghz, has_5ghz, has_6ghz, clc_chan_conf)
        .fold(0, |m, b| m | 1 << b)
}

/// Message `msg` of `band`'s rate power limits, for a HAL that drives the
/// sequence itself.
///
/// # Safety
/// `alpha2` points to 2 bytes; `limits` is safe to call with `ctx`;
/// builder contract.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mtk_wlan_c3_power_limit_msg(
    band: u8,
    alpha2: *const [u8; 2],
    msg: usize,
    limits: Option<LimitsFn>,
    ctx: *mut c_void,
    buf: *mut u8,
    cap: usize,
    written: *mut usize,
) -> i32 {
    let failed = CallbackError(Cell::new(0));
    let rc = unsafe {
        build(buf, cap, written, |w| {
            let alpha2 = *arg(alpha2)?;
            let mut limits = limits_closure(limits.ok_or(NULL_ARG)?, ctx, &failed);
            power::build_power_limit_msg(w, band, alpha2, msg, &mut limits)
        })
    };
    match failed.0.get() {
        0 => rc,
        cb => cb,
    }
}

/// Every message of `band`'s rate power limits, each built in `buf` (at
/// least `MTK_WLAN_C3_POWER_LIMIT_MSG_MAX` bytes) and passed to `send`.
///
/// # Safety
/// `alpha2` points to 2 bytes; the callbacks are safe to call with `ctx`;
/// `buf` is NULL or points to `cap` writable bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mtk_wlan_c3_rate_txpower_band(
    band: u8,
    alpha2: *const [u8; 2],
    limits: Option<LimitsFn>,
    send: Option<SendFn>,
    ctx: *mut c_void,
    buf: *mut u8,
    cap: usize,
) -> i32 {
    let (Some(alpha2), Some(limits), Some(send)) = (unsafe { alpha2.as_ref() }, limits, send)
    else {
        return EINVAL;
    };
    let Some(buf) = (unsafe { out_buf(buf, cap) }) else {
        return EINVAL;
    };
    let failed = CallbackError(Cell::new(0));
    let result = power::rate_txpower_band(
        band,
        *alpha2,
        buf,
        limits_closure(limits, ctx, &failed),
        |m| failed.check(unsafe { send(ctx, m.as_ptr(), m.len()) }),
    );
    match result {
        Ok(()) => 0,
        Err(e) => failed.errno(e),
    }
}

/// `power::set_clc` over the CLC tables of a RAM image: every message
/// passed to `send`, built in `buf`. `*chan_conf` is updated as each
/// message is sent, also when a later one fails; a RAM image without CLC
/// tables sends nothing and returns 0.
///
/// # Safety
/// `image` points to `len` bytes; `alpha2` to 2 bytes; `chan_conf` is
/// readable and writable; `send` is safe to call with `ctx`; `buf` is NULL
/// or points to `cap` writable bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mtk_wlan_c3_set_clc(
    image: *const u8,
    len: usize,
    hw_encap: u8,
    alpha2: *const [u8; 2],
    env: u8,
    chan_conf: *mut u8,
    send: Option<SendFn>,
    ctx: *mut c_void,
    buf: *mut u8,
    cap: usize,
) -> i32 {
    let (Some(alpha2), Some(chan_conf), Some(send)) = (
        unsafe { alpha2.as_ref() },
        unsafe { chan_conf.as_mut() },
        send,
    ) else {
        return EINVAL;
    };
    let Some(buf) = (unsafe { out_buf(buf, cap) }) else {
        return EINVAL;
    };
    let image = unsafe { bytes(image, len) };
    let failed = CallbackError(Cell::new(0));
    let result = RamImage::parse(image)
        .and_then(|img| power::load_clc(&img, hw_encap))
        .and_then(|table| {
            power::set_clc(&table, *alpha2, env, buf, chan_conf, |m| {
                failed.check(unsafe { send(ctx, m.as_ptr(), m.len()) })
            })
        });
    match result {
        Ok(()) => 0,
        Err(e) => failed.errno(e),
    }
}

// --- events --------------------------------------------------------------

/// `events::Unsolicited`, numbered for C.
fn unsolicited_code(u: Unsolicited) -> u32 {
    match u {
        Unsolicited::Other => 0,
        Unsolicited::HifCtrl => 1,
        Unsolicited::FwLog => 2,
        Unsolicited::Roc => 3,
        Unsolicited::Mbmc => 4,
        Unsolicited::ScanDone => 5,
        Unsolicited::TxDone => 6,
        Unsolicited::BeaconLoss => 7,
        Unsolicited::RssiMonitor => 8,
        Unsolicited::Coredump => 9,
        Unsolicited::Nan => 10,
    }
}

/// Handler of an event, from `mtk_wlan_c3_event`'s `eid` and `unsolicited`.
#[unsafe(no_mangle)]
pub extern "C" fn mtk_wlan_c3_event_classify(eid: u8, unsolicited: bool) -> u32 {
    let e = Event {
        eid,
        ext_eid: 0,
        seq: 0,
        option: if unsolicited {
            mtk_wlan::connac3::mcu::OPTION_UNSOLICITED
        } else {
            0
        },
        s2d_index: 0,
        payload: &[],
    };
    unsolicited_code(events::classify(&e))
}

/// Runs a payload parser with the module's output contract: `*out` is
/// zeroed first and set only on success.
///
/// # Safety
/// `payload` is NULL or points to `len` bytes; `out` is NULL or writable.
unsafe fn parse<T: Default>(
    payload: *const u8,
    len: usize,
    out: *mut T,
    f: impl FnOnce(&[u8]) -> Result<T>,
) -> i32 {
    let Some(out) = (unsafe { out.as_mut() }) else {
        return EINVAL;
    };
    *out = T::default();
    match f(unsafe { bytes(payload, len) }) {
        Ok(v) => {
            *out = v;
            0
        }
        Err(_) => EINVAL,
    }
}

#[repr(C)]
#[derive(Default)]
pub struct MtkWlanC3RocEvent {
    pub grant: RocGrant,
    pub has_grant: bool,
    pub sub_link: bool,
}

/// # Safety
/// `payload` points to `len` bytes; `out` is writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mtk_wlan_c3_parse_roc(
    payload: *const u8,
    len: usize,
    out: *mut MtkWlanC3RocEvent,
) -> i32 {
    unsafe {
        parse(payload, len, out, |p| {
            let ev = events::parse_roc(p)?;
            Ok(MtkWlanC3RocEvent {
                grant: ev.grant.unwrap_or_default(),
                has_grant: ev.grant.is_some(),
                sub_link: ev.sub_link,
            })
        })
    }
}

#[repr(C)]
#[derive(Default)]
pub struct MtkWlanC3ScanDone {
    pub header: [u8; 4],
    pub done: bool,
    pub has_country: bool,
    pub country: [u8; 3],
    pub country_channels: u8,
    pub sched_results: bool,
}

/// # Safety
/// `payload` points to `len` bytes; `out` is writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mtk_wlan_c3_parse_scan_done(
    payload: *const u8,
    len: usize,
    out: *mut MtkWlanC3ScanDone,
) -> i32 {
    unsafe {
        parse(payload, len, out, |p| {
            let ev = events::parse_scan_done(p)?;
            Ok(MtkWlanC3ScanDone {
                header: ev.header,
                done: ev.done,
                has_country: ev.country.is_some(),
                country: ev.country.unwrap_or_default(),
                country_channels: ev.country_channels,
                sched_results: ev.sched_results,
            })
        })
    }
}

#[repr(C)]
#[derive(Default)]
pub struct MtkWlanC3HifCtrlEvent {
    pub status: u32,
    pub present: bool,
    pub cid: u8,
    pub hif_type: u8,
    pub tx_traffic: u8,
    pub rx_traffic: u8,
    pub suspended: bool,
    pub traffic_idle: bool,
}

/// # Safety
/// `payload` points to `len` bytes; `out` is writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mtk_wlan_c3_parse_hif_ctrl(
    payload: *const u8,
    len: usize,
    out: *mut MtkWlanC3HifCtrlEvent,
) -> i32 {
    unsafe {
        parse(payload, len, out, |p| {
            Ok(match events::parse_hif_ctrl(p)? {
                None => MtkWlanC3HifCtrlEvent::default(),
                Some(h) => MtkWlanC3HifCtrlEvent {
                    status: h.status,
                    present: true,
                    cid: h.cid,
                    hif_type: h.hif_type,
                    tx_traffic: h.tx_traffic,
                    rx_traffic: h.rx_traffic,
                    suspended: h.suspended,
                    traffic_idle: h.traffic_idle(),
                },
            })
        })
    }
}

#[repr(C)]
#[derive(Default)]
pub struct MtkWlanC3BeaconLoss {
    pub bss_idx: u8,
    pub has_reason: bool,
    pub reason: u8,
    pub nr_btolink: u8,
}

/// # Safety
/// `payload` points to `len` bytes; `out` is writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mtk_wlan_c3_parse_beacon_loss(
    payload: *const u8,
    len: usize,
    out: *mut MtkWlanC3BeaconLoss,
) -> i32 {
    unsafe {
        parse(payload, len, out, |p| {
            let ev = events::parse_beacon_loss(p)?;
            Ok(MtkWlanC3BeaconLoss {
                bss_idx: ev.bss_idx,
                has_reason: ev.reason.is_some(),
                reason: ev.reason.unwrap_or(0),
                nr_btolink: ev.nr_btolink,
            })
        })
    }
}

#[repr(C)]
#[derive(Default)]
pub struct MtkWlanC3Mbmc {
    pub tag: u16,
    pub present: bool,
    pub enabled: u8,
    pub band: u8,
}

/// # Safety
/// `payload` points to `len` bytes; `out` is writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mtk_wlan_c3_parse_mbmc(
    payload: *const u8,
    len: usize,
    out: *mut MtkWlanC3Mbmc,
) -> i32 {
    unsafe {
        parse(payload, len, out, |p| {
            Ok(match events::parse_mbmc(p)? {
                None => MtkWlanC3Mbmc::default(),
                Some(m) => MtkWlanC3Mbmc {
                    tag: m.tag,
                    present: true,
                    enabled: m.enabled,
                    band: m.band,
                },
            })
        })
    }
}

#[repr(C)]
#[derive(Default)]
pub struct MtkWlanC3RssiMonitor {
    pub rssi: i32,
    pub present: bool,
}

/// # Safety
/// `payload` points to `len` bytes; `out` is writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mtk_wlan_c3_parse_rssi_monitor(
    payload: *const u8,
    len: usize,
    out: *mut MtkWlanC3RssiMonitor,
) -> i32 {
    unsafe {
        parse(payload, len, out, |p| {
            let rssi = events::parse_rssi_monitor(p)?;
            Ok(MtkWlanC3RssiMonitor {
                rssi: rssi.unwrap_or(0),
                present: rssi.is_some(),
            })
        })
    }
}

/// # Safety
/// `payload` points to `len` bytes; `out` is writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mtk_wlan_c3_parse_nic_capability(
    payload: *const u8,
    len: usize,
    out: *mut NicCaps,
) -> i32 {
    unsafe { parse(payload, len, out, events::parse_nic_capability) }
}

/// # Safety
/// `caps` is NULL or readable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mtk_wlan_c3_nic_antenna_mask(caps: *const NicCaps) -> u8 {
    unsafe { caps.as_ref() }.map_or(0, NicCaps::antenna_mask)
}

#[repr(C)]
pub struct MtkWlanC3TxDoneIter {
    payload: *const u8,
    len: usize,
    offset: usize,
}

#[repr(C)]
pub struct MtkWlanC3TxsRaw {
    /// TXS dwords inside the event payload, for `mtk_wlan_c3_txs_parse`.
    pub txs: *const u8,
    pub len: usize,
    pub ver: u8,
}

/// Validates a TX_DONE payload and starts iterating its RAW records. The
/// payload must stay valid while iterating. On EINVAL the iterator yields
/// nothing.
///
/// # Safety
/// `payload` points to `len` bytes; `it` is writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mtk_wlan_c3_tx_done_begin(
    payload: *const u8,
    len: usize,
    it: *mut MtkWlanC3TxDoneIter,
) -> i32 {
    let Some(it) = (unsafe { it.as_mut() }) else {
        return EINVAL;
    };
    *it = MtkWlanC3TxDoneIter {
        payload: core::ptr::null(),
        len: 0,
        offset: 0,
    };
    let data = unsafe { bytes(payload, len) };
    if events::parse_tx_done(data).is_err() {
        return EINVAL;
    }
    *it = MtkWlanC3TxDoneIter {
        payload: data.as_ptr(),
        len: data.len(),
        offset: events::UNI_EVENT_HDR,
    };
    0
}

/// Next RAW record; false at the end. MSG records are skipped.
///
/// # Safety
/// `it` was set up by `mtk_wlan_c3_tx_done_begin` and its payload is still
/// valid; `out` is writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mtk_wlan_c3_tx_done_next(
    it: *mut MtkWlanC3TxDoneIter,
    out: *mut MtkWlanC3TxsRaw,
) -> bool {
    let (Some(it), Some(out)) = (unsafe { it.as_mut() }, unsafe { out.as_mut() }) else {
        return false;
    };
    let payload = unsafe { bytes(it.payload, it.len) };
    for (tag, t) in Tlvs::new(payload, it.offset) {
        // `t` borrows `payload`, so this is its offset in the payload.
        it.offset = t.as_ptr() as usize - payload.as_ptr() as usize + t.len();
        if tag != events::tx_done_tag::RAW {
            continue;
        }
        if let (Some(&ver), Some(txs)) = (t.get(4), t.get(8..)) {
            *out = MtkWlanC3TxsRaw {
                txs: txs.as_ptr(),
                len: txs.len(),
                ver,
            };
            return true;
        }
    }
    it.offset = it.len;
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::mem::{offset_of, size_of};
    use core::ptr::{null, null_mut};
    use mtk_wlan::connac3::mcu::{bss::Width, cid, eid};
    use std::vec::Vec;

    type CBuild<'a> = &'a dyn Fn(*mut u8, usize, *mut usize) -> i32;

    fn rust(f: impl FnOnce(&mut Writer) -> Result<usize>) -> Vec<u8> {
        let mut b = std::vec![0u8; 4096];
        let n = f(&mut Writer::new(&mut b)).unwrap();
        b.truncate(n);
        b
    }

    fn c(f: CBuild) -> Vec<u8> {
        let mut b = std::vec![0xa5u8; 4096];
        let mut n = usize::MAX;
        assert_eq!(f(b.as_mut_ptr(), b.len(), &mut n), 0);
        b.truncate(n);
        b
    }

    /// The error status of `f`, checking that the outputs were cleared.
    fn c_err(f: CBuild, cap: usize) -> i32 {
        let mut b = std::vec![0xa5u8; cap];
        let mut n = 7;
        let rc = f(b.as_mut_ptr(), b.len(), &mut n);
        assert_ne!(rc, 0);
        assert_eq!(n, 0);
        assert!(b.iter().all(|&x| x == 0));
        rc
    }

    /// The C entry point writes the Rust builder's bytes, fails with ENOSPC
    /// one byte short, and rejects a NULL `written` or buffer.
    fn round_trip(f: CBuild, r: impl FnOnce(&mut Writer) -> Result<usize>) {
        let want = rust(r);
        assert!(!want.is_empty());
        assert_eq!(c(f), want);
        assert_eq!(c_err(f, want.len() - 1), ENOSPC);
        assert_eq!(c_err(f, 0), ENOSPC);
        let mut b = std::vec![0u8; 4096];
        assert_eq!(f(b.as_mut_ptr(), b.len(), null_mut()), EINVAL);
        let mut n = 7;
        assert_eq!(f(null_mut(), 16, &mut n), EINVAL);
        assert_eq!(n, 0);
    }

    // Mirrored by static_asserts in mtk_wlan.h.
    #[test]
    fn abi_layout() {
        assert_eq!(size_of::<SnifferParams>(), 6);
        assert_eq!(offset_of!(SnifferParams, center_channel2), 5);
        assert_eq!(size_of::<DevParams>(), 16);
        assert_eq!(offset_of!(DevParams, wlan_idx), 6);
        assert_eq!(offset_of!(DevParams, own_addr), 8);
        assert_eq!(offset_of!(DevParams, active), 14);
        assert_eq!(size_of::<ChannelParams>(), 6);
        assert_eq!(offset_of!(ChannelParams, streams), 5);
        assert_eq!(size_of::<BssParams>(), 54);
        assert_eq!(offset_of!(BssParams, bssid), 4);
        assert_eq!(offset_of!(BssParams, bmc_wlan_idx), 16);
        assert_eq!(offset_of!(BssParams, dtim_period), 22);
        assert_eq!(offset_of!(BssParams, channel), 24);
        assert_eq!(offset_of!(BssParams, ht), 30);
        assert_eq!(offset_of!(BssParams, cipher), 36);
        assert_eq!(offset_of!(BssParams, slot_time), 38);
        assert_eq!(offset_of!(BssParams, he_pe_duration), 40);
        assert_eq!(offset_of!(BssParams, he_rts_thres), 42);
        assert_eq!(offset_of!(BssParams, he_max_nss_mcs), 44);
        assert_eq!(offset_of!(BssParams, bss_color_enabled), 50);
        assert_eq!(offset_of!(BssParams, bssid_index), 53);
        assert_eq!(size_of::<IfsParams>(), 16);
        assert_eq!(offset_of!(IfsParams, slot_time), 6);
        assert_eq!(offset_of!(IfsParams, eifs_cck_time), 14);
        assert_eq!(size_of::<bss::EdcaAc>(), 8);
        assert_eq!(offset_of!(bss::EdcaAc, cw_min), 2);
        assert_eq!(offset_of!(bss::EdcaAc, txop), 6);
        assert_eq!(size_of::<EdcaParams>(), 34);
        assert_eq!(offset_of!(EdcaParams, ac), 2);
        assert_eq!(size_of::<StaRecParams>(), 84);
        assert_eq!(offset_of!(StaRecParams, wlan_idx), 2);
        assert_eq!(offset_of!(StaRecParams, aid), 8);
        assert_eq!(offset_of!(StaRecParams, peer_addr), 10);
        assert_eq!(offset_of!(StaRecParams, basic_rates), 18);
        assert_eq!(offset_of!(StaRecParams, ht_cap), 24);
        assert_eq!(offset_of!(StaRecParams, ht_rx_mcs), 28);
        assert_eq!(offset_of!(StaRecParams, vht_cap), 40);
        assert_eq!(offset_of!(StaRecParams, he), 48);
        assert_eq!(offset_of!(StaRecParams, he_phy_cap), 55);
        assert_eq!(offset_of!(StaRecParams, he_rx_mcs_80), 66);
        assert_eq!(offset_of!(StaRecParams, he_6ghz_capa), 72);
        assert_eq!(offset_of!(StaRecParams, max_amsdu_len), 76);
        assert_eq!(offset_of!(StaRecParams, rx_hdr_trans), 80);
        assert_eq!(size_of::<StaRemoveParams>(), 6);
        assert_eq!(offset_of!(StaRemoveParams, muar_idx), 4);
        assert_eq!(size_of::<BaParams>(), 14);
        assert_eq!(offset_of!(BaParams, tid), 5);
        assert_eq!(offset_of!(BaParams, ssn), 10);
        assert_eq!(size_of::<KeyParams>(), 66);
        assert_eq!(offset_of!(KeyParams, muar_idx), 4);
        assert_eq!(offset_of!(KeyParams, key), 16);
        assert_eq!(offset_of!(KeyParams, bip_ccmp_key), 49);
        assert_eq!(size_of::<scan::Ssid>(), 33);
        assert_eq!(size_of::<scan::ScanChannel>(), 2);
        assert_eq!(size_of::<scan::RnrBssid>(), 7);
        assert_eq!(size_of::<ScanParams>(), 556);
        assert_eq!(offset_of!(ScanParams, ssids), 4);
        assert_eq!(offset_of!(ScanParams, n_channels), 334);
        assert_eq!(offset_of!(ScanParams, channels), 335);
        assert_eq!(offset_of!(ScanParams, bssid), 464);
        assert_eq!(offset_of!(ScanParams, rnr), 471);
        assert_eq!(offset_of!(ScanParams, mac), 542);
        assert_eq!(offset_of!(ScanParams, min_dwell_ms), 548);
        assert_eq!(offset_of!(ScanParams, probe_delay_ms), 554);
        assert_eq!(size_of::<MtkWlanC3ProbeIes>(), 48);
        assert_eq!(offset_of!(MtkWlanC3ProbeIes, len_6g), 40);
        assert_eq!(size_of::<DomainChannel>(), 8);
        assert_eq!(offset_of!(DomainChannel, flags), 4);
        assert_eq!(size_of::<DomainParams>(), 5);
        assert_eq!(size_of::<RocParams>(), 12);
        assert_eq!(offset_of!(RocParams, max_interval_ms), 8);
        assert_eq!(size_of::<PowerLimits>(), 392);
        assert_eq!(offset_of!(PowerLimits, ru), 52);
        assert_eq!(offset_of!(PowerLimits, eht), 136);
        assert_eq!(size_of::<RocGrant>(), 16);
        assert_eq!(offset_of!(RocGrant, dbdc_band), 10);
        assert_eq!(offset_of!(RocGrant, max_interval_ms), 12);
        assert_eq!(size_of::<MtkWlanC3RocEvent>(), 20);
        assert_eq!(offset_of!(MtkWlanC3RocEvent, has_grant), 16);
        assert_eq!(size_of::<MtkWlanC3ScanDone>(), 11);
        assert_eq!(offset_of!(MtkWlanC3ScanDone, country), 6);
        assert_eq!(size_of::<MtkWlanC3HifCtrlEvent>(), 12);
        assert_eq!(offset_of!(MtkWlanC3HifCtrlEvent, present), 4);
        assert_eq!(offset_of!(MtkWlanC3HifCtrlEvent, traffic_idle), 10);
        assert_eq!(size_of::<MtkWlanC3BeaconLoss>(), 4);
        assert_eq!(size_of::<MtkWlanC3Mbmc>(), 6);
        assert_eq!(offset_of!(MtkWlanC3Mbmc, present), 2);
        assert_eq!(offset_of!(MtkWlanC3Mbmc, band), 4);
        assert_eq!(size_of::<MtkWlanC3RssiMonitor>(), 8);
        assert_eq!(offset_of!(MtkWlanC3RssiMonitor, present), 4);
        assert_eq!(size_of::<NicCaps>(), 40);
        assert_eq!(offset_of!(NicCaps, has_phy), 7);
        assert_eq!(offset_of!(NicCaps, phy), 8);
        assert_eq!(offset_of!(NicCaps, has_phy_eht), 20);
        assert_eq!(offset_of!(NicCaps, eml_cap), 26);
        assert_eq!(offset_of!(NicCaps, has_chip_cap), 28);
        assert_eq!(offset_of!(NicCaps, chip_cap), 32);
        assert_eq!(size_of::<MtkWlanC3TxDoneIter>(), 24);
        assert_eq!(size_of::<MtkWlanC3TxsRaw>(), 24);
        assert_eq!(offset_of!(MtkWlanC3TxsRaw, ver), 16);
    }

    /// Every `MTK_WLAN_C3_*` value the header defines, and its Rust source.
    fn rust_defines() -> Vec<(&'static str, u64)> {
        use mtk_wlan::connac3::mcu::{events::chip_cap, scan::chan_flags, scan::channel_type};
        use mtk_wlan::connac3::mcu::{power::environ, roc::req, scan::domain_bw};
        use mtk_wlan::connac3::{event as ev, mcu};
        let mut d: Vec<(&str, u64)> = std::vec![
            ("TXS_HEADER", ev::TXS_HEADER as u64),
            ("TXS_RECORD", ev::TXS_RECORD as u64),
            ("EVENT_HEADER", mcu::EVENT_HEADER as u64),
        ];
        let cids: [(&str, u16); 23] = [
            ("CID_DEV_INFO_UPDATE", cid::DEV_INFO_UPDATE),
            ("CID_BSS_INFO_UPDATE", cid::BSS_INFO_UPDATE),
            ("CID_STA_REC_UPDATE", cid::STA_REC_UPDATE),
            ("CID_EDCA_UPDATE", cid::EDCA_UPDATE),
            ("CID_SUSPEND", cid::SUSPEND),
            ("CID_OFFLOAD", cid::OFFLOAD),
            ("CID_HIF_CTRL", cid::HIF_CTRL),
            ("CID_BAND_CONFIG", cid::BAND_CONFIG),
            ("CID_WSYS_CONFIG", cid::WSYS_CONFIG),
            ("CID_REG_ACCESS", cid::REG_ACCESS),
            ("CID_CHIP_CONFIG", cid::CHIP_CONFIG),
            ("CID_POWER_CTRL", cid::POWER_CTRL),
            ("CID_SET_DOMAIN_INFO", cid::SET_DOMAIN_INFO),
            ("CID_SCAN_REQ", cid::SCAN_REQ),
            ("CID_SNIFFER", cid::SNIFFER),
            ("CID_ROC", cid::ROC),
            ("CID_SET_DBDC_PARMS", cid::SET_DBDC_PARMS),
            ("CID_TXPOWER", cid::TXPOWER),
            ("CID_SET_POWER_LIMIT", cid::SET_POWER_LIMIT),
            ("CID_EFUSE_CTRL", cid::EFUSE_CTRL),
            ("CID_THERMAL", cid::THERMAL),
            ("CID_RSSI_MONITOR", cid::RSSI_MONITOR),
            ("CID_RADIO_STATUS", cid::RADIO_STATUS),
        ];
        d.extend(cids.iter().map(|&(n, v)| (n, v as u64)));
        let eids: [(&str, u8); 19] = [
            ("EID_RESULT", eid::RESULT),
            ("EID_HIF_CTRL", eid::HIF_CTRL),
            ("EID_FW_LOG_2_HOST", eid::FW_LOG_2_HOST),
            ("EID_ACCESS_REG", eid::ACCESS_REG),
            ("EID_IE_COUNTDOWN", eid::IE_COUNTDOWN),
            ("EID_COREDUMP", eid::COREDUMP),
            ("EID_BSS_BEACON_LOSS", eid::BSS_BEACON_LOSS),
            ("EID_SCAN_DONE", eid::SCAN_DONE),
            ("EID_RDD_REPORT", eid::RDD_REPORT),
            ("EID_ROC", eid::ROC),
            ("EID_MBMC", eid::MBMC),
            ("EID_TX_DONE", eid::TX_DONE),
            ("EID_THERMAL", eid::THERMAL),
            ("EID_RSSI_MONITOR", eid::RSSI_MONITOR),
            ("EID_NIC_CAPAB", eid::NIC_CAPAB),
            ("EID_NAN", eid::NAN),
            ("EID_WED_RRO", eid::WED_RRO),
            ("EID_PER_STA_INFO", eid::PER_STA_INFO),
            ("EID_ALL_STA_INFO", eid::ALL_STA_INFO),
        ];
        d.extend(eids.iter().map(|&(n, v)| (n, v as u64)));
        use mcu::cipher as ci;
        let u8s: &[(&str, u8)] = &[
            ("CIPHER_NONE", ci::NONE),
            ("CIPHER_WEP40", ci::WEP40),
            ("CIPHER_TKIP", ci::TKIP),
            ("CIPHER_AES_CCMP", ci::AES_CCMP),
            ("CIPHER_WEP104", ci::WEP104),
            ("CIPHER_BIP_CMAC_128", ci::BIP_CMAC_128),
            ("CIPHER_WEP128", ci::WEP128),
            ("CIPHER_WAPI", ci::WAPI),
            ("CIPHER_CCMP_256", ci::CCMP_256),
            ("CIPHER_GCMP", ci::GCMP),
            ("CIPHER_GCMP_256", ci::GCMP_256),
            ("BAND_2GHZ", scan::BAND_2GHZ),
            ("BAND_5GHZ", scan::BAND_5GHZ),
            ("BAND_6GHZ", scan::BAND_6GHZ),
            ("FW_BAND_2GHZ", Band::Ghz2 as u8),
            ("FW_BAND_5GHZ", Band::Ghz5 as u8),
            ("FW_BAND_6GHZ", Band::Ghz6 as u8),
            ("WIDTH_20", Width::Mhz20 as u8),
            ("WIDTH_40", Width::Mhz40 as u8),
            ("WIDTH_80", Width::Mhz80 as u8),
            ("WIDTH_160", Width::Mhz160 as u8),
            ("WIDTH_10", Width::Mhz10 as u8),
            ("WIDTH_5", Width::Mhz5 as u8),
            ("WIDTH_80P80", Width::Mhz80p80 as u8),
            ("WIDTH_320", Width::Mhz320 as u8),
            ("HIF_SDIO", ctrl::hif::SDIO),
            ("HIF_USB", ctrl::hif::USB),
            ("HIF_PCIE", ctrl::hif::PCIE),
            ("BIT_OP_SET", ctrl::BIT_OP_SET),
            ("BIT_OP_CLR", ctrl::BIT_OP_CLR),
            ("BAND_IDX_AUTO", bss::BAND_IDX_AUTO),
            ("PS_STATE_AWAKE", bss::ps_state::AWAKE),
            ("PS_STATE_STATIC", bss::ps_state::STATIC),
            ("PS_STATE_DYNAMIC", bss::ps_state::DYNAMIC),
            ("PS_STATE_TWT_ENTER", bss::ps_state::TWT_ENTER),
            ("PS_STATE_TWT_LEAVE", bss::ps_state::TWT_LEAVE),
            ("STA_INFO_STATE_NONE", sta::STA_INFO_STATE_NONE),
            ("STA_INFO_STATE_AUTH", sta::STA_INFO_STATE_AUTH),
            ("STA_INFO_STATE_ASSOC", sta::STA_INFO_STATE_ASSOC),
            ("RX_BW_20", sta::RX_BW_20),
            ("RX_BW_40", sta::RX_BW_40),
            ("RX_BW_80", sta::RX_BW_80),
            ("RX_BW_160", sta::RX_BW_160),
            ("MUAR_IDX_OWN", sta::MUAR_IDX_OWN),
            ("CHANNEL_TYPE_FULL", channel_type::FULL),
            ("CHANNEL_TYPE_ONLY_2GHZ", channel_type::ONLY_2GHZ),
            ("CHANNEL_TYPE_ONLY_5GHZ", channel_type::ONLY_5GHZ),
            ("CHANNEL_TYPE_P2P_SOCIAL", channel_type::P2P_SOCIAL),
            ("DOMAIN_BW_20_40", domain_bw::BW_20_40),
            ("DOMAIN_BW_20", domain_bw::BW_20),
            ("DOMAIN_BW_20_40_80", domain_bw::BW_20_40_80),
            ("DOMAIN_BW_20_40_80_160", domain_bw::BW_20_40_80_160),
            ("DOMAIN_BW_20_40_80_8080", domain_bw::BW_20_40_80_8080),
            ("ROC_REQ_JOIN", req::JOIN),
            ("ROC_REQ_ROC", req::ROC),
            ("ROC_REQ_SUB_LINK", req::SUB_LINK),
            ("ROC_REQ_MLSR_AG", req::MLSR_AG),
            ("ROC_REQ_MLSR_AA", req::MLSR_AA),
            ("DBDC_AUTO", roc::DBDC_AUTO),
            ("DBDC_ALL", roc::DBDC_ALL),
            ("NO_LIMIT", power::NO_LIMIT as u8),
            ("ENVIRON_ANY", environ::ANY),
            ("ENVIRON_INDOOR", environ::INDOOR),
            ("ENVIRON_OUTDOOR", environ::OUTDOOR),
            ("EE_HW_TYPE_ENCAP", power::EE_HW_TYPE_ENCAP),
        ];
        d.extend(u8s.iter().map(|&(n, v)| (n, v as u64)));
        let wide: &[(&str, u64)] = &[
            ("FIF_FCSFAIL", ctrl::fif::FCSFAIL as u64),
            ("FIF_CONTROL", ctrl::fif::CONTROL as u64),
            ("FIF_OTHER_BSS", ctrl::fif::OTHER_BSS as u64),
            ("FIF_ENABLE", ctrl::fif::ENABLE as u64),
            (
                "RFCR_DROP_OTHER_BEACON",
                ctrl::RFCR_DROP_OTHER_BEACON as u64,
            ),
            ("RTS_THRESH_DEFAULT", ctrl::RTS_THRESH_DEFAULT as u64),
            ("THERMAL_PROTECT_MSGS", ctrl::THERMAL_PROTECT.len() as u64),
            ("STATUS_WLAN_FAILURE", bss::STATUS_WLAN_FAILURE as u64),
            ("BSS_INFO_MAX", bss::BSS_INFO_MAX as u64),
            ("AC_VO", bss::ac::VO as u64),
            ("AC_VI", bss::ac::VI as u64),
            ("AC_BE", bss::ac::BE as u64),
            ("AC_BK", bss::ac::BK as u64),
            ("WLAN_IDX_MAX", sta::WLAN_IDX_MAX as u64),
            ("SCAN_MAX_SSIDS", scan::MAX_SSIDS as u64),
            ("SCAN_MAX_RNR_BSSIDS", scan::MAX_RNR_BSSIDS as u64),
            ("SCAN_MAX_CHANNELS", scan::MAX_CHANNELS as u64),
            ("SCAN_IE_LEN", scan::SCAN_IE_LEN as u64),
            ("HW_SCAN_MAX_LEN", scan::HW_SCAN_MAX_LEN as u64),
            ("CHAN_FLAG_DISABLED", chan_flags::DISABLED as u64),
            ("CHAN_FLAG_NO_IR", chan_flags::NO_IR as u64),
            ("CHAN_FLAG_PSD", chan_flags::PSD as u64),
            ("CHAN_FLAG_RADAR", chan_flags::RADAR as u64),
            ("CHAN_FLAG_NO_HT40PLUS", chan_flags::NO_HT40PLUS as u64),
            ("CHAN_FLAG_NO_HT40MINUS", chan_flags::NO_HT40MINUS as u64),
            ("CHAN_FLAG_NO_OFDM", chan_flags::NO_OFDM as u64),
            ("CHAN_FLAG_NO_80MHZ", chan_flags::NO_80MHZ as u64),
            ("CHAN_FLAG_NO_160MHZ", chan_flags::NO_160MHZ as u64),
            ("SET_ROC_LEN", roc::SET_ROC_LEN as u64),
            ("ABORT_ROC_LEN", roc::ABORT_ROC_LEN as u64),
            ("POWER_LIMIT_MSG_MAX", power::POWER_LIMIT_MSG_MAX as u64),
            ("EE_HW_TYPE", power::EE_HW_TYPE as u64),
            ("CHIP_CAP_CLC_EVT_EN", chip_cap::CLC_EVT_EN),
            ("CHIP_CAP_RSSI_NOTIFY_EVT_EN", chip_cap::RSSI_NOTIFY_EVT_EN),
            (
                "CHIP_CAP_WF_RF_PIN_CTRL_EVT_EN",
                chip_cap::WF_RF_PIN_CTRL_EVT_EN,
            ),
            ("CHIP_CAP_D11_EN", chip_cap::D11_EN),
            ("CHIP_CAP_REGD_EN", chip_cap::REGD_EN),
            ("CHIP_CAP_MLO_EN", chip_cap::MLO_EN),
            ("CHIP_CAP_MLO_EML_EN", chip_cap::MLO_EML_EN),
        ];
        d.extend_from_slice(wide);
        // Both band numberings the header shares with other modules.
        assert_eq!(
            [sta::BAND_2GHZ, sta::BAND_5GHZ, sta::BAND_6GHZ],
            [scan::BAND_2GHZ, scan::BAND_5GHZ, scan::BAND_6GHZ]
        );
        assert_eq!(
            [roc::cbw::W20, roc::cbw::W8080, roc::cbw::W320],
            [
                Width::Mhz20 as u8,
                Width::Mhz80p80 as u8,
                Width::Mhz320 as u8
            ]
        );
        d
    }

    /// `#define MTK_WLAN_C3_<name> <value>` lines of the header, values
    /// without their integer suffix.
    fn header_defines() -> Vec<(std::string::String, u64)> {
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../kext/Wifi/mtk_wlan.h");
        let text = std::fs::read_to_string(path).unwrap();
        text.lines()
            .filter_map(|l| l.strip_prefix("#define MTK_WLAN_C3_"))
            .map(|l| {
                let mut it = l.split_whitespace();
                let name = it.next().unwrap();
                let v = it.next().unwrap().trim_end_matches(['u', 'U', 'l', 'L']);
                let v = match v.strip_prefix("0x") {
                    Some(hex) => u64::from_str_radix(hex, 16),
                    None => v.parse(),
                };
                (name.into(), v.unwrap_or_else(|_| panic!("value of {name}")))
            })
            .collect()
    }

    #[test]
    fn header_defines_match_rust() {
        let header = header_defines();
        let rust = rust_defines();
        for (name, v) in &rust {
            let got: Vec<_> = header.iter().filter(|(n, _)| n == name).collect();
            assert_eq!(got.len(), 1, "MTK_WLAN_C3_{name} defined once");
            assert_eq!(got[0].1, *v, "MTK_WLAN_C3_{name}");
        }
        for (name, _) in &header {
            assert!(
                rust.iter().any(|(n, _)| n == name),
                "MTK_WLAN_C3_{name} has no Rust counterpart in this test"
            );
        }
    }

    #[test]
    fn ctrl_round_trips() {
        round_trip(&|b, n, w| unsafe { mtk_wlan_c3_dbdc(true, b, n, w) }, |w| {
            ctrl::dbdc(w, true)
        });
        round_trip(
            &|b, n, w| unsafe { mtk_wlan_c3_sniffer_enable(1, true, b, n, w) },
            |w| ctrl::sniffer_enable(w, 1, true),
        );
        let sp = SnifferParams {
            mt7927: true,
            band: Band::Ghz5 as u8,
            width: Width::Mhz80 as u8,
            control_channel: 44,
            center_channel: 42,
            center_channel2: 0,
        };
        round_trip(
            &|b, n, w| unsafe { mtk_wlan_c3_sniffer_config(&sp, b, n, w) },
            |w| ctrl::sniffer_config(w, &sp),
        );
        let fif = ctrl::fif::ENABLE | ctrl::fif::OTHER_BSS;
        round_trip(
            &|b, n, w| unsafe { mtk_wlan_c3_rx_filter(1, fif, 0, 0, b, n, w) },
            |w| ctrl::rx_filter(w, 1, fif, 0, 0),
        );
        let drop = ctrl::RFCR_DROP_OTHER_BEACON;
        round_trip(
            &|b, n, w| unsafe { mtk_wlan_c3_rx_filter_bits(0, ctrl::BIT_OP_SET, drop, b, n, w) },
            |w| ctrl::rx_filter_bits(w, 0, ctrl::BIT_OP_SET, drop),
        );
        round_trip(
            &|b, n, w| unsafe { mtk_wlan_c3_rts_thresh(1, 0x92b, b, n, w) },
            |w| ctrl::rts_thresh(w, 1, 0x92b),
        );
        round_trip(
            &|b, n, w| unsafe { mtk_wlan_c3_radio_enable(1, true, b, n, w) },
            |w| ctrl::radio_enable(w, 1, true),
        );
        let cmd = b"KeepFullPwr 1";
        round_trip(
            &|b, n, w| unsafe { mtk_wlan_c3_chip_config(cmd.as_ptr(), cmd.len(), b, n, w) },
            |w| ctrl::chip_config(w, cmd),
        );
        round_trip(
            &|b, n, w| unsafe { mtk_wlan_c3_deep_sleep(false, b, n, w) },
            |w| ctrl::deep_sleep(w, false),
        );
        for i in 0..2 {
            round_trip(
                &|b, n, w| unsafe { mtk_wlan_c3_thermal_protect(i, b, n, w) },
                |w| ctrl::chip_config(w, ctrl::THERMAL_PROTECT[i as usize]),
            );
        }
        round_trip(
            &|b, n, w| unsafe { mtk_wlan_c3_hif_ctrl(ctrl::hif::PCIE, true, b, n, w) },
            |w| ctrl::hif_ctrl(w, ctrl::hif::PCIE, true),
        );
        round_trip(&|b, n, w| unsafe { mtk_wlan_c3_fw_log(1, b, n, w) }, |w| {
            ctrl::fw_log(w, 1)
        });
        round_trip(
            &|b, n, w| unsafe { mtk_wlan_c3_eeprom_efuse(b, n, w) },
            ctrl::eeprom_efuse,
        );
    }

    #[test]
    fn eeprom_read_round_trip() {
        round_trip(
            &|b, n, w| unsafe { mtk_wlan_c3_eeprom_read(power::EE_HW_TYPE, b, n, w) },
            |w| eeprom_read(w, power::EE_HW_TYPE),
        );
        // mt7925_mcu_read_eeprom: block address rounded down, tag 1.
        let body = c(&|b, n, w| unsafe { mtk_wlan_c3_eeprom_read(0xa71, b, n, w) });
        let mut want = [0u8; 32];
        want[4..8].copy_from_slice(&[1, 0, 28, 0]);
        want[8..12].copy_from_slice(&0xa70u32.to_le_bytes());
        assert_eq!(body, want);

        let mut resp = [0u8; 80];
        resp[48 + 1] = 0x5a;
        let mut v = 0xff;
        let rc = unsafe { mtk_wlan_c3_parse_eeprom_read(resp.as_ptr(), resp.len(), 0xa71, &mut v) };
        assert_eq!((rc, v), (0, 0x5a));
        let rc = unsafe { mtk_wlan_c3_parse_eeprom_read(resp.as_ptr(), 49, 0xa71, &mut v) };
        assert_eq!((rc, v), (EINVAL, 0));
        let rc = unsafe { mtk_wlan_c3_parse_eeprom_read(resp.as_ptr(), 50, 0xa71, null_mut()) };
        assert_eq!(rc, EINVAL);
    }

    #[test]
    fn ctrl_errors_and_helpers() {
        let bad = SnifferParams {
            mt7927: false,
            band: 1,
            width: 9,
            control_channel: 1,
            center_channel: 1,
            center_channel2: 0,
        };
        assert_eq!(
            c_err(
                &|b, n, w| unsafe { mtk_wlan_c3_sniffer_config(&bad, b, n, w) },
                64
            ),
            EINVAL
        );
        let bad = SnifferParams {
            band: 4,
            width: 0,
            ..bad
        };
        assert_eq!(
            c_err(
                &|b, n, w| unsafe { mtk_wlan_c3_sniffer_config(&bad, b, n, w) },
                64
            ),
            EINVAL
        );
        assert_eq!(
            c_err(
                &|b, n, w| unsafe { mtk_wlan_c3_sniffer_config(null(), b, n, w) },
                64
            ),
            EINVAL
        );
        // A NUL inside the command, a too-long command, NULL with a length.
        let nul = b"a\0b";
        assert_eq!(
            c_err(
                &|b, n, w| unsafe { mtk_wlan_c3_chip_config(nul.as_ptr(), 3, b, n, w) },
                400
            ),
            EINVAL
        );
        let long = [b'a'; 320];
        assert_eq!(
            c_err(
                &|b, n, w| unsafe { mtk_wlan_c3_chip_config(long.as_ptr(), 320, b, n, w) },
                400
            ),
            EINVAL
        );
        assert_eq!(
            c_err(
                &|b, n, w| unsafe { mtk_wlan_c3_chip_config(null(), 3, b, n, w) },
                400
            ),
            EINVAL
        );
        assert_eq!(
            c_err(
                &|b, n, w| unsafe { mtk_wlan_c3_thermal_protect(2, b, n, w) },
                400
            ),
            EINVAL
        );

        for (cid, query) in [
            (cid::BSS_INFO_UPDATE, false),
            (cid::HIF_CTRL, false),
            (3, true),
        ] {
            assert_eq!(
                mtk_wlan_c3_uni_option(cid, query),
                ctrl::uni_option(cid, query)
            );
        }
        assert!(!mtk_wlan_c3_expects_response(cid::CHIP_CONFIG));
        assert!(mtk_wlan_c3_expects_response(cid::STA_REC_UPDATE));

        let mut idx = 0xaa;
        assert_eq!(
            unsafe { mtk_wlan_c3_sniffer_band_idx(true, 2, &mut idx) },
            0
        );
        assert_eq!(idx, ctrl::sniffer_band_idx(true, Some(Band::Ghz5)));
        assert_eq!(
            unsafe { mtk_wlan_c3_sniffer_band_idx(true, 0, &mut idx) },
            0
        );
        assert_eq!(idx, ctrl::sniffer_band_idx(true, None));
        idx = 0xaa;
        assert_eq!(
            unsafe { mtk_wlan_c3_sniffer_band_idx(true, 4, &mut idx) },
            EINVAL
        );
        assert_eq!(idx, 0);
        assert_eq!(
            unsafe { mtk_wlan_c3_sniffer_band_idx(true, 1, null_mut()) },
            EINVAL
        );
    }

    const OWN: [u8; 6] = [0x02, 0x11, 0x22, 0x33, 0x44, 0x55];
    const AP: [u8; 6] = [0xa0, 0xb1, 0xc2, 0xd3, 0xe4, 0xf5];

    fn vht80() -> ChannelParams {
        ChannelParams {
            band: Band::Ghz5 as u8,
            width: Width::Mhz80 as u8,
            control_channel: 36,
            center_channel: 42,
            center_channel2: 0,
            streams: 2,
        }
    }

    fn he_bss() -> BssParams {
        BssParams {
            band_idx: 1,
            bssid: AP,
            own_addr: OWN,
            bmc_wlan_idx: 0x1ff,
            sta_wlan_idx: 1,
            dtim_period: 3,
            connected: true,
            channel: vht80(),
            ht: true,
            vht: true,
            he: true,
            qos: true,
            cipher: bss::cipher::AES_CCMP,
            bmc_rate_idx: 18,
            he_max_nss_mcs: [0xfffa, 0xffff, 0xfffe],
            bss_color_enabled: true,
            bss_color: 0x2a,
            ..BssParams::default()
        }
    }

    #[test]
    fn bss_round_trips() {
        let dev = DevParams {
            bss_idx: 1,
            omac_idx: 0x11,
            band_idx: 1,
            wmm_idx: 0,
            link_idx: 2,
            wlan_idx: 0x1fe,
            own_addr: OWN,
            active: true,
        };
        round_trip(
            &|b, n, w| unsafe { mtk_wlan_c3_dev_info(&dev, b, n, w) },
            |w| bss::dev_info(w, &dev),
        );
        round_trip(
            &|b, n, w| unsafe { mtk_wlan_c3_dev_bss_basic(&dev, b, n, w) },
            |w| bss::dev_bss_basic(w, &dev),
        );
        round_trip(
            &|b, n, w| unsafe { mtk_wlan_c3_del_dev_bss_basic(&dev, b, n, w) },
            |w| bss::del_dev_bss_basic(w, &dev),
        );
        round_trip(
            &|b, n, w| unsafe { mtk_wlan_c3_del_dev_info(&dev, b, n, w) },
            |w| bss::del_dev_info(w, &dev),
        );
        let p = he_bss();
        round_trip(
            &|b, n, w| unsafe { mtk_wlan_c3_bss_info(&p, b, n, w) },
            |w| bss::bss_info(w, &p),
        );
        let p = BssParams {
            connected: false,
            he: false,
            ..he_bss()
        };
        round_trip(
            &|b, n, w| unsafe { mtk_wlan_c3_bss_info(&p, b, n, w) },
            |w| bss::bss_info(w, &p),
        );
        let ch = vht80();
        round_trip(
            &|b, n, w| unsafe { mtk_wlan_c3_chctx(2, &ch, b, n, w) },
            |w| bss::chctx(w, 2, &ch),
        );
        let ifs = IfsParams {
            sifs_valid: true,
            sifs_time: 16,
            ..IfsParams::default()
        };
        round_trip(
            &|b, n, w| unsafe { mtk_wlan_c3_timing(1, &ifs, b, n, w) },
            |w| bss::timing(w, 1, &ifs),
        );
        round_trip(
            &|b, n, w| unsafe { mtk_wlan_c3_bss_ps(1, bss::ps_state::DYNAMIC, b, n, w) },
            |w| bss::bss_ps(w, 1, bss::ps_state::DYNAMIC),
        );
        round_trip(
            &|b, n, w| unsafe { mtk_wlan_c3_bss_bcnft(1, 100, 3, b, n, w) },
            |w| bss::bss_bcnft(w, 1, 100, 3),
        );
        round_trip(
            &|b, n, w| unsafe { mtk_wlan_c3_bss_pm_disable(1, b, n, w) },
            |w| bss::bss_pm_disable(w, 1),
        );
        let mut edca = EdcaParams {
            bss_idx: 1,
            ..Default::default()
        };
        edca.ac[bss::ac::VO] = bss::EdcaAc {
            aifs: 2,
            cw_min: 3,
            cw_max: 7,
            txop: 47,
        };
        edca.ac[bss::ac::BE] = bss::EdcaAc {
            aifs: 3,
            cw_min: 15,
            cw_max: 1023,
            txop: 0,
        };
        round_trip(
            &|b, n, w| unsafe { mtk_wlan_c3_edca(&edca, b, n, w) },
            |w| bss::edca(w, &edca),
        );
    }

    #[test]
    fn bss_errors_and_helpers() {
        let bad = BssParams {
            channel: ChannelParams { band: 0, ..vht80() },
            ..he_bss()
        };
        assert_eq!(
            c_err(
                &|b, n, w| unsafe { mtk_wlan_c3_bss_info(&bad, b, n, w) },
                512
            ),
            EINVAL
        );
        // A connected BSS also checks the RLM width.
        let bad = BssParams {
            channel: ChannelParams {
                width: 8,
                ..vht80()
            },
            ..he_bss()
        };
        assert_eq!(
            c_err(
                &|b, n, w| unsafe { mtk_wlan_c3_bss_info(&bad, b, n, w) },
                512
            ),
            EINVAL
        );
        assert_eq!(
            c_err(
                &|b, n, w| unsafe { mtk_wlan_c3_bss_info(null(), b, n, w) },
                512
            ),
            EINVAL
        );
        let ch = ChannelParams { band: 4, ..vht80() };
        assert_eq!(
            c_err(&|b, n, w| unsafe { mtk_wlan_c3_chctx(0, &ch, b, n, w) }, 64),
            EINVAL
        );
        assert_eq!(
            c_err(
                &|b, n, w| unsafe { mtk_wlan_c3_dev_info(null(), b, n, w) },
                64
            ),
            EINVAL
        );
        assert_eq!(
            c_err(&|b, n, w| unsafe { mtk_wlan_c3_edca(null(), b, n, w) }, 64),
            EINVAL
        );
        assert_eq!(
            c_err(
                &|b, n, w| unsafe { mtk_wlan_c3_timing(0, null(), b, n, w) },
                64
            ),
            EINVAL
        );

        let mut order = [0u16; 2];
        assert_eq!(unsafe { mtk_wlan_c3_add_dev_order(false, &mut order) }, 0);
        assert_eq!(order, bss::add_dev_order(false));
        assert_eq!(
            unsafe { mtk_wlan_c3_add_dev_order(true, null_mut()) },
            EINVAL
        );

        for band in [Band::Ghz2, Band::Ghz5, Band::Ghz6] {
            for (ht, vht, he) in [
                (false, false, false),
                (true, true, false),
                (true, true, true),
            ] {
                let mut m = 0;
                assert_eq!(
                    unsafe { mtk_wlan_c3_phy_mode(band as u8, ht, vht, he, &mut m) },
                    0
                );
                assert_eq!(m, bss::phy_mode(band, ht, vht, he));
                assert_eq!(
                    unsafe { mtk_wlan_c3_phy_mode_ext(band as u8, he, vht, &mut m) },
                    0
                );
                assert_eq!(m, bss::phy_mode_ext(band, he, vht));
            }
            for short in [false, true] {
                let mut t = 0;
                assert_eq!(
                    unsafe { mtk_wlan_c3_slot_time(band as u8, short, &mut t) },
                    0
                );
                assert_eq!(t, bss::slot_time(band, short));
            }
            for mt7927 in [false, true] {
                let mut i = 0;
                assert_eq!(
                    unsafe { mtk_wlan_c3_initial_band_idx(band as u8, mt7927, &mut i) },
                    0
                );
                assert_eq!(i, band.initial_band_idx(mt7927));
            }
        }
        for bad in [0u8, 4, 0xff] {
            let (mut m, mut t) = (0xaa, 0xaaaa);
            assert_eq!(
                unsafe { mtk_wlan_c3_phy_mode(bad, true, true, true, &mut m) },
                EINVAL
            );
            assert_eq!(m, 0);
            m = 0xaa;
            assert_eq!(
                unsafe { mtk_wlan_c3_phy_mode_ext(bad, true, true, &mut m) },
                EINVAL
            );
            assert_eq!(m, 0);
            assert_eq!(unsafe { mtk_wlan_c3_slot_time(bad, false, &mut t) }, EINVAL);
            assert_eq!(t, 0);
            m = 0xaa;
            assert_eq!(
                unsafe { mtk_wlan_c3_initial_band_idx(bad, true, &mut m) },
                EINVAL
            );
            assert_eq!(m, 0);
        }
        assert_eq!(
            unsafe { mtk_wlan_c3_phy_mode(1, true, true, true, null_mut()) },
            EINVAL
        );

        for wme in 0..4u8 {
            let mut q = 0xaa;
            assert_eq!(unsafe { mtk_wlan_c3_edca_queue(wme, &mut q) }, 0);
            assert_eq!(Some(q as usize), bss::ac::from_net80211(wme));
        }
        let mut q = 0xaa;
        assert_eq!(unsafe { mtk_wlan_c3_edca_queue(4, &mut q) }, EINVAL);
        assert_eq!(q, 0);
    }

    fn he_peer() -> StaRecParams {
        StaRecParams {
            bss_idx: 1,
            wlan_idx: 0x103,
            state: sta::STA_INFO_STATE_ASSOC,
            aid: 5,
            peer_addr: AP,
            qos: true,
            band: sta::BAND_5GHZ,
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
            he_mac_cap: [0x01, 0x08, 0, 0x02, 0, 0],
            he_phy_cap: [0x04, 0x20, 0x0e, 0x80, 0, 0, 0, 0, 0, 0, 0],
            he_rx_mcs_80: 0xfffa,
            bandwidth: sta::RX_BW_80,
            rx_nss: 2,
            max_amsdu_len: 7991,
            to_ds: true,
            ..Default::default()
        }
    }

    fn gtk() -> KeyParams {
        KeyParams {
            bss_idx: 1,
            wlan_idx: 0x1ff,
            muar_idx: sta::MUAR_IDX_OWN,
            add: true,
            pairwise: false,
            peer_addr: AP,
            cipher: sta::cipher::BIP_CMAC_128,
            key_idx: 4,
            key_len: 16,
            key: core::array::from_fn(|i| i as u8 + 0x40),
            bip_ccmp_idx: 1,
            bip_ccmp_key: [0x99; 16],
        }
    }

    #[test]
    fn sta_round_trips() {
        let p = he_peer();
        round_trip(
            &|b, n, w| unsafe { mtk_wlan_c3_sta_rec_update(&p, b, n, w) },
            |w| sta::sta_rec_update(w, &p),
        );
        let p = StaRecParams {
            state: sta::STA_INFO_STATE_NONE,
            band: sta::BAND_6GHZ,
            ..he_peer()
        };
        round_trip(
            &|b, n, w| unsafe { mtk_wlan_c3_sta_rec_update(&p, b, n, w) },
            |w| sta::sta_rec_update(w, &p),
        );
        let r = StaRemoveParams {
            bss_idx: 1,
            wlan_idx: 3,
            muar_idx: 0,
        };
        round_trip(
            &|b, n, w| unsafe { mtk_wlan_c3_sta_rec_remove(&r, b, n, w) },
            |w| sta::sta_rec_remove(w, &r),
        );
        let ba = BaParams {
            bss_idx: 1,
            wlan_idx: 3,
            muar_idx: 0,
            tid: 5,
            tx: true,
            enable: true,
            amsdu: true,
            ssn: 0x123,
            winsize: 64,
        };
        round_trip(
            &|b, n, w| unsafe { mtk_wlan_c3_sta_rec_ba(&ba, b, n, w) },
            |w| sta::sta_rec_ba(w, &ba),
        );
        let k = gtk();
        round_trip(
            &|b, n, w| unsafe { mtk_wlan_c3_sta_rec_key(&k, b, n, w) },
            |w| sta::sta_rec_key(w, &k),
        );
        let k = KeyParams {
            cipher: sta::cipher::TKIP,
            key_len: 32,
            pairwise: true,
            ..gtk()
        };
        round_trip(
            &|b, n, w| unsafe { mtk_wlan_c3_sta_rec_key(&k, b, n, w) },
            |w| sta::sta_rec_key(w, &k),
        );
    }

    #[test]
    fn sta_errors() {
        for p in [
            StaRecParams {
                wlan_idx: 0x800,
                ..he_peer()
            },
            StaRecParams {
                state: 3,
                ..he_peer()
            },
            StaRecParams {
                band: 3,
                ..he_peer()
            },
            StaRecParams {
                bandwidth: 4,
                ..he_peer()
            },
            StaRecParams {
                rx_nss: 0,
                ..he_peer()
            },
        ] {
            assert_eq!(
                c_err(
                    &|b, n, w| unsafe { mtk_wlan_c3_sta_rec_update(&p, b, n, w) },
                    512
                ),
                EINVAL
            );
        }
        let ba = BaParams {
            tid: 8,
            ..Default::default()
        };
        assert_eq!(
            c_err(
                &|b, n, w| unsafe { mtk_wlan_c3_sta_rec_ba(&ba, b, n, w) },
                64
            ),
            EINVAL
        );
        let k = KeyParams {
            key_len: 32,
            ..gtk()
        };
        assert_eq!(
            c_err(
                &|b, n, w| unsafe { mtk_wlan_c3_sta_rec_key(&k, b, n, w) },
                128
            ),
            EINVAL
        );
        let k = gtk();
        assert_eq!(
            c_err(
                &|b, n, w| unsafe { mtk_wlan_c3_sta_rec_key(&k, b, n, w) },
                40
            ),
            ENOSPC
        );
        let nulls: [CBuild; 4] = [
            &|b, n, w| unsafe { mtk_wlan_c3_sta_rec_update(null(), b, n, w) },
            &|b, n, w| unsafe { mtk_wlan_c3_sta_rec_remove(null(), b, n, w) },
            &|b, n, w| unsafe { mtk_wlan_c3_sta_rec_ba(null(), b, n, w) },
            &|b, n, w| unsafe { mtk_wlan_c3_sta_rec_key(null(), b, n, w) },
        ];
        for f in nulls {
            assert_eq!(c_err(f, 128), EINVAL);
        }
    }

    fn scan_params() -> ScanParams {
        let mut p = ScanParams {
            seq_num: 5,
            band_idx: 0xff,
            bss_idx: 1,
            n_ssids: 2,
            n_channels: 3,
            n_rnr: 1,
            random_mac: true,
            mac: OWN,
            ..Default::default()
        };
        p.ssids[0].len = 4;
        p.ssids[0].ssid[..4].copy_from_slice(b"home");
        p.channels[0] = scan::ScanChannel {
            band: scan::BAND_2GHZ,
            channel: 6,
        };
        p.channels[1] = scan::ScanChannel {
            band: scan::BAND_5GHZ,
            channel: 36,
        };
        p.channels[2] = scan::ScanChannel {
            band: scan::BAND_6GHZ,
            channel: 37,
        };
        p.rnr[0] = scan::RnrBssid {
            bssid: AP,
            channel: 37,
        };
        p
    }

    #[test]
    fn scan_round_trips() {
        let p = scan_params();
        let ie2 = [0x01, 0x02, 0x82, 0x84];
        let ie6 = [0xff, 0x01, 0x23];
        let ies = MtkWlanC3ProbeIes {
            ie_2g: ie2.as_ptr(),
            len_2g: ie2.len(),
            ie_5g: null(),
            len_5g: 0,
            ie_6g: ie6.as_ptr(),
            len_6g: ie6.len(),
        };
        let probe = ProbeIes {
            band_2g: &ie2,
            band_5g: &[],
            band_6g: &ie6,
        };
        round_trip(
            &|b, n, w| unsafe { mtk_wlan_c3_hw_scan(&p, &ies, b, n, w) },
            |w| scan::hw_scan(w, &p, &probe),
        );
        round_trip(
            &|b, n, w| unsafe { mtk_wlan_c3_hw_scan(&p, null(), b, n, w) },
            |w| scan::hw_scan(w, &p, &ProbeIes::default()),
        );
        round_trip(
            &|b, n, w| unsafe { mtk_wlan_c3_cancel_hw_scan(5, 1, b, n, w) },
            |w| scan::cancel_hw_scan(w, 5, 1),
        );
        let d = DomainParams {
            alpha2: *b"US",
            ..Default::default()
        };
        let chans = [
            DomainChannel {
                band: scan::BAND_5GHZ,
                channel: 52,
                flags: 8,
            },
            DomainChannel {
                band: scan::BAND_2GHZ,
                channel: 1,
                flags: 0,
            },
            DomainChannel {
                band: scan::BAND_2GHZ,
                channel: 14,
                flags: 1,
            },
        ];
        round_trip(
            &|b, n, w| unsafe { mtk_wlan_c3_set_channel_domain(&d, chans.as_ptr(), 3, b, n, w) },
            |w| scan::set_channel_domain(w, &d, &chans),
        );
        round_trip(
            &|b, n, w| unsafe { mtk_wlan_c3_set_channel_domain(&d, null(), 0, b, n, w) },
            |w| scan::set_channel_domain(w, &d, &[]),
        );
    }

    #[test]
    fn scan_errors_and_helpers() {
        let mut p = scan_params();
        p.channels[1].band = 3;
        assert_eq!(
            c_err(
                &|b, n, w| unsafe { mtk_wlan_c3_hw_scan(&p, null(), b, n, w) },
                2048
            ),
            EINVAL
        );
        let p = ScanParams {
            n_ssids: 11,
            ..scan_params()
        };
        assert_eq!(
            c_err(
                &|b, n, w| unsafe { mtk_wlan_c3_hw_scan(&p, null(), b, n, w) },
                2048
            ),
            EINVAL
        );
        let p = scan_params();
        let ies = MtkWlanC3ProbeIes {
            ie_2g: null(),
            len_2g: 4,
            ie_5g: null(),
            len_5g: 0,
            ie_6g: null(),
            len_6g: 0,
        };
        assert_eq!(
            c_err(
                &|b, n, w| unsafe { mtk_wlan_c3_hw_scan(&p, &ies, b, n, w) },
                2048
            ),
            EINVAL
        );
        let big = [0u8; scan::SCAN_IE_LEN + 1];
        let ies = MtkWlanC3ProbeIes {
            ie_2g: big.as_ptr(),
            len_2g: big.len(),
            ..ies
        };
        assert_eq!(
            c_err(
                &|b, n, w| unsafe { mtk_wlan_c3_hw_scan(&p, &ies, b, n, w) },
                2048
            ),
            EINVAL
        );
        assert_eq!(
            c_err(
                &|b, n, w| unsafe { mtk_wlan_c3_hw_scan(null(), null(), b, n, w) },
                2048
            ),
            EINVAL
        );
        let d = DomainParams::default();
        let bad = [DomainChannel {
            band: 7,
            channel: 1,
            flags: 0,
        }];
        assert_eq!(
            c_err(
                &|b, n, w| unsafe { mtk_wlan_c3_set_channel_domain(&d, bad.as_ptr(), 1, b, n, w) },
                64
            ),
            EINVAL
        );
        assert_eq!(
            c_err(
                &|b, n, w| unsafe { mtk_wlan_c3_set_channel_domain(&d, null(), 1, b, n, w) },
                64
            ),
            EINVAL
        );

        for band in 0..4u8 {
            let mut fw = 0xaa;
            let rc = unsafe { mtk_wlan_c3_fw_band(band, &mut fw) };
            match scan::fw_band(band) {
                Ok(v) => assert_eq!((rc, fw), (0, v)),
                Err(_) => assert_eq!((rc, fw), (EINVAL, 0)),
            }
        }
        for (band, ch) in [(1, 52), (1, 144), (1, 149), (0, 6), (2, 53)] {
            assert_eq!(
                mtk_wlan_c3_default_chan_flags(band, ch),
                scan::default_chan_flags(band, ch)
            );
        }
    }

    #[test]
    fn roc_round_trips_and_errors() {
        let p = RocParams {
            bss_idx: 1,
            token_id: 0x42,
            band: scan::BAND_5GHZ,
            control_channel: 36,
            center_channel: 42,
            width: roc::cbw::W80,
            req_type: roc::req::ROC,
            dbdc_band: roc::DBDC_AUTO,
            max_interval_ms: 300,
        };
        round_trip(
            &|b, n, w| unsafe { mtk_wlan_c3_set_roc(&p, b, n, w) },
            |w| roc::set_roc(w, &p),
        );
        round_trip(
            &|b, n, w| unsafe { mtk_wlan_c3_abort_roc(1, 0x42, 0xff, b, n, w) },
            |w| roc::abort_roc(w, 1, 0x42, 0xff),
        );
        for bad in [
            RocParams { band: 3, ..p },
            RocParams {
                width: roc::cbw::W8080,
                ..p
            },
            RocParams { req_type: 5, ..p },
        ] {
            assert_eq!(
                c_err(&|b, n, w| unsafe { mtk_wlan_c3_set_roc(&bad, b, n, w) }, 64),
                EINVAL
            );
        }
        assert_eq!(
            c_err(
                &|b, n, w| unsafe { mtk_wlan_c3_set_roc(null(), b, n, w) },
                64
            ),
            EINVAL
        );
        assert_eq!(mtk_wlan_c3_sco(40, 38), roc::sco(40, 38));
        assert_eq!(mtk_wlan_c3_sco(36, 42), roc::sco(36, 42));
    }

    /// Callback context: the messages sent, and where to fail.
    struct Rec {
        msgs: Vec<Vec<u8>>,
        fail_send_at: usize,
        fail_channel: u8,
    }

    impl Rec {
        fn new() -> Self {
            Self {
                msgs: Vec::new(),
                fail_send_at: usize::MAX,
                fail_channel: 0,
            }
        }

        fn ctx(&mut self) -> *mut c_void {
            (self as *mut Self).cast()
        }
    }

    unsafe extern "C" fn rec_send(ctx: *mut c_void, msg: *const u8, len: usize) -> i32 {
        let r = unsafe { &mut *ctx.cast::<Rec>() };
        if r.msgs.len() == r.fail_send_at {
            return 5;
        }
        r.msgs
            .push(unsafe { core::slice::from_raw_parts(msg, len) }.to_vec());
        0
    }

    fn limits_for(ch: u8) -> PowerLimits {
        let mut l = PowerLimits::flat((ch / 2) as i8);
        l.cck[0] = 1;
        l
    }

    unsafe extern "C" fn rec_limits(ctx: *mut c_void, ch: u8, out: *mut PowerLimits) -> i32 {
        let r = unsafe { &*ctx.cast::<Rec>() };
        assert_eq!(unsafe { *out }, PowerLimits::flat(power::NO_LIMIT));
        if ch == r.fail_channel {
            return 7;
        }
        unsafe { *out = limits_for(ch) };
        0
    }

    #[test]
    fn rate_txpower_band_through_callbacks() {
        let mut buf = std::vec![0u8; power::POWER_LIMIT_MSG_MAX];
        for band in [scan::BAND_2GHZ, scan::BAND_5GHZ, scan::BAND_6GHZ] {
            let mut want = Vec::new();
            power::rate_txpower_band(
                band,
                *b"DE",
                &mut buf,
                |c| Ok(limits_for(c)),
                |m| {
                    want.push(m.to_vec());
                    Ok(())
                },
            )
            .unwrap();
            let mut r = Rec::new();
            let rc = unsafe {
                mtk_wlan_c3_rate_txpower_band(
                    band,
                    b"DE",
                    Some(rec_limits),
                    Some(rec_send),
                    r.ctx(),
                    buf.as_mut_ptr(),
                    buf.len(),
                )
            };
            assert_eq!(rc, 0);
            assert_eq!(r.msgs, want);
            let mut count = 0;
            assert_eq!(unsafe { mtk_wlan_c3_power_limit_msgs(band, &mut count) }, 0);
            assert_eq!(count, want.len());

            // The stateless form builds the same messages one at a time.
            for (i, m) in want.iter().enumerate() {
                let mut r = Rec::new();
                let ctx = r.ctx();
                let f = |b: *mut u8, n: usize, w: *mut usize| unsafe {
                    mtk_wlan_c3_power_limit_msg(band, b"DE", i, Some(rec_limits), ctx, b, n, w)
                };
                assert_eq!(&c(&f), m);
                assert_eq!(c_err(&f, m.len() - 1), ENOSPC);
            }
        }
        // Callback failures stop the sequence and return the callback's code.
        let mut r = Rec {
            fail_send_at: 2,
            ..Rec::new()
        };
        let rc = unsafe {
            mtk_wlan_c3_rate_txpower_band(
                0,
                b"00",
                Some(rec_limits),
                Some(rec_send),
                r.ctx(),
                buf.as_mut_ptr(),
                buf.len(),
            )
        };
        assert_eq!((rc, r.msgs.len()), (5, 2));
        let mut r = Rec {
            fail_channel: 8,
            ..Rec::new()
        };
        let rc = unsafe {
            mtk_wlan_c3_rate_txpower_band(
                0,
                b"00",
                Some(rec_limits),
                Some(rec_send),
                r.ctx(),
                buf.as_mut_ptr(),
                buf.len(),
            )
        };
        assert_eq!((rc, r.msgs.len()), (7, 2));
        let mut r = Rec {
            fail_channel: 2,
            ..Rec::new()
        };
        let ctx = r.ctx();
        assert_eq!(
            c_err(
                &|b, n, w| unsafe {
                    mtk_wlan_c3_power_limit_msg(0, b"00", 0, Some(rec_limits), ctx, b, n, w)
                },
                2048
            ),
            7
        );
        // Bad band, message index, buffer and missing callbacks.
        let mut r = Rec::new();
        let ctx = r.ctx();
        for (band, cap, limits, send) in [
            (
                3u8,
                buf.len(),
                Some(rec_limits as LimitsFn),
                Some(rec_send as SendFn),
            ),
            (
                0,
                power::POWER_LIMIT_MSG_MAX - 1,
                Some(rec_limits),
                Some(rec_send),
            ),
            (0, buf.len(), None, Some(rec_send)),
            (0, buf.len(), Some(rec_limits), None),
        ] {
            let rc = unsafe {
                mtk_wlan_c3_rate_txpower_band(band, b"00", limits, send, ctx, buf.as_mut_ptr(), cap)
            };
            assert_ne!(rc, 0);
        }
        assert_eq!(
            unsafe {
                mtk_wlan_c3_rate_txpower_band(
                    0,
                    b"00",
                    Some(rec_limits),
                    Some(rec_send),
                    ctx,
                    buf.as_mut_ptr(),
                    100,
                )
            },
            ENOSPC
        );
        assert_eq!(
            unsafe {
                mtk_wlan_c3_rate_txpower_band(
                    0,
                    null(),
                    Some(rec_limits),
                    Some(rec_send),
                    ctx,
                    buf.as_mut_ptr(),
                    buf.len(),
                )
            },
            EINVAL
        );
        assert!(r.msgs.is_empty());
        assert_eq!(
            c_err(
                &|b, n, w| unsafe {
                    mtk_wlan_c3_power_limit_msg(0, b"00", 5, Some(rec_limits), ctx, b, n, w)
                },
                2048
            ),
            EINVAL
        );
        assert_eq!(
            c_err(
                &|b, n, w| unsafe { mtk_wlan_c3_power_limit_msg(0, b"00", 0, None, ctx, b, n, w) },
                2048
            ),
            EINVAL
        );
        let mut count = 9;
        assert_eq!(
            unsafe { mtk_wlan_c3_power_limit_msgs(3, &mut count) },
            EINVAL
        );
        assert_eq!(count, 0);

        for (a, b, c6, conf) in [
            (true, true, true, 1),
            (true, true, true, 0),
            (false, true, false, 0xff),
        ] {
            let mask = mtk_wlan_c3_rate_txpower_bands(a, b, c6, conf);
            let want: Vec<u8> = power::rate_txpower_bands(a, b, c6, conf).collect();
            let got: Vec<u8> = (0..3).filter(|i| mask & 1 << i != 0).collect();
            assert_eq!(got, want);
        }
    }

    fn ram_image(name: &str) -> Vec<u8> {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../firmware/wifi")
            .join(name);
        std::fs::read(path).unwrap()
    }

    /// A CLC table: segment table, rules, then the segment bytes.
    fn clc_table(idx: u8, ver: u8, rules: &[[u8; 8]], segs: &[&[u8]]) -> Vec<u8> {
        let mut data = Vec::new();
        let mut seg_at = segs.len() * 16 + rules.len() * 8;
        for (i, s) in segs.iter().enumerate() {
            let mut e = [0u8; 16];
            e[0] = i as u8 + 1;
            e[4..8].copy_from_slice(&(seg_at as u32).to_le_bytes());
            e[8..12].copy_from_slice(&(s.len() as u32).to_le_bytes());
            data.extend_from_slice(&e);
            seg_at += s.len();
        }
        rules.iter().for_each(|r| data.extend_from_slice(r));
        segs.iter().for_each(|s| data.extend_from_slice(s));
        let mut out = ((16 + data.len()) as u32).to_le_bytes().to_vec();
        out.extend_from_slice(&[idx, ver, 0, 0, segs.len() as u8, 0, 0, 0, 0, 0, 0, 0]);
        out.extend_from_slice(&data);
        out
    }

    /// A RAM image whose only region is a not-downloaded CLC region.
    fn clc_image(region: &[u8]) -> Vec<u8> {
        use mtk_wlan::connac2::fw::{FW_FEATURE_NON_DL, FW_TYPE_CLC};
        let mut img = region.to_vec();
        let mut entry = [0u8; 40];
        entry[20..24].copy_from_slice(&(region.len() as u32).to_le_bytes());
        entry[24] = FW_FEATURE_NON_DL;
        entry[25] = FW_TYPE_CLC;
        img.extend_from_slice(&entry);
        let mut trailer = [0u8; 36];
        trailer[2] = 1;
        img.extend_from_slice(&trailer);
        img
    }

    /// `mtk_wlan_c3_set_clc` and `power::set_clc` send the same messages
    /// and end with the same status and `chan_conf`; returns the messages.
    fn clc_vs_rust(image: &[u8], alpha2: [u8; 2], env: u8) -> (i32, Vec<Vec<u8>>) {
        let mut buf = std::vec![0u8; 8192];
        let mut want = Vec::new();
        let mut want_conf = 0x5a;
        let want_rc = RamImage::parse(image)
            .and_then(|img| power::load_clc(&img, 0))
            .and_then(|table| {
                power::set_clc(&table, alpha2, env, &mut buf, &mut want_conf, |m| {
                    want.push(m.to_vec());
                    Ok(())
                })
            })
            .map_or_else(errno, |()| 0);
        let mut r = Rec::new();
        let mut conf = 0x5a;
        let rc = unsafe {
            mtk_wlan_c3_set_clc(
                image.as_ptr(),
                image.len(),
                0,
                &alpha2,
                env,
                &mut conf,
                Some(rec_send),
                r.ctx(),
                buf.as_mut_ptr(),
                buf.len(),
            )
        };
        assert_eq!((rc, conf), (want_rc, want_conf), "{alpha2:?}");
        assert_eq!(r.msgs, want, "{alpha2:?}");
        (rc, want)
    }

    #[test]
    fn set_clc_matches_rust() {
        let rule = |a: &[u8; 2], kind, seg, flag| [a[0], a[1], kind, 0, seg, flag, 0, 0];
        let mut region = clc_table(
            0,
            2,
            &[
                rule(b"00", 0, 1, 0),
                rule(b"FR", 2, 1, 3),
                rule(b"FR", 3, 2, 5),
            ],
            &[&[1, 2], &[3, 4, 5]],
        );
        region.extend(clc_table(1, 2, &[rule(b"00", 5, 1, 7)], &[&[9]]));
        let image = clc_image(&region);
        let (rc, msgs) = clc_vs_rust(&image, *b"FR", power::environ::ANY);
        assert_eq!((rc, msgs.len()), (0, 3));
        // No FR rule in either table: both fall back to world.
        let (rc, msgs) = clc_vs_rust(&image, *b"DE", power::environ::ANY);
        assert_eq!((rc, msgs.len()), (0, 2));

        // A failing send stops the sequence with its code; chan_conf keeps
        // the value of the message being sent.
        let mut buf = std::vec![0u8; 8192];
        let mut r = Rec {
            fail_send_at: 1,
            ..Rec::new()
        };
        let mut conf = 0x5a;
        let rc = unsafe {
            mtk_wlan_c3_set_clc(
                image.as_ptr(),
                image.len(),
                0,
                b"FR",
                0,
                &mut conf,
                Some(rec_send),
                r.ctx(),
                buf.as_mut_ptr(),
                buf.len(),
            )
        };
        assert_eq!((rc, r.msgs.len(), conf), (5, 1, 5));

        // A table without the country or world, and the shipped Connac2
        // images, whose CLC layout this parser rejects.
        let none = clc_image(&clc_table(0, 2, &[rule(b"JP", 0, 1, 0)], &[&[1]]));
        assert_eq!(clc_vs_rust(&none, *b"FR", 0).0, EINVAL);
        for name in ["mwx-mt7961_ram_code_1", "mwx-mt7922_ram_code_1"] {
            clc_vs_rust(&ram_image(name), *b"US", 0);
        }
        // No CLC region: nothing to send.
        let mut empty = std::vec![0u8; 36];
        empty[2] = 0;
        assert_eq!(clc_vs_rust(&empty, *b"US", 0), (0, Vec::new()));

        let mut r = Rec::new();
        let ctx = r.ctx();
        let (p, n, bp, cap) = (image.as_ptr(), image.len(), buf.as_mut_ptr(), buf.len());
        unsafe {
            assert_eq!(
                mtk_wlan_c3_set_clc(p, 8, 0, b"US", 0, &mut conf, Some(rec_send), ctx, bp, cap),
                EINVAL
            );
            assert_eq!(
                mtk_wlan_c3_set_clc(p, n, 0, null(), 0, &mut conf, Some(rec_send), ctx, bp, cap),
                EINVAL
            );
            assert_eq!(
                mtk_wlan_c3_set_clc(p, n, 0, b"US", 0, null_mut(), Some(rec_send), ctx, bp, cap),
                EINVAL
            );
            assert_eq!(
                mtk_wlan_c3_set_clc(p, n, 0, b"US", 0, &mut conf, None, ctx, bp, cap),
                EINVAL
            );
            assert_eq!(
                mtk_wlan_c3_set_clc(p, n, 0, b"FR", 0, &mut conf, Some(rec_send), ctx, bp, 16),
                ENOSPC
            );
            assert_eq!(
                mtk_wlan_c3_set_clc(
                    p,
                    n,
                    0,
                    b"FR",
                    0,
                    &mut conf,
                    Some(rec_send),
                    ctx,
                    null_mut(),
                    cap
                ),
                EINVAL
            );
        }
        assert!(r.msgs.is_empty());
    }

    fn tlv(tag: u16, body: &[u8]) -> Vec<u8> {
        let mut t = tag.to_le_bytes().to_vec();
        t.extend_from_slice(&((4 + body.len()) as u16).to_le_bytes());
        t.extend_from_slice(body);
        t
    }

    fn payload(header: &[u8], tlvs: &[Vec<u8>]) -> Vec<u8> {
        let mut p = header.to_vec();
        for t in tlvs {
            p.extend_from_slice(t);
        }
        p
    }

    /// Parses `p` through the C entry point; a truncated copy, NULL with a
    /// length and a NULL output are EINVAL with the output zeroed.
    fn c_parse<T: Default>(
        f: unsafe extern "C" fn(*const u8, usize, *mut T) -> i32,
        p: &[u8],
        cut: usize,
    ) -> T {
        let mut out = T::default();
        assert_eq!(unsafe { f(p.as_ptr(), p.len(), &mut out) }, 0);
        let mut bad = T::default();
        assert_eq!(unsafe { f(p.as_ptr(), cut, &mut bad) }, EINVAL);
        assert_eq!(unsafe { f(null(), 8, &mut bad) }, EINVAL);
        assert_eq!(unsafe { f(p.as_ptr(), p.len(), null_mut()) }, EINVAL);
        out
    }

    fn bytes_of<T>(v: &T) -> &[u8] {
        unsafe { core::slice::from_raw_parts((v as *const T).cast(), size_of::<T>()) }
    }

    #[test]
    fn parse_roc_grant() {
        let mut g = std::vec![1, 0x42, 0, 36, 1, 2, 2, 42, 0, 1, 0, 0];
        g.extend_from_slice(&300u32.to_le_bytes());
        let p = payload(&[0; 4], &[tlv(0, &g), tlv(4, &[0; 16])]);
        let ev = c_parse(mtk_wlan_c3_parse_roc, &p, 10);
        let want = events::parse_roc(&p).unwrap();
        assert!(ev.has_grant && ev.sub_link);
        assert_eq!(ev.grant, want.grant.unwrap());
        assert_eq!(ev.grant.max_interval_ms, 300);
        // A garbage-filled output is fully reset when there is no grant.
        let mut out = MtkWlanC3RocEvent {
            has_grant: true,
            ..Default::default()
        };
        out.grant.token_id = 9;
        assert_eq!(
            unsafe { mtk_wlan_c3_parse_roc([0u8; 4].as_ptr(), 4, &mut out) },
            0
        );
        assert!(!out.has_grant && out.grant == RocGrant::default());
    }

    #[test]
    fn parse_scan_done_country() {
        let p = payload(
            &[7, 1, 0, 0],
            &[tlv(0, &[0; 4]), tlv(2, &[5, b'U', b'S', 0]), tlv(3, &[])],
        );
        let ev = c_parse(mtk_wlan_c3_parse_scan_done, &p, 10);
        assert_eq!(ev.header, [7, 1, 0, 0]);
        assert!(ev.done && ev.has_country && ev.sched_results);
        assert_eq!((ev.country, ev.country_channels), (*b"US\0", 5));
        let p = payload(&[0; 4], &[tlv(0, &[])]);
        let ev = c_parse(mtk_wlan_c3_parse_scan_done, &p, 3);
        assert!(ev.done && !ev.has_country && ev.country == [0; 3]);
    }

    #[test]
    fn parse_hif_ctrl_basic() {
        let mut basic = std::vec![7, 0, 0, 0];
        basic.extend_from_slice(&0x1234u32.to_le_bytes());
        basic.extend_from_slice(&[2, 2, 2, 1, 0, 0, 0, 0]);
        let p = payload(&[0; 4], &[tlv(5, &[]), tlv(0, &basic)]);
        let h = c_parse(mtk_wlan_c3_parse_hif_ctrl, &p, 12);
        assert!(h.present && h.suspended && h.traffic_idle);
        assert_eq!((h.status, h.cid, h.hif_type), (0x1234, 7, 2));
        let p = payload(&[0; 4], &[tlv(5, &[])]);
        assert!(!c_parse(mtk_wlan_c3_parse_hif_ctrl, &p, 6).present);
    }

    #[test]
    fn parse_beacon_loss_mbmc_rssi() {
        let p = payload(&[3, 0, 0, 0], &[tlv(0, &[1, 2, 0, 0])]);
        let b = c_parse(mtk_wlan_c3_parse_beacon_loss, &p, 6);
        assert_eq!(
            (b.bss_idx, b.has_reason, b.reason, b.nr_btolink),
            (3, true, 1, 2)
        );
        let b = c_parse(mtk_wlan_c3_parse_beacon_loss, &[3, 0, 0, 0], 2);
        assert_eq!((b.bss_idx, b.has_reason), (3, false));

        let p = payload(&[0; 4], &[tlv(7, &[0; 4]), tlv(1, &[1, 2, 0, 0])]);
        let m = c_parse(mtk_wlan_c3_parse_mbmc, &p, 14);
        assert_eq!((m.present, m.tag, m.enabled, m.band), (true, 1, 1, 2));
        let p = payload(&[0; 4], &[tlv(7, &[0; 4])]);
        assert!(!c_parse(mtk_wlan_c3_parse_mbmc, &p, 6).present);

        let p = payload(&[0; 4], &[tlv(0, &(-67i32).to_le_bytes())]);
        let r = c_parse(mtk_wlan_c3_parse_rssi_monitor, &p, 10);
        assert_eq!((r.present, r.rssi), (true, -67));
    }

    #[test]
    fn parse_nic_capability_struct() {
        let phy = [1, 1, 1, 2, 2, 0, 1, 1, 1, 1, 3, 1, 1];
        let mut eml = std::vec![0; 12];
        eml[4..6].copy_from_slice(&0x1a2bu16.to_le_bytes());
        use events::nic_tag;
        let tlvs = [
            tlv(nic_tag::MAC_ADDR, &[0x00, 0x0c, 0x43, 1, 2, 3, 0, 0]),
            tlv(nic_tag::PHY, &phy),
            tlv(nic_tag::CAP_6G, &[1, 0, 0, 0]),
            tlv(nic_tag::CHIP_CAP, &0x0000_0001_0000_0321u64.to_le_bytes()),
            tlv(nic_tag::EML_CAP, &eml),
        ];
        let p = payload(&[tlvs.len() as u8, 0, 0, 0], &tlvs);
        let caps = c_parse(mtk_wlan_c3_parse_nic_capability, &p, p.len() - 1);
        let want = events::parse_nic_capability(&p).unwrap();
        assert_eq!(caps, want);
        assert_eq!(&bytes_of(&caps)[8..20], &phy[..12]);
        assert_eq!(
            &bytes_of(&caps)[32..40],
            &0x0000_0001_0000_0321u64.to_le_bytes()
        );
        assert_eq!(
            unsafe { mtk_wlan_c3_nic_antenna_mask(&caps) },
            want.antenna_mask()
        );
        assert_eq!(unsafe { mtk_wlan_c3_nic_antenna_mask(null()) }, 0);
    }

    #[test]
    fn tx_done_records_through_the_c_iterator() {
        let txs: Vec<u8> = (0..48).collect();
        let mut raw = std::vec![2, 0, 0, 0];
        raw.extend_from_slice(&txs);
        let p = payload(
            &[0; 4],
            &[
                tlv(0, &[0; 40]),
                tlv(1, &raw),
                tlv(9, &[1]),
                tlv(1, &[3, 0, 0, 0]),
            ],
        );
        let mut it = core::mem::MaybeUninit::<MtkWlanC3TxDoneIter>::uninit();
        assert_eq!(
            unsafe { mtk_wlan_c3_tx_done_begin(p.as_ptr(), p.len(), it.as_mut_ptr()) },
            0
        );
        let mut it = unsafe { it.assume_init() };
        let mut rec = MtkWlanC3TxsRaw {
            txs: null(),
            len: 0,
            ver: 0,
        };
        let mut got = Vec::new();
        while unsafe { mtk_wlan_c3_tx_done_next(&mut it, &mut rec) } {
            got.push((
                rec.ver,
                unsafe { core::slice::from_raw_parts(rec.txs, rec.len) }.to_vec(),
            ));
        }
        let want: Vec<_> = events::parse_tx_done(&p)
            .unwrap()
            .raw()
            .map(|r| (r.ver, r.txs.to_vec()))
            .collect();
        assert_eq!(got, want);
        assert_eq!(got.len(), 2);

        let mut s = mtk_wlan::connac2::event::TxStatus::default();
        assert!(unsafe {
            super::super::mtk_wlan_c3_txs_parse(got[0].1.as_ptr(), got[0].1.len(), &mut s)
        });
        assert!(!unsafe { mtk_wlan_c3_tx_done_next(&mut it, &mut rec) });

        // Malformed: EINVAL, and the iterator yields nothing.
        assert_eq!(
            unsafe { mtk_wlan_c3_tx_done_begin(p.as_ptr(), p.len() - 1, &mut it) },
            EINVAL
        );
        assert!(!unsafe { mtk_wlan_c3_tx_done_next(&mut it, &mut rec) });
        assert_eq!(
            unsafe { mtk_wlan_c3_tx_done_begin(p.as_ptr(), p.len(), null_mut()) },
            EINVAL
        );
        assert!(!unsafe { mtk_wlan_c3_tx_done_next(null_mut(), &mut rec) });
    }

    #[test]
    fn classifies_like_rust() {
        for eid in 0..=255u8 {
            for unsolicited in [false, true] {
                let e = Event {
                    eid,
                    ext_eid: 0,
                    seq: 0,
                    option: if unsolicited {
                        mtk_wlan::connac3::mcu::OPTION_UNSOLICITED
                    } else {
                        0
                    },
                    s2d_index: 0,
                    payload: &[],
                };
                assert_eq!(
                    mtk_wlan_c3_event_classify(eid, unsolicited),
                    unsolicited_code(events::classify(&e))
                );
            }
        }
        assert_eq!(mtk_wlan_c3_event_classify(eid::ROC, true), 3);
        assert_eq!(mtk_wlan_c3_event_classify(eid::COREDUMP, true), 9);
        assert_eq!(mtk_wlan_c3_event_classify(eid::COREDUMP, false), 0);
    }
}
