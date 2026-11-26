//! TX descriptor (TXD) in front of every frame on a data ring
//! (`mt7925_mac_write_txwi`, 802.11 header format, cut-through).
//!
//! Only the bit layout lives here. Which fields to set (fixed rate,
//! BA disable, TX status, power management) is HAL policy; Linux sets
//! BA_DISABLE for every fixed-rate frame and for frames asking for TX
//! status, which the caller has to do itself if it wants the same.

use mtk_common::{Error, Result};

pub const TXD_SIZE: usize = 8 * 4;

const TXD0_TX_BYTES_MASK: u32 = 0x0000_ffff;
const TXD0_PKT_FMT_SHIFT: u32 = 23;
const TXD0_Q_IDX_SHIFT: u32 = 25;
const TXD0_Q_IDX_MASK: u32 = 0x7f;
/// MT_TX_TYPE_CT: the TXD is in host memory, the payload is fetched by DMA.
const PKT_FMT_CT: u32 = 0;

const TXD1_WLAN_IDX_MASK: u32 = 0x0fff;
const TXD1_TGID_SHIFT: u32 = 12;
const TXD1_HDR_FORMAT_802_11: u32 = 2 << 14;
const TXD1_HDR_INFO_SHIFT: u32 = 16;
const TXD1_HDR_INFO_MASK: u32 = 0x1f;
const TXD1_TID_SHIFT: u32 = 21;
const TXD1_TID_MASK: u32 = 0xf;
const TXD1_BIP: u32 = 1 << 24;
const TXD1_OWN_MAC_SHIFT: u32 = 25;
const TXD1_OWN_MAC_MASK: u32 = 0x3f;
const TXD1_FIXED_RATE: u32 = 1 << 31;

const TXD2_SUB_TYPE_MASK: u32 = 0xf;
const TXD2_FRAME_TYPE_SHIFT: u32 = 4;

const TXD3_NO_ACK: u32 = 1 << 0;
const TXD3_PROTECT_FRAME: u32 = 1 << 1;
const TXD3_BCM: u32 = 1 << 4;
const TXD3_HW_AMSDU: u32 = 1 << 5;
const TXD3_REM_TX_COUNT_SHIFT: u32 = 11;
const TXD3_REM_TX_COUNT_MASK: u32 = 0x1f;
const TXD3_SEQ_SHIFT: u32 = 16;
const TXD3_SEQ_MASK: u32 = 0xfff;
const TXD3_BA_DISABLE: u32 = 1 << 28;
const TXD3_SW_POWER_MGMT: u32 = 1 << 29;
const TXD3_SN_VALID: u32 = 1 << 31;

const TXD5_TX_STATUS_HOST: u32 = 1 << 10;

const TXD6_DAS: u32 = 1 << 2;
const TXD6_DIS_MAT: u32 = 1 << 3;
const TXD6_MSDU_CNT_SHIFT: u32 = 4;
const TXD6_TX_RATE_SHIFT: u32 = 16;
const TXD6_TX_RATE_MASK: u32 = 0x3f;

/// Remaining transmissions Linux gives every frame.
pub const DEFAULT_TX_COUNT: u8 = 15;
/// First fixed-rate table entry Linux programs (basic rates); the TXD
/// carries a table index, not a rate.
pub const BASIC_RATES_TBL: u8 = 14;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TxdParams {
    /// Frame bytes after the TXD, 802.11 header included.
    pub frame_len: usize,
    /// LMAC queue: `wmm_idx * 4 + ac` (AC 0 = BK, 3 = VO), or 0x10 ALTX0.
    pub queue: u8,
    pub wlan_idx: u16,
    pub own_mac: u8,
    /// 0 = 2.4 GHz band, 1 = 5/6 GHz band on DBDC chips. Band "auto"
    /// (0xff) is passed as 0: the TGID field cannot encode it.
    pub band: u8,
    /// 802.11 header length in bytes; must be even.
    pub hdr_len: usize,
    pub tid: u8,
    /// Frame control type and subtype, already shifted down.
    pub frame_type: u8,
    pub subtype: u8,
    /// Fixed-rate table index (MT_WTBL_ITCR entry), `None` for firmware
    /// rate control.
    pub fixed_rate: Option<u8>,
    pub protect: bool,
    /// Multicast BIP-protected management frame: the firmware adds the
    /// MME, so PROTECT_FRAME is left clear.
    pub bip: bool,
    pub no_ack: bool,
    pub multicast: bool,
    pub hw_amsdu: bool,
    pub ba_disable: bool,
    pub power_mgmt: bool,
    /// Software sequence number (12 bits); `None` lets the hardware assign.
    pub seq: Option<u16>,
    pub pid: u8,
    pub tx_status: bool,
    /// Bypass MAC address translation (MLD only otherwise).
    pub dis_mat: bool,
    pub tx_count: u8,
}

/// Packs the eight TXD dwords (CPU order; the caller stores them LE).
pub fn build(p: &TxdParams) -> Result<[u32; 8]> {
    let tx_bytes = p.frame_len + TXD_SIZE;
    if tx_bytes > TXD0_TX_BYTES_MASK as usize {
        return Err(Error::Invalid("frame too long for TXD"));
    }
    if !p.hdr_len.is_multiple_of(2) || p.hdr_len / 2 > TXD1_HDR_INFO_MASK as usize {
        return Err(Error::Invalid("bad 802.11 header length"));
    }
    if p.queue as u32 > TXD0_Q_IDX_MASK
        || p.wlan_idx as u32 > TXD1_WLAN_IDX_MASK
        || p.own_mac as u32 > TXD1_OWN_MAC_MASK
        || p.tid as u32 > TXD1_TID_MASK
        || p.frame_type > 3
        || p.subtype as u32 > TXD2_SUB_TYPE_MASK
        || p.tx_count as u32 > TXD3_REM_TX_COUNT_MASK
        || p.seq.is_some_and(|s| s as u32 > TXD3_SEQ_MASK)
        || p.fixed_rate.is_some_and(|r| r as u32 > TXD6_TX_RATE_MASK)
    {
        return Err(Error::Invalid("TXD field out of range"));
    }
    if p.bip && p.tid != 0 {
        // BIP shares bit 24 with the top TID bit.
        return Err(Error::Invalid("BIP frame with a TID"));
    }

    let mut txd = [0u32; 8];
    txd[0] =
        tx_bytes as u32 | PKT_FMT_CT << TXD0_PKT_FMT_SHIFT | (p.queue as u32) << TXD0_Q_IDX_SHIFT;

    txd[1] = p.wlan_idx as u32
        | (p.own_mac as u32) << TXD1_OWN_MAC_SHIFT
        | TXD1_HDR_FORMAT_802_11
        | ((p.hdr_len / 2) as u32) << TXD1_HDR_INFO_SHIFT
        | (p.tid as u32) << TXD1_TID_SHIFT;
    if p.band == 1 || p.band == 2 {
        txd[1] |= (p.band as u32) << TXD1_TGID_SHIFT;
    }
    if p.fixed_rate.is_some() {
        txd[1] |= TXD1_FIXED_RATE;
    }
    if p.bip {
        txd[1] |= TXD1_BIP;
    }

    txd[2] = (p.frame_type as u32) << TXD2_FRAME_TYPE_SHIFT | p.subtype as u32;

    let mut d3 = (p.tx_count as u32) << TXD3_REM_TX_COUNT_SHIFT;
    for (on, bit) in [
        (p.protect && !p.bip, TXD3_PROTECT_FRAME),
        (p.no_ack, TXD3_NO_ACK),
        (p.multicast, TXD3_BCM),
        (p.hw_amsdu, TXD3_HW_AMSDU),
        (p.ba_disable, TXD3_BA_DISABLE),
        (p.power_mgmt, TXD3_SW_POWER_MGMT),
    ] {
        if on {
            d3 |= bit;
        }
    }
    if let Some(seq) = p.seq {
        d3 |= TXD3_SN_VALID | (seq as u32) << TXD3_SEQ_SHIFT;
    }
    txd[3] = d3;

    txd[5] = p.pid as u32;
    if p.tx_status {
        txd[5] |= TXD5_TX_STATUS_HOST;
    }

    txd[6] = TXD6_DAS | 1 << TXD6_MSDU_CNT_SHIFT;
    if p.dis_mat {
        txd[6] |= TXD6_DIS_MAT;
    }
    if let Some(rate) = p.fixed_rate {
        txd[6] |= (rate as u32) << TXD6_TX_RATE_SHIFT;
    }
    Ok(txd)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn data() -> TxdParams {
        TxdParams {
            frame_len: 100,
            queue: 1,
            wlan_idx: 3,
            own_mac: 0,
            hdr_len: 26,
            tid: 0,
            frame_type: 2,
            subtype: 8,
            protect: true,
            tx_count: DEFAULT_TX_COUNT,
            ..Default::default()
        }
    }

    #[test]
    fn qos_data_matches_linux_layout() {
        let txd = build(&data()).unwrap();
        assert_eq!(txd[0], 132 | 1 << 25);
        assert_eq!(txd[1], 3 | 2 << 14 | 13 << 16);
        assert_eq!(txd[2], 2 << 4 | 8);
        assert_eq!(txd[3], 15 << 11 | TXD3_PROTECT_FRAME);
        assert_eq!((txd[4], txd[5], txd[7]), (0, 0, 0));
        assert_eq!(txd[6], TXD6_DAS | 1 << 4);
    }

    #[test]
    fn band_one_sets_tgid() {
        let txd = build(&TxdParams { band: 1, ..data() }).unwrap();
        assert_eq!(txd[1] & 0x3000, 1 << 12);
        let txd = build(&TxdParams {
            band: 0xff,
            ..data()
        })
        .unwrap();
        assert_eq!(txd[1] & 0x3000, 0);
    }

    #[test]
    fn fixed_rate_status_and_sequence() {
        let p = TxdParams {
            fixed_rate: Some(BASIC_RATES_TBL),
            ba_disable: true,
            pid: 6,
            tx_status: true,
            seq: Some(0xabc),
            power_mgmt: true,
            multicast: true,
            no_ack: true,
            dis_mat: true,
            ..data()
        };
        let txd = build(&p).unwrap();
        assert_ne!(txd[1] & TXD1_FIXED_RATE, 0);
        assert_eq!((txd[6] >> 16) & 0x3f, 14);
        assert_ne!(txd[6] & TXD6_DIS_MAT, 0);
        assert_eq!(txd[5], 6 | TXD5_TX_STATUS_HOST);
        let d3 = txd[3];
        assert_eq!((d3 >> 16) & 0xfff, 0xabc);
        for bit in [
            TXD3_SN_VALID,
            TXD3_BA_DISABLE,
            TXD3_SW_POWER_MGMT,
            TXD3_BCM,
            TXD3_NO_ACK,
        ] {
            assert_ne!(d3 & bit, 0);
        }
    }

    #[test]
    fn bip_clears_protect() {
        let p = TxdParams {
            bip: true,
            frame_type: 0,
            subtype: 12,
            hdr_len: 24,
            ..data()
        };
        let txd = build(&p).unwrap();
        assert_ne!(txd[1] & TXD1_BIP, 0);
        assert_eq!(txd[3] & TXD3_PROTECT_FRAME, 0);
        assert!(build(&TxdParams { tid: 8, ..p }).is_err());
    }

    #[test]
    fn rejects_out_of_range_fields() {
        for p in [
            TxdParams {
                frame_len: 0xffff,
                ..data()
            },
            TxdParams {
                hdr_len: 25,
                ..data()
            },
            TxdParams {
                hdr_len: 64,
                ..data()
            },
            TxdParams {
                queue: 0x80,
                ..data()
            },
            TxdParams {
                wlan_idx: 0x1000,
                ..data()
            },
            TxdParams {
                seq: Some(0x1000),
                ..data()
            },
            TxdParams {
                fixed_rate: Some(64),
                ..data()
            },
            TxdParams {
                frame_type: 4,
                ..data()
            },
        ] {
            assert!(build(&p).is_err(), "{p:?}");
        }
    }
}
