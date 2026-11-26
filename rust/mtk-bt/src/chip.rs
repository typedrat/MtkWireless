//! Chip ids read from the controller and the firmware they need.

use core::fmt::{self, Write};

/// `dev_id` register values (MTK_BT_READ_DEV_ID) of supported chips.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Chip {
    /// MT7921 family; the Bluetooth core reports 0x7961.
    Mt7961,
    Mt7922,
    Mt7925,
    /// MT7927's Bluetooth core.
    Mt6639,
}

/// USB ids of MT6639 parts whose `dev_id` register reads 0 on some boards
/// (Linux `btmtk_mt6639_devs`). Only these get the zero-id fallback, so an
/// unrelated controller that reads 0 is still rejected.
const MT6639_USB_IDS: &[(u16, u16)] = &[
    (0x0489, 0xe13a), // ASUS ROG Crosshair X870E Hero
    (0x0489, 0xe0fa), // Lenovo Legion Pro 7 16ARX9
    (0x0489, 0xe10f), // Gigabyte Z790 AORUS MASTER X
    (0x0489, 0xe110), // MSI X870E Ace Max
    (0x0489, 0xe116), // TP-Link Archer TBE550E
    (0x13d3, 0x3588), // ASUS ROG STRIX X870E-E
];

impl Chip {
    /// Exact register value, as `btmtk_usb_setup` switches on it.
    pub const fn from_dev_id(dev_id: u32) -> Option<Self> {
        match dev_id {
            0x7961 => Some(Chip::Mt7961),
            0x7922 => Some(Chip::Mt7922),
            0x7925 => Some(Chip::Mt7925),
            0x6639 => Some(Chip::Mt6639),
            _ => None,
        }
    }

    pub const fn dev_id(self) -> u16 {
        match self {
            Chip::Mt7961 => 0x7961,
            Chip::Mt7922 => 0x7922,
            Chip::Mt7925 => 0x7925,
            Chip::Mt6639 => 0x6639,
        }
    }

    /// The `dev_id` to use when the register read 0 on this USB device.
    pub fn zero_dev_id_fallback(vendor: u16, product: u16) -> Option<u32> {
        MT6639_USB_IDS
            .contains(&(vendor, product))
            .then_some(0x6639)
    }

    /// The MT6639 image also carries sections for other subsystems; sending
    /// one of them hangs the chip until a power cut.
    pub const fn bluetooth_sections_only(self) -> bool {
        matches!(self, Chip::Mt6639)
    }
}

/// Firmware file name, e.g. `BT_RAM_CODE_MT7961_1_2_hdr.bin`.
#[derive(Clone, PartialEq, Eq)]
pub struct FirmwareName {
    buf: [u8; 48],
    len: usize,
}

impl FirmwareName {
    /// Same rule as Linux `btmtk_fw_get_filename`: the "1a" image is the
    /// MT7961 flavor bit, MT6639 uses "2", the last digit is
    /// `(fw_version & 0xff) + 1`.
    pub fn new(chip: Chip, fw_version: u32, fw_flavor: u32) -> Self {
        let mut name = Self {
            buf: [0; 48],
            len: 0,
        };
        let variant = match chip {
            Chip::Mt7961 if fw_flavor != 0 => "1a",
            Chip::Mt6639 => "2",
            _ => "1",
        };
        // Cannot fail: the longest name is 31 bytes.
        let _ = write!(
            name,
            "BT_RAM_CODE_MT{:04x}_{variant}_{:x}_hdr.bin",
            chip.dev_id(),
            (fw_version & 0xff) + 1
        );
        name
    }

    /// The name followed by a NUL, for C callers.
    pub fn to_c_bytes(&self) -> [u8; 49] {
        let mut out = [0; 49];
        out[..self.len].copy_from_slice(&self.buf[..self.len]);
        out
    }

    pub fn as_str(&self) -> &str {
        // Only ASCII is ever written.
        core::str::from_utf8(&self.buf[..self.len]).unwrap_or("")
    }
}

impl Write for FirmwareName {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        let end = self
            .len
            .checked_add(s.len())
            .filter(|&e| e <= self.buf.len())
            .ok_or(fmt::Error)?;
        self.buf[self.len..end].copy_from_slice(s.as_bytes());
        self.len = end;
        Ok(())
    }
}

impl fmt::Debug for FirmwareName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_match_shipped_firmware() {
        let mt7961 = Chip::from_dev_id(0x7961).unwrap();
        assert_eq!(
            FirmwareName::new(mt7961, 0x01, 0).as_str(),
            "BT_RAM_CODE_MT7961_1_2_hdr.bin"
        );
        assert_eq!(
            FirmwareName::new(mt7961, 0x01, 1).as_str(),
            "BT_RAM_CODE_MT7961_1a_2_hdr.bin"
        );
        let mt7922 = Chip::from_dev_id(0x7922).unwrap();
        assert_eq!(
            FirmwareName::new(mt7922, 0x00, 1).as_str(),
            "BT_RAM_CODE_MT7922_1_1_hdr.bin"
        );
    }

    #[test]
    fn unknown_dev_id() {
        assert_eq!(Chip::from_dev_id(0x7663), None);
        assert_eq!(Chip::from_dev_id(0x1_7961), None);
        assert_eq!(Chip::from_dev_id(0), None);
        assert_eq!(Chip::from_dev_id(0x1_6639), None);
    }

    #[test]
    fn mt7925_and_mt6639_names() {
        let mt7925 = Chip::from_dev_id(0x7925).unwrap();
        assert_eq!(mt7925.dev_id(), 0x7925);
        assert_eq!(
            FirmwareName::new(mt7925, 0x00, 1).as_str(),
            "BT_RAM_CODE_MT7925_1_1_hdr.bin"
        );
        let mt6639 = Chip::from_dev_id(0x6639).unwrap();
        assert_eq!(mt6639.dev_id(), 0x6639);
        assert_eq!(
            FirmwareName::new(mt6639, 0x00, 0).as_str(),
            "BT_RAM_CODE_MT6639_2_1_hdr.bin"
        );
        assert_eq!(
            FirmwareName::new(mt6639, 0x00, 1).as_str(),
            "BT_RAM_CODE_MT6639_2_1_hdr.bin"
        );
        assert!(mt6639.bluetooth_sections_only());
        assert!(!mt7925.bluetooth_sections_only());
        assert!(!Chip::Mt7961.bluetooth_sections_only());
    }

    #[test]
    fn zero_dev_id_fallback_only_for_known_mt6639_usb_ids() {
        assert_eq!(Chip::zero_dev_id_fallback(0x0489, 0xe110), Some(0x6639));
        assert_eq!(Chip::zero_dev_id_fallback(0x13d3, 0x3588), Some(0x6639));
        // MT7925 and MT7922 boards.
        assert_eq!(Chip::zero_dev_id_fallback(0x0489, 0xe111), None);
        assert_eq!(Chip::zero_dev_id_fallback(0x13d3, 0x3610), None);
        // Vendor/product swapped.
        assert_eq!(Chip::zero_dev_id_fallback(0xe110, 0x0489), None);
    }
}
