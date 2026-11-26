//! Supported PCIe Wi-Fi chips.

pub const PCI_VENDOR_MEDIATEK: u16 = 0x14c3;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Family {
    /// MT7921 / MT7922: Connac2 MCU interface (mt7921 in Linux, mwx(4) in OpenBSD).
    Connac2,
    /// MT7925 / MT7927: Connac3 descriptors, unified MCU commands only
    /// (mt7925 in Linux).
    Connac3,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Chip {
    Mt7921,
    Mt7922,
    Mt7925,
    /// Filogic 380; its Wi-Fi core is the MT6639, whose firmware it loads.
    Mt7927,
}

/// Firmware images, by the names they are embedded under.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Firmware {
    pub rom_patch: &'static str,
    pub ram: &'static str,
}

impl Chip {
    pub const fn family(self) -> Family {
        match self {
            Chip::Mt7921 | Chip::Mt7922 => Family::Connac2,
            Chip::Mt7925 | Chip::Mt7927 => Family::Connac3,
        }
    }

    pub const fn firmware(self) -> Firmware {
        match self {
            Chip::Mt7921 => Firmware {
                rom_patch: "mwx-mt7961_patch_mcu_1_2_hdr",
                ram: "mwx-mt7961_ram_code_1",
            },
            Chip::Mt7922 => Firmware {
                rom_patch: "mwx-mt7922_patch_mcu_1_1_hdr",
                ram: "mwx-mt7922_ram_code_1",
            },
            Chip::Mt7925 => Firmware {
                rom_patch: "WIFI_MT7925_PATCH_MCU_1_1_hdr.bin",
                ram: "WIFI_RAM_CODE_MT7925_1_1.bin",
            },
            Chip::Mt7927 => Firmware {
                rom_patch: "WIFI_MT6639_PATCH_MCU_2_1_hdr.bin",
                ram: "WIFI_RAM_CODE_MT6639_2_1.bin",
            },
        }
    }

    /// Two MAC bands (2.4 GHz on band 0, 5/6 GHz on band 1) that the
    /// driver addresses explicitly in BSS records, ROC and the TXD.
    pub const fn dbdc(self) -> bool {
        matches!(self, Chip::Mt7927)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChipDesc {
    pub pci_device: u16,
    pub chip: Chip,
    pub name: &'static str,
}

pub static CHIPS: &[ChipDesc] = &[
    ChipDesc {
        pci_device: 0x7961,
        chip: Chip::Mt7921,
        name: "MT7921",
    },
    ChipDesc {
        pci_device: 0x0608,
        chip: Chip::Mt7921,
        name: "MT7921K (RZ608)",
    },
    ChipDesc {
        pci_device: 0x7922,
        chip: Chip::Mt7922,
        name: "MT7922",
    },
    // RZ616 is an MT7922; Linux mt7921e loads the MT7922 firmware for it.
    ChipDesc {
        pci_device: 0x0616,
        chip: Chip::Mt7922,
        name: "MT7922 (RZ616)",
    },
    ChipDesc {
        pci_device: 0x7925,
        chip: Chip::Mt7925,
        name: "MT7925",
    },
    ChipDesc {
        pci_device: 0x0717,
        chip: Chip::Mt7925,
        name: "MT7925 (RZ717)",
    },
    ChipDesc {
        pci_device: 0x7927,
        chip: Chip::Mt7927,
        name: "MT7927",
    },
    ChipDesc {
        pci_device: 0x6639,
        chip: Chip::Mt7927,
        name: "MT7927 (MT6639)",
    },
    ChipDesc {
        pci_device: 0x0738,
        chip: Chip::Mt7927,
        name: "MT7927 (RZ738)",
    },
];

pub fn lookup_pci(vendor: u16, device: u16) -> Option<&'static ChipDesc> {
    if vendor != PCI_VENDOR_MEDIATEK {
        return None;
    }
    CHIPS.iter().find(|c| c.pci_device == device)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rz616_uses_mt7922_firmware() {
        let desc = lookup_pci(PCI_VENDOR_MEDIATEK, 0x0616).unwrap();
        assert_eq!(desc.chip.firmware().ram, "mwx-mt7922_ram_code_1");
        assert_eq!(desc.chip.family(), Family::Connac2);
    }

    #[test]
    fn rejects_other_vendors_and_devices() {
        assert!(lookup_pci(0x8086, 0x7961).is_none());
        assert!(lookup_pci(PCI_VENDOR_MEDIATEK, 0x7928).is_none());
    }

    #[test]
    fn connac3_chips() {
        for (device, chip) in [
            (0x7925, Chip::Mt7925),
            (0x0717, Chip::Mt7925),
            (0x7927, Chip::Mt7927),
            (0x6639, Chip::Mt7927),
            (0x0738, Chip::Mt7927),
        ] {
            let desc = lookup_pci(PCI_VENDOR_MEDIATEK, device).unwrap();
            assert_eq!((desc.chip, desc.chip.family()), (chip, Family::Connac3));
        }
        assert_eq!(Chip::Mt7927.firmware().ram, "WIFI_RAM_CODE_MT6639_2_1.bin");
        assert!(Chip::Mt7927.dbdc() && !Chip::Mt7925.dbdc());
    }
}
