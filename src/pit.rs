//! PIT (Partition Information Table) parsing.

use std::io::{Cursor, Read};

/// Samsung PIT device types whose block size is defined by the format.
pub const DEVICE_TYPE_MMC: i32 = 2;
pub const DEVICE_TYPE_UFS: i32 = 8;
pub const MMC_BLOCK_SIZE_BYTES: u64 = 512;
pub const UFS_BLOCK_SIZE_BYTES: u64 = 4096;

// ─── PIT parsing ────────────────────────────────────────────────────────────

#[derive(Debug)]
pub struct PitEntry {
    pub binary_type: i32,
    pub device_type: i32,
    pub partition_id: i32,
    #[allow(dead_code)]
    pub attributes: i32,
    #[allow(dead_code)]
    pub update_attributes: i32,
    /// Starting block address from the PIT entry.
    pub block_offset: i32,
    /// Number of blocks occupied by the partition.
    pub block_count: i32,
    #[allow(dead_code)]
    pub file_offset: i32,
    #[allow(dead_code)]
    pub file_size: i32,
    pub partition: String,
    pub file_name: String,
    #[allow(dead_code)]
    pub delta_name: String,
}

impl PitEntry {
    /// Returns the byte size of a block for supported storage device types.
    ///
    /// Unknown, OneNAND, File, and aggregate device types deliberately return
    /// None: their block size must not be guessed.
    pub fn block_size_bytes(&self) -> Option<u64> {
        match self.device_type {
            DEVICE_TYPE_MMC => Some(MMC_BLOCK_SIZE_BYTES),
            DEVICE_TYPE_UFS => Some(UFS_BLOCK_SIZE_BYTES),
            _ => None,
        }
    }

    /// Returns partition capacity in bytes when the device type is supported.
    pub fn partition_size_bytes(&self) -> Option<u64> {
        let blocks = u64::try_from(self.block_count).ok()?;
        blocks.checked_mul(self.block_size_bytes()?)
    }

    /// Returns the partition start offset in bytes when supported.
    pub fn block_offset_bytes(&self) -> Option<u64> {
        let offset = u64::try_from(self.block_offset).ok()?;
        offset.checked_mul(self.block_size_bytes()?)
    }
}

#[derive(Debug)]
pub struct PitData {
    pub entries: Vec<PitEntry>,
}

impl PitData {
    pub fn parse(buf: &[u8]) -> Result<Self, String> {
        let mut cursor = Cursor::new(buf);
        let magic = read_le32(&mut cursor)?;
        if magic != 0x12349876 {
            return Err(format!("PIT magic mismatch: 0x{:08X}", magic));
        }
        let num_entries = usize::try_from(read_le32(&mut cursor)?)
            .map_err(|_| "Invalid negative PIT entry count".to_string())?;
        // Extra header fields (matches Thor)
        let _unknown = read_ascii_string(&mut cursor, 8)?;
        let _project = read_ascii_string(&mut cursor, 8)?;
        let _reserved = read_le32(&mut cursor)?;

        const PIT_ENTRY_BYTES: usize = 132;
        let remaining = buf.len().saturating_sub(cursor.position() as usize);
        if num_entries > remaining / PIT_ENTRY_BYTES {
            return Err(format!(
                "PIT entry count {} exceeds available data ({} bytes)",
                num_entries, remaining
            ));
        }
        let mut entries = Vec::with_capacity(num_entries);
        for _ in 0..num_entries {
            let entry = PitEntry {
                binary_type: read_le32(&mut cursor)?,
                device_type: read_le32(&mut cursor)?,
                partition_id: read_le32(&mut cursor)?,
                attributes: read_le32(&mut cursor)?,
                update_attributes: read_le32(&mut cursor)?,
                block_offset: read_le32(&mut cursor)?,
                block_count: read_le32(&mut cursor)?,
                file_offset: read_le32(&mut cursor)?,
                file_size: read_le32(&mut cursor)?,
                partition: read_ascii_string(&mut cursor, 32)?,
                file_name: read_ascii_string(&mut cursor, 32)?,
                delta_name: read_ascii_string(&mut cursor, 32)?,
            };
            entries.push(entry);
        }
        Ok(PitData { entries })
    }

    pub fn find_by_filename(&self, filename: &str) -> Option<&PitEntry> {
        self.entries
            .iter()
            .find(|entry| entry.file_name.eq_ignore_ascii_case(filename))
    }

    pub fn find_by_partition(&self, partition: &str) -> Option<&PitEntry> {
        self.entries
            .iter()
            .find(|entry| entry.partition.eq_ignore_ascii_case(partition))
    }
}

// ─── Helpers ────────────────────────────────────────────────────────────────

pub fn read_le32(cursor: &mut Cursor<&[u8]>) -> Result<i32, String> {
    let mut buf = [0u8; 4];
    cursor.read_exact(&mut buf).map_err(|e| format!("Read: {}", e))?;
    Ok(i32::from_le_bytes(buf))
}

pub fn read_ascii_string(cursor: &mut Cursor<&[u8]>, len: usize) -> Result<String, String> {
    let mut buf = vec![0u8; len];
    cursor.read_exact(&mut buf).map_err(|e| format!("Read: {}", e))?;
    let end = buf.iter().position(|&b| b == 0).unwrap_or(len);
    Ok(String::from_utf8_lossy(&buf[..end]).to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(device_type: i32, block_offset: i32, block_count: i32) -> PitEntry {
        PitEntry {
            binary_type: 0,
            device_type,
            partition_id: 0,
            attributes: 0,
            update_attributes: 0,
            block_offset,
            block_count,
            file_offset: 0,
            file_size: 0,
            partition: "TEST".to_string(),
            file_name: "test.img".to_string(),
            delta_name: String::new(),
        }
    }

    #[test]
    fn computes_mmc_capacity_and_offset_using_512_byte_blocks() {
        let item = entry(DEVICE_TYPE_MMC, 10, 20);
        assert_eq!(item.block_size_bytes(), Some(512));
        assert_eq!(item.partition_size_bytes(), Some(10_240));
        assert_eq!(item.block_offset_bytes(), Some(5_120));
    }

    #[test]
    fn computes_ufs_capacity_and_offset_using_4096_byte_blocks() {
        let item = entry(DEVICE_TYPE_UFS, 62_744, 16_384);
        assert_eq!(item.block_size_bytes(), Some(4096));
        assert_eq!(item.partition_size_bytes(), Some(67_108_864));
        assert_eq!(item.block_offset_bytes(), Some(256_999_424));
    }

    #[test]
    fn a55_ufs_partition_sizes_match_real_pit_block_counts() {
        let cases = [
            ("BOOT_A", 16_384, 67_108_864),
            ("INIT_BOOT_A", 4_096, 16_777_216),
            ("VENDOR_BOOT_A", 16_384, 67_108_864),
            ("SUPER", 3_276_800, 13_421_772_800),
            ("PRISM_A", 204_800, 838_860_800),
        ];

        for (name, blocks, expected_bytes) in cases {
            let item = entry(DEVICE_TYPE_UFS, 0, blocks);
            assert_eq!(
                item.partition_size_bytes(),
                Some(expected_bytes),
                "incorrect UFS capacity for {name}"
            );
        }
    }

    #[test]
    fn unsupported_device_types_do_not_guess_block_size() {
        for device_type in [0, 1, 3, 99] {
            let item = entry(device_type, 10, 20);
            assert_eq!(item.block_size_bytes(), None);
            assert_eq!(item.partition_size_bytes(), None);
            assert_eq!(item.block_offset_bytes(), None);
        }
    }

    #[test]
    fn parser_rejects_entry_count_larger_than_available_data() {
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&0x12349876i32.to_le_bytes());
        bytes.extend_from_slice(&1i32.to_le_bytes());
        bytes.extend_from_slice(&[0u8; 8]);
        bytes.extend_from_slice(&[0u8; 8]);
        bytes.extend_from_slice(&0i32.to_le_bytes());
        let error = PitData::parse(&bytes).unwrap_err();
        assert!(error.contains("exceeds available data"));
    }

    #[test]
    fn filename_and_partition_lookups_are_case_insensitive() {
        let pit = PitData {
            entries: vec![entry(DEVICE_TYPE_MMC, 0, 1)],
        };
        assert!(pit.find_by_filename("TEST.IMG").is_some());
        assert!(pit.find_by_partition("test").is_some());
    }

    #[test]
    fn negative_pit_sizes_are_rejected() {
        let item = entry(DEVICE_TYPE_UFS, -1, 20);
        assert_eq!(item.block_offset_bytes(), None);
        let item = entry(DEVICE_TYPE_UFS, 1, -20);
        assert_eq!(item.partition_size_bytes(), None);
    }
}
