//! Safe, disk-backed firmware preflight helpers.

use md5::{Digest, Md5};
use std::fs::{File, OpenOptions};
use std::io::{self, Cursor, Read, Seek, SeekFrom, Write};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

static NEXT_TEMP_ID: AtomicU64 = AtomicU64::new(0);
const LZ4_FRAME_MAGIC: [u8; 4] = [0x04, 0x22, 0x4d, 0x18];
const LZ4_FRAME_HEADER_LEN: usize = 15;

/// A validated payload staged on disk so large firmware images are never held
/// in memory and every archive member can be checked before the first write.
#[derive(Debug)]
pub struct TempPayload {
    path: PathBuf,
    len: u64,
}

impl TempPayload {
    pub fn prepare<R: Read>(
        reader: &mut R,
        max_output_bytes: u64,
        decompress_lz4_frame: bool,
        label: &str,
    ) -> Result<Self, String> {
        let (path, mut output) = create_temp_file()?;
        let result = if decompress_lz4_frame {
            decompress_frame_to(reader, &mut output, max_output_bytes)
        } else {
            copy_bounded(reader, &mut output, max_output_bytes)
        };

        match result {
            Ok(len) if len > 0 => {
                if let Err(error) = output.flush() {
                    drop(output);
                    let _ = std::fs::remove_file(&path);
                    return Err(format!("Flush staged {label}: {error}"));
                }
                if let Err(error) = output.sync_all() {
                    drop(output);
                    let _ = std::fs::remove_file(&path);
                    return Err(format!("Sync staged {label}: {error}"));
                }
                drop(output);
                Ok(Self { path, len })
            }
            Ok(_) => {
                drop(output);
                let _ = std::fs::remove_file(&path);
                Err(format!("{label}: empty payload is not flashable"))
            }
            Err(error) => {
                drop(output);
                let _ = std::fs::remove_file(&path);
                Err(format!("{label}: {error}"))
            }
        }
    }

    pub fn len(&self) -> u64 {
        self.len
    }

    pub fn open(&self) -> Result<File, String> {
        File::open(&self.path).map_err(|e| format!("Open staged payload: {e}"))
    }
}

impl Drop for TempPayload {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

fn create_temp_file() -> Result<(PathBuf, File), String> {
    // /tmp is often tmpfs on small Linux devices. Prefer the current working
    // directory (normally the disk-backed project directory) unless overridden.
    let dir = std::env::var_os("RODIN_TEMP_DIR")
        .map(PathBuf::from)
        .or_else(|| std::env::current_dir().ok())
        .unwrap_or_else(std::env::temp_dir);
    for _ in 0..100 {
        let id = NEXT_TEMP_ID.fetch_add(1, Ordering::Relaxed);
        let path = dir.join(format!(
            "rodin-preflight-{}-{id}.tmp",
            std::process::id()
        ));
        let mut options = OpenOptions::new();
        options.write(true).read(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        match options.open(&path) {
            Ok(file) => return Ok((path, file)),
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(error) => return Err(format!("Create temporary preflight file: {error}")),
        }
    }
    Err("Could not allocate a unique temporary preflight file".to_string())
}

fn copy_bounded<R: Read, W: Write>(
    reader: &mut R,
    writer: &mut W,
    max_bytes: u64,
) -> Result<u64, String> {
    let mut buffer = [0u8; 128 * 1024];
    let mut total = 0u64;
    loop {
        let count = reader.read(&mut buffer).map_err(|e| format!("Read payload: {e}"))?;
        if count == 0 {
            break;
        }
        total = total
            .checked_add(count as u64)
            .ok_or_else(|| "Payload size overflow".to_string())?;
        if total > max_bytes {
            return Err(format!(
                "payload is larger than PIT partition capacity ({max_bytes} bytes)"
            ));
        }
        writer.write_all(&buffer[..count]).map_err(|e| format!("Write staged payload: {e}"))?;
    }
    Ok(total)
}

/// Reads and validates the strict LZ4 frame header used by Odin firmware.
/// The frame must advertise its uncompressed content size and independent
/// blocks so the output can be bounded before decompression starts.
fn read_lz4_frame_header<R: Read>(reader: &mut R) -> Result<([u8; LZ4_FRAME_HEADER_LEN], u64), String> {
    let mut header = [0u8; LZ4_FRAME_HEADER_LEN];
    reader.read_exact(&mut header).map_err(|e| format!("Truncated LZ4 frame header: {e}"))?;

    if header[..4] != LZ4_FRAME_MAGIC {
        return Err("invalid LZ4 frame magic (expected standard frame format)".to_string());
    }

    let flags = header[4];
    let version = flags >> 6;
    if version != 0b01 {
        return Err(format!("unsupported LZ4 frame version bits: {version:02b}"));
    }
    if flags & 0x20 == 0 {
        return Err("Odin LZ4 frame must use independent blocks".to_string());
    }
    if flags & 0x10 != 0 {
        return Err("Odin LZ4 frame block checksums are not supported".to_string());
    }
    if flags & 0x08 == 0 {
        return Err("Odin LZ4 frame is missing its content-size field".to_string());
    }
    if flags & 0x02 != 0 {
        return Err("LZ4 frame has a reserved FLG bit set".to_string());
    }
    if flags & 0x01 != 0 {
        return Err("Odin LZ4 frame dictionary IDs are not supported".to_string());
    }

    let block_descriptor = header[5];
    let block_max_code = (block_descriptor >> 4) & 0x07;
    if !(4..=7).contains(&block_max_code) || block_descriptor & 0x8f != 0 {
        return Err("invalid or unsupported LZ4 frame block descriptor".to_string());
    }

    let content_size = u64::from_le_bytes(
        header[6..14]
            .try_into()
            .map_err(|_| "invalid LZ4 content-size field".to_string())?,
    );
    Ok((header, content_size))
}

struct TailReader<R> {
    inner: R,
    tail: [u8; 8],
    len: usize,
}

impl<R> TailReader<R> {
    fn new(inner: R) -> Self {
        Self { inner, tail: [0; 8], len: 0 }
    }

    fn tail(&self) -> &[u8] {
        &self.tail[..self.len]
    }
}

impl<R: Read> Read for TailReader<R> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let count = self.inner.read(buffer)?;
        for byte in &buffer[..count] {
            if self.len < self.tail.len() {
                self.tail[self.len] = *byte;
                self.len += 1;
            } else {
                self.tail.copy_within(1.., 0);
                self.tail[7] = *byte;
            }
        }
        Ok(count)
    }
}

fn decompress_frame_to<R: Read, W: Write>(
    reader: &mut R,
    writer: &mut W,
    max_output_bytes: u64,
) -> Result<u64, String> {
    let (header, advertised_size) = read_lz4_frame_header(reader)?;
    if advertised_size > max_output_bytes {
        return Err(format!(
            "LZ4 advertised output ({advertised_size} bytes) exceeds PIT partition capacity ({max_output_bytes} bytes)"
        ));
    }

    let tracked = TailReader::new(reader);
    let chained = Cursor::new(header).chain(tracked);
    let mut decoder = lz4_flex::frame::FrameDecoder::new(chained);
    let actual_size = copy_bounded(&mut decoder, writer, max_output_bytes)?;
    let (header_cursor, tracked) = decoder.into_inner().into_inner();
    drop(header_cursor);

    if actual_size != advertised_size {
        return Err(format!(
            "LZ4 content-size mismatch: header advertises {advertised_size} bytes, decoded {actual_size} bytes"
        ));
    }

    // lz4_flex 0.11 treats an unexpected EOF while reading the 4-byte block
    // header as stream EOF. Explicitly require the frame end marker so a
    // truncated frame cannot pass merely because its decoded byte count matches.
    let trailer_len = if header[4] & 0x04 != 0 { 8 } else { 4 };
    let tail = tracked.tail();
    if tail.len() < trailer_len {
        return Err("truncated LZ4 frame: missing end marker".to_string());
    }
    let marker_start = tail.len() - trailer_len;
    if tail[marker_start..marker_start + 4] != [0, 0, 0, 0] {
        return Err("invalid or missing LZ4 frame end marker".to_string());
    }

    Ok(actual_size)
}

/// Verify the Samsung tar.md5 footer and return the exact TAR payload length.
/// The hash is 32 ASCII hexadecimal characters after the final NUL separator;
/// the digest covers the TAR bytes before that separator.
pub fn verify_tar_md5<R: Read + Seek>(reader: &mut R) -> Result<u64, String> {
    let file_size = reader
        .seek(SeekFrom::End(0))
        .map_err(|e| format!("Seek tar.md5 end: {e}"))?;
    if file_size < 34 {
        return Err("tar.md5 is too small to contain a TAR and MD5 footer".to_string());
    }

    let tail_len = file_size.min(512) as usize;
    reader
        .seek(SeekFrom::End(-(tail_len as i64)))
        .map_err(|e| format!("Seek tar.md5 footer: {e}"))?;
    let mut tail = vec![0u8; tail_len];
    reader
        .read_exact(&mut tail)
        .map_err(|e| format!("Read tar.md5 footer: {e}"))?;

    let separator = tail
        .iter()
        .rposition(|byte| *byte == 0)
        .ok_or_else(|| "tar.md5 footer is missing its NUL separator".to_string())?;
    let footer = &tail[separator + 1..];
    if !footer.is_ascii() {
        return Err("tar.md5 footer contains non-ASCII bytes".to_string());
    }
    let footer_text = String::from_utf8_lossy(footer);
    let footer_line = footer_text.lines().last().unwrap_or_default();
    let checksum_text = footer_line.as_bytes();
    if checksum_text.len() < 32
        || !checksum_text[..32].iter().all(|byte| byte.is_ascii_hexdigit())
    {
        return Err("tar.md5 final footer line must begin with 32 ASCII hexadecimal characters".to_string());
    }

    let mut expected = [0u8; 16];
    for index in 0..16 {
        let pair = std::str::from_utf8(&checksum_text[index * 2..index * 2 + 2])
            .map_err(|_| "invalid non-ASCII MD5 footer".to_string())?;
        expected[index] = u8::from_str_radix(pair, 16)
            .map_err(|_| "invalid hexadecimal MD5 footer".to_string())?;
    }

    // The final NUL is the separator immediately following the TAR payload.
    let payload_len = file_size - tail_len as u64 + separator as u64;
    if payload_len == 0 {
        return Err("tar.md5 contains an empty TAR payload".to_string());
    }

    reader
        .seek(SeekFrom::Start(0))
        .map_err(|e| format!("Rewind tar.md5: {e}"))?;
    let mut limited = reader.take(payload_len);
    let mut hasher = Md5::new();
    let mut buffer = [0u8; 128 * 1024];
    let mut hashed = 0u64;
    loop {
        let count = limited
            .read(&mut buffer)
            .map_err(|e| format!("Hash tar.md5 payload: {e}"))?;
        if count == 0 {
            break;
        }
        hasher.input(&buffer[..count]);
        hashed += count as u64;
    }
    if hashed != payload_len {
        return Err("tar.md5 payload ended before its declared length".to_string());
    }

    let actual = hasher.result();
    if actual.as_slice() != expected.as_slice() {
        return Err(format!(
            "tar.md5 checksum mismatch: expected {}, got {}",
            hex_lower(&expected),
            hex_lower(actual.as_slice())
        ));
    }

    Ok(payload_len)
}

fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        output.push(HEX[(byte >> 4) as usize] as char);
        output.push(HEX[(byte & 0x0f) as usize] as char);
    }
    output
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_supported_odin_lz4_header() {
        let mut header = [0u8; LZ4_FRAME_HEADER_LEN];
        header[..4].copy_from_slice(&LZ4_FRAME_MAGIC);
        header[4] = 0x68; // version 01, independent blocks, content size
        header[5] = 0x40; // 64 KiB maximum blocks
        header[6..14].copy_from_slice(&1234u64.to_le_bytes());
        let (parsed, size) = read_lz4_frame_header(&mut Cursor::new(header)).unwrap();
        assert_eq!(parsed, header);
        assert_eq!(size, 1234);
    }

    #[test]
    fn rejects_lz4_without_content_size_or_independent_blocks() {
        let mut header = [0u8; LZ4_FRAME_HEADER_LEN];
        header[..4].copy_from_slice(&LZ4_FRAME_MAGIC);
        header[4] = 0x40;
        header[5] = 0x40;
        assert!(read_lz4_frame_header(&mut Cursor::new(header)).is_err());

        header[4] = 0x48; // content size, but no independent-block flag
        assert!(read_lz4_frame_header(&mut Cursor::new(header)).is_err());
    }

    #[test]
    fn verifies_samsung_md5_footer_and_rejects_mismatch() {
        let tar_bytes = b"small tar test payload";
        let mut hasher = Md5::new();
        hasher.input(tar_bytes);
        let digest = hasher.result();
        let mut package = tar_bytes.to_vec();
        package.push(0);
        package.extend_from_slice(hex_lower(digest.as_slice()).as_bytes());

        let mut reader = Cursor::new(package.clone());
        assert_eq!(verify_tar_md5(&mut reader).unwrap(), tar_bytes.len() as u64);

        package[0] ^= 1;
        let mut reader = Cursor::new(package);
        assert!(verify_tar_md5(&mut reader).unwrap_err().contains("checksum mismatch"));
    }

    #[test]
    fn verifies_last_md5_footer_line_with_trailing_newline() {
        let tar_bytes = vec![b't'; 700];
        let mut hasher = Md5::new();
        hasher.input(&tar_bytes);
        let digest = hasher.result();
        let mut package = tar_bytes.clone();
        package.push(0);
        package.extend_from_slice(b"Samsung package footer metadata\n");
        package.extend_from_slice(hex_lower(digest.as_slice()).as_bytes());
        package.push(b'\n');

        let mut reader = Cursor::new(package);
        assert_eq!(verify_tar_md5(&mut reader).unwrap(), tar_bytes.len() as u64);
    }

    #[test]
    fn malformed_non_ascii_md5_footer_returns_error_without_panicking() {
        let mut package = b"tar-data\0".to_vec();
        package.extend_from_slice(&[0xff; 32]);
        assert!(verify_tar_md5(&mut Cursor::new(package)).is_err());
    }

    #[test]
    fn decodes_a_real_lz4_frame_with_advertised_content_size() {
        use lz4_flex::frame::{BlockMode, FrameEncoder, FrameInfo};
        let original = b"Rodin frame preflight test data";
        let info = FrameInfo::new()
            .content_size(Some(original.len() as u64))
            .block_mode(BlockMode::Independent);
        let mut encoder = FrameEncoder::with_frame_info(info, Vec::new());
        encoder.write_all(original).unwrap();
        let compressed = encoder.finish().unwrap();

        let mut source = Cursor::new(compressed);
        let staged = TempPayload::prepare(&mut source, 1024, true, "lz4 test").unwrap();
        let mut decoded = Vec::new();
        staged.open().unwrap().read_to_end(&mut decoded).unwrap();
        assert_eq!(decoded, original);
    }

    #[test]
    fn rejects_lz4_frame_truncated_before_end_marker() {
        use lz4_flex::frame::{BlockMode, FrameEncoder, FrameInfo};
        let original = b"truncated frame test";
        let info = FrameInfo::new()
            .content_size(Some(original.len() as u64))
            .block_mode(BlockMode::Independent);
        let mut encoder = FrameEncoder::with_frame_info(info, Vec::new());
        encoder.write_all(original).unwrap();
        let mut compressed = encoder.finish().unwrap();
        let trailer_len = if compressed[4] & 0x04 != 0 { 8 } else { 4 };
        compressed.truncate(compressed.len() - trailer_len);

        let mut source = Cursor::new(compressed);
        let error = TempPayload::prepare(&mut source, 1024, true, "truncated test")
            .unwrap_err();
        assert!(error.contains("end marker"));
    }

    #[test]
    fn staged_payload_is_bounded_and_removed_on_drop() {
        let mut source = Cursor::new(b"12345".to_vec());
        assert!(TempPayload::prepare(&mut source, 4, false, "test").is_err());

        let mut source = Cursor::new(b"1234".to_vec());
        let staged = TempPayload::prepare(&mut source, 4, false, "test").unwrap();
        assert_eq!(staged.len(), 4);
        let path = staged.path.clone();
        assert!(path.exists());
        drop(staged);
        assert!(!path.exists());
    }
}
