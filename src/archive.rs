//! Read the bootstrap INI from a Kuro v12 PAK using its verified index.
use crate::{
    crypto,
    macho::{bytes, u32_at, u64_at},
    pak::Pak,
};
use std::{
    fs::File,
    io::{Read, Seek, SeekFrom},
};

struct Cursor<'a> {
    data: &'a [u8],
    at: usize,
}
impl<'a> Cursor<'a> {
    fn take(&mut self, length: usize) -> Result<&'a [u8], String> {
        let value = bytes(self.data, self.at, length)?;
        self.at += length;
        Ok(value)
    }
    fn u32(&mut self) -> Result<u32, String> {
        Ok(u32::from_le_bytes(self.take(4)?.try_into().unwrap()))
    }
    fn u64(&mut self) -> Result<u64, String> {
        Ok(u64::from_le_bytes(self.take(8)?.try_into().unwrap()))
    }
    fn string(&mut self) -> Result<String, String> {
        let length = self.u32()? as i32;
        if length.unsigned_abs() > 65536 {
            return Err("oversized FString".into());
        }
        if length == 0 {
            return Ok(String::new());
        }
        if length > 0 {
            let data = self.take(length as usize)?;
            if data.last() != Some(&0) {
                return Err("unterminated FString".into());
            }
            return String::from_utf8(data[..data.len() - 1].to_vec()).map_err(|e| e.to_string());
        }
        let data = self.take(length.unsigned_abs() as usize * 2)?;
        if data[data.len() - 2..] != [0, 0] {
            return Err("unterminated UTF-16 FString".into());
        }
        let units: Vec<_> = data[..data.len() - 2]
            .chunks_exact(2)
            .map(|b| u16::from_le_bytes([b[0], b[1]]))
            .collect();
        String::from_utf16(&units).map_err(|e| e.to_string())
    }
}

fn read_region(pak: &Pak, offset: u64, length: usize) -> Result<Vec<u8>, String> {
    if length > 16 * 1024 * 1024 {
        return Err("bootstrap region exceeds 16 MiB".into());
    }
    let mut file = File::open(&pak.path).map_err(|e| e.to_string())?;
    let size = file.metadata().map_err(|e| e.to_string())?.len();
    if offset
        .checked_add(length as u64)
        .is_none_or(|end| end > size)
    {
        return Err("bootstrap range exceeds PAK".into());
    }
    file.seek(SeekFrom::Start(offset))
        .map_err(|e| e.to_string())?;
    let mut data = vec![0; length];
    file.read_exact(&mut data).map_err(|e| e.to_string())?;
    Ok(data)
}

pub fn public_config(pak: &Pak, key: &[u8; 32]) -> Result<String, String> {
    if pak.version != 12 {
        return Err("bootstrap extraction currently requires Kuro PAK v12".into());
    }
    let encrypted = pak.index()?;
    if !pak.verify_index(&encrypted, key)? {
        return Err("bootstrap index hash mismatch".into());
    }
    let index = crypto::decrypt(key, &encrypted)?;
    let mut cursor = Cursor {
        data: &index,
        at: 0,
    };
    let mount = cursor.string()?;
    cursor.take(12)?; // entry count and path-hash seed
    if cursor.u32()? != 1 {
        return Err("missing path-hash index".into());
    }
    cursor.take(36)?;
    if cursor.u32()? != 1 {
        return Err("missing full directory index".into());
    }
    let directory_offset = cursor.u64()?;
    let directory_size = usize::try_from(cursor.u64()?).map_err(|_| "directory too large")?;
    let hash = cursor.take(20)?;
    let encoded_size = cursor.u32()? as usize;
    let encoded = cursor.take(encoded_size)?;
    let encrypted = read_region(pak, directory_offset, directory_size.next_multiple_of(16))?;
    let mut directory = crypto::decrypt(key, &encrypted)?;
    directory.truncate(directory_size);
    if crypto::sha1(&directory)?.as_slice() != hash {
        return Err("directory index hash mismatch".into());
    }
    let mut cursor = Cursor {
        data: &directory,
        at: 0,
    };
    let count = cursor.u32()?;
    if count > directory.len() as u32 / 8 {
        return Err("invalid directory count".into());
    }
    for _ in 0..count {
        let name = cursor.string()?;
        let files = cursor.u32()?;
        if files > directory.len() as u32 / 8 {
            return Err("invalid file count".into());
        }
        for _ in 0..files {
            let filename = cursor.string()?;
            let location = cursor.u32()? as i32;
            let full_path = format!("{mount}{name}{filename}");
            if full_path != "../../../Client/Config/Kuro/KuroPublicConfig.ini" {
                continue;
            }
            if location < 0 {
                return Err("bootstrap entry is not in encoded table".into());
            }
            let mut entry = Cursor {
                data: encoded,
                at: location as usize,
            };
            let flags = entry.u32()?;
            entry.take(1)?; // Kuro v12 additional flags
            entry.take(if flags & (1 << 29) != 0 { 4 } else { 8 })?;
            let offset = if flags & (1 << 31) != 0 {
                entry.u32()? as u64
            } else {
                entry.u64()?
            };
            return read_config_entry(pak, offset, key);
        }
    }
    Err("KuroPublicConfig.ini was not found in bootstrap PAK".into())
}

fn read_config_entry(pak: &Pak, offset: u64, key: &[u8; 32]) -> Result<String, String> {
    let header = read_region(pak, offset, 53)?;
    let compressed = u64_at(&header, 8)?;
    let size = u64_at(&header, 16)?;
    if size > 1024 * 1024 || compressed > 1024 * 1024 {
        return Err("oversized bootstrap INI".into());
    }
    let method = u32_at(&header, 24)?;
    let (blocks, flags) = if method == 0 {
        (vec![(53, compressed + 53)], header[48])
    } else {
        let count = u32_at(&header, 48)? as usize;
        if count == 0 || count > 32 {
            return Err("invalid bootstrap compression block count".into());
        }
        let header = read_region(pak, offset, 57 + count * 16)?;
        let blocks = (0..count)
            .map(|i| Ok((u64_at(&header, 52 + i * 16)?, u64_at(&header, 60 + i * 16)?)))
            .collect::<Result<Vec<_>, String>>()?;
        (blocks, header[52 + count * 16])
    };
    let limit = match flags & 12 {
        0 => u64::MAX,
        8 => 2048,
        _ => 2 * 1024 * 1024,
    };
    let mut output = Vec::new();
    let mut consumed = 0u64;
    for (start, end) in blocks {
        let length = end.checked_sub(start).ok_or("invalid block range")?;
        if end > compressed + 4096 {
            return Err("invalid bootstrap block offset".into());
        }
        let length = usize::try_from(length).map_err(|_| "block too large")?;
        let mut data = read_region(
            pak,
            offset.checked_add(start).ok_or("block offset overflow")?,
            length.next_multiple_of(16),
        )?;
        if flags & 1 != 0 {
            let prefix = data.len().min(limit.saturating_sub(consumed) as usize);
            if prefix > 0 {
                let decrypted = crypto::decrypt(key, &data[..prefix])?;
                data[..prefix].copy_from_slice(&decrypted);
            }
        }
        consumed += data.len() as u64;
        data.truncate(length);
        match method {
            0 => output.extend_from_slice(&data),
            2 => {
                let mut decoder = flate2::read::ZlibDecoder::new(data.as_slice()).take(size + 1);
                decoder
                    .read_to_end(&mut output)
                    .map_err(|e| e.to_string())?;
            }
            _ => return Err(format!("unsupported bootstrap compression method {method}")),
        }
        if output.len() > size as usize {
            return Err("bootstrap decompression exceeds declared size".into());
        }
    }
    if output.len() != size as usize {
        return Err("bootstrap size mismatch".into());
    }
    String::from_utf8(output).map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn fstrings_reject_truncation_and_support_unicode() {
        let data = [0xfe, 0xff, 0xff, 0xff, 0x2d, 0x4e, 0, 0];
        assert_eq!(Cursor { data: &data, at: 0 }.string().unwrap(), "中");
        assert!(
            Cursor {
                data: &data[..7],
                at: 0
            }
            .string()
            .is_err()
        );
        assert!(
            Cursor {
                data: &[255; 4],
                at: 0
            }
            .string()
            .is_err()
        );
    }
}
