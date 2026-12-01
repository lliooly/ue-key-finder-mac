use crate::{
    crypto,
    macho::{u32_at, u64_at},
};
use std::{
    fs::File,
    io::{Read, Seek, SeekFrom},
    path::{Path, PathBuf},
};

const MAGIC: [u8; 4] = 0x5a6f12e1u32.to_le_bytes();
const MAX_INDEX_SIZE: u64 = 256 * 1024 * 1024;

pub struct Pak {
    pub path: PathBuf,
    pub version: u32,
    pub encrypted: bool,
    pub index_offset: u64,
    pub index_size: usize,
    pub guid: [u8; 16],
    hash: [u8; 20],
}

impl Pak {
    pub fn read(path: &Path) -> Result<Self, String> {
        let mut file = File::open(path).map_err(|e| format!("{}: {e}", path.display()))?;
        let size = file.metadata().map_err(|e| e.to_string())?.len();
        let tail_size = size.min(4096) as usize;
        file.seek(SeekFrom::End(-(tail_size as i64)))
            .map_err(|e| e.to_string())?;
        let mut tail = vec![0; tail_size];
        file.read_exact(&mut tail).map_err(|e| e.to_string())?;
        let position = (17..tail.len().saturating_sub(43))
            .rev()
            .find(|&position| {
                if tail[position..position + 4] != MAGIC {
                    return false;
                }
                let version = u32_at(&tail, position + 4).unwrap();
                let footer_size = match version {
                    7 => 61,
                    8 => 221,
                    9 => 222,
                    10..=12 => 221,
                    _ => return false,
                };
                // Locate a complete footer, not a coincidental magic inside data.
                tail.len() - (position - 17) == footer_size
            })
            .ok_or_else(|| {
                format!(
                    "{}: unsupported or missing PAK footer (supported v7–12)",
                    path.display()
                )
            })?;
        let version = u32_at(&tail, position + 4)?;
        let offset = u64_at(&tail, position + 8)?;
        let length = u64_at(&tail, position + 16)?;
        let footer_offset = size - tail_size as u64 + position as u64 - 17;
        let flag = tail[position - 1];
        if flag > 1 {
            return Err("invalid PAK encryption flag".into());
        }
        if length == 0
            || length > MAX_INDEX_SIZE
            || offset
                .checked_add(length)
                .is_none_or(|end| end > footer_offset)
        {
            return Err("invalid or oversized PAK index (limit 256 MiB)".into());
        }
        if flag == 1 && !length.is_multiple_of(16) {
            return Err("encrypted PAK index is not AES block aligned".into());
        }
        Ok(Self {
            path: path.into(),
            version,
            encrypted: flag == 1,
            index_offset: offset,
            index_size: length as usize,
            guid: tail[position - 17..position - 1].try_into().unwrap(),
            hash: tail[position + 24..position + 44].try_into().unwrap(),
        })
    }

    pub fn index(&self) -> Result<Vec<u8>, String> {
        let mut file = File::open(&self.path).map_err(|e| e.to_string())?;
        file.seek(SeekFrom::Start(self.index_offset))
            .map_err(|e| e.to_string())?;
        let mut data = vec![0; self.index_size];
        file.read_exact(&mut data).map_err(|e| e.to_string())?;
        Ok(data)
    }

    pub fn verify_index(&self, encrypted: &[u8], key: &[u8; 32]) -> Result<bool, String> {
        if !self.encrypted {
            return Err("index is unencrypted and cannot validate an AES key".into());
        }
        let clear = crypto::decrypt(key, encrypted)?;
        Ok(crypto::sha1(&clear)? == self.hash)
    }
}

pub fn paths(path: &Path) -> Result<Vec<PathBuf>, String> {
    if path.is_file() {
        return Ok(vec![path.into()]);
    }
    let mut files = Vec::new();
    for entry in std::fs::read_dir(path).map_err(|e| format!("{}: {e}", path.display()))? {
        let path = entry.map_err(|e| e.to_string())?.path();
        if path.is_file() && path.extension().is_some_and(|ext| ext == "pak") {
            files.push(path);
        }
    }
    files.sort();
    if files.is_empty() {
        return Err("no .pak files found".into());
    }
    Ok(files)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn footer_bounds_and_encryption_flag_are_checked() {
        let path =
            std::env::temp_dir().join(format!("wuwa-keyfinder-footer-{}.pak", std::process::id()));
        let mut data = vec![0; 16 + 221];
        data[32] = 1;
        data[33..37].copy_from_slice(&MAGIC);
        data[37..41].copy_from_slice(&12u32.to_le_bytes());
        data[49..57].copy_from_slice(&16u64.to_le_bytes());
        std::fs::write(&path, &data).unwrap();
        let pak = Pak::read(&path).unwrap();
        assert!(pak.encrypted);
        assert_eq!(pak.version, 12);
        assert_eq!(pak.index().unwrap(), vec![0; 16]);
        data[49..57].copy_from_slice(&32u64.to_le_bytes());
        std::fs::write(&path, &data).unwrap();
        assert!(Pak::read(&path).is_err());
        data.truncate(30);
        std::fs::write(&path, &data).unwrap();
        assert!(Pak::read(&path).is_err());
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn encrypted_index_requires_exact_hash() {
        let key =
            crypto::parse_key("603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4")
                .unwrap();
        let cipher = [
            0xf3, 0xee, 0xd1, 0xbd, 0xb5, 0xd2, 0xa0, 0x3c, 0x06, 0x4b, 0x5a, 0x7e, 0x3d, 0xb1,
            0x81, 0xf8,
        ];
        let clear = crypto::decrypt(&key, &cipher).unwrap();
        let pak = Pak {
            path: PathBuf::new(),
            version: 12,
            encrypted: true,
            index_offset: 0,
            index_size: 16,
            guid: [0; 16],
            hash: crypto::sha1(&clear).unwrap(),
        };
        assert!(pak.verify_index(&cipher, &key).unwrap());
        assert!(!pak.verify_index(&cipher, &[0; 32]).unwrap());
    }
}
