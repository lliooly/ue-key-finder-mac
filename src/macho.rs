use std::path::Path;

pub fn bytes(data: &[u8], offset: usize, length: usize) -> Result<&[u8], String> {
    let end = offset.checked_add(length).ok_or("offset overflow")?;
    data.get(offset..end)
        .ok_or_else(|| format!("truncated input at 0x{offset:X}"))
}
pub fn u32_at(data: &[u8], offset: usize) -> Result<u32, String> {
    Ok(u32::from_le_bytes(
        bytes(data, offset, 4)?.try_into().unwrap(),
    ))
}
pub fn u64_at(data: &[u8], offset: usize) -> Result<u64, String> {
    Ok(u64::from_le_bytes(
        bytes(data, offset, 8)?.try_into().unwrap(),
    ))
}
fn name(data: &[u8]) -> String {
    String::from_utf8_lossy(data.split(|b| *b == 0).next().unwrap_or_default()).into_owned()
}

pub struct Section {
    pub name: String,
    pub address: u64,
    pub offset: usize,
    pub size: usize,
}
pub struct MachO {
    pub data: Vec<u8>,
    pub sections: Vec<Section>,
    pub symbols: Vec<(u64, String)>,
}
pub struct Candidate {
    pub key: [u8; 32],
    pub instruction_address: u64,
    pub constant_address: u64,
    pub file_offset: usize,
    pub symbol: Option<String>,
}

impl MachO {
    pub fn config_cipher(&self) -> Result<([u8; 32], [u8; 16]), String> {
        for section in self.sections.iter().filter(|s| s.name == "__text") {
            let code = &self.data[section.offset..section.offset + section.size];
            for offset in (0..code.len().saturating_sub(35)).step_by(4) {
                if u32_at(code, offset + 24)? != 0x52800404
                    || u32_at(code, offset + 28)? != 0x52800206
                {
                    continue;
                }
                let pc = section.address + offset as u64;
                let Some(key_address) = address_pair(code, offset, pc, 3) else {
                    continue;
                };
                let Some(iv_address) = address_pair(code, offset + 8, pc + 8, 5) else {
                    continue;
                };
                let Some((_, key)) = self.constant(key_address, 32) else {
                    continue;
                };
                let Some((_, iv)) = self.constant(iv_address, 16) else {
                    continue;
                };
                return Ok((key.try_into().unwrap(), iv.try_into().unwrap()));
            }
        }
        Err("could not locate launcher AES-CBC key/IV references in ARM64 code".into())
    }

    pub fn read(path: &Path) -> Result<Self, String> {
        let data = std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
        Self::parse(data)
    }

    pub fn parse(data: Vec<u8>) -> Result<Self, String> {
        if u32_at(&data, 0)? != 0xfeedfacf || u32_at(&data, 4)? != 0x0100000c {
            return Err("expected a thin ARM64 Mach-O executable or dylib".into());
        }
        let commands = u32_at(&data, 16)? as usize;
        let command_end = 32usize
            .checked_add(u32_at(&data, 20)? as usize)
            .ok_or("command size overflow")?;
        bytes(&data, 0, command_end)?;
        let mut offset = 32;
        let mut sections = Vec::new();
        let mut symtab = None;
        for _ in 0..commands {
            if offset + 8 > command_end {
                return Err("truncated load commands".into());
            }
            let command = u32_at(&data, offset)?;
            let size = u32_at(&data, offset + 4)? as usize;
            if size < 8 || size > command_end - offset {
                return Err("invalid load command size".into());
            }
            let load = bytes(&data, offset, size)?;
            match command {
                0x19 => {
                    bytes(load, 0, 72)?;
                    let count = u32_at(load, 64)? as usize;
                    if count > (size - 72) / 80 {
                        return Err("truncated section table".into());
                    }
                    for index in 0..count {
                        let section = bytes(load, 72 + index * 80, 80)?;
                        let flags = u32_at(section, 64)? & 0xff;
                        // Zero-fill sections have no backing bytes in the file.
                        if matches!(flags, 1 | 0xc | 0x12) {
                            continue;
                        }
                        let file_offset = u32_at(section, 48)? as usize;
                        let length = usize::try_from(u64_at(section, 40)?)
                            .map_err(|_| "section too large")?;
                        bytes(&data, file_offset, length)?;
                        sections.push(Section {
                            name: name(&section[..16]),
                            address: u64_at(section, 32)?,
                            offset: file_offset,
                            size: length,
                        });
                    }
                }
                2 => {
                    symtab = Some((
                        u32_at(load, 8)? as usize,
                        u32_at(load, 12)? as usize,
                        u32_at(load, 16)? as usize,
                        u32_at(load, 20)? as usize,
                    ));
                }
                0x21 | 0x2c if u32_at(load, 16)? != 0 => {
                    return Err("Mach-O has encrypted code pages".into());
                }
                _ => {}
            }
            offset += size;
        }
        let mut symbols = Vec::new();
        if let Some((table, count, strings, string_length)) = symtab {
            let names = bytes(&data, strings, string_length)?;
            let entries = bytes(
                &data,
                table,
                count.checked_mul(16).ok_or("symbol table overflow")?,
            )?;
            for entry in entries.chunks_exact(16) {
                let string_index = u32_at(entry, 0)? as usize;
                // Defined section symbols only. Debug records and undefined symbols
                // cannot identify an instruction in this binary.
                if entry[4] & 0xe0 != 0 || entry[4] & 0x0e != 0x0e {
                    continue;
                }
                let text = names
                    .get(string_index..)
                    .ok_or("invalid symbol string offset")?;
                symbols.push((u64_at(entry, 8)?, name(text)));
            }
            symbols.sort_by_key(|symbol| symbol.0);
        }
        Ok(Self {
            data,
            sections,
            symbols,
        })
    }

    pub fn constant(&self, address: u64, length: usize) -> Option<(usize, &[u8])> {
        self.sections
            .iter()
            .filter(|s| s.name != "__text")
            .find_map(|section| {
                let relative = usize::try_from(address.checked_sub(section.address)?).ok()?;
                if relative.checked_add(length)? > section.size {
                    return None;
                }
                let offset = section.offset.checked_add(relative)?;
                Some((offset, bytes(&self.data, offset, length).ok()?))
            })
    }

    pub fn candidates(&self) -> Vec<Candidate> {
        let mut candidates = Vec::new();
        for section in self.sections.iter().filter(|s| s.name == "__text") {
            let code = &self.data[section.offset..section.offset + section.size];
            // Match a 32-byte constant-copy leaf callback. This exact data flow
            // survives symbol stripping and avoids guessing from byte entropy.
            for offset in (0..code.len().saturating_sub(19)).step_by(4) {
                let instruction = |index: usize| u32_at(code, offset + index * 4).unwrap();
                let adrp = instruction(0);
                let add = instruction(1);
                let load = instruction(2);
                let store = instruction(3);
                if adrp & 0x9f000000 != 0x90000000 || add & 0xffc00000 != 0x91000000 {
                    continue;
                }
                let register = adrp & 31;
                if register == 31 || add & 31 != register || (add >> 5) & 31 != register {
                    continue;
                }
                // LDP Qt,Qt2,[Xn] followed by STP of the same registers to [X0].
                if load & 0xffff8000 != 0xad400000
                    || (load >> 5) & 31 != register
                    || store & 0xffff83e0 != 0xad000000
                    || load & 0x7c1f != store & 0x7c1f
                    || instruction(4) != 0xd65f03c0
                {
                    continue;
                }
                let pc = section.address + offset as u64;
                let immediate = (((adrp >> 5) & 0x7ffff) << 2) | ((adrp >> 29) & 3);
                let signed = ((immediate as i64) << 43) >> 43;
                let address = (pc & !0xfff)
                    .wrapping_add_signed(signed * 4096)
                    .wrapping_add(((add >> 10) & 0xfff) as u64);
                let Some((file_offset, data)) = self.constant(address, 32) else {
                    continue;
                };
                let key: [u8; 32] = data.try_into().unwrap();
                if key.iter().all(|b| *b == 0) {
                    continue;
                }
                let symbol = self
                    .symbols
                    .iter()
                    .rev()
                    .find(|s| s.0 <= pc)
                    .filter(|s| pc - s.0 <= 16)
                    .map(|s| s.1.clone());
                candidates.push(Candidate {
                    key,
                    instruction_address: pc,
                    constant_address: address,
                    file_offset,
                    symbol,
                });
            }
        }
        candidates
    }
}

fn address_pair(code: &[u8], offset: usize, pc: u64, register: u32) -> Option<u64> {
    let adrp = u32_at(code, offset).ok()?;
    let add = u32_at(code, offset + 4).ok()?;
    if adrp & 0x9f00001f != 0x90000000 | register
        || add & 0xffc003ff != 0x91000000 | (register << 5) | register
    {
        return None;
    }
    let immediate = (((adrp >> 5) & 0x7ffff) << 2) | ((adrp >> 29) & 3);
    let signed = ((immediate as i64) << 43) >> 43;
    Some(
        (pc & !0xfff)
            .wrapping_add_signed(signed * 4096)
            .wrapping_add(((add >> 10) & 0xfff) as u64),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn malformed_input_is_rejected() {
        assert!(MachO::parse(vec![]).is_err());
        let mut header = vec![0; 32];
        header[..4].copy_from_slice(&0xfeedfacfu32.to_le_bytes());
        header[4..8].copy_from_slice(&0x0100000cu32.to_le_bytes());
        header[16..20].copy_from_slice(&1u32.to_le_bytes());
        assert!(MachO::parse(header).is_err());
    }
    #[test]
    fn callback_resolves_pc_relative_constant_without_symbols() {
        let mut data = vec![0; 64];
        let code: [u32; 5] = [0x90000008, 0x91008108, 0xad400500, 0xad000400, 0xd65f03c0];
        for (index, instruction) in code.iter().enumerate() {
            data[index * 4..index * 4 + 4].copy_from_slice(&instruction.to_le_bytes());
        }
        data[32..64].fill(0xab);
        let macho = MachO {
            data,
            symbols: vec![],
            sections: vec![
                Section {
                    name: "__text".into(),
                    address: 0x100000000,
                    offset: 0,
                    size: 20,
                },
                Section {
                    name: "__const".into(),
                    address: 0x100000020,
                    offset: 32,
                    size: 32,
                },
            ],
        };
        let candidates = macho.candidates();
        assert_eq!(candidates.len(), 1);
        assert_eq!(candidates[0].key, [0xab; 32]);
        assert_eq!(candidates[0].file_offset, 32);
        assert_eq!(candidates[0].constant_address, 0x100000020);
    }
}
