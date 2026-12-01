use crate::crypto;
use base64::{Engine, engine::general_purpose::STANDARD};
use num_bigint::BigUint;
use serde_json::{Value, json};
use std::{collections::BTreeMap, path::Path};

#[derive(Clone)]
pub struct KeyRecord {
    pub guid: String,
    pub key: [u8; 32],
}

pub fn guid_text(raw: &[u8; 16]) -> String {
    raw.chunks_exact(4)
        .map(|chunk| format!("{:08X}", u32::from_le_bytes(chunk.try_into().unwrap())))
        .collect()
}

pub fn normalize_guid(text: &str) -> Result<String, String> {
    let text: String = text
        .chars()
        .filter(|c| !matches!(c, '-' | '{' | '}'))
        .collect();
    if text.len() != 32 || !text.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("GUID must contain 32 hexadecimal digits".into());
    }
    Ok(text.to_ascii_uppercase())
}

pub fn parse_records(text: &str) -> Result<Vec<KeyRecord>, String> {
    let mut keys = BTreeMap::new();
    for line in text.lines().map(str::trim).filter(|line| !line.is_empty()) {
        let (guid, encoded) = line
            .split_once(',')
            .ok_or("external key record must contain GUID,base64")?;
        let guid = normalize_guid(guid.trim())?;
        let key: [u8; 32] = STANDARD
            .decode(encoded.trim())
            .map_err(|e| e.to_string())?
            .try_into()
            .map_err(|_| "external AES key is not 32 bytes")?;
        if let Some(previous) = keys.insert(guid, key)
            && previous != key
        {
            return Err("conflicting external keys for the same GUID".into());
        }
    }
    if keys.is_empty() {
        return Err("external key data contains no records".into());
    }
    Ok(keys
        .into_iter()
        .map(|(guid, key)| KeyRecord { guid, key })
        .collect())
}

fn unpad(block: &[u8]) -> Result<&[u8], String> {
    // UE FRSA::DecryptPublic uses PKCS#1 v1.5 type-1 public recovery.
    if !block.starts_with(&[0, 1]) {
        return Err("RSA block has invalid type-1 padding".into());
    }
    let delimiter = block[2..]
        .iter()
        .position(|b| *b != 255)
        .map(|i| i + 2)
        .ok_or("RSA padding delimiter missing")?;
    if delimiter < 10 || block[delimiter] != 0 {
        return Err("RSA block has invalid type-1 padding".into());
    }
    Ok(&block[delimiter + 1..])
}

pub fn recover(data: &[u8], public_modulus: &str) -> Result<Vec<KeyRecord>, String> {
    let modulus = STANDARD
        .decode(public_modulus.trim())
        .map_err(|e| e.to_string())?;
    if !(128..=512).contains(&modulus.len()) || modulus[0] & 1 == 0 || modulus.last() == Some(&0) {
        return Err(
            "unsupported RSA public modulus (expected 1024–4096-bit little-endian UE modulus)"
                .into(),
        );
    }
    let width = modulus.len();
    let modulus = BigUint::from_bytes_le(&modulus);
    let exponent = BigUint::from(65537u32);
    let text = std::str::from_utf8(data).map_err(|e| e.to_string())?;
    let mut clear = String::new();
    for line in text.lines().map(str::trim).filter(|line| !line.is_empty()) {
        let encrypted = STANDARD.decode(line).map_err(|e| e.to_string())?;
        if encrypted.is_empty() || !encrypted.len().is_multiple_of(width) {
            return Err("PakData line does not contain complete RSA blocks".into());
        }
        let mut payload = Vec::new();
        for block in encrypted.chunks_exact(width) {
            let input = BigUint::from_bytes_be(block);
            if input >= modulus {
                return Err("RSA input is outside public modulus".into());
            }
            let recovered = input.modpow(&exponent, &modulus).to_bytes_be();
            let mut padded = vec![0; width];
            padded[width - recovered.len()..].copy_from_slice(&recovered);
            payload.extend_from_slice(unpad(&padded)?);
        }
        clear.push_str(
            std::str::from_utf8(&payload)
                .map_err(|e| e.to_string())?
                .trim_end_matches('\0'),
        );
        clear.push('\n');
    }
    parse_records(&clear)
}

pub fn load(path: &Path) -> Result<Vec<KeyRecord>, String> {
    let bytes = std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
    if bytes.len() > 4 * 1024 * 1024 {
        return Err("keyring exceeds 4 MiB".into());
    }
    let json: Value = serde_json::from_slice(&bytes).map_err(|e| e.to_string())?;
    if json["format_version"] != 1 {
        return Err("unsupported keyring format version".into());
    }
    let mut records = BTreeMap::new();
    for item in json["keys"].as_array().ok_or("missing keyring keys")? {
        let guid = normalize_guid(item["guid"].as_str().ok_or("missing key GUID")?)?;
        let key = crypto::parse_key(item["key"].as_str().ok_or("missing AES key")?)?;
        if let Some(previous) = records.insert(guid, key)
            && previous != key
        {
            return Err("keyring contains conflicting keys for a GUID".into());
        }
    }
    Ok(records
        .into_iter()
        .map(|(guid, key)| KeyRecord { guid, key })
        .collect())
}

pub fn document(keys: &[KeyRecord], reports: &[Value], version: &str) -> Value {
    json!({"format_version":1,"client_version":version,"guid_format":"UE FGuid digits, four little-endian u32 fields",
        "keys":keys.iter().map(|record| json!({"guid":record.guid,"key":format!("0x{}",crypto::hex(&record.key))})).collect::<Vec<_>>(),
        "verification":reports})
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn ue_rsa_public_recovery_reads_multiple_lines_and_rejects_corruption() {
        // Synthetic RSA-1024 fixture generated with OpenSSL rsautl -sign.
        let modulus = "EdBl2lY5SCJTTPaM+iyr6SBrBD/jWDbe13U3+YYEIVkmFCAWZWE0DGXAERsfvpsddvrcGdXISplcgxC73EILCgEG2nK7Zw1agf8oog9lno06NXhR1MP5Gz701KrPIrmiCn+vH0D3TIQ0GcGNDwikFwUe4m///Iq0k0YAj17QUKs=";
        let packet = "ht4J3vpVQRDspHNuc8TnIBrC9dCI51QvziM+0Le32jGkg7O2VVCpvCG8vhFlCoIJYSz6UE19oBkdOaBK0vVimrlcRGSpwdkAp3H8PxA3fQbo5ywGHweE+G/iaOZoUEGaWmp3SUb2QUYaRdSSeNT1Y0/buIrrWCxQvHUrKC4WR7A=";
        let records = recover(format!("{packet}\r\n{packet}\n").as_bytes(), modulus).unwrap();
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].guid, "123456789ABCDEF0123456789ABCDEF0");
        assert_eq!(records[0].key, [0x5a; 32]);
        let mut corrupt = STANDARD.decode(packet).unwrap();
        corrupt[12] ^= 1;
        assert!(recover(STANDARD.encode(&corrupt).as_bytes(), modulus).is_err());
        assert!(recover(STANDARD.encode(&corrupt[..127]).as_bytes(), modulus).is_err());
    }
    #[test]
    fn guid_memory_order_matches_ue_text() {
        assert_eq!(
            guid_text(&[
                0xda, 0x55, 0x6c, 0xad, 0x59, 0x42, 0x1a, 0xc3, 0x76, 0xd7, 0x5b, 0xac, 0x14, 0xe9,
                0xca, 0x82
            ]),
            normalize_guid("ad6c55da-c31a-4259-ac5b-d77682cae914").unwrap()
        );
    }
    #[test]
    fn duplicate_and_malformed_records() {
        let guid = "0".repeat(32);
        let line = format!("{guid},{}", STANDARD.encode([1; 32]));
        assert_eq!(
            parse_records(&format!("{line}\n{line}\n")).unwrap().len(),
            1
        );
        assert!(parse_records(&format!("{line}\n{guid},{}", STANDARD.encode([2; 32]))).is_err());
        assert!(parse_records("bad,AAAA").is_err());
        assert!(parse_records(&format!("{guid},AAAA")).is_err());
    }
    #[test]
    fn rsa_padding_rejects_short_or_corrupt_blocks() {
        let mut block = vec![0, 1];
        block.extend([255; 8]);
        block.extend([0, 42]);
        assert_eq!(unpad(&block).unwrap(), &[42]);
        block[5] = 0;
        assert!(unpad(&block).is_err());
        assert!(unpad(&[0, 2, 0]).is_err());
    }
}
