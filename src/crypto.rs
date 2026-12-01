use std::ffi::c_void;

#[link(name = "System")]
unsafe extern "C" {
    fn CCCrypt(
        operation: u32,
        algorithm: u32,
        options: u32,
        key: *const c_void,
        key_length: usize,
        iv: *const c_void,
        input: *const c_void,
        input_length: usize,
        output: *mut c_void,
        output_capacity: usize,
        written: *mut usize,
    ) -> i32;
    fn CC_SHA1(data: *const c_void, length: u32, digest: *mut u8) -> *mut u8;
}

pub fn decrypt(key: &[u8; 32], input: &[u8]) -> Result<Vec<u8>, String> {
    decrypt_mode(key, input, None)
}

pub fn decrypt_cbc(key: &[u8; 32], iv: &[u8; 16], input: &[u8]) -> Result<Vec<u8>, String> {
    decrypt_mode(key, input, Some(iv))
}

fn decrypt_mode(key: &[u8; 32], input: &[u8], iv: Option<&[u8; 16]>) -> Result<Vec<u8>, String> {
    if input.is_empty() || !input.len().is_multiple_of(16) {
        return Err("AES input must contain complete 16-byte blocks".into());
    }
    let mut output = vec![0; input.len()];
    let mut written = 0;
    // CommonCrypto AES-256: CBC/PKCS#7 for launcher configs, ECB/no padding
    // for PAKs. Buffers remain alive and the destination fits every block.
    let status = unsafe {
        CCCrypt(
            1,
            0,
            if iv.is_some() { 1 } else { 2 },
            key.as_ptr().cast(),
            32,
            iv.map_or(std::ptr::null(), |value| value.as_ptr().cast()),
            input.as_ptr().cast(),
            input.len(),
            output.as_mut_ptr().cast(),
            output.len(),
            &mut written,
        )
    };
    if status != 0 || (iv.is_none() && written != input.len()) {
        return Err(format!(
            "CommonCrypto AES failed ({status}, {written} bytes)"
        ));
    }
    output.truncate(written);
    Ok(output)
}

pub fn sha1(input: &[u8]) -> Result<[u8; 20], String> {
    let length = u32::try_from(input.len()).map_err(|_| "SHA-1 input exceeds 4 GiB")?;
    let mut digest = [0; 20];
    // CC_SHA1 writes exactly 20 bytes to the supplied digest buffer.
    unsafe {
        CC_SHA1(input.as_ptr().cast(), length, digest.as_mut_ptr());
    }
    Ok(digest)
}

pub fn hex(input: &[u8]) -> String {
    input.iter().map(|byte| format!("{byte:02X}")).collect()
}

pub fn parse_key(input: &str) -> Result<[u8; 32], String> {
    let input = input
        .strip_prefix("0x")
        .or_else(|| input.strip_prefix("0X"))
        .unwrap_or(input);
    if input.len() != 64 || !input.is_ascii() {
        return Err("key must be exactly 64 hexadecimal characters (optional 0x prefix)".into());
    }
    let mut key = [0; 32];
    for (index, byte) in key.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&input[index * 2..index * 2 + 2], 16)
            .map_err(|_| "invalid hexadecimal key")?;
    }
    Ok(key)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn nist_aes256_ecb_vector() {
        let key =
            parse_key("603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4").unwrap();
        let cipher = [
            0xf3, 0xee, 0xd1, 0xbd, 0xb5, 0xd2, 0xa0, 0x3c, 0x06, 0x4b, 0x5a, 0x7e, 0x3d, 0xb1,
            0x81, 0xf8,
        ];
        assert_eq!(
            hex(&decrypt(&key, &cipher).unwrap()),
            "6BC1BEE22E409F96E93D7E117393172A"
        );
        assert_eq!(
            hex(&sha1(b"abc").unwrap()),
            "A9993E364706816ABA3E25717850C26C9CD0D89D"
        );
        assert!(decrypt(&key, &[0; 15]).is_err());
        assert!(parse_key(&"z".repeat(64)).is_err());
    }
}
