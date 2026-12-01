use crate::{crypto, keyring, macho::MachO, pak::Pak, recovery};
use serde_json::json;
use std::{path::Path, process::Command};

pub fn run(args: &[String]) -> Result<bool, String> {
    if args.len() != 3 || args[1] != "--output" {
        return Err("static requires <app-or-macho> --output <json>".into());
    }
    let input = Path::new(&args[0]);
    let binary = if input.is_dir() {
        let result = Command::new("/usr/bin/plutil")
            .args(["-extract", "CFBundleExecutable", "raw", "-o", "-"])
            .arg(input.join("Contents/Info.plist"))
            .output()
            .map_err(|e| e.to_string())?;
        if !result.status.success() {
            return Err("无法读取应用主程序入口".into());
        }
        let name = String::from_utf8(result.stdout).map_err(|e| e.to_string())?;
        let name = name.trim();
        if name.is_empty() || name.contains('/') || name.contains("..") {
            return Err("invalid executable name".into());
        }
        input.join("Contents/MacOS").join(name)
    } else {
        input.to_path_buf()
    };
    let macho = MachO::read(&binary)?;
    let mut candidates = macho.candidates();
    candidates.retain(|candidate| {
        candidate.symbol.as_ref().is_none_or(|symbol| {
            symbol.contains("EncryptionKey") || symbol.contains("PakEncryption")
        })
    });
    let mut paks = Vec::new();
    if input.is_dir() {
        find_primary_paks(&input.join("Contents"), &mut paks)?;
    }
    paks.sort_by_key(|pak| pak.index_size);
    let mut results = Vec::new();
    for candidate in candidates {
        if results.iter().any(|value: &serde_json::Value| {
            value["key"] == format!("0x{}", crypto::hex(&candidate.key))
        }) {
            continue;
        }
        let verified = paks
            .first()
            .map(|pak| pak.verify_index(&pak.index()?, &candidate.key))
            .transpose()?
            .unwrap_or(false);
        if !paks.is_empty() && !verified {
            continue;
        }
        results.push(json!({"guid":"00000000000000000000000000000000",
            "key":format!("0x{}",crypto::hex(&candidate.key)),"verified":verified,
            "source":format!("0x{:X}",candidate.instruction_address)}));
    }
    let found = !results.is_empty();
    let document = json!({"format_version":1,"mode":"static","keys":results,
        "message":if found {"静态扫描完成"} else {"未找到可识别的静态主密钥。当前仅支持薄 ARM64 Mach-O 中的特定常量复制模式。"}});
    recovery::atomic_write(
        Path::new(&args[2]),
        &serde_json::to_vec_pretty(&document).map_err(|e| e.to_string())?,
    )?;
    Ok(found)
}

fn find_primary_paks(directory: &Path, output: &mut Vec<Pak>) -> Result<(), String> {
    for entry in std::fs::read_dir(directory).map_err(|e| e.to_string())? {
        let entry = entry.map_err(|e| e.to_string())?;
        let kind = entry.file_type().map_err(|e| e.to_string())?;
        if kind.is_dir() {
            find_primary_paks(&entry.path(), output)?;
        } else if kind.is_file()
            && entry.path().extension().is_some_and(|ext| ext == "pak")
            && let Ok(pak) = Pak::read(&entry.path())
            && pak.encrypted
            && keyring::guid_text(&pak.guid) == "0".repeat(32)
        {
            output.push(pak);
        }
    }
    Ok(())
}
