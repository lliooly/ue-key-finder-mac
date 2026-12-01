use crate::{
    archive, crypto,
    keyring::{self, KeyRecord},
    macho::MachO,
    pak::{self, Pak},
};
use base64::{Engine, engine::general_purpose::STANDARD};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::OpenOptions,
    io::Write,
    path::{Path, PathBuf},
    process::Command,
};

const LIMIT: usize = 4 * 1024 * 1024;

fn download(url: &str) -> Result<Vec<u8>, String> {
    if !url.starts_with("https://") {
        return Err("download URL must use HTTPS".into());
    }
    eprintln!("Downloading {url}");
    let output = Command::new("/usr/bin/curl")
        .args([
            "-q",
            "--silent",
            "--show-error",
            "--fail",
            "--location",
            "--proto",
            "=https",
            "--proto-redir",
            "=https",
            "--max-time",
            "30",
            "--max-filesize",
            "4194304",
            url,
        ])
        .output()
        .map_err(|e| e.to_string())?;
    if !output.status.success() {
        return Err(format!(
            "download failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    if output.stdout.len() > LIMIT {
        return Err("download exceeds 4 MiB".into());
    }
    Ok(output.stdout)
}

fn input(path: &Path) -> Result<Vec<u8>, String> {
    let size = std::fs::metadata(path)
        .map_err(|e| format!("{}: {e}", path.display()))?
        .len();
    if size > LIMIT as u64 {
        return Err("recovery input exceeds 4 MiB".into());
    }
    std::fs::read(path).map_err(|e| e.to_string())
}

fn config_json(data: &[u8], key: &[u8; 32], iv: &[u8; 16]) -> Result<Value, String> {
    let text = std::str::from_utf8(data).map_err(|e| e.to_string())?.trim();
    let encrypted = STANDARD.decode(text).map_err(|e| e.to_string())?;
    let clear = crypto::decrypt_cbc(key, iv, &encrypted)?;
    let end = clear.iter().rposition(|b| *b != 0).map_or(0, |i| i + 1);
    serde_json::from_slice(&clear[..end]).map_err(|e| format!("launcher config JSON: {e}"))
}

fn ini_value<'a>(ini: &'a str, name: &str) -> Result<&'a str, String> {
    ini.lines()
        .filter_map(|line| line.split_once('='))
        .find(|(key, _)| key.trim() == name)
        .map(|(_, value)| value.trim())
        .ok_or_else(|| format!("bootstrap INI missing {name}"))
}

fn bundle_value(app: &Path, name: &str) -> Result<String, String> {
    let output = Command::new("/usr/bin/plutil")
        .args(["-extract", name, "raw", "-o", "-"])
        .arg(app.join("Contents/Info.plist"))
        .output()
        .map_err(|e| e.to_string())?;
    if !output.status.success() {
        return Err(format!("could not read Info.plist {name}"));
    }
    let value = String::from_utf8(output.stdout)
        .map_err(|e| e.to_string())?
        .trim()
        .to_string();
    if value.is_empty() || value.contains('/') || value.contains('\\') || value.contains("..") {
        return Err(format!("invalid bundle {name}"));
    }
    Ok(value)
}

fn argument(args: &[String], flag: &str) -> Result<Option<PathBuf>, String> {
    let Some(at) = args.iter().position(|value| value == flag) else {
        return Ok(None);
    };
    Ok(Some(PathBuf::from(
        args.get(at + 1)
            .filter(|value| !value.starts_with("--"))
            .ok_or_else(|| format!("missing {flag} value"))?,
    )))
}

fn save_input(directory: Option<&Path>, name: &str, value: &[u8]) -> Result<(), String> {
    if let Some(directory) = directory {
        std::fs::create_dir_all(directory).map_err(|e| e.to_string())?;
        atomic_write(&directory.join(name), value)?;
    }
    Ok(())
}

pub fn atomic_write(path: &Path, value: &[u8]) -> Result<(), String> {
    let filename = path
        .file_name()
        .ok_or("output path must have a filename")?
        .to_string_lossy();
    let temporary = path.with_file_name(format!(".{filename}.{}.tmp", std::process::id()));
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&temporary)
        .map_err(|e| format!("{}: {e}", temporary.display()))?;
    let result = (|| {
        file.write_all(value).map_err(|e| e.to_string())?;
        file.sync_all().map_err(|e| e.to_string())?;
        std::fs::rename(&temporary, path).map_err(|e| e.to_string())
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&temporary);
    }
    result
}

pub fn verify(
    paks: &[Pak],
    keys: &[KeyRecord],
) -> Result<(Vec<Value>, BTreeSet<String>, usize), String> {
    let mapping: BTreeMap<_, _> = keys
        .iter()
        .map(|record| (record.guid.as_str(), &record.key))
        .collect();
    let mut reports = Vec::new();
    let mut matched_guids = BTreeSet::new();
    let mut failures = 0;
    for pak in paks {
        let guid = keyring::guid_text(&pak.guid);
        let status = if !pak.encrypted {
            "UNENCRYPTED"
        } else if let Some(key) = mapping.get(guid.as_str()) {
            if pak.verify_index(&pak.index()?, key)? {
                matched_guids.insert(guid.clone());
                "VERIFIED"
            } else {
                failures += 1;
                "MISMATCH"
            }
        } else {
            failures += 1;
            "MISSING_KEY"
        };
        println!("{status} guid={guid} {}", pak.path.display());
        reports.push(json!({"pak":pak.path.file_name().unwrap_or_default().to_string_lossy(),"guid":guid,"status":status}));
    }
    Ok((reports, matched_guids, failures))
}

pub fn run(args: &[String]) -> Result<bool, String> {
    let app = PathBuf::from(args.first().ok_or("recover requires an .app path")?);
    let mut flags = BTreeSet::new();
    for pair in args[1..].chunks(2) {
        if pair.len() != 2
            || !matches!(pair[0].as_str(), "--output" | "--inputs" | "--save-inputs")
            || !flags.insert(&pair[0])
            || pair[1].starts_with("--")
        {
            return Err("recover expects <app> --output <keyring.json> [--inputs <directory>] [--save-inputs <directory>]".into());
        }
    }
    let output_path =
        argument(args, "--output")?.ok_or("recover requires --output <keyring.json>")?;
    let input_dir = argument(args, "--inputs")?;
    let save_dir = argument(args, "--save-inputs")?;
    let version = bundle_value(&app, "CFBundleShortVersionString")?;
    let binary_name = bundle_value(&app, "CFBundleExecutable")?;
    let macho = MachO::read(&app.join("Contents/MacOS").join(binary_name))?;
    let mut paks = pak::paths(&app.join("Contents/UE4/Client/Content/Paks"))?
        .iter()
        .map(|path| Pak::read(path))
        .collect::<Result<Vec<_>, _>>()?;
    paks.sort_by_key(|pak| pak.index_size);
    let main_pak = paks
        .iter()
        .find(|pak| pak.encrypted && pak.guid == [0; 16])
        .ok_or("no encrypted primary PAK index found")?;
    let index = main_pak.index()?;
    let main_key = macho
        .candidates()
        .into_iter()
        .map(|candidate| candidate.key)
        .find(|key| main_pak.verify_index(&index, key).unwrap_or(false))
        .ok_or("could not recover a verified primary key from binary")?;
    let mut keys = vec![KeyRecord {
        guid: "0".repeat(32),
        key: main_key,
    }];
    let (config_key, config_iv) = macho.config_cipher()?;
    let keylist_data = if let Some(directory) = &input_dir {
        input(&directory.join("KeyList.txt"))?
    } else {
        let bootstrap = paks
            .iter()
            .find(|pak| {
                pak.path
                    .file_name()
                    .is_some_and(|name| name == "pakchunk0-MacNoEditor.pak")
            })
            .ok_or("bootstrap pakchunk0 not found")?;
        let ini = archive::public_config(bootstrap, &main_key)?;
        let route = ini_value(&ini, "UrlPath")?;
        if !route.bytes().all(|b| b.is_ascii_alphanumeric()) {
            return Err("invalid bootstrap route".into());
        }
        let mut entry = None;
        for prefix in ini_value(&ini, "InternalPrefix")?.split(';') {
            let url = format!("{}/{route}/index.json", prefix.trim_end_matches('/'));
            match download(&url).and_then(|data| config_json(&data, &config_key, &config_iv)) {
                Ok(value) => {
                    entry = Some(value);
                    break;
                }
                Err(error) => eprintln!("Configuration endpoint failed: {error}"),
            }
        }
        let entry = entry.ok_or("all bootstrap configuration endpoints failed")?;
        let configuration = entry.get("default").ok_or("entry config missing default")?;
        let route = configuration["MixUri"]
            .as_str()
            .ok_or("entry config missing MixUri")?;
        let mut keylist = None;
        for cdn in configuration["CdnUrl"]
            .as_array()
            .ok_or("entry config missing CDN list")?
        {
            let Some(prefix) = cdn["url"].as_str() else {
                continue;
            };
            let url = format!(
                "{}/{}/Mac/KeyList_{version}.json",
                prefix.trim_end_matches('/'),
                route.trim_matches('/')
            );
            match download(&url).and_then(|data| {
                config_json(&data, &config_key, &config_iv)?;
                Ok(data)
            }) {
                Ok(data) => {
                    keylist = Some((data, prefix.to_string(), route.to_string()));
                    break;
                }
                Err(error) => eprintln!("KeyList endpoint failed: {error}"),
            }
        }
        let (data, prefix, route) = keylist.ok_or("all KeyList endpoints failed")?;
        let metadata = config_json(&data, &config_key, &config_iv)?;
        let random = metadata["Random"]
            .as_str()
            .ok_or("KeyList missing Random")?;
        if !random.bytes().all(|b| b.is_ascii_alphanumeric()) {
            return Err("invalid PakData route token".into());
        }
        let url = format!(
            "{}/{}/Mac/client_key/{version}/{random}/PakData",
            prefix.trim_end_matches('/'),
            route.trim_matches('/')
        );
        let pakdata = download(&url)?;
        // Keep the downloaded bytes in scope without redownloading below.
        return finish(
            &paks,
            &mut keys,
            &data,
            &pakdata,
            &config_key,
            &config_iv,
            &version,
            &output_path,
            save_dir.as_deref(),
        );
    };
    let pakdata = input(&input_dir.as_ref().unwrap().join("PakData"))?;
    finish(
        &paks,
        &mut keys,
        &keylist_data,
        &pakdata,
        &config_key,
        &config_iv,
        &version,
        &output_path,
        save_dir.as_deref(),
    )
}

#[allow(clippy::too_many_arguments)]
fn finish(
    paks: &[Pak],
    keys: &mut Vec<KeyRecord>,
    keylist: &[u8],
    pakdata: &[u8],
    config_key: &[u8; 32],
    config_iv: &[u8; 16],
    version: &str,
    output: &Path,
    save_dir: Option<&Path>,
) -> Result<bool, String> {
    let metadata = config_json(keylist, config_key, config_iv)?;
    let expected = metadata["Hash"].as_str().ok_or("KeyList missing Hash")?;
    if !crypto::hex(&crypto::sha1(pakdata)?).eq_ignore_ascii_case(expected) {
        return Err("PakData SHA-1 does not match KeyList".into());
    }
    let modulus = metadata["Key"]
        .as_str()
        .ok_or("KeyList missing public modulus")?;
    let external = keyring::recover(pakdata, modulus)?;
    if external.iter().any(|record| record.guid == "0".repeat(32)) {
        return Err("external data unexpectedly contains the primary GUID".into());
    }
    eprintln!(
        "Recovered {} external key record(s); PakData SHA-1 matched",
        external.len()
    );
    keys.extend(external);
    let (reports, matched, failures) = verify(paks, keys)?;
    keys.retain(|record| matched.contains(&record.guid));
    let document = keyring::document(keys, &reports, version);
    let bytes = serde_json::to_vec_pretty(&document).map_err(|e| e.to_string())?;
    atomic_write(output, &bytes)?;
    save_input(save_dir, "KeyList.txt", keylist)?;
    save_input(save_dir, "PakData", pakdata)?;
    println!(
        "keyring={} verified_keys={} encrypted_paks={} unresolved={failures}",
        output.display(),
        keys.len(),
        paks.iter().filter(|pak| pak.encrypted).count()
    );
    Ok(failures == 0)
}
