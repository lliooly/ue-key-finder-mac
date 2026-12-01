#[cfg(not(target_os = "macos"))]
compile_error!("This prototype uses macOS CommonCrypto and requires macOS.");

mod archive;
mod crypto;
mod keyring;
mod macho;
mod pak;
mod recovery;
mod static_scan;

use std::{
    collections::HashSet,
    path::{Path, PathBuf},
    process::ExitCode,
};

const HELP: &str = "wuwa-keyfinder 0.4.0 — macOS ARM64 UE key recovery

USAGE
  wuwa-keyfinder scan <app-or-macho> [--pak <file-or-directory>]
  wuwa-keyfinder static <app-or-macho> --output <json>
  wuwa-keyfinder recover <app> --output <keyring.json> [--inputs <directory>] [--save-inputs <directory>]
  wuwa-keyfinder inspect <pak-file-or-directory>
  wuwa-keyfinder verify --pak <file-or-directory> --key <64-hex-digits>
  wuwa-keyfinder verify --pak <file-or-directory> --keyring <keyring.json>

scan discovers 32-byte constant-copy callbacks. With an .app input it
automatically verifies candidates for every GUID and checks all encrypted indexes.
recover downloads the installed version's public launcher configuration and
PakData, recovers external keys, and exports only PAK-verified GUID/key pairs.
--inputs uses saved KeyList.txt and PakData for fully offline recovery.
Use --pak to specify a resource pack or PAK directory. verify checks all
encrypted indexes in the supplied directory. A key is VERIFIED only when
AES-256-ECB decryption matches the PAK's stored SHA-1 index digest.

Exit codes: 0 success, 1 input/runtime error, 2 no verified key or mismatch.
";

fn option(args: &[String], flag: &str) -> Result<String, String> {
    let index = args
        .iter()
        .position(|arg| arg == flag)
        .ok_or_else(|| format!("missing {flag}"))?;
    args.get(index + 1)
        .filter(|value| !value.starts_with("--"))
        .cloned()
        .ok_or_else(|| format!("missing value for {flag}"))
}

fn scan(args: &[String]) -> Result<bool, String> {
    let input = PathBuf::from(args.first().ok_or("missing app or Mach-O path")?);
    let (binaries, default_paks) = if input.is_dir() {
        let directory = input.join("Contents/MacOS");
        let mut binaries = Vec::new();
        for entry in
            std::fs::read_dir(&directory).map_err(|e| format!("{}: {e}", directory.display()))?
        {
            let path = entry.map_err(|e| e.to_string())?.path();
            if path.is_file() {
                binaries.push(path);
            }
        }
        binaries.sort();
        (
            binaries,
            Some(input.join("Contents/UE4/Client/Content/Paks")),
        )
    } else {
        (vec![input], None)
    };
    let pak_path = if args.len() > 1 {
        if args.len() != 3 || args[1] != "--pak" {
            return Err("expected --pak <file-or-directory>".into());
        }
        Some(PathBuf::from(&args[2]))
    } else {
        default_paks
    };
    let mut candidates = Vec::new();
    let mut seen = HashSet::new();
    let mut parsed = 0;
    for binary in binaries {
        eprintln!("Scanning {}", binary.display());
        let macho = match macho::MachO::read(&binary) {
            Ok(value) => value,
            Err(error) => {
                eprintln!("Skipped: {error}");
                continue;
            }
        };
        parsed += 1;
        for candidate in macho.candidates() {
            if !seen.insert(candidate.key) {
                continue;
            }
            println!("CANDIDATE 0x{}", crypto::hex(&candidate.key));
            println!(
                "  binary={}\n  callback=0x{:X} constant=0x{:X} file_offset=0x{:X}",
                binary.display(),
                candidate.instruction_address,
                candidate.constant_address,
                candidate.file_offset
            );
            if let Some(symbol) = &candidate.symbol {
                println!("  symbol={symbol}");
            }
            candidates.push(candidate);
        }
    }
    if parsed == 0 {
        return Err("no supported ARM64 Mach-O files were parsed".into());
    }
    eprintln!("{} distinct candidate(s)", candidates.len());
    let Some(path) = pak_path else {
        eprintln!("Supply --pak to validate these candidates.");
        return Ok(false);
    };
    let mut encrypted = Vec::new();
    for path in pak::paths(&path)? {
        match pak::Pak::read(&path) {
            Ok(pak) if pak.encrypted => encrypted.push(pak),
            Ok(_) => {}
            Err(error) => eprintln!("Skipped PAK: {error}"),
        }
    }
    encrypted.sort_by_key(|pak| pak.index_size);
    if encrypted.is_empty() {
        return Err("no encrypted PAK indexes available".into());
    }
    let mut tested = HashSet::new();
    let mut keys = Vec::new();
    for pak in &encrypted {
        if !tested.insert(pak.guid) {
            continue;
        }
        let index = pak.index()?;
        for candidate in &candidates {
            if pak.verify_index(&index, &candidate.key)? {
                let guid = keyring::guid_text(&pak.guid);
                println!("VERIFIED_KEY guid={guid} 0x{}", crypto::hex(&candidate.key));
                keys.push(keyring::KeyRecord {
                    guid,
                    key: candidate.key,
                });
                break;
            }
        }
    }
    let (_, _, failures) = recovery::verify(&encrypted, &keys)?;
    println!(
        "encrypted_paks={} verified_keys={} unresolved={failures}",
        encrypted.len(),
        keys.len()
    );
    Ok(failures == 0)
}

fn run() -> Result<bool, String> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let Some(command) = args.first() else {
        print!("{HELP}");
        return Ok(true);
    };
    match command.as_str() {
        "--help" | "-h" => {
            print!("{HELP}");
            Ok(true)
        }
        "scan" => scan(&args[1..]),
        "recover" => recovery::run(&args[1..]),
        "static" => static_scan::run(&args[1..]),
        "inspect" => {
            if args.len() != 2 {
                return Err("inspect requires one PAK file or directory".into());
            }
            for path in pak::paths(Path::new(&args[1]))? {
                let pak = pak::Pak::read(&path)?;
                println!(
                    "{} version={} encrypted={} index_offset={} index_size={} guid={}",
                    path.display(),
                    pak.version,
                    pak.encrypted,
                    pak.index_offset,
                    pak.index_size,
                    crypto::hex(&pak.guid)
                );
            }
            Ok(true)
        }
        "verify" => {
            if args.len() != 5
                || !matches!(args[1].as_str(), "--pak" | "--key" | "--keyring")
                || !matches!(args[3].as_str(), "--pak" | "--key" | "--keyring")
                || args[1] == args[3]
            {
                return Err(
                    "verify requires --pak <path> and either --key <hex> or --keyring <file>"
                        .into(),
                );
            }
            if args.iter().any(|arg| arg == "--keyring") {
                let keys = keyring::load(Path::new(&option(&args, "--keyring")?))?;
                let paks = pak::paths(Path::new(&option(&args, "--pak")?))?
                    .iter()
                    .map(|path| pak::Pak::read(path))
                    .collect::<Result<Vec<_>, _>>()?;
                let (_, matched, failures) = recovery::verify(&paks, &keys)?;
                println!("verified_keys={} unresolved={failures}", matched.len());
                return Ok(!matched.is_empty() && failures == 0);
            }
            let key = crypto::parse_key(&option(&args, "--key")?)?;
            let mut count = 0;
            let mut failures = 0;
            for path in pak::paths(Path::new(&option(&args, "--pak")?))? {
                let pak = pak::Pak::read(&path)?;
                if !pak.encrypted {
                    println!("UNENCRYPTED {}", path.display());
                    continue;
                }
                count += 1;
                let valid = pak.verify_index(&pak.index()?, &key)?;
                if !valid {
                    failures += 1;
                }
                println!(
                    "{} {}",
                    if valid { "VERIFIED" } else { "MISMATCH" },
                    path.display()
                );
            }
            println!(
                "checked={count} matched={} mismatched={failures}",
                count - failures
            );
            Ok(count > 0 && failures == 0)
        }
        _ => Err(format!("unknown command {command:?}; use --help")),
    }
}

fn main() -> ExitCode {
    match run() {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::from(2),
        Err(error) => {
            eprintln!("Error: {error}");
            ExitCode::FAILURE
        }
    }
}
