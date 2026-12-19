// SPDX-License-Identifier: MIT
// SPDX-FileContributor: Kris Kwiatkowski
//
// ACVP modulewrapper binary over the Rattle-compiled ML-KEM: same role
// as mlkem-ref's own src/bin/mlkem_wrapper.rs, but calling through
// `extern "C"` into ../src/exports.rs's Rattle-exported functions
// instead of a pure-Rust library. See rattle-mlkem-port-notes.md.
//
// The wire framing (read_frame/write_frame/run below) is a plain
// reimplementation of katwalk::modulewrapper's protocol (length-prefixed
// little-endian u32s, as documented in
// katwalk-0.1.2/src/modulewrapper.rs), not a dependency on the katwalk
// crate itself — katwalk also pulls in a KAT-fetching CLI's dependencies
// (reqwest, tokio, zip, ...) that this tiny wrapper has no use for. The
// actual `katwalk` CLI tool still drives this binary as an external
// subprocess, exactly as it drives mlkem-ref's own wrapper; only the
// crate dependency is avoided; the wire format is unchanged.

use std::io::{self, Read, Write};

fn read_u32(r: &mut impl Read) -> io::Result<u32> {
    let mut buf = [0u8; 4];
    r.read_exact(&mut buf)?;
    Ok(u32::from_le_bytes(buf))
}

fn write_u32(w: &mut impl Write, v: u32) -> io::Result<()> {
    w.write_all(&v.to_le_bytes())
}

fn read_frame(r: &mut impl Read) -> io::Result<Vec<Vec<u8>>> {
    let num_args = read_u32(r)? as usize;
    let mut lengths = Vec::with_capacity(num_args);
    for _ in 0..num_args {
        lengths.push(read_u32(r)? as usize);
    }
    let mut args = Vec::with_capacity(num_args);
    for len in lengths {
        let mut buf = vec![0u8; len];
        r.read_exact(&mut buf)?;
        args.push(buf);
    }
    Ok(args)
}

fn write_frame(w: &mut impl Write, results: &[Vec<u8>]) -> io::Result<()> {
    write_u32(w, results.len() as u32)?;
    for r in results {
        write_u32(w, r.len() as u32)?;
    }
    for r in results {
        w.write_all(r)?;
    }
    w.flush()
}

unsafe extern "C" {
    fn mlkem512_keygen(d: &[u8; 32], z: &[u8; 32], ek: &mut [u8; 800], dk: &mut [u8; 1632]);
    fn mlkem512_encaps(ek: &[u8; 800], m: &[u8; 32], k: &mut [u8; 32], c: &mut [u8; 768]);
    fn mlkem512_decaps(dk: &[u8; 1632], c: &[u8; 768], k: &mut [u8; 32]);
    fn mlkem512_check_ek(ek: &[u8; 800]) -> i32;
    fn mlkem512_check_dk(dk: &[u8; 1632]) -> i32;

    fn mlkem768_keygen(d: &[u8; 32], z: &[u8; 32], ek: &mut [u8; 1184], dk: &mut [u8; 2400]);
    fn mlkem768_encaps(ek: &[u8; 1184], m: &[u8; 32], k: &mut [u8; 32], c: &mut [u8; 1088]);
    fn mlkem768_decaps(dk: &[u8; 2400], c: &[u8; 1088], k: &mut [u8; 32]);
    fn mlkem768_check_ek(ek: &[u8; 1184]) -> i32;
    fn mlkem768_check_dk(dk: &[u8; 2400]) -> i32;

    fn mlkem1024_keygen(d: &[u8; 32], z: &[u8; 32], ek: &mut [u8; 1568], dk: &mut [u8; 3168]);
    fn mlkem1024_encaps(ek: &[u8; 1568], m: &[u8; 32], k: &mut [u8; 32], c: &mut [u8; 1568]);
    fn mlkem1024_decaps(dk: &[u8; 3168], c: &[u8; 1568], k: &mut [u8; 32]);
    fn mlkem1024_check_ek(ek: &[u8; 1568]) -> i32;
    fn mlkem1024_check_dk(dk: &[u8; 3168]) -> i32;
}

fn is_known(name: &str) -> bool {
    matches!(name, "ML-KEM-512" | "ML-KEM-768" | "ML-KEM-1024")
}

fn keygen(name: &str, d: &[u8; 32], z: &[u8; 32]) -> Option<(Vec<u8>, Vec<u8>)> {
    match name {
        "ML-KEM-512" => {
            let mut ek = [0u8; 800];
            let mut dk = [0u8; 1632];
            unsafe { mlkem512_keygen(d, z, &mut ek, &mut dk) };
            Some((ek.to_vec(), dk.to_vec()))
        }
        "ML-KEM-768" => {
            let mut ek = [0u8; 1184];
            let mut dk = [0u8; 2400];
            unsafe { mlkem768_keygen(d, z, &mut ek, &mut dk) };
            Some((ek.to_vec(), dk.to_vec()))
        }
        "ML-KEM-1024" => {
            let mut ek = [0u8; 1568];
            let mut dk = [0u8; 3168];
            unsafe { mlkem1024_keygen(d, z, &mut ek, &mut dk) };
            Some((ek.to_vec(), dk.to_vec()))
        }
        _ => None,
    }
}

fn encaps(name: &str, ek: &[u8], m: &[u8; 32]) -> Option<(Vec<u8>, Vec<u8>)> {
    match name {
        "ML-KEM-512" => {
            let ek: &[u8; 800] = ek.try_into().ok()?;
            let mut k = [0u8; 32];
            let mut c = [0u8; 768];
            unsafe { mlkem512_encaps(ek, m, &mut k, &mut c) };
            Some((c.to_vec(), k.to_vec()))
        }
        "ML-KEM-768" => {
            let ek: &[u8; 1184] = ek.try_into().ok()?;
            let mut k = [0u8; 32];
            let mut c = [0u8; 1088];
            unsafe { mlkem768_encaps(ek, m, &mut k, &mut c) };
            Some((c.to_vec(), k.to_vec()))
        }
        "ML-KEM-1024" => {
            let ek: &[u8; 1568] = ek.try_into().ok()?;
            let mut k = [0u8; 32];
            let mut c = [0u8; 1568];
            unsafe { mlkem1024_encaps(ek, m, &mut k, &mut c) };
            Some((c.to_vec(), k.to_vec()))
        }
        _ => None,
    }
}

fn decaps(name: &str, dk: &[u8], c: &[u8]) -> Option<Vec<u8>> {
    match name {
        "ML-KEM-512" => {
            let dk: &[u8; 1632] = dk.try_into().ok()?;
            let c: &[u8; 768] = c.try_into().ok()?;
            let mut k = [0u8; 32];
            unsafe { mlkem512_decaps(dk, c, &mut k) };
            Some(k.to_vec())
        }
        "ML-KEM-768" => {
            let dk: &[u8; 2400] = dk.try_into().ok()?;
            let c: &[u8; 1088] = c.try_into().ok()?;
            let mut k = [0u8; 32];
            unsafe { mlkem768_decaps(dk, c, &mut k) };
            Some(k.to_vec())
        }
        "ML-KEM-1024" => {
            let dk: &[u8; 3168] = dk.try_into().ok()?;
            let c: &[u8; 1568] = c.try_into().ok()?;
            let mut k = [0u8; 32];
            unsafe { mlkem1024_decaps(dk, c, &mut k) };
            Some(k.to_vec())
        }
        _ => None,
    }
}

fn check_ek(name: &str, ek: &[u8]) -> Option<bool> {
    match name {
        "ML-KEM-512" => Some(unsafe { mlkem512_check_ek(ek.try_into().ok()?) } != 0),
        "ML-KEM-768" => Some(unsafe { mlkem768_check_ek(ek.try_into().ok()?) } != 0),
        "ML-KEM-1024" => Some(unsafe { mlkem1024_check_ek(ek.try_into().ok()?) } != 0),
        _ => None,
    }
}

fn check_dk(name: &str, dk: &[u8]) -> Option<bool> {
    match name {
        "ML-KEM-512" => Some(unsafe { mlkem512_check_dk(dk.try_into().ok()?) } != 0),
        "ML-KEM-768" => Some(unsafe { mlkem768_check_dk(dk.try_into().ok()?) } != 0),
        "ML-KEM-1024" => Some(unsafe { mlkem1024_check_dk(dk.try_into().ok()?) } != 0),
        _ => None,
    }
}

fn dispatch(args: &[Vec<u8>]) -> Result<Vec<Vec<u8>>, String> {
    let cmd = std::str::from_utf8(args.first().ok_or("empty frame")?).map_err(|e| e.to_string())?;

    match cmd {
        "getConfig" => Ok(vec![
            br#"[{"algorithm":"ML-KEM","revision":"FIPS203","mode":"keyGen"},{"algorithm":"ML-KEM","revision":"FIPS203","mode":"encapDecap"}]"#
                .to_vec(),
        ]),

        // args: [cmd, param_set, seed(64 bytes = z‖d)]
        "ML-KEM/keyGen" => {
            let name = std::str::from_utf8(&args[1]).map_err(|e| e.to_string())?;
            if !is_known(name) {
                return Ok(vec![b"unsupported".to_vec()]);
            }
            let seed = &args[2];
            if seed.len() != 64 {
                return Err(format!("keyGen seed must be 64 bytes, got {}", seed.len()));
            }
            let z: &[u8; 32] = seed[0..32].try_into().unwrap();
            let d: &[u8; 32] = seed[32..64].try_into().unwrap();
            let (ek, dk) = keygen(name, d, z).ok_or("keygen failed")?;
            Ok(vec![ek, dk])
        }

        // args: [cmd, param_set, ek, m(32 bytes)]
        "ML-KEM/encaps" => {
            let name = std::str::from_utf8(&args[1]).map_err(|e| e.to_string())?;
            if !is_known(name) {
                return Ok(vec![b"unsupported".to_vec()]);
            }
            let ek = &args[2];
            let m: &[u8; 32] = args[3]
                .as_slice()
                .try_into()
                .map_err(|_| format!("encaps m must be 32 bytes, got {}", args[3].len()))?;
            let (c, k) = encaps(name, ek, m).ok_or("encaps failed (bad ek length?)")?;
            Ok(vec![c, k])
        }

        // args: [cmd, param_set, dk, ct]
        "ML-KEM/decaps" => {
            let name = std::str::from_utf8(&args[1]).map_err(|e| e.to_string())?;
            if !is_known(name) {
                return Ok(vec![b"unsupported".to_vec()]);
            }
            let dk = &args[2];
            let ct = &args[3];
            let k = decaps(name, dk, ct).ok_or("decaps failed (bad dk/ct length?)")?;
            Ok(vec![k])
        }

        // args: [cmd, param_set, ek]
        "ML-KEM/encapsulationKeyCheck" => {
            let name = std::str::from_utf8(&args[1]).map_err(|e| e.to_string())?;
            if !is_known(name) {
                return Ok(vec![b"unsupported".to_vec()]);
            }
            let valid = check_ek(name, &args[2]).unwrap_or(false);
            Ok(vec![vec![if valid { 0x01 } else { 0x00 }]])
        }

        // args: [cmd, param_set, dk]
        "ML-KEM/decapsulationKeyCheck" => {
            let name = std::str::from_utf8(&args[1]).map_err(|e| e.to_string())?;
            if !is_known(name) {
                return Ok(vec![b"unsupported".to_vec()]);
            }
            let valid = check_dk(name, &args[2]).unwrap_or(false);
            Ok(vec![vec![if valid { 0x01 } else { 0x00 }]])
        }

        _ => Err(format!("unknown command: {cmd}")),
    }
}

fn main() {
    let mut stdin = io::stdin().lock();
    let mut stdout = io::stdout().lock();

    loop {
        let args = match read_frame(&mut stdin) {
            Ok(a) => a,
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => break,
            Err(e) => {
                eprintln!("mlkem_wrapper_rattle: read error: {e}");
                break;
            }
        };

        match dispatch(&args) {
            Ok(results) => {
                if let Err(e) = write_frame(&mut stdout, &results) {
                    eprintln!("mlkem_wrapper_rattle: write error: {e}");
                    break;
                }
            }
            Err(e) => {
                eprintln!("mlkem_wrapper_rattle: handler error: {e}");
                break;
            }
        }
    }
}
