//! MiniIndex — ultra-lightweight headless NTFS MFT/USN indexer (zero external crates).
//!
//! Usage:
//!   mini-index.exe [queries...]            Load cache (or build MFT), catch up USN, run queries
//!   mini-index.exe --compare [queries...]  Compare counts & paths side-by-side against Everything
//!   mini-index.exe --watch                 Watch live NTFS creates/renames/deletes via USN Journal
//!   mini-index.exe --daemon                Run Named Pipe server (\\.\pipe\MiniIndex) with live USN
//!   mini-index.exe --service               Run as Windows Service (sc.exe create MiniIndex ...)
//!   mini-index.exe --rebuild [queries...]  Force fresh MFT scan and overwrite disk cache

mod compare;
mod index;
mod ntfs;
mod pipe;

use std::collections::HashSet;
use std::path::PathBuf;
use std::sync::atomic::Ordering;
use std::sync::{Arc, RwLock};
use std::thread;
use std::time::Instant;

use index::NtfsIndex;
use ntfs::{
    VolumeHandle, USN_REASON_FILE_CREATE, USN_REASON_FILE_DELETE, USN_REASON_RENAME_NEW_NAME,
};
use pipe::ShutdownSignal;

fn cache_path() -> PathBuf {
    std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|d| d.join("mini-index.db")))
        .unwrap_or_else(|| PathBuf::from("mini-index.db"))
}

fn load_or_build(drive: char, do_rebuild: bool) -> Result<(NtfsIndex, String, f64), String> {
    let vol = VolumeHandle::open(drive)?;
    let cpath = cache_path();
    let t0 = Instant::now();
    let (idx, label) = if !do_rebuild {
        match NtfsIndex::load_cached_and_catchup(&vol, drive, &cpath) {
            Ok(Some((idx, caught_up))) => (idx, format!("cache + {caught_up} USN updates")),
            _ => {
                let mut idx = NtfsIndex::build_from_volume(&vol, drive)?;
                let _ = idx.save_cache(&cpath);
                (idx, "fresh MFT scan (saved cache)".to_string())
            }
        }
    } else {
        let mut idx = NtfsIndex::build_from_volume(&vol, drive)?;
        let _ = idx.save_cache(&cpath);
        (idx, "forced MFT rebuild (saved cache)".to_string())
    };
    let ms = t0.elapsed().as_secs_f64() * 1000.0;
    Ok((idx, label, ms))
}

fn run_daemon(signal: ShutdownSignal, print_logs: bool) {
    let drive = 'C';
    let (idx, label, load_ms) = match load_or_build(drive, false) {
        Ok(v) => v,
        Err(e) => {
            if print_logs {
                eprintln!("ERROR: {e}");
            }
            return;
        }
    };

    let journal_id = idx.journal_id;
    let start_usn = idx.next_usn;
    let (total_mb, ent_mb, span_mb, name_mb) = idx.ram_stats_mb();
    if print_logs {
        println!(
            "Loaded C:\\ ({}): {} entries, {} unique names in {:.1} ms | next_usn={}",
            label,
            idx.entries.len(),
            idx.name_spans.len(),
            load_ms,
            start_usn
        );
        println!(
            "Index RAM: {:.2} MB (entries={:.2}, spans={:.2}, dedup_names={:.2})",
            total_mb, ent_mb, span_mb, name_mb
        );
        println!("Listening on {} (Ctrl+C to stop)...", pipe::PIPE_NAME);
    }

    let shared = Arc::new(RwLock::new(idx));
    let shared_watch = shared.clone();
    let watch_sig = signal.clone();

    let watcher = thread::spawn(move || {
        let Ok(vol) = VolumeHandle::open(drive) else {
            return;
        };
        watch_sig
            .watcher_vol_handle
            .store(vol.raw_handle(), Ordering::SeqCst);

        let mut usn = start_usn;
        while !watch_sig.stop.load(Ordering::SeqCst) {
            let mut batch = Vec::new();
            match vol.read_usn_changes(journal_id, usn, true, |ev| {
                batch.push(ev);
            }) {
                Ok(new_usn) => {
                    usn = new_usn;
                    if !batch.is_empty() {
                        if let Ok(mut guard) = shared_watch.write() {
                            for ev in batch {
                                guard.apply_usn_event(ev);
                            }
                            guard.next_usn = new_usn;
                        }
                    }
                }
                Err(_) => break,
            }
        }
        watch_sig.watcher_vol_handle.store(0, Ordering::SeqCst);
    });

    if let Err(e) = pipe::run_pipe_server(shared.clone(), signal.stop.clone()) {
        if print_logs {
            eprintln!("Pipe server error: {e}");
        }
    }

    // Cancel any blocking kernel DeviceIoControl on the watcher thread for instant clean shutdown
    signal.trigger();
    let _ = watcher.join();

    if let Ok(mut guard) = shared.write() {
        let _ = guard.save_cache(&cache_path());
    };
    if print_logs {
        println!("Saved cache and exited cleanly.");
    }
}

fn service_entry(signal: ShutdownSignal) {
    run_daemon(signal, false);
}

fn main() {
    let raw_args: Vec<String> = std::env::args().skip(1).collect();
    let mut do_compare = false;
    let mut do_watch = false;
    let mut do_rebuild = false;
    let mut do_daemon = false;
    let mut do_service = false;
    let mut queries = Vec::new();

    for arg in raw_args {
        match arg.as_str() {
            "--compare" => do_compare = true,
            "--watch" => do_watch = true,
            "--rebuild" => do_rebuild = true,
            "--daemon" => do_daemon = true,
            "--service" => do_service = true,
            _ => queries.push(arg),
        }
    }

    if do_service {
        if let Err(e) = pipe::run_as_windows_service(service_entry) {
            eprintln!("ERROR: {e}");
            std::process::exit(1);
        }
        return;
    }

    if do_daemon {
        let sig = ShutdownSignal::new();
        pipe::install_console_ctrl_handler(sig.clone());
        run_daemon(sig, true);
        return;
    }

    let drive = 'C';
    let (mut idx, source_label, load_ms) = match load_or_build(drive, do_rebuild) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("ERROR: {e}");
            std::process::exit(1);
        }
    };

    let (total_mb, ent_mb, span_mb, name_mb) = idx.ram_stats_mb();
    println!(
        "Loaded C:\\ ({}): {} entries, {} unique names in {:.1} ms | next_usn={}",
        source_label,
        idx.entries.len(),
        idx.name_spans.len(),
        load_ms,
        idx.next_usn
    );
    println!(
        "Index RAM: {:.2} MB (entries={:.2}, spans={:.2}, dedup_names={:.2})",
        total_mb, ent_mb, span_mb, name_mb
    );

    if do_watch {
        let Ok(vol) = VolumeHandle::open(drive) else {
            eprintln!("ERROR: Cannot reopen volume for watching.");
            std::process::exit(1);
        };
        println!("\nWatching live NTFS USN Journal on C:\\ (Ctrl+C to stop)...");
        loop {
            match vol.read_usn_changes(idx.journal_id, idx.next_usn, true, |ev| {
                let tag = if (ev.reason & USN_REASON_FILE_DELETE) != 0 {
                    "DEL"
                } else if (ev.reason & USN_REASON_RENAME_NEW_NAME) != 0 {
                    "REN"
                } else if (ev.reason & USN_REASON_FILE_CREATE) != 0 {
                    "ADD"
                } else {
                    return;
                };
                let full = idx
                    .full_path(&ev.name, ev.parent_frn)
                    .unwrap_or_else(|| format!("C:\\<unknown>\\{}", ev.name));
                let kind = if ev.is_dir { "DIR " } else { "FILE" };
                println!("[{tag} {kind}] {full}");
                idx.apply_usn_event(ev);
            }) {
                Ok(new_usn) => idx.next_usn = new_usn,
                Err(e) => {
                    eprintln!("Watch error: {e}");
                    break;
                }
            }
        }
        return;
    }

    if queries.is_empty() {
        queries = vec![
            "alacritty".into(),
            "mini-spotlight".into(),
            "explorer.exe".into(),
        ];
    }

    let user_profile = std::env::var("USERPROFILE")
        .unwrap_or_default()
        .to_lowercase();
    let user_profile_lower = if !user_profile.is_empty() && !user_profile.ends_with('\\') {
        format!("{user_profile}\\")
    } else {
        user_profile
    };

    for q in &queries {
        let qt = Instant::now();
        let (total, hits) = idx.search(q, 10, &user_profile_lower, true);
        let qms = qt.elapsed().as_secs_f64() * 1000.0;

        println!("\n=== Query {:?} ===", q);
        println!("  MiniIndex : {:>6} matches in {:>6.2} ms", total, qms);

        if do_compare {
            match compare::query_everything(q, 200) {
                Some(ev) => {
                    println!(
                        "  Everything: {:>6} matches in {:>6.2} ms",
                        ev.total_items, ev.elapsed_ms
                    );
                    let ev_set: HashSet<String> =
                        ev.paths.iter().map(|p| p.to_lowercase()).collect();
                    let (_, all_ours) = idx.search(q, 2000, &user_profile_lower, true);
                    let our_set: HashSet<String> =
                        all_ours.iter().map(|h| h.path.to_lowercase()).collect();

                    let in_both = ev_set.iter().filter(|p| our_set.contains(*p)).count();
                    println!(
                        "  Overlap   : {}/{} of Everything's top paths found in MiniIndex",
                        in_both,
                        ev_set.len()
                    );
                    let missing: Vec<&String> = ev
                        .paths
                        .iter()
                        .filter(|p| !our_set.contains(&p.to_lowercase()))
                        .take(5)
                        .collect();
                    if !missing.is_empty() {
                        println!("  In Everything but not MiniIndex (sample):");
                        for m in missing {
                            println!("    - {m}");
                        }
                    }
                }
                None => println!("  Everything: IPC window not found (is Everything.exe running?)"),
            }
        }

        println!("  Top ranked results:");
        for h in hits.iter().take(8) {
            println!(
                "    [{}] ({:>4}) {}",
                if h.is_dir { "DIR " } else { "FILE" },
                h.score,
                h.path
            );
        }
    }
}
