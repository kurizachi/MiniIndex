//! Compact, deduplicated NTFS index with 64-bit character-mask prefiltering,
//! validated binary disk cache, hardlink-safe live USN Journal overlay, and smart path ranking.

use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{BufReader, BufWriter, Read, Write};
use std::mem::size_of;
use std::path::Path;

use crate::ntfs::{
    UsnEvent, VolumeHandle, NTFS_ROOT_FRN, USN_REASON_FILE_CREATE, USN_REASON_FILE_DELETE,
    USN_REASON_RENAME_NEW_NAME, USN_REASON_RENAME_OLD_NAME,
};

const CACHE_MAGIC: &[u8; 4] = b"MIDX";
const CACHE_VERSION: u32 = 2;
const FLAG_IS_DIR: u32 = 0x8000_0000;
const NAME_ID_MASK: u32 = 0x7FFF_FFFF;

const MAX_CACHE_ENTRIES: usize = 50_000_000;
const MAX_CACHE_SPANS: usize = 50_000_000;
const MAX_CACHE_NAMES_BYTES: usize = 1_000_000_000;
const LIVE_COMPACT_THRESHOLD: usize = 2048;

const NOISY_MARKERS: &[&str] = &[
    "\\windows\\winsxs\\",
    "\\windows\\prefetch\\",
    "\\windows\\servicing\\",
    "\\windows\\installer\\",
    "\\$recycle.bin\\",
    "\\appdata\\local\\temp\\",
    "\\appdata\\local\\packages\\",
    "\\node_modules\\",
    "\\.git\\",
    "\\__pycache__\\",
];

/// Compact 16-byte MFT entry (48-bit FRN + 48-bit parent FRN + 31-bit name_id + 1-bit is_dir).
/// Kept sorted by `frn` so parent lookups use O(log N) binary search with 0 bytes of HashMap RAM.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct Entry {
    frn_lo: u32,
    frn_hi: u16,
    parent_hi: u16,
    parent_lo: u32,
    name_id_and_flags: u32,
}

impl Entry {
    #[inline]
    pub fn new(frn: u64, parent_frn: u64, name_id: u32, is_dir: bool) -> Self {
        Self {
            frn_lo: frn as u32,
            frn_hi: (frn >> 32) as u16,
            parent_lo: parent_frn as u32,
            parent_hi: (parent_frn >> 32) as u16,
            name_id_and_flags: (name_id & NAME_ID_MASK) | if is_dir { FLAG_IS_DIR } else { 0 },
        }
    }

    #[inline]
    pub fn frn(&self) -> u64 {
        (self.frn_lo as u64) | ((self.frn_hi as u64) << 32)
    }

    #[inline]
    pub fn parent_frn(&self) -> u64 {
        (self.parent_lo as u64) | ((self.parent_hi as u64) << 32)
    }

    #[inline]
    pub fn name_id(&self) -> u32 {
        self.name_id_and_flags & NAME_ID_MASK
    }

    #[inline]
    pub fn is_dir(&self) -> bool {
        (self.name_id_and_flags & FLAG_IS_DIR) != 0
    }
}

/// Unique deduplicated filename span inside `names` arena + 64-bit ASCII character bitmask.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct NameSpan {
    pub mask: u64,
    pub off: u32,
    pub len: u16,
    _pad: u16,
}

#[derive(Clone)]
struct LiveEntry {
    name: String,
    is_dir: bool,
}

pub struct SearchHit {
    pub is_dir: bool,
    pub path: String,
    pub score: i32,
}

pub struct NtfsIndex {
    pub drive_letter: char,
    pub root_prefix: String,
    pub journal_id: u64,
    pub next_usn: i64,

    pub entries: Vec<Entry>,
    pub name_spans: Vec<NameSpan>,
    pub names: String,

    /// Hardlink-safe live USN overlay keyed by `(frn, parent_frn)`.
    /// `None` marks that specific link as deleted/moved away without touching sibling hardlinks.
    live: HashMap<(u64, u64), Option<LiveEntry>>,
    /// Directory-only live parent lookup (NTFS directories cannot have hardlinks).
    live_dirs: HashMap<u64, Option<(String, u64)>>,
}

/// Compute a 64-bit character-presence bitmask for fast 1-cycle query prefiltering.
#[inline]
pub fn char_mask(s: &str) -> u64 {
    let mut m = 0u64;
    for &b in s.as_bytes() {
        let bit = match b.to_ascii_lowercase() {
            b'a'..=b'z' => (b.to_ascii_lowercase() - b'a') as u32,
            b'0'..=b'9' => 26 + (b - b'0') as u32,
            b'.' => 36,
            b'-' => 37,
            b'_' => 38,
            b' ' => 39,
            0x80..=0xFF => 63,
            _ => continue,
        };
        m |= 1u64 << bit;
    }
    m
}

/// Truncate a UTF-8 string to at most `max_bytes` on a valid UTF-8 character boundary.
#[inline]
fn truncate_utf8(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

impl NtfsIndex {
    /// Build a fresh index from the raw NTFS `$MFT` with filename deduplication.
    pub fn build_from_volume(vol: &VolumeHandle, drive_letter: char) -> Result<Self, String> {
        let drive_letter = drive_letter.to_ascii_uppercase();
        let journal = vol.query_journal()?;

        let mut entries = Vec::with_capacity(300_000);
        let mut name_spans = Vec::with_capacity(200_000);
        let mut names = String::with_capacity(16 * 1024 * 1024);
        // Temporary interning map (dropped immediately after build -> 0 bytes runtime RAM)
        let mut intern: HashMap<String, u32> = HashMap::with_capacity(200_000);

        vol.scan_raw_mft(journal.next_usn, |frn, parent_frn, name, is_dir| {
            if frn == NTFS_ROOT_FRN {
                return;
            }
            if parent_frn == NTFS_ROOT_FRN
                && name.starts_with('$')
                && !name.eq_ignore_ascii_case("$Recycle.Bin")
            {
                return;
            }
            if parent_frn < 24 && parent_frn != NTFS_ROOT_FRN {
                return;
            }

            let truncated = truncate_utf8(name, u16::MAX as usize);
            let name_id = if let Some(&id) = intern.get(truncated) {
                id
            } else {
                let id = name_spans.len() as u32;
                let off = names.len() as u32;
                let len = truncated.len() as u16;
                names.push_str(truncated);
                name_spans.push(NameSpan {
                    mask: char_mask(truncated),
                    off,
                    len,
                    _pad: 0,
                });
                intern.insert(truncated.to_string(), id);
                id
            };

            entries.push(Entry::new(frn, parent_frn, name_id, is_dir));
        })?;

        drop(intern);

        entries.sort_unstable_by_key(Entry::frn);
        entries.shrink_to_fit();
        name_spans.shrink_to_fit();
        names.shrink_to_fit();

        let mut idx = Self {
            drive_letter,
            root_prefix: format!(r"{drive_letter}:\"),
            journal_id: journal.usn_journal_id,
            next_usn: journal.next_usn,
            entries,
            name_spans,
            names,
            live: HashMap::new(),
            live_dirs: HashMap::new(),
        };
        idx.prune_noisy();
        Ok(idx)
    }

    /// Drops entries under huge noisy system/cache directories and re-compacts the name arena.
    fn prune_noisy(&mut self) {
        use std::collections::HashSet;
        const PRUNE_NAMES: &[&str] = &[
            "winsxs",
            "servicing",
            "driverstore",
            "$recycle.bin",
            "node_modules",
            ".git",
            "__pycache__",
            "prefetch",
        ];

        // 1. Seed pruned directories by exact folder name (O(N), zero allocations for non-dirs)
        let mut pruned: HashSet<u64> = HashSet::new();
        for e in &self.entries {
            if e.is_dir() {
                let n = self.span_name(&self.name_spans[e.name_id() as usize]);
                if PRUNE_NAMES.iter().any(|&p| n.eq_ignore_ascii_case(p)) {
                    pruned.insert(e.frn());
                }
            }
        }
        // Also prune \.cargo\registry, \.cargo\git, \windows\installer, \appdata\local\temp, \appdata\local\packages
        for e in &self.entries {
            if !e.is_dir() {
                continue;
            }
            let n = self.span_name(&self.name_spans[e.name_id() as usize]);
            if n.eq_ignore_ascii_case("registry")
                || n.eq_ignore_ascii_case("installer")
                || n.eq_ignore_ascii_case("temp")
                || n.eq_ignore_ascii_case("packages")
            {
                if let Some(p) = self.full_path(n, e.parent_frn()) {
                    let low = p.to_ascii_lowercase();
                    if low.ends_with("\\.cargo\\registry")
                        || low.ends_with("\\windows\\installer")
                        || low.ends_with("\\appdata\\local\\temp")
                        || low.ends_with("\\appdata\\local\\packages")
                    {
                        pruned.insert(e.frn());
                    }
                }
            }
        }
        if pruned.is_empty() {
            return;
        }

        // 2. Iteratively propagate pruned status to nested subdirectories
        loop {
            let mut added = false;
            for e in &self.entries {
                if e.is_dir() && !pruned.contains(&e.frn()) && pruned.contains(&e.parent_frn()) {
                    pruned.insert(e.frn());
                    added = true;
                }
            }
            if !added {
                break;
            }
        }

        // 3. Keep only non-pruned entries and re-intern only surviving names
        let mut new_entries = Vec::with_capacity(self.entries.len() / 2);
        let mut new_spans = Vec::with_capacity(self.name_spans.len() / 2);
        let mut new_names = String::with_capacity(self.names.len() / 2);
        let mut remap: HashMap<u32, u32> = HashMap::with_capacity(self.name_spans.len() / 2);

        for e in &self.entries {
            if pruned.contains(&e.frn()) || pruned.contains(&e.parent_frn()) {
                continue;
            }
            let old_id = e.name_id();
            let new_id = if let Some(&id) = remap.get(&old_id) {
                id
            } else {
                let s = self.span_name(&self.name_spans[old_id as usize]);
                let id = new_spans.len() as u32;
                let off = new_names.len() as u32;
                let len = s.len() as u16;
                let mask = self.name_spans[old_id as usize].mask;
                new_names.push_str(s);
                new_spans.push(NameSpan {
                    mask,
                    off,
                    len,
                    _pad: 0,
                });
                remap.insert(old_id, id);
                id
            };
            new_entries.push(Entry::new(e.frn(), e.parent_frn(), new_id, e.is_dir()));
        }

        new_entries.shrink_to_fit();
        new_spans.shrink_to_fit();
        new_names.shrink_to_fit();
        self.entries = new_entries;
        self.name_spans = new_spans;
        self.names = new_names;
    }

    /// Load index from binary disk cache and catch up any missed USN Journal changes.
    pub fn load_cached_and_catchup(
        vol: &VolumeHandle,
        drive_letter: char,
        cache_path: &Path,
    ) -> Result<Option<(Self, usize)>, String> {
        if !cache_path.exists() {
            return Ok(None);
        }
        let Ok(mut idx) = Self::load_cache(cache_path) else {
            return Ok(None);
        };
        if idx.drive_letter != drive_letter.to_ascii_uppercase() {
            return Ok(None);
        }

        let journal = vol.query_journal()?;
        if journal.usn_journal_id != idx.journal_id || idx.next_usn < journal.lowest_valid_usn {
            return Ok(None);
        }

        let mut applied = 0usize;
        if idx.next_usn < journal.next_usn {
            let new_usn = vol.read_usn_changes(idx.journal_id, idx.next_usn, false, |ev| {
                if idx.apply_usn_event(ev) {
                    applied += 1;
                }
            })?;
            idx.next_usn = new_usn;
        }
        Ok(Some((idx, applied)))
    }

    /// Apply a single live USN Journal event into the hardlink-safe overlay.
    pub fn apply_usn_event(&mut self, ev: UsnEvent) -> bool {
        let mut changed = false;

        if (ev.reason & (USN_REASON_FILE_DELETE | USN_REASON_RENAME_OLD_NAME)) != 0 {
            self.live.insert((ev.frn, ev.parent_frn), None);
            if ev.is_dir {
                self.live_dirs.insert(ev.frn, None);
            }
            changed = true;
        }
        if (ev.reason & (USN_REASON_FILE_CREATE | USN_REASON_RENAME_NEW_NAME)) != 0 {
            if ev.is_dir {
                self.live_dirs.insert(ev.frn, Some((ev.name.clone(), ev.parent_frn)));
            }
            self.live.insert(
                (ev.frn, ev.parent_frn),
                Some(LiveEntry {
                    name: ev.name,
                    is_dir: ev.is_dir,
                }),
            );
            changed = true;
        }

        if self.live.len() >= LIVE_COMPACT_THRESHOLD {
            self.compact_live();
        }
        changed
    }

    /// Merge all pending live USN overlay changes into `entries` + `name_spans` + `names`.
    /// Must be called before `save_cache` so newly created/renamed/deleted files are never lost!
    pub fn compact_live(&mut self) {
        if self.live.is_empty() {
            return;
        }
        let live = std::mem::take(&mut self.live);
        self.live_dirs.clear();

        self.entries.retain(|e| !live.contains_key(&(e.frn(), e.parent_frn())));

        for ((frn, parent_frn), entry_opt) in live {
            let Some(le) = entry_opt else { continue };
            let truncated = truncate_utf8(&le.name, u16::MAX as usize);
            let name_id = self.name_spans.len() as u32;
            let off = self.names.len() as u32;
            let len = truncated.len() as u16;
            self.names.push_str(truncated);
            self.name_spans.push(NameSpan {
                mask: char_mask(truncated),
                off,
                len,
                _pad: 0,
            });
            self.entries.push(Entry::new(frn, parent_frn, name_id, le.is_dir));
        }

        self.entries.sort_unstable_by_key(Entry::frn);
    }

    /// Compact any live USN updates and save the index atomically to a binary cache file.
    pub fn save_cache(&mut self, path: &Path) -> Result<(), String> {
        self.compact_live();

        let tmp = path.with_extension("db.tmp");
        let file = File::create(&tmp).map_err(|e| format!("create cache: {e}"))?;
        let mut w = BufWriter::with_capacity(256 * 1024, file);

        let write_all = |w: &mut BufWriter<File>, b: &[u8]| -> Result<(), String> {
            w.write_all(b).map_err(|e| format!("write cache: {e}"))
        };

        write_all(&mut w, CACHE_MAGIC)?;
        write_all(&mut w, &CACHE_VERSION.to_le_bytes())?;
        write_all(&mut w, &[self.drive_letter as u8, 0, 0, 0])?;
        write_all(&mut w, &self.journal_id.to_le_bytes())?;
        write_all(&mut w, &self.next_usn.to_le_bytes())?;
        write_all(&mut w, &(self.entries.len() as u64).to_le_bytes())?;
        write_all(&mut w, &(self.name_spans.len() as u64).to_le_bytes())?;
        write_all(&mut w, &(self.names.len() as u64).to_le_bytes())?;

        let entry_bytes = unsafe {
            core::slice::from_raw_parts(
                self.entries.as_ptr() as *const u8,
                self.entries.len() * size_of::<Entry>(),
            )
        };
        let span_bytes = unsafe {
            core::slice::from_raw_parts(
                self.name_spans.as_ptr() as *const u8,
                self.name_spans.len() * size_of::<NameSpan>(),
            )
        };
        write_all(&mut w, entry_bytes)?;
        write_all(&mut w, span_bytes)?;
        write_all(&mut w, self.names.as_bytes())?;
        w.flush().map_err(|e| format!("flush cache: {e}"))?;
        drop(w);

        if fs::rename(&tmp, path).is_err() {
            let _ = fs::remove_file(path);
            fs::rename(&tmp, path).map_err(|e| format!("rename cache: {e}"))?;
        }
        Ok(())
    }

    /// Load and fully validate a binary cache file so corrupt data never causes a runtime panic.
    pub fn load_cache(path: &Path) -> Result<Self, String> {
        let file = File::open(path).map_err(|e| format!("open cache: {e}"))?;
        let mut r = BufReader::with_capacity(256 * 1024, file);

        let mut hdr = [0u8; 52];
        r.read_exact(&mut hdr).map_err(|e| format!("read header: {e}"))?;
        if &hdr[0..4] != CACHE_MAGIC {
            return Err("invalid cache magic".into());
        }
        let ver = u32::from_le_bytes(hdr[4..8].try_into().unwrap());
        if ver != CACHE_VERSION {
            return Err("unsupported cache version".into());
        }
        let drive_letter = hdr[8] as char;
        if !drive_letter.is_ascii_alphabetic() {
            return Err("invalid drive letter".into());
        }
        let journal_id = u64::from_le_bytes(hdr[12..20].try_into().unwrap());
        let next_usn = i64::from_le_bytes(hdr[20..28].try_into().unwrap());
        let n_entries = u64::from_le_bytes(hdr[28..36].try_into().unwrap()) as usize;
        let n_spans = u64::from_le_bytes(hdr[36..44].try_into().unwrap()) as usize;
        let n_names = u64::from_le_bytes(hdr[44..52].try_into().unwrap()) as usize;

        if n_entries > MAX_CACHE_ENTRIES || n_spans > MAX_CACHE_SPANS || n_names > MAX_CACHE_NAMES_BYTES {
            return Err("cache header counts out of bounds".into());
        }

        let mut entries = vec![Entry::new(0, 0, 0, false); n_entries];
        let entry_bytes = unsafe {
            core::slice::from_raw_parts_mut(
                entries.as_mut_ptr() as *mut u8,
                n_entries * size_of::<Entry>(),
            )
        };
        r.read_exact(entry_bytes).map_err(|e| format!("read entries: {e}"))?;

        let mut name_spans = vec![
            NameSpan {
                mask: 0,
                off: 0,
                len: 0,
                _pad: 0,
            };
            n_spans
        ];
        let span_bytes = unsafe {
            core::slice::from_raw_parts_mut(
                name_spans.as_mut_ptr() as *mut u8,
                n_spans * size_of::<NameSpan>(),
            )
        };
        r.read_exact(span_bytes).map_err(|e| format!("read spans: {e}"))?;

        let mut name_bytes = vec![0u8; n_names];
        r.read_exact(&mut name_bytes).map_err(|e| format!("read names: {e}"))?;
        let names = String::from_utf8(name_bytes).map_err(|e| format!("utf8 names: {e}"))?;

        // Validate every span (bounds + UTF-8 char boundaries) and every entry (name_id + FRN order)
        for span in &name_spans {
            let s = span.off as usize;
            let Some(e) = s.checked_add(span.len as usize) else {
                return Err("corrupt span overflow".into());
            };
            if names.get(s..e).is_none() {
                return Err("corrupt span slice".into());
            }
        }
        let mut prev_frn = 0u64;
        for entry in &entries {
            if (entry.name_id() as usize) >= n_spans {
                return Err("corrupt entry name_id".into());
            }
            let frn = entry.frn();
            if frn < prev_frn {
                return Err("corrupt unsorted entries".into());
            }
            prev_frn = frn;
        }

        Ok(Self {
            drive_letter,
            root_prefix: format!(r"{drive_letter}:\"),
            journal_id,
            next_usn,
            entries,
            name_spans,
            names,
            live: HashMap::new(),
            live_dirs: HashMap::new(),
        })
    }

    #[inline]
    pub fn span_name(&self, span: &NameSpan) -> &str {
        let s = span.off as usize;
        &self.names[s..s + span.len as usize]
    }

    fn lookup_parent(&self, frn: u64) -> Option<(&str, u64)> {
        if let Some(ov) = self.live_dirs.get(&frn) {
            return ov.as_ref().map(|(name, parent)| (name.as_str(), *parent));
        }
        let pos = self.entries.binary_search_by_key(&frn, Entry::frn).ok()?;
        let e = &self.entries[pos];
        let span = &self.name_spans[e.name_id() as usize];
        Some((self.span_name(span), e.parent_frn()))
    }

    pub fn full_path(&self, name: &str, parent_frn: u64) -> Option<String> {
        let mut parts = Vec::with_capacity(8);
        parts.push(name);
        let mut cur = parent_frn;
        let mut depth = 0;
        while cur != NTFS_ROOT_FRN {
            if cur == 0 || depth >= 64 {
                return None;
            }
            if let Some((pname, next_parent)) = self.lookup_parent(cur) {
                parts.push(pname);
                cur = next_parent;
                depth += 1;
            } else {
                return None;
            }
        }
        let mut out = String::with_capacity(self.root_prefix.len() + parts.len() * 16);
        out.push_str(&self.root_prefix);
        for (i, part) in parts.iter().rev().enumerate() {
            if i > 0 {
                out.push('\\');
            }
            out.push_str(part);
        }
        Some(out)
    }

    /// Fast 2-stage search:
    /// 1. Filter unique filenames using 64-bit `char_mask` and assign match tier (0=none, 1=sub, 2=prefix, 3=exact/stem).
    /// 2. Scan compact `entries`. When `count_total == false` (daemon mode), collect up to 1024 best-tier
    ///    entry indices first and only call `full_path()` on those.
    pub fn search(
        &self,
        query: &str,
        max_results: usize,
        user_profile_lower: &str,
        count_total: bool,
    ) -> (usize, Vec<SearchHit>) {
        let q = query.trim();
        if q.is_empty() {
            return (0, Vec::new());
        }
        let q_lower = q.to_lowercase();
        let q_mask = char_mask(&q_lower);
        let is_ascii = q_lower.is_ascii();
        let q_bytes = q_lower.as_bytes();

        let mut name_tiers = vec![0u8; self.name_spans.len()];
        let mut any_name_matched = false;

        for (id, span) in self.name_spans.iter().enumerate() {
            if (span.mask & q_mask) != q_mask {
                continue;
            }
            let name = self.span_name(span);
            let tier = match_tier(name, &q_lower, is_ascii, q_bytes);
            if tier > 0 {
                name_tiers[id] = tier;
                any_name_matched = true;
            }
        }

        let wants_noisy = q_lower.contains("winsxs")
            || q_lower.contains("temp")
            || q_lower.contains("node_modules")
            || q_lower.contains("recycle");

        let mut total = 0usize;
        let mut candidates: Vec<SearchHit> = Vec::with_capacity(max_results.min(256) * 2);

        if any_name_matched {
            if count_total {
                for e in &self.entries {
                    let nid = e.name_id() as usize;
                    if name_tiers[nid] == 0 {
                        continue;
                    }
                    if self.live.contains_key(&(e.frn(), e.parent_frn())) {
                        continue;
                    }
                    let name = self.span_name(&self.name_spans[nid]);
                    let Some(path) = self.full_path(name, e.parent_frn()) else {
                        continue;
                    };
                    total += 1;
                    if candidates.len() < 4096 {
                        let score = rank_hit(name, &path, e.is_dir(), &q_lower, user_profile_lower, wants_noisy);
                        candidates.push(SearchHit {
                            is_dir: e.is_dir(),
                            path,
                            score,
                        });
                    }
                }
            } else {
                const FAST_CAP: usize = 1024;
                let mut picked_exact: Vec<usize> = Vec::new();
                let mut picked_prefix: Vec<usize> = Vec::new();
                let mut picked_sub: Vec<usize> = Vec::new();

                for (idx, e) in self.entries.iter().enumerate() {
                    let tier = name_tiers[e.name_id() as usize];
                    if tier == 0 || self.live.contains_key(&(e.frn(), e.parent_frn())) {
                        continue;
                    }
                    match tier {
                        3 => {
                            if picked_exact.len() < FAST_CAP {
                                picked_exact.push(idx);
                                if picked_exact.len() == FAST_CAP {
                                    break;
                                }
                            }
                        }
                        2 => {
                            if picked_exact.len() + picked_prefix.len() < FAST_CAP {
                                picked_prefix.push(idx);
                            }
                        }
                        _ => {
                            if picked_exact.len() + picked_prefix.len() + picked_sub.len() < FAST_CAP {
                                picked_sub.push(idx);
                            }
                        }
                    }
                }

                for idx in picked_exact
                    .into_iter()
                    .chain(picked_prefix)
                    .chain(picked_sub)
                    .take(FAST_CAP)
                {
                    let e = &self.entries[idx];
                    let name = self.span_name(&self.name_spans[e.name_id() as usize]);
                    let Some(path) = self.full_path(name, e.parent_frn()) else {
                        continue;
                    };
                    total += 1;
                    let score = rank_hit(name, &path, e.is_dir(), &q_lower, user_profile_lower, wants_noisy);
                    candidates.push(SearchHit {
                        is_dir: e.is_dir(),
                        path,
                        score,
                    });
                }
            }
        }

        // Stage 3: live USN overlay
        for (&(_frn, parent_frn), live_opt) in &self.live {
            let Some(le) = live_opt else { continue };
            if match_tier(&le.name, &q_lower, is_ascii, q_bytes) > 0 {
                let Some(path) = self.full_path(&le.name, parent_frn) else {
                    continue;
                };
                total += 1;
                let score = rank_hit(&le.name, &path, le.is_dir, &q_lower, user_profile_lower, wants_noisy);
                candidates.push(SearchHit {
                    is_dir: le.is_dir,
                    path,
                    score,
                });
            }
        }

        candidates.sort_by(|a, b| b.score.cmp(&a.score).then_with(|| a.path.len().cmp(&b.path.len())));
        candidates.truncate(max_results);
        (total, candidates)
    }

    pub fn ram_stats_mb(&self) -> (f64, f64, f64, f64) {
        let entries_mb = (self.entries.len() * size_of::<Entry>()) as f64 / (1024.0 * 1024.0);
        let spans_mb = (self.name_spans.len() * size_of::<NameSpan>()) as f64 / (1024.0 * 1024.0);
        let names_mb = self.names.len() as f64 / (1024.0 * 1024.0);
        (entries_mb + spans_mb + names_mb, entries_mb, spans_mb, names_mb)
    }
}

fn rank_hit(
    name: &str,
    path: &str,
    is_dir: bool,
    q_lower: &str,
    user_profile_lower: &str,
    wants_noisy: bool,
) -> i32 {
    let name_lower = name.to_lowercase();
    let path_lower = path.to_lowercase();
    let mut score = if is_dir { 400 } else { 350 };

    let stem = if is_dir {
        name_lower.as_str()
    } else {
        Path::new(&name_lower)
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or(&name_lower)
    };
    if name_lower == q_lower || stem == q_lower {
        score += 260;
    } else if name_lower.starts_with(q_lower) {
        score += 160;
    } else if name_lower.contains(q_lower) {
        score += 60;
    }

    if !user_profile_lower.is_empty() && path_lower.starts_with(user_profile_lower) {
        score += 120;
        if path_lower.contains("\\desktop\\")
            || path_lower.contains("\\documents\\")
            || path_lower.contains("\\downloads\\")
        {
            score += 60;
        }
    } else if path_lower.starts_with("c:\\program files") {
        score += 80;
    }

    if !wants_noisy && NOISY_MARKERS.iter().any(|m| path_lower.contains(m)) {
        score -= 320;
    }
    score
}

#[inline]
fn match_tier(name: &str, q_lower: &str, is_ascii: bool, q_bytes: &[u8]) -> u8 {
    if is_ascii {
        let nb = name.as_bytes();
        if !contains_ascii_ci(nb, q_bytes) {
            return 0;
        }
        if nb.eq_ignore_ascii_case(q_bytes) {
            return 3;
        }
        if let Some(stem) = Path::new(name).file_stem().and_then(|s| s.to_str()) {
            if stem.as_bytes().eq_ignore_ascii_case(q_bytes) {
                return 3;
            }
        }
        if nb.len() >= q_bytes.len() && nb[..q_bytes.len()].eq_ignore_ascii_case(q_bytes) {
            return 2;
        }
        return 1;
    }

    let name_lower = name.to_lowercase();
    if !name_lower.contains(q_lower) {
        return 0;
    }
    if name_lower == q_lower {
        return 3;
    }
    if let Some(stem) = Path::new(&name_lower).file_stem().and_then(|s| s.to_str()) {
        if stem == q_lower {
            return 3;
        }
    }
    if name_lower.starts_with(q_lower) {
        2
    } else {
        1
    }
}

#[inline]
fn contains_ascii_ci(haystack: &[u8], needle_lower: &[u8]) -> bool {
    if needle_lower.is_empty() {
        return true;
    }
    if needle_lower.len() > haystack.len() {
        return false;
    }
    let first = needle_lower[0];
    let limit = haystack.len() - needle_lower.len();
    for i in 0..=limit {
        if haystack[i].to_ascii_lowercase() == first
            && haystack[i..i + needle_lower.len()].eq_ignore_ascii_case(needle_lower)
        {
            return true;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_index() -> NtfsIndex {
        // Root (5) -> Windows (100), WinSxS (101)
        // Hardlinked file FRN 200 exists in BOTH Windows (100) and WinSxS (101)
        let mut names = String::new();
        let mut spans = Vec::new();
        let mut push_name = |s: &str| -> u32 {
            let id = spans.len() as u32;
            let off = names.len() as u32;
            names.push_str(s);
            spans.push(NameSpan {
                mask: char_mask(s),
                off,
                len: s.len() as u16,
                _pad: 0,
            });
            id
        };
        let n_win = push_name("Windows");
        let n_sxs = push_name("WinSxS");
        let n_exp = push_name("explorer.exe");

        let mut entries = vec![
            Entry::new(100, NTFS_ROOT_FRN, n_win, true),
            Entry::new(101, 100, n_sxs, true),
            Entry::new(200, 100, n_exp, false),
            Entry::new(200, 101, n_exp, false),
        ];
        entries.sort_unstable_by_key(Entry::frn);

        NtfsIndex {
            drive_letter: 'C',
            root_prefix: r"C:\".into(),
            journal_id: 42,
            next_usn: 1000,
            entries,
            name_spans: spans,
            names,
            live: HashMap::new(),
            live_dirs: HashMap::new(),
        }
    }

    #[test]
    fn entry_packs_48bit_frn_and_flags() {
        let frn = 0x0000_ABCD_1234_5678u64;
        let parent = 0x0000_0005_0000_0005u64;
        let e = Entry::new(frn, parent, 123_456, true);
        assert_eq!(size_of::<Entry>(), 16);
        assert_eq!(e.frn(), frn);
        assert_eq!(e.parent_frn(), parent);
        assert_eq!(e.name_id(), 123_456);
        assert!(e.is_dir());
    }

    #[test]
    fn char_mask_is_case_insensitive_subset() {
        let h = char_mask("Alacritty.exe");
        let q = char_mask("alac");
        assert_eq!(h & q, q);
        let miss = char_mask("zzz");
        assert_ne!(h & miss, miss);
    }

    #[test]
    fn hardlink_delete_preserves_sibling_and_compacts_into_cache() {
        let mut idx = sample_index();

        // Delete ONLY the WinSxS hardlink (frn=200, parent=101); C:\Windows\explorer.exe must remain!
        idx.apply_usn_event(UsnEvent {
            frn: 200,
            parent_frn: 101,
            reason: USN_REASON_FILE_DELETE,
            is_dir: false,
            name: "explorer.exe".into(),
        });
        // Add a brand-new file in C:\Windows
        idx.apply_usn_event(UsnEvent {
            frn: 300,
            parent_frn: 100,
            reason: USN_REASON_FILE_CREATE,
            is_dir: false,
            name: "new_tool.exe".into(),
        });
        idx.next_usn = 2000;

        let (total_exp, hits_exp) = idx.search("explorer.exe", 10, "", true);
        assert_eq!(total_exp, 1);
        assert_eq!(hits_exp[0].path, r"C:\Windows\explorer.exe");

        // Save to temp cache (must compact live updates!) and reload
        let tmp_cache = std::env::temp_dir().join("mini_index_unit_test.db");
        idx.save_cache(&tmp_cache).expect("save_cache");
        let reloaded = NtfsIndex::load_cache(&tmp_cache).expect("load_cache");
        let _ = fs::remove_file(&tmp_cache);

        let (tot1, h1) = reloaded.search("explorer.exe", 10, "", true);
        assert_eq!(tot1, 1);
        assert_eq!(h1[0].path, r"C:\Windows\explorer.exe");

        let (tot2, h2) = reloaded.search("new_tool.exe", 10, "", true);
        assert_eq!(tot2, 1);
        assert_eq!(h2[0].path, r"C:\Windows\new_tool.exe");
    }

    #[test]
    fn load_cache_rejects_corrupted_file_without_panic() {
        let bad = std::env::temp_dir().join("mini_index_corrupt_test.db");
        let _ = fs::write(&bad, b"MIDX\x02\x00\x00\x00C\x00\x00\x00truncated");
        assert!(NtfsIndex::load_cache(&bad).is_err());
        let _ = fs::remove_file(&bad);
    }
}
