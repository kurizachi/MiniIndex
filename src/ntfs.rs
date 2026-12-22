//! Raw NTFS `$MFT` parser (captures every hardlink!) + USN Journal reader (`FSCTL_READ_USN_JOURNAL`).

#![allow(non_snake_case, non_camel_case_types)]

use std::ffi::{c_void, OsStr};
use std::mem::size_of;
use std::os::windows::ffi::OsStrExt;
use std::ptr::{null, null_mut};

pub type BOOL = i32;
pub type DWORD = u32;
pub type WORD = u16;
pub type WCHAR = u16;
pub type HANDLE = *mut c_void;

const INVALID_HANDLE_VALUE: HANDLE = (-1isize) as HANDLE;
const GENERIC_READ: DWORD = 0x8000_0000;
const FILE_SHARE_READ: DWORD = 0x0000_0001;
const FILE_SHARE_WRITE: DWORD = 0x0000_0002;
const OPEN_EXISTING: DWORD = 3;
const FILE_BEGIN: DWORD = 0;
const FILE_ATTRIBUTE_DIRECTORY: DWORD = 0x0000_0010;
const ERROR_HANDLE_EOF: DWORD = 38;
const ERROR_OPERATION_ABORTED: DWORD = 995;

const FSCTL_GET_NTFS_VOLUME_DATA: DWORD = 0x0009_0064;
const FSCTL_QUERY_USN_JOURNAL: DWORD = 0x0009_00F4;
const FSCTL_ENUM_USN_DATA: DWORD = 0x0009_00B3;
const FSCTL_READ_USN_JOURNAL: DWORD = 0x0009_00BB;

pub const USN_REASON_FILE_CREATE: DWORD = 0x0000_0100;
pub const USN_REASON_FILE_DELETE: DWORD = 0x0000_0200;
pub const USN_REASON_RENAME_OLD_NAME: DWORD = 0x0000_1000;
pub const USN_REASON_RENAME_NEW_NAME: DWORD = 0x0000_2000;

pub const NTFS_ROOT_FRN: u64 = 0x0005;
pub const FRN_INDEX_MASK: u64 = 0x0000_FFFF_FFFF_FFFF;

const ATTR_FILE_NAME: u32 = 0x30;
const ATTR_DATA: u32 = 0x80;
const ATTR_END: u32 = 0xFFFF_FFFF;
const NAMESPACE_DOS: u8 = 2;

#[repr(C)]
#[derive(Default, Clone, Copy)]
struct NtfsVolumeDataBuffer {
    volume_serial_number: i64,
    number_sectors: i64,
    total_clusters: i64,
    free_clusters: i64,
    total_reserved: i64,
    bytes_per_sector: u32,
    bytes_per_cluster: u32,
    bytes_per_file_record_segment: u32,
    clusters_per_file_record_segment: u32,
    mft_valid_data_length: i64,
    mft_start_lcn: i64,
    mft2_start_lcn: i64,
    mft_zone_start: i64,
    mft_zone_end: i64,
}

#[repr(C)]
#[derive(Default, Clone, Copy)]
pub struct UsnJournalInfo {
    pub usn_journal_id: u64,
    pub first_usn: i64,
    pub next_usn: i64,
    pub lowest_valid_usn: i64,
    pub max_usn: i64,
    pub maximum_size: u64,
    pub allocation_delta: u64,
}

#[repr(C)]
struct MftEnumDataV0 {
    start_file_reference_number: u64,
    low_usn: i64,
    high_usn: i64,
}

#[repr(C)]
struct ReadUsnJournalDataV0 {
    start_usn: i64,
    reason_mask: DWORD,
    return_only_on_close: DWORD,
    timeout: u64,
    bytes_to_wait_for: u64,
    usn_journal_id: u64,
}

#[repr(C)]
struct UsnRecordV2 {
    record_length: DWORD,
    major_version: WORD,
    minor_version: WORD,
    file_reference_number: u64,
    parent_file_reference_number: u64,
    usn: i64,
    time_stamp: i64,
    reason: DWORD,
    source_info: DWORD,
    security_id: DWORD,
    file_attributes: DWORD,
    file_name_length: WORD,
    file_name_offset: WORD,
}

#[link(name = "kernel32")]
extern "system" {
    fn CreateFileW(
        lpFileName: *const WCHAR,
        dwDesiredAccess: DWORD,
        dwShareMode: DWORD,
        lpSecurityAttributes: *mut c_void,
        dwCreationDisposition: DWORD,
        dwFlagsAndAttributes: DWORD,
        hTemplateFile: HANDLE,
    ) -> HANDLE;
    fn DeviceIoControl(
        hDevice: HANDLE,
        dwIoControlCode: DWORD,
        lpInBuffer: *const c_void,
        nInBufferSize: DWORD,
        lpOutBuffer: *mut c_void,
        nOutBufferSize: DWORD,
        lpBytesReturned: *mut DWORD,
        lpOverlapped: *mut c_void,
    ) -> BOOL;
    fn CancelIoEx(hFile: HANDLE, lpOverlapped: *mut c_void) -> BOOL;
    fn SetFilePointerEx(
        hFile: HANDLE,
        liDistanceToMove: i64,
        lpNewFilePointer: *mut i64,
        dwMoveMethod: DWORD,
    ) -> BOOL;
    fn ReadFile(
        hFile: HANDLE,
        lpBuffer: *mut c_void,
        nNumberOfBytesToRead: DWORD,
        lpNumberOfBytesRead: *mut DWORD,
        lpOverlapped: *mut c_void,
    ) -> BOOL;
    fn CloseHandle(hObject: HANDLE) -> BOOL;
    fn GetLastError() -> DWORD;
}

fn wide(s: &str) -> Vec<WCHAR> {
    OsStr::new(s).encode_wide().chain(std::iter::once(0)).collect()
}

/// Decode UTF-16LE bytes directly into a reusable `String` buffer (0 heap allocations per record).
#[inline]
fn decode_utf16le_into(bytes: &[u8], out: &mut String) {
    out.clear();
    let iter = bytes
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]));
    for ch in char::decode_utf16(iter) {
        out.push(ch.unwrap_or(char::REPLACEMENT_CHARACTER));
    }
}

/// Cancel a blocking `DeviceIoControl` (e.g. `FSCTL_READ_USN_JOURNAL`) on another thread
/// so shutdown is instantaneous without polling timeouts.
pub fn cancel_handle_io(raw_handle: usize) {
    if raw_handle != 0 {
        unsafe {
            CancelIoEx(raw_handle as HANDLE, null_mut());
        }
    }
}

pub struct VolumeHandle(HANDLE);

impl VolumeHandle {
    pub fn open(drive_letter: char) -> Result<Self, String> {
        let vol_path = format!(r"\\.\{}:", drive_letter.to_ascii_uppercase());
        let vol_w = wide(&vol_path);
        let h = unsafe {
            CreateFileW(
                vol_w.as_ptr(),
                GENERIC_READ,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                null_mut(),
                OPEN_EXISTING,
                0,
                null_mut(),
            )
        };
        if h.is_null() || h == INVALID_HANDLE_VALUE {
            let err = unsafe { GetLastError() };
            return Err(format!(
                "Cannot open {vol_path} (Win32 error {err}). Run as Administrator."
            ));
        }
        Ok(Self(h))
    }

    pub fn raw_handle(&self) -> usize {
        self.0 as usize
    }

    pub fn query_journal(&self) -> Result<UsnJournalInfo, String> {
        let mut info = UsnJournalInfo::default();
        let mut returned: DWORD = 0;
        let ok = unsafe {
            DeviceIoControl(
                self.0,
                FSCTL_QUERY_USN_JOURNAL,
                null(),
                0,
                (&mut info as *mut UsnJournalInfo).cast(),
                size_of::<UsnJournalInfo>() as DWORD,
                &mut returned,
                null_mut(),
            )
        };
        if ok == 0 {
            let err = unsafe { GetLastError() };
            return Err(format!("FSCTL_QUERY_USN_JOURNAL failed (error {err})."));
        }
        Ok(info)
    }

    fn query_volume_data(&self) -> Result<NtfsVolumeDataBuffer, String> {
        let mut vdb = NtfsVolumeDataBuffer::default();
        let mut returned: DWORD = 0;
        let ok = unsafe {
            DeviceIoControl(
                self.0,
                FSCTL_GET_NTFS_VOLUME_DATA,
                null(),
                0,
                (&mut vdb as *mut NtfsVolumeDataBuffer).cast(),
                size_of::<NtfsVolumeDataBuffer>() as DWORD,
                &mut returned,
                null_mut(),
            )
        };
        if ok == 0 {
            let err = unsafe { GetLastError() };
            return Err(format!("FSCTL_GET_NTFS_VOLUME_DATA failed (error {err})."));
        }
        Ok(vdb)
    }

    fn read_at(&self, byte_offset: u64, dst: &mut [u8]) -> Result<usize, String> {
        let mut new_pos: i64 = 0;
        let ok_seek = unsafe { SetFilePointerEx(self.0, byte_offset as i64, &mut new_pos, FILE_BEGIN) };
        if ok_seek == 0 {
            let err = unsafe { GetLastError() };
            return Err(format!("SetFilePointerEx({byte_offset}) failed (error {err})."));
        }
        let mut bytes_read: DWORD = 0;
        let ok_read = unsafe {
            ReadFile(
                self.0,
                dst.as_mut_ptr().cast(),
                dst.len() as DWORD,
                &mut bytes_read,
                null_mut(),
            )
        };
        if ok_read == 0 {
            let err = unsafe { GetLastError() };
            return Err(format!("ReadFile({byte_offset}, {}) failed (error {err}).", dst.len()));
        }
        Ok(bytes_read as usize)
    }

    /// Directly parse raw `$MFT` records to capture **all** NTFS hardlinks (ignoring DOS 8.3 names).
    /// Falls back to `FSCTL_ENUM_USN_DATA` if `$MFT` runs cannot be decoded from Record #0.
    pub fn scan_raw_mft(
        &self,
        high_usn: i64,
        mut on_record: impl FnMut(u64, u64, &str, bool),
    ) -> Result<(), String> {
        let vdb = match self.query_volume_data() {
            Ok(v) => v,
            Err(_) => return self.enum_mft_fallback(high_usn, on_record),
        };

        let bps = vdb.bytes_per_sector as usize;
        let bpc = vdb.bytes_per_cluster as usize;
        let rec_size = vdb.bytes_per_file_record_segment as usize;
        let valid_bytes = vdb.mft_valid_data_length.max(0) as u64;

        if bps == 0 || bpc == 0 || rec_size < 512 || valid_bytes < rec_size as u64 || vdb.mft_start_lcn <= 0 {
            return self.enum_mft_fallback(high_usn, on_record);
        }

        // Read MFT Record #0 (sector-aligned) to decode `$MFT`'s own `$DATA` runs
        let rec0_len = ((rec_size + bps - 1) / bps) * bps;
        let mut rec0 = vec![0u8; rec0_len];
        let rec0_off = (vdb.mft_start_lcn as u64).saturating_mul(bpc as u64);
        if self.read_at(rec0_off, &mut rec0).unwrap_or(0) < rec_size {
            return self.enum_mft_fallback(high_usn, on_record);
        }
        if &rec0[0..4] != b"FILE" || !apply_fixup(&mut rec0[..rec_size], bps) {
            return self.enum_mft_fallback(high_usn, on_record);
        }

        let runs = match extract_mft_data_runs(&rec0[..rec_size]) {
            Some(r) if !r.is_empty() => r,
            _ => return self.enum_mft_fallback(high_usn, on_record),
        };

        // Stream all `$MFT` data runs in 4 MiB cluster-aligned chunks
        let target_chunk = 4 * 1024 * 1024;
        let chunk_size = (target_chunk / bpc).max(1) * bpc;
        let mut buf = vec![0u8; chunk_size];
        let mut name_buf = String::with_capacity(260);
        let mut rec_idx: u64 = 0;
        let mut total_bytes_parsed: u64 = 0;

        for (lcn, cluster_count) in runs {
            if total_bytes_parsed >= valid_bytes {
                break;
            }
            let run_bytes = cluster_count.saturating_mul(bpc as u64);
            let mut run_pos: u64 = 0;

            while run_pos < run_bytes && total_bytes_parsed < valid_bytes {
                let remaining_run = run_bytes - run_pos;
                let remaining_mft = valid_bytes - total_bytes_parsed;
                let want = remaining_run.min(remaining_mft).min(chunk_size as u64) as usize;
                let read_len = ((want + bps - 1) / bps) * bps;
                let disk_off = (lcn as u64).saturating_mul(bpc as u64).saturating_add(run_pos);

                let n = self.read_at(disk_off, &mut buf[..read_len])?;
                let usable = n.min(want);
                if usable < rec_size {
                    break;
                }

                let mut off = 0usize;
                while off + rec_size <= usable {
                    parse_mft_record(
                        &mut buf[off..off + rec_size],
                        rec_idx,
                        bps,
                        &mut name_buf,
                        &mut on_record,
                    );
                    rec_idx += 1;
                    off += rec_size;
                }

                run_pos += off as u64;
                total_bytes_parsed += off as u64;
            }
        }

        Ok(())
    }

    /// Fallback enumerator via `FSCTL_ENUM_USN_DATA` (1 name per MFT record).
    pub fn enum_mft_fallback(
        &self,
        high_usn: i64,
        mut on_record: impl FnMut(u64, u64, &str, bool),
    ) -> Result<(), String> {
        let mut med = MftEnumDataV0 {
            start_file_reference_number: 0,
            low_usn: 0,
            high_usn,
        };
        let mut buf = vec![0u8; 1024 * 1024];
        let mut name_buf = String::with_capacity(260);

        loop {
            let mut returned: DWORD = 0;
            let ok = unsafe {
                DeviceIoControl(
                    self.0,
                    FSCTL_ENUM_USN_DATA,
                    (&med as *const MftEnumDataV0).cast(),
                    size_of::<MftEnumDataV0>() as DWORD,
                    buf.as_mut_ptr().cast(),
                    buf.len() as DWORD,
                    &mut returned,
                    null_mut(),
                )
            };
            if ok == 0 {
                let err = unsafe { GetLastError() };
                if err == ERROR_HANDLE_EOF {
                    break;
                }
                return Err(format!("FSCTL_ENUM_USN_DATA failed (error {err})."));
            }
            if returned <= 8 {
                break;
            }

            let next_start = u64::from_le_bytes(buf[0..8].try_into().unwrap());
            parse_usn_buffer(&buf[8..returned as usize], &mut name_buf, |frn, parent_frn, _reason, is_dir, name| {
                on_record(frn, parent_frn, name, is_dir);
            });
            med.start_file_reference_number = next_start;
        }
        Ok(())
    }

    /// Read USN Journal records starting at `start_usn`.
    /// When `wait_for_changes` is `false`, drains all pending records immediately.
    /// When `wait_for_changes` is `true`, blocks in the kernel until a change arrives or `cancel_handle_io` cancels it.
    pub fn read_usn_changes(
        &self,
        journal_id: u64,
        start_usn: i64,
        wait_for_changes: bool,
        mut on_event: impl FnMut(UsnEvent),
    ) -> Result<i64, String> {
        let mut next_usn = start_usn;
        let mut buf = vec![0u8; 64 * 1024];
        let mut name_buf = String::with_capacity(260);

        loop {
            let req = ReadUsnJournalDataV0 {
                start_usn: next_usn,
                reason_mask: USN_REASON_FILE_CREATE
                    | USN_REASON_FILE_DELETE
                    | USN_REASON_RENAME_OLD_NAME
                    | USN_REASON_RENAME_NEW_NAME,
                return_only_on_close: 0,
                timeout: 0,
                bytes_to_wait_for: if wait_for_changes { 1 } else { 0 },
                usn_journal_id: journal_id,
            };

            let mut returned: DWORD = 0;
            let ok = unsafe {
                DeviceIoControl(
                    self.0,
                    FSCTL_READ_USN_JOURNAL,
                    (&req as *const ReadUsnJournalDataV0).cast(),
                    size_of::<ReadUsnJournalDataV0>() as DWORD,
                    buf.as_mut_ptr().cast(),
                    buf.len() as DWORD,
                    &mut returned,
                    null_mut(),
                )
            };
            if ok == 0 {
                let err = unsafe { GetLastError() };
                if err == ERROR_HANDLE_EOF || err == ERROR_OPERATION_ABORTED {
                    break;
                }
                return Err(format!("FSCTL_READ_USN_JOURNAL failed (error {err})."));
            }
            if returned <= 8 {
                break;
            }

            let new_next = i64::from_le_bytes(buf[0..8].try_into().unwrap());
            parse_usn_buffer(&buf[8..returned as usize], &mut name_buf, |frn, parent_frn, reason, is_dir, name| {
                on_event(UsnEvent {
                    frn,
                    parent_frn,
                    reason,
                    is_dir,
                    name: name.to_string(),
                });
            });

            if new_next == next_usn {
                break;
            }
            next_usn = new_next;

            if wait_for_changes {
                break;
            }
        }

        Ok(next_usn)
    }
}

impl Drop for VolumeHandle {
    fn drop(&mut self) {
        if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
            unsafe { CloseHandle(self.0) };
        }
    }
}

pub struct UsnEvent {
    pub frn: u64,
    pub parent_frn: u64,
    pub reason: DWORD,
    pub is_dir: bool,
    pub name: String,
}

#[inline]
fn read_u16(b: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([b[off], b[off + 1]])
}

#[inline]
fn read_u32(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}

#[inline]
fn read_u64(b: &[u8], off: usize) -> u64 {
    u64::from_le_bytes([
        b[off], b[off + 1], b[off + 2], b[off + 3],
        b[off + 4], b[off + 5], b[off + 6], b[off + 7],
    ])
}

/// Apply NTFS Update Sequence Array (USA) fixups to a raw MFT record before parsing attributes.
pub fn apply_fixup(record: &mut [u8], bytes_per_sector: usize) -> bool {
    if record.len() < 48 || bytes_per_sector == 0 {
        return false;
    }
    let usa_off = read_u16(record, 4) as usize;
    let usa_count = read_u16(record, 6) as usize;
    if usa_count < 1 || usa_off + usa_count * 2 > record.len() {
        return false;
    }
    let sig0 = record[usa_off];
    let sig1 = record[usa_off + 1];

    for s in 1..usa_count {
        let end = s * bytes_per_sector;
        if end > record.len() || end < 2 {
            return false;
        }
        if record[end - 2] != sig0 || record[end - 1] != sig1 {
            return false;
        }
        record[end - 2] = record[usa_off + s * 2];
        record[end - 1] = record[usa_off + s * 2 + 1];
    }
    true
}

/// Decode NTFS non-resident mapping pairs into `(start_lcn, cluster_count)` runs.
pub fn decode_data_runs(run_bytes: &[u8]) -> Vec<(i64, u64)> {
    let mut runs = Vec::new();
    let mut i = 0usize;
    let mut cur_lcn: i64 = 0;

    while i < run_bytes.len() {
        let h = run_bytes[i];
        i += 1;
        if h == 0 {
            break;
        }
        let len_sz = (h & 0x0F) as usize;
        let off_sz = (h >> 4) as usize;
        if len_sz == 0 || len_sz > 8 || off_sz > 8 || i + len_sz + off_sz > run_bytes.len() {
            break;
        }

        let mut cluster_count: u64 = 0;
        for j in 0..len_sz {
            cluster_count |= (run_bytes[i + j] as u64) << (j * 8);
        }
        i += len_sz;

        if off_sz == 0 {
            continue;
        }

        let mut lcn_delta: i64 = 0;
        for j in 0..off_sz {
            lcn_delta |= (run_bytes[i + j] as i64) << (j * 8);
        }
        if (run_bytes[i + off_sz - 1] & 0x80) != 0 && off_sz < 8 {
            lcn_delta |= (-1i64) << (off_sz * 8);
        }
        i += off_sz;

        cur_lcn = cur_lcn.wrapping_add(lcn_delta);
        if cur_lcn >= 0 && cluster_count > 0 {
            runs.push((cur_lcn, cluster_count));
        }
    }

    runs
}

fn extract_mft_data_runs(rec0: &[u8]) -> Option<Vec<(i64, u64)>> {
    let mut off = read_u16(rec0, 0x14) as usize;
    while off + 16 <= rec0.len() {
        let attr_type = read_u32(rec0, off);
        if attr_type == ATTR_END {
            break;
        }
        let attr_len = read_u32(rec0, off + 4) as usize;
        if attr_len < 16 || off + attr_len > rec0.len() {
            break;
        }
        let non_resident = rec0[off + 8];
        if attr_type == ATTR_DATA && non_resident == 1 && off + 34 <= rec0.len() {
            let run_off = read_u16(rec0, off + 32) as usize;
            if run_off < attr_len {
                return Some(decode_data_runs(&rec0[off + run_off..off + attr_len]));
            }
        }
        off += attr_len;
    }
    None
}

fn parse_mft_record(
    rec: &mut [u8],
    rec_idx: u64,
    bps: usize,
    name_buf: &mut String,
    on_record: &mut impl FnMut(u64, u64, &str, bool),
) {
    if rec.len() < 48 || &rec[0..4] != b"FILE" {
        return;
    }
    let flags = read_u16(rec, 0x16);
    if (flags & 0x0001) == 0 {
        return;
    }
    let is_dir = (flags & 0x0002) != 0;

    if !apply_fixup(rec, bps) {
        return;
    }

    let base_frn = read_u64(rec, 0x20) & FRN_INDEX_MASK;
    let effective_frn = if base_frn != 0 { base_frn } else { rec_idx };

    let mut off = read_u16(rec, 0x14) as usize;
    while off + 24 <= rec.len() {
        let attr_type = read_u32(rec, off);
        if attr_type == ATTR_END {
            break;
        }
        let attr_len = read_u32(rec, off + 4) as usize;
        if attr_len < 16 || off + attr_len > rec.len() {
            break;
        }
        let non_resident = rec[off + 8];
        if attr_type == ATTR_FILE_NAME && non_resident == 0 {
            let val_len = read_u32(rec, off + 16) as usize;
            let val_off = read_u16(rec, off + 20) as usize;
            if val_len >= 66 && val_off + val_len <= attr_len {
                let val = &rec[off + val_off..off + val_off + val_len];
                let namespace = val[65];
                if namespace != NAMESPACE_DOS {
                    let parent_frn = read_u64(val, 0) & FRN_INDEX_MASK;
                    let name_len = val[64] as usize;
                    let name_bytes = name_len * 2;
                    if name_len > 0 && 66 + name_bytes <= val.len() {
                        decode_utf16le_into(&val[66..66 + name_bytes], name_buf);
                        on_record(effective_frn, parent_frn, name_buf.as_str(), is_dir);
                    }
                }
            }
        }
        off += attr_len;
    }
}

fn parse_usn_buffer(
    slice: &[u8],
    name_buf: &mut String,
    mut on_event: impl FnMut(u64, u64, DWORD, bool, &str),
) {
    let mut offset = 0usize;
    let limit = slice.len();
    while offset + size_of::<UsnRecordV2>() <= limit {
        let rec = unsafe { &*(slice.as_ptr().add(offset) as *const UsnRecordV2) };
        if rec.record_length == 0 || offset + rec.record_length as usize > limit {
            break;
        }
        if rec.major_version == 2 {
            let name_start = offset + rec.file_name_offset as usize;
            let name_bytes = rec.file_name_length as usize;
            if name_start + name_bytes <= limit && name_bytes % 2 == 0 {
                decode_utf16le_into(&slice[name_start..name_start + name_bytes], name_buf);
                on_event(
                    rec.file_reference_number & FRN_INDEX_MASK,
                    rec.parent_file_reference_number & FRN_INDEX_MASK,
                    rec.reason,
                    (rec.file_attributes & FILE_ATTRIBUTE_DIRECTORY) != 0,
                    name_buf.as_str(),
                );
            }
        }
        offset += rec.record_length as usize;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decode_data_runs_positive_and_negative_deltas() {
        let raw = [0x11, 0x10, 0x0C, 0x12, 0x00, 0x01, 0xFC, 0x00];
        let runs = decode_data_runs(&raw);
        assert_eq!(runs, vec![(12, 16), (8, 256)]);
    }

    #[test]
    fn apply_fixup_restores_sector_end_bytes() {
        let mut rec = vec![0u8; 1024];
        rec[4] = 48;
        rec[5] = 0;
        rec[6] = 3;
        rec[7] = 0;
        rec[48] = 0xAA;
        rec[49] = 0x55;
        rec[50] = 0x11;
        rec[51] = 0x22;
        rec[52] = 0x33;
        rec[53] = 0x44;
        rec[510] = 0xAA;
        rec[511] = 0x55;
        rec[1022] = 0xAA;
        rec[1023] = 0x55;

        assert!(apply_fixup(&mut rec, 512));
        assert_eq!(&rec[510..512], &[0x11, 0x22]);
        assert_eq!(&rec[1022..1024], &[0x33, 0x44]);
    }
}
