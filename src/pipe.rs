//! Named Pipe server (`\\.\pipe\MiniIndex`), Ctrl+C console handler, and Windows Service host.

#![allow(non_snake_case, non_camel_case_types)]

use std::ffi::{c_void, OsStr};
use std::mem::size_of;
use std::os::windows::ffi::OsStrExt;
use std::ptr::{null, null_mut};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};

use crate::index::NtfsIndex;
use crate::ntfs::cancel_handle_io;

pub const PIPE_NAME: &str = r"\\.\pipe\MiniIndex";
const SERVICE_NAME: &str = "MiniIndex";

type BOOL = i32;
type DWORD = u32;
type WCHAR = u16;
type HANDLE = *mut c_void;
type LPVOID = *mut c_void;
type SERVICE_STATUS_HANDLE = *mut c_void;

const INVALID_HANDLE_VALUE: HANDLE = (-1isize) as HANDLE;
const PIPE_ACCESS_DUPLEX: DWORD = 0x0000_0003;
const PIPE_TYPE_BYTE: DWORD = 0x0000_0000;
const PIPE_READMODE_BYTE: DWORD = 0x0000_0000;
const PIPE_WAIT: DWORD = 0x0000_0000;
const ERROR_PIPE_CONNECTED: DWORD = 535;
const ERROR_BROKEN_PIPE: DWORD = 109;
const ERROR_NO_DATA: DWORD = 232;
const SDDL_REVISION_1: DWORD = 1;
const GENERIC_READ: DWORD = 0x8000_0000;
const GENERIC_WRITE: DWORD = 0x4000_0000;
const OPEN_EXISTING: DWORD = 3;

const SERVICE_WIN32_OWN_PROCESS: DWORD = 0x0000_0010;
const SERVICE_STOPPED: DWORD = 0x0000_0001;
const SERVICE_START_PENDING: DWORD = 0x0000_0002;
const SERVICE_STOP_PENDING: DWORD = 0x0000_0003;
const SERVICE_RUNNING: DWORD = 0x0000_0004;
const SERVICE_ACCEPT_STOP: DWORD = 0x0000_0001;
const SERVICE_ACCEPT_SHUTDOWN: DWORD = 0x0000_0004;
const SERVICE_CONTROL_STOP: DWORD = 0x0000_0001;
const SERVICE_CONTROL_SHUTDOWN: DWORD = 0x0000_0005;

#[repr(C)]
struct SECURITY_ATTRIBUTES {
    nLength: DWORD,
    lpSecurityDescriptor: LPVOID,
    bInheritHandle: BOOL,
}

#[repr(C)]
struct SERVICE_TABLE_ENTRYW {
    lpServiceName: *const WCHAR,
    lpServiceProc: Option<unsafe extern "system" fn(DWORD, *mut *mut WCHAR)>,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct SERVICE_STATUS {
    dwServiceType: DWORD,
    dwCurrentState: DWORD,
    dwControlsAccepted: DWORD,
    dwWin32ExitCode: DWORD,
    dwServiceSpecificExitCode: DWORD,
    dwCheckPoint: DWORD,
    dwWaitHint: DWORD,
}

#[link(name = "kernel32")]
extern "system" {
    fn CreateNamedPipeW(
        lpName: *const WCHAR,
        dwOpenMode: DWORD,
        dwPipeMode: DWORD,
        nMaxInstances: DWORD,
        nOutBufferSize: DWORD,
        nInBufferSize: DWORD,
        nDefaultTimeOut: DWORD,
        lpSecurityAttributes: *const SECURITY_ATTRIBUTES,
    ) -> HANDLE;
    fn ConnectNamedPipe(hNamedPipe: HANDLE, lpOverlapped: LPVOID) -> BOOL;
    fn DisconnectNamedPipe(hNamedPipe: HANDLE) -> BOOL;
    fn ReadFile(
        hFile: HANDLE,
        lpBuffer: LPVOID,
        nNumberOfBytesToRead: DWORD,
        lpNumberOfBytesRead: *mut DWORD,
        lpOverlapped: LPVOID,
    ) -> BOOL;
    fn WriteFile(
        hFile: HANDLE,
        lpBuffer: *const c_void,
        nNumberOfBytesToWrite: DWORD,
        lpNumberOfBytesWritten: *mut DWORD,
        lpOverlapped: LPVOID,
    ) -> BOOL;
    fn FlushFileBuffers(hFile: HANDLE) -> BOOL;
    fn CreateFileW(
        lpFileName: *const WCHAR,
        dwDesiredAccess: DWORD,
        dwShareMode: DWORD,
        lpSecurityAttributes: LPVOID,
        dwCreationDisposition: DWORD,
        dwFlagsAndAttributes: DWORD,
        hTemplateFile: HANDLE,
    ) -> HANDLE;
    fn CloseHandle(hObject: HANDLE) -> BOOL;
    fn GetLastError() -> DWORD;
    fn LocalFree(hMem: LPVOID) -> LPVOID;
    fn SetConsoleCtrlHandler(
        handler: Option<unsafe extern "system" fn(DWORD) -> BOOL>,
        add: BOOL,
    ) -> BOOL;
}

#[link(name = "advapi32")]
extern "system" {
    fn ConvertStringSecurityDescriptorToSecurityDescriptorW(
        StringSecurityDescriptor: *const WCHAR,
        StringSDRevision: DWORD,
        SecurityDescriptor: *mut LPVOID,
        SecurityDescriptorSize: *mut DWORD,
    ) -> BOOL;
    fn StartServiceCtrlDispatcherW(lpServiceStartTable: *const SERVICE_TABLE_ENTRYW) -> BOOL;
    fn RegisterServiceCtrlHandlerW(
        lpServiceName: *const WCHAR,
        lpHandlerProc: unsafe extern "system" fn(DWORD),
    ) -> SERVICE_STATUS_HANDLE;
    fn SetServiceStatus(
        hServiceStatus: SERVICE_STATUS_HANDLE,
        lpServiceStatus: *const SERVICE_STATUS,
    ) -> BOOL;
}

fn wide(s: &str) -> Vec<WCHAR> {
    OsStr::new(s).encode_wide().chain(std::iter::once(0)).collect()
}

/// Shared shutdown trigger used by both Ctrl+C (`--daemon`) and SCM (`--service`).
#[derive(Clone)]
pub struct ShutdownSignal {
    pub stop: Arc<AtomicBool>,
    pub watcher_vol_handle: Arc<AtomicUsize>,
}

impl ShutdownSignal {
    pub fn new() -> Self {
        Self {
            stop: Arc::new(AtomicBool::new(false)),
            watcher_vol_handle: Arc::new(AtomicUsize::new(0)),
        }
    }

    pub fn trigger(&self) {
        self.stop.store(true, Ordering::SeqCst);
        cancel_handle_io(self.watcher_vol_handle.load(Ordering::SeqCst));
        wake_pipe();
    }
}

/// Wake a blocked `ConnectNamedPipe` call so the server exits cleanly.
pub fn wake_pipe() {
    let name = wide(PIPE_NAME);
    unsafe {
        let h = CreateFileW(
            name.as_ptr(),
            GENERIC_READ | GENERIC_WRITE,
            0,
            null_mut(),
            OPEN_EXISTING,
            0,
            null_mut(),
        );
        if !h.is_null() && h != INVALID_HANDLE_VALUE {
            CloseHandle(h);
        }
    }
}

static CTRL_SIGNAL: Mutex<Option<ShutdownSignal>> = Mutex::new(None);

unsafe extern "system" fn console_ctrl_handler(_ctrl_type: DWORD) -> BOOL {
    if let Ok(guard) = CTRL_SIGNAL.lock() {
        if let Some(sig) = guard.as_ref() {
            sig.trigger();
            return 1;
        }
    }
    0
}

/// Install a console Ctrl+C / Close handler so `--daemon` flushes `mini-index.db` cleanly on exit.
pub fn install_console_ctrl_handler(signal: ShutdownSignal) {
    if let Ok(mut guard) = CTRL_SIGNAL.lock() {
        *guard = Some(signal);
    }
    unsafe {
        SetConsoleCtrlHandler(Some(console_ctrl_handler), 1);
    }
}

/// Run the synchronous Named Pipe server until `stop` is set to `true`.
/// Protocol:
///   Request : `<max_results>\t<user_profile_lower>\t<query>\n`
///   Response: `<D|F>\t<score>\t<full_path>\n` (0 or more lines, then EOF)
pub fn run_pipe_server(index: Arc<RwLock<NtfsIndex>>, stop: Arc<AtomicBool>) -> Result<(), String> {
    let pipe_w = wide(PIPE_NAME);
    // Allow Authenticated Users read/write; SYSTEM & Administrators full access
    let sddl = wide("D:(A;;GRGW;;;AU)(A;;GA;;;SY)(A;;GA;;;BA)");
    let mut sd: LPVOID = null_mut();
    let sd_ok = unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.as_ptr(),
            SDDL_REVISION_1,
            &mut sd,
            null_mut(),
        )
    };
    if sd_ok == 0 || sd.is_null() {
        let err = unsafe { GetLastError() };
        return Err(format!("ConvertStringSecurityDescriptorToSecurityDescriptorW failed ({err})"));
    }

    let sa = SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as DWORD,
        lpSecurityDescriptor: sd,
        bInheritHandle: 0,
    };

    let pipe = unsafe {
        CreateNamedPipeW(
            pipe_w.as_ptr(),
            PIPE_ACCESS_DUPLEX,
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
            1,
            65536,
            4096,
            1000,
            &sa,
        )
    };

    unsafe {
        LocalFree(sd);
    }

    if pipe.is_null() || pipe == INVALID_HANDLE_VALUE {
        let err = unsafe { GetLastError() };
        return Err(format!("CreateNamedPipeW({PIPE_NAME}) failed (error {err})"));
    }

    let mut req_buf = vec![0u8; 4096];
    let mut resp_buf = String::with_capacity(8192);

    while !stop.load(Ordering::Relaxed) {
        let connected = unsafe { ConnectNamedPipe(pipe, null_mut()) };
        if connected == 0 {
            let err = unsafe { GetLastError() };
            if err == ERROR_NO_DATA {
                unsafe { DisconnectNamedPipe(pipe) };
                continue;
            }
            if err != ERROR_PIPE_CONNECTED {
                break;
            }
        }
        if stop.load(Ordering::Relaxed) {
            unsafe { DisconnectNamedPipe(pipe) };
            break;
        }

        let mut total_read = 0usize;
        while total_read < req_buf.len() {
            let mut n: DWORD = 0;
            let ok = unsafe {
                ReadFile(
                    pipe,
                    req_buf[total_read..].as_mut_ptr().cast(),
                    (req_buf.len() - total_read) as DWORD,
                    &mut n,
                    null_mut(),
                )
            };
            if ok == 0 {
                let err = unsafe { GetLastError() };
                if err != ERROR_BROKEN_PIPE {
                    total_read = 0;
                }
                break;
            }
            if n == 0 {
                break;
            }
            let prev = total_read;
            total_read += n as usize;
            if req_buf[prev..total_read].contains(&b'\n') {
                break;
            }
        }

        if total_read > 0 {
            let line = String::from_utf8_lossy(&req_buf[..total_read]);
            let trimmed = line.trim_end_matches(&['\r', '\n'][..]);
            let mut parts = trimmed.splitn(3, '\t');
            let max_res = parts
                .next()
                .and_then(|s| s.parse::<usize>().ok())
                .unwrap_or(32)
                .clamp(1, 200);
            let user_profile_lower = parts.next().unwrap_or("");
            let query = parts.next().unwrap_or("");

            resp_buf.clear();
            if !query.trim().is_empty() {
                if let Ok(idx) = index.read() {
                    let (_total, hits) = idx.search(query, max_res, user_profile_lower, false);
                    for h in hits {
                        resp_buf.push(if h.is_dir { 'D' } else { 'F' });
                        resp_buf.push('\t');
                        resp_buf.push_str(&h.score.to_string());
                        resp_buf.push('\t');
                        resp_buf.push_str(&h.path);
                        resp_buf.push('\n');
                    }
                }
            }

            let bytes = resp_buf.as_bytes();
            let mut written_total = 0usize;
            while written_total < bytes.len() {
                let mut written: DWORD = 0;
                let ok = unsafe {
                    WriteFile(
                        pipe,
                        bytes[written_total..].as_ptr().cast(),
                        (bytes.len() - written_total) as DWORD,
                        &mut written,
                        null_mut(),
                    )
                };
                if ok == 0 || written == 0 {
                    break;
                }
                written_total += written as usize;
            }
            unsafe {
                FlushFileBuffers(pipe);
            }
        }

        unsafe {
            DisconnectNamedPipe(pipe);
        }
    }

    unsafe {
        CloseHandle(pipe);
    }
    Ok(())
}

// --- Windows Service Host ---
struct ServiceCtx {
    signal: ShutdownSignal,
    status_handle: usize,
    entry: Option<fn(ShutdownSignal)>,
}

static SVC_CTX: Mutex<Option<ServiceCtx>> = Mutex::new(None);

fn set_service_state(handle: SERVICE_STATUS_HANDLE, state: DWORD, accepted: DWORD) {
    if handle.is_null() {
        return;
    }
    let status = SERVICE_STATUS {
        dwServiceType: SERVICE_WIN32_OWN_PROCESS,
        dwCurrentState: state,
        dwControlsAccepted: accepted,
        dwWin32ExitCode: 0,
        dwServiceSpecificExitCode: 0,
        dwCheckPoint: 0,
        dwWaitHint: 0,
    };
    unsafe {
        SetServiceStatus(handle, &status);
    }
}

unsafe extern "system" fn service_ctrl_handler(control: DWORD) {
    if control == SERVICE_CONTROL_STOP || control == SERVICE_CONTROL_SHUTDOWN {
        let (handle, sig) = if let Ok(guard) = SVC_CTX.lock() {
            if let Some(ctx) = guard.as_ref() {
                (ctx.status_handle as SERVICE_STATUS_HANDLE, Some(ctx.signal.clone()))
            } else {
                (null_mut(), None)
            }
        } else {
            (null_mut(), None)
        };
        set_service_state(handle, SERVICE_STOP_PENDING, 0);
        if let Some(s) = sig {
            s.trigger();
        }
    }
}

unsafe extern "system" fn service_main(_argc: DWORD, _argv: *mut *mut WCHAR) {
    let svc_name = wide(SERVICE_NAME);
    let handle = RegisterServiceCtrlHandlerW(svc_name.as_ptr(), service_ctrl_handler);
    if handle.is_null() {
        return;
    }

    let (signal, entry) = if let Ok(mut guard) = SVC_CTX.lock() {
        if let Some(ctx) = guard.as_mut() {
            ctx.status_handle = handle as usize;
            (ctx.signal.clone(), ctx.entry.take())
        } else {
            return;
        }
    } else {
        return;
    };

    set_service_state(handle, SERVICE_START_PENDING, 0);
    set_service_state(
        handle,
        SERVICE_RUNNING,
        SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN,
    );

    if let Some(f) = entry {
        f(signal);
    }

    set_service_state(handle, SERVICE_STOPPED, 0);
}

pub fn run_as_windows_service(entry: fn(ShutdownSignal)) -> Result<(), String> {
    if let Ok(mut guard) = SVC_CTX.lock() {
        *guard = Some(ServiceCtx {
            signal: ShutdownSignal::new(),
            status_handle: 0,
            entry: Some(entry),
        });
    }

    let svc_name = wide(SERVICE_NAME);
    let table = [
        SERVICE_TABLE_ENTRYW {
            lpServiceName: svc_name.as_ptr(),
            lpServiceProc: Some(service_main),
        },
        SERVICE_TABLE_ENTRYW {
            lpServiceName: null(),
            lpServiceProc: None,
        },
    ];

    let ok = unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) };
    if ok == 0 {
        let err = unsafe { GetLastError() };
        return Err(format!(
            "StartServiceCtrlDispatcherW failed (error {err}). Use --daemon for console mode."
        ));
    }
    Ok(())
}
