//! Ground-truth comparator against live Everything 1.4 / 1.5 IPC (`WM_COPYDATA`).

#![allow(non_snake_case, non_camel_case_types)]

use std::cell::RefCell;
use std::ffi::{c_void, OsStr, OsString};
use std::mem::zeroed;
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::ptr::{null, null_mut};
use std::time::Instant;

type BOOL = i32;
type UINT = u32;
type DWORD = u32;
type WCHAR = u16;
type WPARAM = usize;
type LPARAM = isize;
type LRESULT = isize;
type HANDLE = *mut c_void;
type HWND = HANDLE;
type HINSTANCE = HANDLE;
type ATOM = u16;

const WM_COPYDATA: UINT = 0x004A;
const WM_TIMER: UINT = 0x0113;
const SMTO_ABORTIFHUNG: UINT = 0x0002;
const MSGFLT_ALLOW: DWORD = 1;
const EVERYTHING_IPC_COPYDATA_QUERY2W: usize = 18;
const EVERYTHING_IPC_QUERY2_REQUEST_FULL_PATH_AND_NAME: u32 = 0x0000_0004;
const IPC_TAG: u32 = 0x7123_4567;

#[repr(C)]
struct COPYDATASTRUCT {
    dwData: usize,
    cbData: DWORD,
    lpData: *mut c_void,
}

#[repr(C)]
struct POINT {
    x: i32,
    y: i32,
}

#[repr(C)]
struct MSG {
    hwnd: HWND,
    message: UINT,
    wParam: WPARAM,
    lParam: LPARAM,
    time: DWORD,
    pt: POINT,
}

#[repr(C)]
struct WNDCLASSW {
    style: UINT,
    lpfnWndProc: Option<unsafe extern "system" fn(HWND, UINT, WPARAM, LPARAM) -> LRESULT>,
    cbClsExtra: i32,
    cbWndExtra: i32,
    hInstance: HINSTANCE,
    hIcon: HANDLE,
    hCursor: HANDLE,
    hbrBackground: HANDLE,
    lpszMenuName: *const WCHAR,
    lpszClassName: *const WCHAR,
}

#[link(name = "user32")]
extern "system" {
    fn FindWindowW(lpClassName: *const WCHAR, lpWindowName: *const WCHAR) -> HWND;
    fn RegisterClassW(lpWndClass: *const WNDCLASSW) -> ATOM;
    fn CreateWindowExW(
        dwExStyle: DWORD,
        lpClassName: *const WCHAR,
        lpWindowName: *const WCHAR,
        dwStyle: DWORD,
        x: i32,
        y: i32,
        nWidth: i32,
        nHeight: i32,
        hWndParent: HWND,
        hMenu: HANDLE,
        hInstance: HINSTANCE,
        lpParam: *mut c_void,
    ) -> HWND;
    fn DestroyWindow(hWnd: HWND) -> BOOL;
    fn DefWindowProcW(hWnd: HWND, msg: UINT, wParam: WPARAM, lParam: LPARAM) -> LRESULT;
    fn SendMessageTimeoutW(
        hWnd: HWND,
        msg: UINT,
        wParam: WPARAM,
        lParam: LPARAM,
        fuFlags: UINT,
        uTimeout: UINT,
        lpdwResult: *mut usize,
    ) -> LRESULT;
    fn GetMessageW(lpMsg: *mut MSG, hWnd: HWND, wMsgFilterMin: UINT, wMsgFilterMax: UINT) -> BOOL;
    fn TranslateMessage(lpMsg: *const MSG) -> BOOL;
    fn DispatchMessageW(lpMsg: *const MSG) -> LRESULT;
    fn PostQuitMessage(nExitCode: i32);
    fn SetTimer(hWnd: HWND, nIDEvent: usize, uElapse: UINT, lpTimerFunc: *const c_void) -> usize;
    fn KillTimer(hWnd: HWND, uIDEvent: usize) -> BOOL;
    fn ChangeWindowMessageFilterEx(
        hWnd: HWND,
        message: UINT,
        action: DWORD,
        pChangeFilterStruct: *mut c_void,
    ) -> BOOL;
}

#[link(name = "kernel32")]
extern "system" {
    fn GetModuleHandleW(lpModuleName: *const WCHAR) -> HINSTANCE;
}

fn wide(s: &str) -> Vec<WCHAR> {
    OsStr::new(s).encode_wide().chain(std::iter::once(0)).collect()
}

pub struct EverythingResult {
    pub total_items: usize,
    pub paths: Vec<String>,
    pub elapsed_ms: f64,
}

thread_local! {
    static REPLY: RefCell<Option<(usize, Vec<String>)>> = const { RefCell::new(None) };
}

unsafe extern "system" fn cmp_wnd_proc(
    hwnd: HWND,
    msg: UINT,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    match msg {
        WM_COPYDATA => {
            if lparam != 0 {
                let cds = &*(lparam as *const COPYDATASTRUCT);
                if cds.dwData as u32 == IPC_TAG && !cds.lpData.is_null() && cds.cbData >= 20 {
                    let data = core::slice::from_raw_parts(cds.lpData as *const u8, cds.cbData as usize);
                    let parsed = parse_everything_list2(data);
                    REPLY.with(|r| *r.borrow_mut() = Some(parsed));
                    PostQuitMessage(0);
                    return 1;
                }
            }
        }
        WM_TIMER => {
            KillTimer(hwnd, 1);
            PostQuitMessage(0);
            return 0;
        }
        _ => {}
    }
    DefWindowProcW(hwnd, msg, wparam, lparam)
}

fn read_u32(data: &[u8], off: usize) -> Option<u32> {
    Some(u32::from_le_bytes(data.get(off..off + 4)?.try_into().ok()?))
}

fn parse_everything_list2(data: &[u8]) -> (usize, Vec<String>) {
    let tot = read_u32(data, 0).unwrap_or(0) as usize;
    let num = read_u32(data, 4).unwrap_or(0) as usize;
    let req_flags = read_u32(data, 12).unwrap_or(0);
    let mut paths = Vec::with_capacity(num);
    if num == 0 || (req_flags & EVERYTHING_IPC_QUERY2_REQUEST_FULL_PATH_AND_NAME) == 0 {
        return (tot, paths);
    }
    let table_end = 20 + num * 8;
    if table_end > data.len() {
        return (tot, paths);
    }
    let mut utf16 = Vec::with_capacity(260);
    for i in 0..num {
        let Some(data_off) = read_u32(data, 20 + i * 8 + 4) else { break };
        let mut cursor = data_off as usize;
        if cursor < table_end || cursor + 4 > data.len() { continue; }
        if (req_flags & 1) != 0 {
            let skip = read_u32(data, cursor).unwrap_or(0) as usize;
            cursor += 4 + (skip + 1) * 2;
            if cursor + 4 > data.len() { continue; }
        }
        if (req_flags & 2) != 0 {
            let skip = read_u32(data, cursor).unwrap_or(0) as usize;
            cursor += 4 + (skip + 1) * 2;
            if cursor + 4 > data.len() { continue; }
        }
        let char_len = read_u32(data, cursor).unwrap_or(0) as usize;
        let start = cursor + 4;
        let end = start + char_len * 2;
        if char_len == 0 || end > data.len() { continue; }
        utf16.clear();
        for c in data[start..end].chunks_exact(2) {
            utf16.push(u16::from_le_bytes([c[0], c[1]]));
        }
        paths.push(OsString::from_wide(&utf16).to_string_lossy().into_owned());
    }
    (tot, paths)
}

pub fn query_everything(query: &str, max_results: u32) -> Option<EverythingResult> {
    let ev = unsafe {
        let h = FindWindowW(wide("EVERYTHING_TASKBAR_NOTIFICATION").as_ptr(), null());
        if !h.is_null() {
            h
        } else {
            FindWindowW(wide("EVERYTHING_TASKBAR_NOTIFICATION_(1.5a)").as_ptr(), null())
        }
    };
    if ev.is_null() {
        return None;
    }

    let t0 = Instant::now();
    unsafe {
        let hinst = GetModuleHandleW(null());
        let cls = wide("MiniIndexEvCompare");
        let wc = WNDCLASSW {
            style: 0,
            lpfnWndProc: Some(cmp_wnd_proc),
            cbClsExtra: 0,
            cbWndExtra: 0,
            hInstance: hinst,
            hIcon: null_mut(),
            hCursor: null_mut(),
            hbrBackground: null_mut(),
            lpszMenuName: null(),
            lpszClassName: cls.as_ptr(),
        };
        RegisterClassW(&wc);
        let hwnd = CreateWindowExW(
            0,
            cls.as_ptr(),
            wide("").as_ptr(),
            0,
            0,
            0,
            0,
            0,
            null_mut(),
            null_mut(),
            hinst,
            null_mut(),
        );
        if hwnd.is_null() {
            return None;
        }
        // Allow WM_COPYDATA from non-elevated Everything into our elevated process!
        ChangeWindowMessageFilterEx(hwnd, WM_COPYDATA, MSGFLT_ALLOW, null_mut());

        REPLY.with(|r| *r.borrow_mut() = None);

        let q_wide = wide(query);
        let mut buf = Vec::with_capacity(28 + q_wide.len() * 2);
        buf.extend_from_slice(&(hwnd as usize as u32).to_le_bytes());
        buf.extend_from_slice(&IPC_TAG.to_le_bytes());
        buf.extend_from_slice(&0u32.to_le_bytes()); // search_flags
        buf.extend_from_slice(&0u32.to_le_bytes()); // offset
        buf.extend_from_slice(&max_results.to_le_bytes());
        buf.extend_from_slice(&EVERYTHING_IPC_QUERY2_REQUEST_FULL_PATH_AND_NAME.to_le_bytes());
        buf.extend_from_slice(&0u32.to_le_bytes()); // default sort
        for c in q_wide {
            buf.extend_from_slice(&c.to_le_bytes());
        }

        let mut cds = COPYDATASTRUCT {
            dwData: EVERYTHING_IPC_COPYDATA_QUERY2W,
            cbData: buf.len() as DWORD,
            lpData: buf.as_mut_ptr().cast(),
        };
        let mut res = 0usize;
        let sent = SendMessageTimeoutW(
            ev,
            WM_COPYDATA,
            hwnd as WPARAM,
            (&mut cds as *mut COPYDATASTRUCT) as LPARAM,
            SMTO_ABORTIFHUNG,
            500,
            &mut res,
        );

        if sent != 0 && res != 0 {
            let already = REPLY.with(|r| r.borrow().is_some());
            if !already {
                SetTimer(hwnd, 1, 1500, null());
                let mut msg: MSG = zeroed();
                while GetMessageW(&mut msg, null_mut(), 0, 0) > 0 {
                    TranslateMessage(&msg);
                    DispatchMessageW(&msg);
                }
                KillTimer(hwnd, 1);
            }
        }
        DestroyWindow(hwnd);
    }

    let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;
    let (total_items, paths) = REPLY.with(|r| r.borrow_mut().take())?;
    Some(EverythingResult {
        total_items,
        paths,
        elapsed_ms,
    })
}
