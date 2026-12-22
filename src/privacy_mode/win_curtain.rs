//! Native, zero-DLL-injection branded support curtain for Windows 10 2004+ / 11.
//!
//! Replaces the stock `RuntimeBroker_rustdesk.exe` + `WindowInjection.dll`
//! APC-injection path with a clean, self-owned fullscreen topmost window using
//! `SetWindowDisplayAffinity(hwnd, WDA_EXCLUDEFROMCAPTURE)`.
//!
//! - The support specialist sees the real desktop underneath via screen capture.
//! - The customer's physical monitor(s) show a calm, transparent
//!   "PivotalFSM Support in Progress" screen with an explicit exit hint
//!   (`Ctrl+P` or `Ctrl+Alt+Del`).
//! - A parent-PID watchdog closes the curtain automatically if the host server
//!   exits unexpectedly so it can never get stuck on screen.

use super::{PrivacyMode, PrivacyModeState, INVALID_PRIVACY_MODE_CONN_ID};
use crate::platform::windows::get_user_token;
use hbb_common::{allow_err, bail, log, ResultType};
use std::{
    io::Error,
    mem::size_of,
    ptr::{null, null_mut},
    time::{Duration, Instant},
};
use winapi::{
    shared::{
        minwindef::{BOOL, DWORD, FALSE, LPARAM, LRESULT, TRUE, UINT, WPARAM},
        ntdef::{HANDLE, NULL},
        windef::{COLORREF, HDC, HFONT, HMONITOR, HWND, LPRECT, RECT},
    },
    um::{
        handleapi::CloseHandle,
        libloaderapi::GetModuleHandleW,
        processthreadsapi::{
            CreateProcessAsUserW, GetCurrentProcessId, GetExitCodeProcess, OpenProcess,
            TerminateProcess, PROCESS_INFORMATION, STARTUPINFOW,
        },
        synchapi::WaitForSingleObject,
        winbase::{DETACHED_PROCESS, WTSGetActiveConsoleSessionId},
        wingdi::{
            CreateFontW, CreatePen, CreateSolidBrush, DeleteObject, RoundRect, SelectObject,
            SetBkMode, SetTextColor, CLEARTYPE_QUALITY, CLIP_DEFAULT_PRECIS, DEFAULT_CHARSET,
            DEFAULT_PITCH, FF_SWISS, FW_BOLD, FW_NORMAL, FW_SEMIBOLD, OUT_DEFAULT_PRECIS,
            PS_SOLID, RGB, TRANSPARENT,
        },
        winnt::PROCESS_QUERY_LIMITED_INFORMATION,
        winuser::{
            BeginPaint, CreateWindowExW, DefWindowProcW, DestroyWindow, DispatchMessageW,
            DrawTextW, EndPaint, EnumDisplayMonitors, FillRect, FindWindowExW, GetClientRect,
            GetMessageW, GetSystemMetrics, KillTimer, PostMessageW, PostQuitMessage,
            RegisterClassW, SetProcessDPIAware, SetTimer, SetWindowDisplayAffinity, ShowWindow,
            TranslateMessage, UpdateWindow, DT_CENTER, DT_WORDBREAK, MSG, PAINTSTRUCT,
            SM_CXSCREEN, SM_CYSCREEN, SW_SHOWNOACTIVATE, WM_CLOSE, WM_DESTROY, WM_ERASEBKGND,
            WM_PAINT, WM_TIMER, WNDCLASSW, WS_EX_NOACTIVATE, WS_EX_TOOLWINDOW, WS_EX_TOPMOST,
            WS_POPUP,
        },
    },
};

const WDA_EXCLUDEFROMCAPTURE: DWORD = 0x0000_0011;
const STILL_ACTIVE: DWORD = 259;
const CURTAIN_WINDOW_CLASS: &str = "PivotalSupportCurtainClass";
const CURTAIN_WINDOW_TITLE: &str = "PivotalFSM Support in Progress";
const CURTAIN_WAIT_MS: u128 = 2_500;
const CURTAIN_POLL_MS: u64 = 50;
const WATCHDOG_TIMER_ID: usize = 1;
const WATCHDOG_INTERVAL_MS: UINT = 1_000;

static mut WATCHDOG_PARENT_PID: u32 = 0;
static mut CURTAIN_STARTED_ELAPSED_SECS: u32 = 0;

fn to_wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn find_curtain_hwnds() -> Vec<HWND> {
    let class_w = to_wide(CURTAIN_WINDOW_CLASS);
    let mut hwnds = Vec::new();
    let mut prev: HWND = null_mut();
    unsafe {
        loop {
            let next = FindWindowExW(null_mut(), prev, class_w.as_ptr(), null());
            if next.is_null() {
                break;
            }
            hwnds.push(next);
            prev = next;
        }
    }
    hwnds
}

fn wait_for_curtain_windows(timeout_ms: u128) -> ResultType<Vec<HWND>> {
    let start = Instant::now();
    loop {
        let hwnds = find_curtain_hwnds();
        if !hwnds.is_empty() {
            return Ok(hwnds);
        }
        if start.elapsed().as_millis() >= timeout_ms {
            bail!("Timed out waiting for PivotalFSM support curtain window");
        }
        std::thread::sleep(Duration::from_millis(CURTAIN_POLL_MS));
    }
}

fn close_all_curtain_windows() {
    for hwnd in find_curtain_hwnds() {
        unsafe {
            let _ = PostMessageW(hwnd, WM_CLOSE, 0, 0);
        }
    }
}

struct CurtainChild {
    hprocess: usize,
    hthread: usize,
    std_child: Option<std::process::Child>,
}

impl CurtainChild {
    fn empty() -> Self {
        Self {
            hprocess: 0,
            hthread: 0,
            std_child: None,
        }
    }

    fn stop(&mut self) {
        close_all_curtain_windows();
        if self.hprocess != 0 {
            unsafe {
                let hproc = self.hprocess as HANDLE;
                let _ = WaitForSingleObject(hproc, 600);
                let _ = TerminateProcess(hproc, 0);
                CloseHandle(hproc);
            }
            self.hprocess = 0;
        }
        if self.hthread != 0 {
            unsafe {
                CloseHandle(self.hthread as HANDLE);
            }
            self.hthread = 0;
        }
        if let Some(mut child) = self.std_child.take() {
            std::thread::sleep(Duration::from_millis(250));
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

impl Drop for CurtainChild {
    fn drop(&mut self) {
        self.stop();
    }
}

pub struct PrivacyModeImpl {
    impl_key: String,
    conn_id: i32,
    child: CurtainChild,
}

impl PrivacyModeImpl {
    pub fn new(impl_key: &str) -> Self {
        Self {
            impl_key: impl_key.to_owned(),
            conn_id: INVALID_PRIVACY_MODE_CONN_ID,
            child: CurtainChild::empty(),
        }
    }

    fn spawn_curtain_process(&mut self) -> ResultType<()> {
        let exe_path = std::env::current_exe()?;
        let exe_str = exe_path.to_string_lossy().to_string();
        let parent_pid = unsafe { GetCurrentProcessId() };

        // Prefer spawning into the active console session when running as a Windows service.
        unsafe {
            let session_id = WTSGetActiveConsoleSessionId();
            let token = get_user_token(session_id, true);
            if !token.is_null() {
                let app_w = to_wide(&exe_str);
                let mut cmd_w = to_wide(&format!("\"{}\" --pivotal-curtain {}", exe_str, parent_pid));
                let mut desktop_w = to_wide("winsta0\\default");

                let mut start_info: STARTUPINFOW = std::mem::zeroed();
                start_info.cb = size_of::<STARTUPINFOW>() as DWORD;
                start_info.lpDesktop = desktop_w.as_mut_ptr();

                let mut proc_info: PROCESS_INFORMATION = std::mem::zeroed();

                let ok = CreateProcessAsUserW(
                    token,
                    app_w.as_ptr(),
                    cmd_w.as_mut_ptr(),
                    null_mut(),
                    null_mut(),
                    FALSE,
                    DETACHED_PROCESS,
                    NULL,
                    null(),
                    &mut start_info,
                    &mut proc_info,
                );
                CloseHandle(token);

                if ok != 0 {
                    self.child.hprocess = proc_info.hProcess as usize;
                    self.child.hthread = proc_info.hThread as usize;
                    return Ok(());
                }
                log::warn!(
                    "win_curtain: CreateProcessAsUserW failed ({}), falling back to direct spawn",
                    Error::last_os_error()
                );
            }
        }

        // Interactive / non-service fallback: launch directly in the current desktop session.
        let child = std::process::Command::new(&exe_path)
            .args(["--pivotal-curtain", &parent_pid.to_string()])
            .spawn()?;
        self.child.std_child = Some(child);
        Ok(())
    }
}

impl PrivacyMode for PrivacyModeImpl {
    fn is_async_privacy_mode(&self) -> bool {
        false
    }

    fn init(&self) -> ResultType<()> {
        Ok(())
    }

    fn clear(&mut self) {
        allow_err!(self.turn_off_privacy(INVALID_PRIVACY_MODE_CONN_ID, None));
    }

    fn turn_on_privacy(&mut self, conn_id: i32) -> ResultType<bool> {
        if self.check_on_conn_id(conn_id)? {
            log::debug!("PivotalFSM support curtain for conn {} is already on", conn_id);
            return Ok(true);
        }

        // Clean up any stale curtain windows from an earlier run.
        self.child.stop();

        self.spawn_curtain_process()?;
        if let Err(e) = wait_for_curtain_windows(CURTAIN_WAIT_MS) {
            self.child.stop();
            return Err(e);
        }

        if let Err(e) = super::win_input::hook() {
            self.child.stop();
            return Err(e);
        }

        self.conn_id = conn_id;
        log::info!("PivotalFSM branded support curtain enabled for conn {}", conn_id);
        Ok(true)
    }

    fn turn_off_privacy(
        &mut self,
        conn_id: i32,
        state: Option<PrivacyModeState>,
    ) -> ResultType<()> {
        self.check_off_conn_id(conn_id)?;
        let _ = super::win_input::unhook();
        self.child.stop();

        if self.conn_id != INVALID_PRIVACY_MODE_CONN_ID {
            let notify_conn = if conn_id != INVALID_PRIVACY_MODE_CONN_ID {
                conn_id
            } else {
                self.conn_id
            };
            if let Some(state) = state {
                allow_err!(super::set_privacy_mode_state(
                    notify_conn,
                    state,
                    self.impl_key.clone(),
                    1_000,
                ));
            }
            self.conn_id = INVALID_PRIVACY_MODE_CONN_ID;
        }
        Ok(())
    }

    #[inline]
    fn pre_conn_id(&self) -> i32 {
        self.conn_id
    }

    #[inline]
    fn get_impl_key(&self) -> &str {
        &self.impl_key
    }
}

fn is_parent_alive(pid: u32) -> bool {
    if pid == 0 {
        return true;
    }
    unsafe {
        let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
        if handle.is_null() {
            return false;
        }
        let mut exit_code: DWORD = 0;
        let ok = GetExitCodeProcess(handle, &mut exit_code);
        CloseHandle(handle);
        ok != 0 && exit_code == STILL_ACTIVE
    }
}

unsafe fn make_font(height: i32, weight: i32) -> HFONT {
    let face = to_wide("Segoe UI");
    CreateFontW(
        height,
        0,
        0,
        0,
        weight,
        0,
        0,
        0,
        DEFAULT_CHARSET,
        OUT_DEFAULT_PRECIS,
        CLIP_DEFAULT_PRECIS,
        CLEARTYPE_QUALITY,
        (DEFAULT_PITCH | FF_SWISS) as DWORD,
        face.as_ptr(),
    )
}

unsafe fn draw_centered_text(
    hdc: HDC,
    text: &str,
    mut rect: RECT,
    font: HFONT,
    color: COLORREF,
) {
    let old_font = SelectObject(hdc, font as _);
    SetBkMode(hdc, TRANSPARENT as i32);
    SetTextColor(hdc, color);
    let wide = to_wide(text);
    DrawTextW(
        hdc,
        wide.as_ptr(),
        (wide.len() - 1) as i32,
        &mut rect,
        DT_CENTER | DT_WORDBREAK,
    );
    SelectObject(hdc, old_font);
}

unsafe fn paint_curtain(hwnd: HWND) {
    let mut ps: PAINTSTRUCT = std::mem::zeroed();
    let hdc = BeginPaint(hwnd, &mut ps);
    if hdc.is_null() {
        return;
    }

    let mut client: RECT = std::mem::zeroed();
    GetClientRect(hwnd, &mut client);
    let w = (client.right - client.left).max(1);
    let h = (client.bottom - client.top).max(1);

    // Calm dark-slate backdrop (#0F172A)
    let bg_brush = CreateSolidBrush(RGB(15, 23, 42));
    FillRect(hdc, &client, bg_brush);
    DeleteObject(bg_brush as _);

    // Centered card (#1E293B) with subtle slate border (#334155)
    let card_w = (w * 56 / 100).clamp(500, 700).min(w - 32);
    let card_h = 370.min(h - 32);
    let card_left = (w - card_w) / 2;
    let card_top = (h - card_h) / 2;
    let card_right = card_left + card_w;
    let card_bottom = card_top + card_h;

    let card_brush = CreateSolidBrush(RGB(30, 41, 59));
    let card_pen = CreatePen(PS_SOLID as i32, 1, RGB(51, 65, 85));
    let old_brush = SelectObject(hdc, card_brush as _);
    let old_pen = SelectObject(hdc, card_pen as _);
    RoundRect(hdc, card_left, card_top, card_right, card_bottom, 20, 20);
    SelectObject(hdc, old_brush);
    SelectObject(hdc, old_pen);
    DeleteObject(card_brush as _);
    DeleteObject(card_pen as _);

    // Embedded PivotalFSM monogram badge (rounded blue emblem + crisp white "P")
    let badge_size = 56;
    let badge_left = (w - badge_size) / 2;
    let badge_top = card_top + 28;
    let badge_brush = CreateSolidBrush(RGB(37, 99, 235));
    let badge_pen = CreatePen(PS_SOLID as i32, 1, RGB(96, 165, 250));
    let ob2 = SelectObject(hdc, badge_brush as _);
    let op2 = SelectObject(hdc, badge_pen as _);
    RoundRect(
        hdc,
        badge_left,
        badge_top,
        badge_left + badge_size,
        badge_top + badge_size,
        14,
        14,
    );
    SelectObject(hdc, ob2);
    SelectObject(hdc, op2);
    DeleteObject(badge_brush as _);
    DeleteObject(badge_pen as _);

    let monogram_font = make_font(-34, FW_BOLD);
    draw_centered_text(
        hdc,
        "P",
        RECT {
            left: badge_left,
            top: badge_top + 8,
            right: badge_left + badge_size,
            bottom: badge_top + badge_size,
        },
        monogram_font,
        RGB(255, 255, 255),
    );
    DeleteObject(monogram_font as _);

    let pad = 36;
    let text_left = card_left + pad;
    let text_right = card_right - pad;

    let title_font = make_font(-30, FW_BOLD);
    let subtitle_font = make_font(-18, FW_SEMIBOLD);
    let body_font = make_font(-15, FW_NORMAL);
    let status_font = make_font(-13, FW_SEMIBOLD);
    let hint_font = make_font(-13, FW_NORMAL);

    draw_centered_text(
        hdc,
        "PivotalFSM Support in Progress",
        RECT {
            left: text_left,
            top: card_top + 100,
            right: text_right,
            bottom: card_top + 144,
        },
        title_font,
        RGB(248, 250, 252),
    );

    draw_centered_text(
        hdc,
        "Your support specialist is currently working on this computer.",
        RECT {
            left: text_left,
            top: card_top + 150,
            right: text_right,
            bottom: card_top + 196,
        },
        subtitle_font,
        RGB(203, 213, 225),
    );

    draw_centered_text(
        hdc,
        "Please leave your computer powered on. This screen will clear automatically as soon as maintenance is complete.",
        RECT {
            left: text_left,
            top: card_top + 204,
            right: text_right,
            bottom: card_top + 258,
        },
        body_font,
        RGB(148, 163, 184),
    );

    let elapsed_secs = CURTAIN_STARTED_ELAPSED_SECS;
    let mins = elapsed_secs / 60;
    let secs = elapsed_secs % 60;
    let status_text = format!("Active session  •  Elapsed {:02}:{:02}", mins, secs);
    draw_centered_text(
        hdc,
        &status_text,
        RECT {
            left: text_left,
            top: card_top + 266,
            right: text_right,
            bottom: card_top + 296,
        },
        status_font,
        RGB(52, 211, 153),
    );

    draw_centered_text(
        hdc,
        "Press Ctrl+P or Ctrl+Alt+Del anytime to regain control.",
        RECT {
            left: text_left,
            top: card_bottom - 46,
            right: text_right,
            bottom: card_bottom - 14,
        },
        hint_font,
        RGB(96, 165, 250),
    );

    DeleteObject(title_font as _);
    DeleteObject(subtitle_font as _);
    DeleteObject(body_font as _);
    DeleteObject(status_font as _);
    DeleteObject(hint_font as _);

    EndPaint(hwnd, &ps);
}

unsafe extern "system" fn curtain_wnd_proc(
    hwnd: HWND,
    msg: UINT,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    match msg {
        WM_ERASEBKGND => 1,
        WM_PAINT => {
            paint_curtain(hwnd);
            0
        }
        WM_TIMER if wparam == WATCHDOG_TIMER_ID => {
            if !is_parent_alive(WATCHDOG_PARENT_PID) {
                close_all_curtain_windows();
                PostQuitMessage(0);
            } else {
                CURTAIN_STARTED_ELAPSED_SECS = CURTAIN_STARTED_ELAPSED_SECS.saturating_add(1);
                let _ = winapi::um::winuser::InvalidateRect(hwnd, null(), FALSE);
            }
            0
        }
        WM_CLOSE => {
            let _ = KillTimer(hwnd, WATCHDOG_TIMER_ID);
            DestroyWindow(hwnd);
            0
        }
        WM_DESTROY => {
            PostQuitMessage(0);
            0
        }
        _ => DefWindowProcW(hwnd, msg, wparam, lparam),
    }
}

unsafe extern "system" fn monitor_enum_proc(
    _hmon: HMONITOR,
    _hdc: HDC,
    lprc: LPRECT,
    lparam: LPARAM,
) -> BOOL {
    if !lprc.is_null() && lparam != 0 {
        let rects = &mut *(lparam as *mut Vec<RECT>);
        rects.push(*lprc);
    }
    TRUE
}

/// Entrypoint for `--pivotal-curtain <parent_pid>`.
/// Creates one `WDA_EXCLUDEFROMCAPTURE` branded curtain window per monitor and
/// pumps Win32 messages until closed by `turn_off_privacy` or parent exit.
pub fn run_curtain_process(parent_pid: u32) {
    unsafe {
        WATCHDOG_PARENT_PID = parent_pid;
        SetProcessDPIAware();

        let hinstance = GetModuleHandleW(null());
        let class_w = to_wide(CURTAIN_WINDOW_CLASS);
        let title_w = to_wide(CURTAIN_WINDOW_TITLE);

        let wc = WNDCLASSW {
            style: 0,
            lpfnWndProc: Some(curtain_wnd_proc),
            cbClsExtra: 0,
            cbWndExtra: 0,
            hInstance: hinstance,
            hIcon: null_mut(),
            hCursor: null_mut(),
            hbrBackground: null_mut(),
            lpszMenuName: null(),
            lpszClassName: class_w.as_ptr(),
        };
        if RegisterClassW(&wc) == 0 {
            log::error!(
                "win_curtain: RegisterClassW failed: {}",
                Error::last_os_error()
            );
            return;
        }

        let mut monitors: Vec<RECT> = Vec::new();
        EnumDisplayMonitors(
            null_mut(),
            null(),
            Some(monitor_enum_proc),
            (&mut monitors as *mut Vec<RECT>) as LPARAM,
        );
        if monitors.is_empty() {
            monitors.push(RECT {
                left: 0,
                top: 0,
                right: GetSystemMetrics(SM_CXSCREEN).max(800),
                bottom: GetSystemMetrics(SM_CYSCREEN).max(600),
            });
        }

        let mut created: Vec<HWND> = Vec::new();
        for rect in monitors {
            let hwnd = CreateWindowExW(
                WS_EX_TOPMOST | WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE,
                class_w.as_ptr(),
                title_w.as_ptr(),
                WS_POPUP,
                rect.left,
                rect.top,
                (rect.right - rect.left).max(1),
                (rect.bottom - rect.top).max(1),
                null_mut(),
                null_mut(),
                hinstance,
                null_mut(),
            );
            if hwnd.is_null() {
                continue;
            }
            // CRITICAL: Only show the curtain if Windows confirms it is excluded
            // from screen capture, so we never obscure the specialist's view.
            if SetWindowDisplayAffinity(hwnd, WDA_EXCLUDEFROMCAPTURE) == FALSE {
                log::error!(
                    "win_curtain: SetWindowDisplayAffinity(WDA_EXCLUDEFROMCAPTURE) failed: {}",
                    Error::last_os_error()
                );
                DestroyWindow(hwnd);
                for h in created {
                    DestroyWindow(h);
                }
                return;
            }
            ShowWindow(hwnd, SW_SHOWNOACTIVATE);
            UpdateWindow(hwnd);
            created.push(hwnd);
        }

        if created.is_empty() {
            return;
        }

        SetTimer(created[0], WATCHDOG_TIMER_ID, WATCHDOG_INTERVAL_MS, None);

        let mut msg: MSG = std::mem::zeroed();
        while GetMessageW(&mut msg, null_mut(), 0, 0) > 0 {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }
}
