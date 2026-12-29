//! Native Windows application shell: tray icon + flat black/blue window
//! with animated sidebar navigation. Built directly on Win32 (no crates).
//! On non-Windows targets it prints a short guidance message instead.

#[cfg(not(windows))]
pub fn run_app() -> std::process::ExitCode {
    eprintln!("Aether: the graphical application is Windows-only.");
    eprintln!("On this platform use `aether gui` (web interface) or `aether scan <path>`.");
    std::process::ExitCode::from(2)
}

#[cfg(not(windows))]
pub fn run_tray() -> std::process::ExitCode {
    eprintln!("Aether: tray mode is Windows-only. Use `aether watch` for background monitoring here.");
    std::process::ExitCode::from(2)
}

#[cfg(not(windows))]
pub fn run_service() -> std::process::ExitCode {
    eprintln!("Aether: service mode is Windows-only.");
    std::process::ExitCode::from(2)
}

#[cfg(windows)]
mod imp {
    use std::path::{Path, PathBuf};
    use std::process::ExitCode;
    use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};

    type DWORD = u32;
    type UINT = u32;
    type WORD = u16;
    type LONG = i32;
    type LRESULT = isize;
    type WPARAM = usize;
    type LPARAM = isize;
    type HINSTANCE = *mut core::ffi::c_void;
    type HWND = *mut core::ffi::c_void;
    type HMENU = *mut core::ffi::c_void;
    type HICON = *mut core::ffi::c_void;
    type HBRUSH = *mut core::ffi::c_void;
    type HDC = *mut core::ffi::c_void;
    type HGDIOBJ = *mut core::ffi::c_void;
    type LPCWSTR = *const u16;
    type LPWSTR = *mut u16;
    type BOOL = i32;
    type HANDLE = *mut core::ffi::c_void;

    const WS_OVERLAPPEDWINDOW: DWORD = 0x00CF_0000;
    const WS_VISIBLE: DWORD = 0x1000_0000;
    const WS_CLIPCHILDREN: DWORD = 0x0200_0000;
    const CS_HREDRAW: UINT = 0x0002;
    const CS_VREDRAW: UINT = 0x0001;
    const CW_USEDEFAULT: i32 = i32::MIN;
    const SW_SHOWNORMAL: i32 = 1;
    const SW_HIDE: i32 = 0;
    const WM_QUIT: UINT = 0x0012;
    const WM_DESTROY: UINT = 0x0002;
    const WM_CLOSE: UINT = 0x0010;
    const WM_PAINT: UINT = 0x000F;
    const WM_ERASEBKGND: UINT = 0x0014;
    const WM_TIMER: UINT = 0x0113;
    const WM_MOUSEMOVE: UINT = 0x0200;
    const WM_LBUTTONDOWN: UINT = 0x0201;
    const WM_LBUTTONUP: UINT = 0x0202;
    const WM_RBUTTONUP: UINT = 0x0205;
    const WM_MOUSEWHEEL: UINT = 0x020A;
    const WM_SETCURSOR: UINT = 0x0020;
    const WM_CONTEXTMENU: UINT = 0x007B;
    const WM_SYSCOMMAND: UINT = 0x0112;
    const WM_CREATE: UINT = 0x0001;
    const SC_MINIMIZE: WPARAM = 0xF020;
    const TPM_RIGHTBUTTON: UINT = 0x0002;
    const TPM_RETURNCMD: UINT = 0x0100;
    const MF_STRING: UINT = 0x0000;
    const MF_SEPARATOR: UINT = 0x0800;
    const ID_TIMER_ANIM: usize = 1;
    const ID_TIMER_STATE: usize = 2;
    const TIMER_ANIM_MS: UINT = 50;
    const TIMER_STATE_MS: UINT = 2000;
    const NOTIFYICON_VERSION: DWORD = 4;
    const NIM_ADD: DWORD = 0;
    const NIM_MODIFY: DWORD = 1;
    const NIM_DELETE: DWORD = 2;
    const NIM_SETVERSION: DWORD = 4;
    const NIF_MESSAGE: DWORD = 0x0001;
    const NIF_ICON: DWORD = 0x0002;
    const NIF_TIP: DWORD = 0x0004;
    const NIF_STATE: DWORD = 0x0008;
    const NIF_INFO: DWORD = 0x0010;
    const NIS_HIDDEN: DWORD = 0x0001;
    const LR_LOADFROMFILE: UINT = 0x0000_0010;
    const IMAGE_ICON: UINT = 1;
    const SRCCOPY: DWORD = 0x00CC_0020;
    const DT_LEFT: UINT = 0x0000;
    const DT_CENTER: UINT = 0x0001;
    const DT_VCENTER: UINT = 0x0004;
    const DT_WORDBREAK: UINT = 0x0010;
    const DT_SINGLELINE: UINT = 0x0020;
    const DT_END_ELLIPSIS: UINT = 0x8000;
    const FW_NORMAL: i32 = 400;
    const FW_SEMIBOLD: i32 = 600;
    const FW_BOLD: i32 = 700;
    const TRANSPARENT: i32 = 1;
    const MB_OK: UINT = 0x0000;
    const MB_ICONERROR: UINT = 0x0010;
    const MB_ICONINFORMATION: UINT = 0x0040;
    const MB_TOPMOST: UINT = 0x0004_0000;
    const WM_USER_TRAY: UINT = 0x8000 + 100;
    const C_BG: u32 = 0x000000;

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct POINT { x: LONG, y: LONG }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct RECT { left: LONG, top: LONG, right: LONG, bottom: LONG }

    impl RECT {
        fn w(&self) -> i32 { self.right - self.left }
        fn h(&self) -> i32 { self.bottom - self.top }
        fn infl(&self, d: i32) -> RECT {
            RECT { left: self.left + d, top: self.top + d, right: self.right - d, bottom: self.bottom - d }
        }
        fn contains(&self, x: i32, y: i32) -> bool {
            x >= self.left && x < self.right && y >= self.top && y < self.bottom
        }
    }

    #[repr(C)]
    struct PAINTSTRUCT {
        hdc: HDC, f_erase: BOOL, rc_paint: RECT, f_restore: BOOL, f_inc_update: BOOL,
        rgb_reserved: [u8; 32],
    }

    #[repr(C)]
    struct MSG {
        hwnd: HWND, message: UINT, w_param: WPARAM, l_param: LPARAM,
        time: DWORD, pt: POINT, l_private: DWORD,
    }

    #[repr(C)]
    struct WNDCLASSW {
        style: UINT,
        lpfn_wnd_proc: Option<extern "system" fn(HWND, UINT, WPARAM, LPARAM) -> LRESULT>,
        cb_cls_extra: i32, cb_wnd_extra: i32, h_instance: HINSTANCE,
        h_icon: HICON, h_cursor: HICON, h_brushed: HBRUSH,
        lpsz_menu_name: LPCWSTR, lpsz_class_name: LPCWSTR,
    }

    #[repr(C)]
    struct NOTIFYICONDATAW {
        cb_size: DWORD, h_wnd: HWND, u_id: UINT, u_flags: DWORD,
        u_callback_message: UINT, h_icon: HICON, sz_tip: [u16; 128],
        dw_state: DWORD, dw_state_mask: DWORD, sz_info: [u16; 256],
        u_timeout_or_version: UINT, sz_info_title: [u16; 64],
        dw_info_flags: DWORD, guid_item: [u8; 16], h_balloon_icon: HICON,
    }

    #[repr(C)]
    struct BITMAPINFOHEADER {
        bi_size: DWORD, bi_width: LONG, bi_height: LONG, bi_planes: WORD, bi_bit_count: WORD,
        bi_compression: DWORD, bi_size_image: DWORD, bi_x_pels_per_meter: LONG,
        bi_y_pels_per_meter: LONG, bi_clr_used: DWORD, bi_clr_important: DWORD,
    }

    #[derive(Clone, Copy)]
    struct Rgba { r: u8, g: u8, b: u8, a: u8 }

    const WM_CLIPBOARDUPDATE: UINT = 0x031D;
    const CF_UNICODETEXT: UINT = 13;
    const FILE_LIST_DIRECTORY: DWORD = 0x0001;
    const FILE_SHARE_READ: DWORD = 0x0001;
    const FILE_SHARE_WRITE: DWORD = 0x0002;
    const FILE_SHARE_DELETE: DWORD = 0x0004;
    const OPEN_EXISTING: DWORD = 3;
    const FILE_FLAG_BACKUP_SEMANTICS: DWORD = 0x0200_0000;
    const FILE_FLAG_OVERLAPPED: DWORD = 0x4000_0000;
    const FILE_NOTIFY_CHANGE_FILE_NAME: DWORD = 0x0000_0001;
    const FILE_NOTIFY_CHANGE_SIZE: DWORD = 0x0000_0008;
    const FILE_NOTIFY_CHANGE_LAST_WRITE: DWORD = 0x0000_0010;
    const WAIT_OBJECT_0: DWORD = 0;
    const WAIT_TIMEOUT: DWORD = 0x0000_0102;
    const MONITOR_DEFAULTTOPRIMARY: DWORD = 1;
    const INVALID_HANDLE_VALUE: HANDLE = -1isize as HANDLE;

    #[repr(C)]
    struct OVERLAPPED {
        internal: usize,
        internal_high: usize,
        offset: u32,
        offset_low: u32,
        offset_high: u32,
        h_event: HANDLE,
    }

    #[repr(C)]
    struct MONITORINFO {
        cb_size: DWORD,
        rc_monitor: RECT,
        rc_work: RECT,
        dw_flags: DWORD,
    }

    #[repr(C)]
    struct SERVICE_STATUS {
        dw_service_type: DWORD,
        dw_current_state: DWORD,
        dw_controls_accepted: DWORD,
        dw_win32_exit_code: DWORD,
        dw_service_specific_exit_code: DWORD,
        dw_checkpoint: DWORD,
        dw_wait_hint: DWORD,
    }

    type ServiceMainFn = extern "system" fn(u32, *mut LPCWSTR);
    type ServiceCtrlFn = extern "system" fn(u32);

    #[repr(C)]
    struct SERVICE_TABLE_ENTRYW {
        lp_service_name: LPCWSTR,
        lp_service_proc: Option<ServiceMainFn>,
    }

    fn col(hex: u32) -> Rgba {
        Rgba { r: ((hex >> 16) & 0xFF) as u8, g: ((hex >> 8) & 0xFF) as u8, b: (hex & 0xFF) as u8, a: 255 }
    }

    fn blend_over(dst: &mut Rgba, fg: Rgba) {
        if fg.a == 255 {
            *dst = fg;
            return;
        }
        let a = fg.a as u32;
        let ia = 255 - a;
        dst.r = ((fg.r as u32 * a + dst.r as u32 * ia) / 255) as u8;
        dst.g = ((fg.g as u32 * a + dst.g as u32 * ia) / 255) as u8;
        dst.b = ((fg.b as u32 * a + dst.b as u32 * ia) / 255) as u8;
        dst.a = 255;
    }

    fn rect_cov(px: f32, py: f32, rc: &RECT) -> f32 {
        if px < rc.left as f32 || px >= rc.right as f32 || py < rc.top as f32 || py >= rc.bottom as f32 {
            return 0.0;
        }
        let mut cov = 1.0f32;
        if px < rc.left as f32 + 0.5 { cov = cov.min(px - rc.left as f32 + 0.5); }
        if px > rc.right as f32 - 0.5 { cov = cov.min(rc.right as f32 - px + 0.5); }
        if py < rc.top as f32 + 0.5 { cov = cov.min(py - rc.top as f32 + 0.5); }
        if py > rc.bottom as f32 - 0.5 { cov = cov.min(rc.bottom as f32 - py + 0.5); }
        cov.clamp(0.0, 1.0)
    }

    fn rrect_cov(px: f32, py: f32, rc: &RECT, rad: f32) -> f32 {
        let x0 = rc.left as f32;
        let y0 = rc.top as f32;
        let x1 = rc.right as f32;
        let y1 = rc.bottom as f32;
        if px <= x0 || px >= x1 || py <= y0 || py >= y1 { return 0.0; }
        let cx = px.clamp(x0 + rad, x1 - rad);
        let cy = py.clamp(y0 + rad, y1 - rad);
        if (px - cx).abs() < 0.001 && (py - cy).abs() < 0.001 { return 1.0; }
        let d = ((px - cx) * (px - cx) + (py - cy) * (py - cy)).sqrt();
        (rad + 0.5 - d).clamp(0.0, 1.0)
    }

    fn fill_rect_into(buf: &mut [Rgba], w: i32, h: i32, rc: &RECT, color: Rgba) {
        let x0 = rc.left.max(0);
        let y0 = rc.top.max(0);
        let x1 = rc.right.min(w);
        let y1 = rc.bottom.min(h);
        for y in y0..y1.max(y0) {
            for x in x0..x1.max(x0) {
                let cov = rect_cov(x as f32 + 0.5, y as f32 + 0.5, rc);
                if cov > 0.0 {
                    let mut c = color;
                    c.a = (color.a as f32 * cov) as u8;
                    blend_over(&mut buf[(y * w + x) as usize], c);
                }
            }
        }
    }

    fn fill_rrect_into(buf: &mut [Rgba], w: i32, h: i32, rc: &RECT, rad: i32, color: Rgba) {
        let rad = rad as f32;
        let x0 = rc.left.max(0);
        let y0 = rc.top.max(0);
        let x1 = rc.right.min(w);
        let y1 = rc.bottom.min(h);
        for y in y0..y1.max(y0) {
            for x in x0..x1.max(x0) {
                let cov = rrect_cov(x as f32 + 0.5, y as f32 + 0.5, rc, rad);
                if cov > 0.0 {
                    let mut c = color;
                    c.a = (color.a as f32 * cov) as u8;
                    blend_over(&mut buf[(y * w + x) as usize], c);
                }
            }
        }
    }

    fn stroke_rrect_into(buf: &mut [Rgba], w: i32, h: i32, rc: &RECT, rad: i32, color: Rgba) {
        fill_rrect_into(buf, w, h, rc, rad, color);
        fill_rrect_into(buf, w, h, &rc.infl(1), (rad - 1).max(0), Rgba { r: 0, g: 0, b: 0, a: 0 });
    }

    #[derive(Clone)]
    struct ScanProgress {
        path_idx: usize,
        paths_total: usize,
        files_done: u64,
        files_total: u64,
        current: String,
        threats: u32,
        suspicious: u32,
        done: bool,
        cancelled: bool,
    }

    struct AppState {
        page: usize,
        hov_nav: i32,
        hov_set: i32,
        down_set: i32,
        hov_card: i32,
        scroll_set: i32,
        scan: Option<ScanProgress>,
        blink: bool,
        prefs: Vec<bool>,
        prefs_ts: i64,
        hist: Vec<crate::history::Event>,
        hist_ts: i64,
        quar: Vec<(String, String, String, String)>,
        quar_ts: i64,
    }

    static STATE: std::sync::Mutex<Option<AppState>> = std::sync::Mutex::new(None);
    static HWND_MAIN: std::sync::Mutex<usize> = std::sync::Mutex::new(0);
    static TRAY_ADDED: AtomicBool = AtomicBool::new(false);
    static TRAY_VISIBLE: AtomicBool = AtomicBool::new(true);
    static ICON_HANDLE: std::sync::Mutex<usize> = std::sync::Mutex::new(0);

    fn with_state<R>(f: impl FnOnce(&mut AppState) -> R) -> R {
        let mut g = STATE.lock().unwrap_or_else(|e| e.into_inner());
        let st = g.get_or_insert_with(|| AppState {
            page: 0, hov_nav: -1, hov_set: -1, down_set: -1, hov_card: -1,
            scroll_set: 0, scan: None, blink: false,
            prefs: Vec::new(), prefs_ts: 0, hist: Vec::new(), hist_ts: 0,
            quar: Vec::new(), quar_ts: 0,
        });
        f(st)
    }

    fn hwnd_main() -> HWND {
        let g = HWND_MAIN.lock().unwrap_or_else(|e| e.into_inner());
        *g as HWND
    }

    fn set_hwnd_main(h: HWND) {
        *HWND_MAIN.lock().unwrap_or_else(|e| e.into_inner()) = h as usize;
    }

    fn maybe_refresh_caches() {
        let now = crate::timeutil::now_unix();
        let stale = with_state(|st| {
            now - st.prefs_ts > 4 || now - st.hist_ts > 4 || now - st.quar_ts > 4
        });
        if !stale { return; }
        let prefs: Vec<bool> = crate::config::SETTINGS.iter().map(|d| crate::config::pref(d.key)).collect();
        let hist = crate::history::read_all();
        let quar: Vec<(String, String, String, String)> = crate::quarantine::list_entries()
            .into_iter()
            .map(|e| (e.id, e.original_path, e.detections, e.date))
            .collect();
        with_state(|st| {
            st.prefs = prefs;
            st.prefs_ts = now;
            st.hist = hist;
            st.hist_ts = now;
            st.quar = quar;
            st.quar_ts = now;
        });
    }

    fn pref_cached(key: &str) -> bool {
        let idx = crate::config::SETTINGS.iter().position(|d| d.key == key);
        with_state(|st| {
            match idx {
                Some(i) if i < st.prefs.len() => st.prefs[i],
                _ => crate::config::pref(key),
            }
        })
    }

    extern "system" {
        fn CreateWindowExW(dw_ex_style: DWORD, lp_class_name: LPCWSTR, lp_window_name: LPCWSTR,
            dw_style: DWORD, x: i32, y: i32, n_width: i32, n_height: i32,
            h_wnd_parent: HWND, h_menu: HMENU, h_instance: HINSTANCE,
            lp_param: *mut core::ffi::c_void) -> HWND;
        fn DefWindowProcW(hwnd: HWND, msg: UINT, w: WPARAM, l: LPARAM) -> LRESULT;
        fn RegisterClassW(wc: *const WNDCLASSW) -> WORD;
        fn GetModuleHandleW(lp_module_name: LPCWSTR) -> HINSTANCE;
        fn ShowWindow(hwnd: HWND, n_cmd_show: i32) -> BOOL;
        fn UpdateWindow(hwnd: HWND) -> BOOL;
        fn DestroyWindow(hwnd: HWND) -> BOOL;
        fn IsWindow(hwnd: HWND) -> BOOL;
        fn InvalidateRect(hwnd: HWND, lp_rect: *const RECT, b_erase: BOOL) -> BOOL;
        fn GetClientRect(hwnd: HWND, lp_rect: *mut RECT) -> BOOL;
        fn GetWindowRect(hwnd: HWND, lp_rect: *mut RECT) -> BOOL;
        fn GetCursorPos(lp_point: *mut POINT) -> BOOL;
        fn ClientToScreen(hwnd: HWND, lp_point: *mut POINT) -> BOOL;
        fn SetCursor(h_cursor: HICON) -> HICON;
        fn LoadCursorW(h_instance: HINSTANCE, lp_cursor_name: LPCWSTR) -> HICON;
        fn LoadIconW(h_instance: HINSTANCE, lp_icon_name: LPCWSTR) -> HICON;
        fn GetMessageW(lp_msg: *mut MSG, h_wnd: HWND, w_min: UINT, w_max: UINT) -> i32;
        fn TranslateMessage(lp_msg: *const MSG) -> BOOL;
        fn DispatchMessageW(lp_msg: *const MSG) -> LRESULT;
        fn PostQuitMessage(n_exit_code: i32);
        fn BeginPaint(hwnd: HWND, lp_paint: *mut PAINTSTRUCT) -> HDC;
        fn EndPaint(hwnd: HWND, lp_paint: *const PAINTSTRUCT) -> BOOL;
        fn SetTimer(hwnd: HWND, n_id_event: usize, u_elapse: UINT, lp_timer_func: *mut core::ffi::c_void) -> usize;
        fn KillTimer(hwnd: HWND, n_id_event: usize) -> BOOL;
        fn SetForegroundWindow(hwnd: HWND) -> BOOL;
        fn MessageBoxW(hwnd: HWND, lp_text: LPCWSTR, lp_caption: LPCWSTR, u_type: UINT) -> i32;
        fn CreatePopupMenu() -> HMENU;
        fn DestroyMenu(h_menu: HMENU) -> BOOL;
        fn AppendMenuW(h_menu: HMENU, u_flags: UINT, u_id_new_item: usize, lp_new_item: LPCWSTR) -> BOOL;
        fn TrackPopupMenu(h_menu: HMENU, u_flags: UINT, x: i32, y: i32, id_reserve: i32,
            prc_rect: *mut RECT, reserved: LPARAM) -> UINT;
        fn LoadImageW(h_inst: HINSTANCE, lpsz_name: LPCWSTR, u_type: UINT,
            cx_desired: i32, cy_desired: i32, fu_load: UINT) -> HICON;
    }


    extern "system" {
        fn CreateFileW(lp_file_name: LPCWSTR, dw_desired_access: DWORD, dw_share_mode: DWORD,
            lp_security_attributes: *mut core::ffi::c_void, dw_creation_disposition: DWORD,
            dw_flags_and_attributes: DWORD, h_template_file: HANDLE) -> HANDLE;
        fn CloseHandle(h_object: HANDLE) -> BOOL;
        fn ReadDirectoryChangesW(h_directory: HANDLE, lp_buffer: *mut core::ffi::c_void,
            n_buffer_length: DWORD, b_watch_subtree: BOOL, dw_notify_filter: DWORD,
            lp_bytes_returned: *mut DWORD, lp_overlapped: *mut OVERLAPPED,
            lp_completion_routine: *mut core::ffi::c_void) -> BOOL;
        fn GetOverlappedResult(h_file: HANDLE, lp_overlapped: *const OVERLAPPED,
            lp_number_of_bytes_transferred: *mut DWORD, b_wait: BOOL) -> BOOL;
        fn CreateEventW(lp_event_attributes: *mut core::ffi::c_void, b_manual_reset: BOOL,
            b_initial_state: BOOL, lp_name: LPCWSTR) -> HANDLE;
        fn WaitForSingleObject(h_handle: HANDLE, dw_milliseconds: DWORD) -> DWORD;
        fn GlobalLock(h_mem: HANDLE) -> *mut core::ffi::c_void;
        fn GlobalUnlock(h_mem: HANDLE) -> BOOL;
        fn GlobalSize(h_mem: HANDLE) -> usize;
        fn GetForegroundWindow() -> HWND;
        fn MonitorFromWindow(hwnd: HWND, dw_flags: DWORD) -> HANDLE;
        fn GetMonitorInfoW(h_monitor: HANDLE, lp_mi: *mut MONITORINFO) -> BOOL;
        fn GetClassNameW(hwnd: HWND, lp_class_name: LPWSTR, n_max_count: i32) -> i32;
        fn OpenClipboard(h_wnd_new_owner: HWND) -> BOOL;
        fn CloseClipboard() -> BOOL;
        fn GetClipboardData(u_format: UINT) -> HANDLE;
        fn AddClipboardFormatListener(hwnd: HWND) -> BOOL;
    }

    #[link(name = "gdi32")]
    extern "system" {
        fn CreateCompatibleDC(hdc: HDC) -> HDC;
        fn DeleteDC(hdc: HDC) -> BOOL;
        fn CreateDIBSection(hdc: HDC, bmi: *const BITMAPINFOHEADER, usage: UINT,
            ppv_bits: *mut *mut core::ffi::c_void, h_section: HWND, offset: DWORD) -> HGDIOBJ;
        fn SelectObject(hdc: HDC, h_gdi_obj: HGDIOBJ) -> HGDIOBJ;
        fn DeleteObject(h_gdi_obj: HGDIOBJ) -> BOOL;
        fn BitBlt(dest: HDC, x_dest: i32, y_dest: i32, width: i32, height: i32,
            src: HDC, x_src: i32, y_src: i32, rop: DWORD) -> BOOL;
        fn CreateSolidBrush(color: DWORD) -> HBRUSH;
        fn SetBkMode(hdc: HDC, mode: i32) -> i32;
        fn SetTextColor(hdc: HDC, color: DWORD) -> DWORD;
        fn CreateFontW(c_height: i32, c_width: i32, c_escapement: i32, c_orientation: i32,
            weight: i32, italic: DWORD, underline: DWORD, strike_out: DWORD, char_set: DWORD,
            out_precision: DWORD, clip_precision: DWORD, quality: DWORD, pitch_and_family: DWORD,
            face_name: LPCWSTR) -> HGDIOBJ;
        fn DrawTextW(hdc: HDC, lpch: LPCWSTR, cch: i32, lp_rect: *mut RECT, format: UINT) -> i32;
        fn GetTextExtentPoint32W(hdc: HDC, lp_string: LPCWSTR, cch_string: i32, lp_size: *mut POINT) -> BOOL;
    }

    #[link(name = "shell32")]
    extern "system" {
        fn Shell_NotifyIconW(dw_message: DWORD, lp_data: *mut NOTIFYICONDATAW) -> BOOL;
    }

    #[link(name = "advapi32")]
    extern "system" {
        fn RegCreateKeyExW(hkey: HICON, lp_subkey: LPCWSTR, reserved: DWORD, lp_class: LPWSTR,
            dw_options: DWORD, sam_desired: u32, lp_security_attributes: *mut core::ffi::c_void,
            phk_result: *mut HICON, lpdw_disposition: *mut DWORD) -> i32;
        fn RegSetValueExW(hkey: HICON, lp_value_name: LPCWSTR, reserved: DWORD, dw_type: DWORD,
            lp_data: *const u8, cb_data: DWORD) -> i32;
        fn RegDeleteValueW(hkey: HICON, lp_value_name: LPCWSTR) -> i32;
        fn RegCloseKey(hkey: HICON) -> i32;
        fn RegOpenKeyExW(hkey: HICON, lp_sub_key: LPCWSTR, ul_options: DWORD,
            sam_desired: u32, phk_result: *mut HICON) -> i32;
    }
    #[link(name = "advapi32")]
    extern "system" {
        fn StartServiceCtrlDispatcherW(lp_service_start_table: *const SERVICE_TABLE_ENTRYW) -> BOOL;
        fn RegisterServiceCtrlHandlerW(lp_service_name: LPCWSTR, lp_handler_proc: Option<ServiceCtrlFn>) -> HANDLE;
        fn SetServiceStatus(h_service_status: HANDLE, lp_service_status: *const SERVICE_STATUS) -> BOOL;
    }


    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn set_wide_arr<const N: usize>(arr: &mut [u16; N], s: &str) {
        for (i, u) in s.encode_utf16().take(N - 1).enumerate() {
            arr[i] = u;
        }
    }

    fn icon_handle() -> HICON {
        {
            let g = ICON_HANDLE.lock().unwrap_or_else(|e| e.into_inner());
            if *g != 0 { return *g as HICON; }
        }
        let mut h: HICON = std::ptr::null_mut();
        if let Ok(exe) = std::env::current_exe() {
            // aether.ico sits next to the executable (installer drops it there)
            let ico = exe.with_file_name("aether.ico");
            if ico.exists() {
                let w = wide(&ico.to_string_lossy());
                unsafe {
                    h = LoadImageW(std::ptr::null_mut(), w.as_ptr(), IMAGE_ICON, 32, 32, LR_LOADFROMFILE);
                }
            }
        }
        if h.is_null() {
            unsafe {
                h = LoadIconW(std::ptr::null_mut(), 32512usize as LPCWSTR);
            }
        }
        {
            let mut g = ICON_HANDLE.lock().unwrap_or_else(|e| e.into_inner());
            *g = h as usize;
        }
        h
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn FreeConsole() -> i32;
        fn GetLastError() -> DWORD;
        fn SetLastError(code: DWORD);
        fn CreateMutexW(attrs: *mut std::ffi::c_void, initial_owner: i32, name: LPCWSTR) -> *mut std::ffi::c_void;
        fn FindWindowW(class_name: LPCWSTR, window_name: LPCWSTR) -> HWND;
    }

    #[link(name = "user32")]
    extern "system" {
        fn BringWindowToTop(hwnd: HWND) -> i32;
    }

    const ERROR_ALREADY_EXISTS_183: DWORD = 183;
    static INSTANCE_MUTEX: std::sync::Mutex<usize> = std::sync::Mutex::new(0);

    /// Detach from the parent console so closing the installer's (or a
    /// terminal's) console window can never kill the tray/UI process.
    fn detach_console() {
        unsafe { let _ = FreeConsole(); }
    }

    /// True when another Aether instance is already running; activates
    /// its window instead of spawning a second tray icon.
    fn claim_single_instance() -> bool {
        unsafe {
            SetLastError(0);
            let name = wide("AetherSingleInstance");
            let h = CreateMutexW(std::ptr::null_mut(), 0, name.as_ptr());
            if h.is_null() { return false; }
            {
                let mut g = INSTANCE_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
                *g = h as usize;
            }
            if GetLastError() == ERROR_ALREADY_EXISTS_183 {
                let cls = wide("AetherMainWindow");
                let hwnd = FindWindowW(cls.as_ptr(), std::ptr::null());
                if !hwnd.is_null() {
                    ShowWindow(hwnd, 9); // SW_RESTORE
                    BringWindowToTop(hwnd);
                    SetForegroundWindow(hwnd);
                }
                true
            } else {
                false
            }
        }
    }

    fn tray_data(hwnd: HWND) -> NOTIFYICONDATAW {
        let mut ni = NOTIFYICONDATAW {
            cb_size: std::mem::size_of::<NOTIFYICONDATAW>() as DWORD,
            h_wnd: hwnd, u_id: 1, u_flags: 0, u_callback_message: WM_USER_TRAY,
            h_icon: icon_handle(), sz_tip: [0u16; 128], dw_state: 0, dw_state_mask: 0,
            sz_info: [0u16; 256], u_timeout_or_version: 0, sz_info_title: [0u16; 64],
            dw_info_flags: 0, guid_item: [0u8; 16], h_balloon_icon: std::ptr::null_mut(),
        };
        set_wide_arr(&mut ni.sz_tip, "Aether — защита включена");
        ni
    }

    fn tray_add(hwnd: HWND) -> bool {
        if TRAY_ADDED.swap(true, Ordering::SeqCst) { return true; }
        unsafe {
            let mut ni = tray_data(hwnd);
            ni.u_flags = NIF_MESSAGE | NIF_ICON | NIF_TIP | NIF_STATE;
            ni.dw_state = if TRAY_VISIBLE.load(Ordering::SeqCst) { 0 } else { NIS_HIDDEN };
            ni.dw_state_mask = NIF_STATE;
            if Shell_NotifyIconW(NIM_ADD, &mut ni) != 0 {
                ni.u_timeout_or_version = NOTIFYICON_VERSION;
                let _ = Shell_NotifyIconW(NIM_SETVERSION, &mut ni);
                return true;
            }
            // Some shells reject the first NIM_ADD until the version is set: retry once.
            ni.u_timeout_or_version = NOTIFYICON_VERSION;
            let _ = Shell_NotifyIconW(NIM_SETVERSION, &mut ni);
            if Shell_NotifyIconW(NIM_ADD, &mut ni) != 0 { return true; }
            TRAY_ADDED.store(false, Ordering::SeqCst);
            false
        }
    }

    fn tray_modify_tip(hwnd: HWND, tip: &str) {
        unsafe {
            let mut ni = tray_data(hwnd);
            set_wide_arr(&mut ni.sz_tip, tip);
            ni.u_flags = NIF_TIP;
            Shell_NotifyIconW(NIM_MODIFY, &mut ni);
        }
    }

    fn tray_balloon(hwnd: HWND, title: &str, text: &str) {
        unsafe {
            let mut ni = tray_data(hwnd);
            set_wide_arr(&mut ni.sz_info_title, title);
            set_wide_arr(&mut ni.sz_info, text);
            ni.u_flags = NIF_INFO;
            ni.dw_info_flags = 0;
            Shell_NotifyIconW(NIM_MODIFY, &mut ni);
        }
    }

    fn tray_delete(hwnd: HWND) {
        unsafe {
            let mut ni = tray_data(hwnd);
            Shell_NotifyIconW(NIM_DELETE, &mut ni);
        }
        TRAY_ADDED.store(false, Ordering::SeqCst);
    }

    fn show_main_window() {
        let hwnd = hwnd_main();
        if hwnd.is_null() { return; }
        unsafe {
            ShowWindow(hwnd, SW_SHOWNORMAL);
            SetForegroundWindow(hwnd);
        }
    }

    fn hide_main_window() {
        let hwnd = hwnd_main();
        if !hwnd.is_null() {
            unsafe { ShowWindow(hwnd, SW_HIDE); }
        }
    }

    fn toggle_tray_visibility() {
        let now_hidden = !TRAY_VISIBLE.load(Ordering::SeqCst);
        TRAY_VISIBLE.store(now_hidden, Ordering::SeqCst);
        let hwnd = hwnd_main();
        if hwnd.is_null() { return; }
        unsafe {
            let mut ni = tray_data(hwnd);
            ni.u_flags = NIF_STATE;
            ni.dw_state = if now_hidden { NIS_HIDDEN } else { 0 };
            ni.dw_state_mask = NIF_STATE;
            Shell_NotifyIconW(NIM_MODIFY, &mut ni);
        }
    }

    fn set_autostart(on: bool) -> Result<(), String> {
        const HKEY_CURRENT_USER: HICON = 0x8000_0001usize as HICON;
        let sub = wide(r"Software\Microsoft\Windows\CurrentVersion\Run");
        let name_w = wide("Aether");
        unsafe {
            if on {
                let exe = std::env::current_exe().map_err(|e| e.to_string())?;
                let cmd = format!("\"{}\" --tray", exe.display());
                let mut hk: HICON = std::ptr::null_mut();
                let mut disp: DWORD = 0;
                let rc = RegCreateKeyExW(HKEY_CURRENT_USER, sub.as_ptr(), 0, std::ptr::null_mut(),
                    0, 0x0002, std::ptr::null_mut(), &mut hk, &mut disp);
                if rc != 0 { return Err(format!("RegCreateKeyExW failed: {}", rc)); }
                let val_w = wide(&cmd);
                let bytes = std::slice::from_raw_parts(val_w.as_ptr() as *const u8, val_w.len() * 2);
                let rc2 = RegSetValueExW(hk, name_w.as_ptr(), 0, 1, bytes.as_ptr(), bytes.len() as DWORD);
                RegCloseKey(hk);
                if rc2 != 0 { return Err(format!("RegSetValueExW failed: {}", rc2)); }
                Ok(())
            } else {
                let mut hk: HICON = std::ptr::null_mut();
                let rc = RegOpenKeyExW(HKEY_CURRENT_USER, sub.as_ptr(), 0, 0x0002, &mut hk);
                if rc == 0 {
                    RegDeleteValueW(hk, name_w.as_ptr());
                    RegCloseKey(hk);
                }
                Ok(())
            }
        }
    }

    fn ensure_data() {
        let dd = crate::data_dir();
        let _ = std::fs::create_dir_all(&dd);
        if crate::config::pref("tray_autostart") {
            let _ = set_autostart(true);
        }
        let db = crate::self_protection::db_path();
        if db.exists() { return; }
        // Same default database content as `aether init`.
        let eicar = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*";
        let eicar_hash = crate::sha256::sha256_hex(eicar.as_bytes());
        let lines = vec![
            "# Aether signature database".to_string(),
            "# Format: H|<sha256>|<name>  or  S|<string>|<name>".to_string(),
            "# version: 1.0.0".to_string(),
            format!("H|{}|Test.EICAR", eicar_hash),
            format!("S|{}|Test.EICAR", eicar),
            "P|58 35 4F 21 50 25 40 41 50 5B 34 5C 50 5A 58 35 34 28 50 5E 29 37 43 43 29 37 7D 24 45 49 43 41 52 2D 53 54 41 4E 44 41 52 44 2D 41 4E 54 49 56 49 52 55 53 2D 54 45 53 54 2D 46 49 4C 45 21 24 48 2B 48 2A|Test.EICAR".to_string(),
            "S|FAKE-TROJAN-SIGNATURE-7f3a|Test.FakeTrojan".to_string(),
            "S|EVIL-PAYLOAD-MARKER-42|Test.FakeTrojan".to_string(),
        ];
        let body = lines.join("\n");
        let checksum = crate::sha256::sha256_hex(body.as_bytes());
        let _ = std::fs::write(&db, format!("{}\n# sha256: {}\n", body, checksum));
    }

    fn load_db() -> Result<crate::signatures::SignatureDb, String> {
        ensure_data();
        crate::signatures::SignatureDb::load(&crate::self_protection::db_path())
    }

    fn scan_options_from_prefs() -> crate::scanner::ScanOptions {
        crate::scanner::ScanOptions {
            use_heuristics: crate::config::pref("heuristics"),
            scan_archives: crate::config::pref("scan_archives"),
            cache: None,
            deep: crate::config::pref("deep_pe"),
            jobs: None,
            use_neural: crate::config::pref("neural"),
            use_yara: crate::config::pref("yara_engine"),
            use_clam: crate::config::pref("clam_engine"),
            use_script_guard: crate::config::pref("script_guard"),
            use_prompt_guard: crate::config::pref("prompt_guard"),
        }
    }

    fn count_files(root: &Path) -> u64 {
        fn walk(p: &Path, n: &mut u64) {
            if crate::scanner::is_protected_path(p) { return; }
            let md = match std::fs::symlink_metadata(p) { Ok(m) => m, Err(_) => return };
            let ft = md.file_type();
            if ft.is_symlink() { return; }
            if ft.is_dir() {
                if let Ok(rd) = std::fs::read_dir(p) {
                    for e in rd.flatten() { walk(&e.path(), n); }
                }
            } else if ft.is_file() {
                *n += 1;
            }
        }
        let mut n = 0u64;
        walk(root, &mut n);
        n
    }

    fn quick_targets() -> Vec<(String, PathBuf)> {
        let mut v = Vec::new();
        if let Ok(d) = std::env::var("USERPROFILE") {
            let base = PathBuf::from(d);
            for sub in ["Downloads", "Desktop", "Documents"] {
                let p = base.join(sub);
                if p.exists() {
                    v.push((sub.to_string(), p));
                }
            }
        }
        v
    }

    fn invalidate_main() {
        let hwnd = hwnd_main();
        if !hwnd.is_null() {
            unsafe { InvalidateRect(hwnd, std::ptr::null(), 0); }
        }
    }

    fn start_scan(paths: Vec<PathBuf>) {
        with_state(|st| {
            st.scan = Some(ScanProgress {
                path_idx: 0, paths_total: paths.len(), files_done: 0, files_total: 0,
                current: String::new(), threats: 0, suspicious: 0, done: false, cancelled: false,
            });
        });
        std::thread::spawn(move || {
            let db = match load_db() {
                Ok(d) => d,
                Err(e) => {
                    let hw = hwnd_main();
                    if !hw.is_null() {
                        let t = wide(&format!("Не удалось загрузить базу сигнатур:\n{}", e));
                        let c = wide("Aether");
                        unsafe { MessageBoxW(hw, t.as_ptr(), c.as_ptr(), MB_OK | MB_ICONERROR | MB_TOPMOST); }
                    }
                    with_state(|st| { if let Some(s) = &mut st.scan { s.done = true; } });
                    invalidate_main();
                    return;
                }
            };
            let guard = crate::self_protection::TamperGuard::new();
            let opts = scan_options_from_prefs();
            let mut files_total: u64 = 0;
            for p in &paths {
                files_total += if p.is_file() { 1 } else { count_files(p) };
            }
            with_state(|st| { if let Some(s) = &mut st.scan { s.files_total = files_total; } });
            let mut threats = 0u32;
            let mut suspicious = 0u32;
            let mut files_done: u64 = 0;
            for (idx, p) in paths.iter().enumerate() {
                let cancelled = with_state(|st| st.scan.as_ref().map(|s| s.cancelled).unwrap_or(true));
                if cancelled { break; }
                with_state(|st| {
                    if let Some(s) = &mut st.scan {
                        s.path_idx = idx;
                        s.current = p.to_string_lossy().to_string();
                    }
                });
                invalidate_main();
                let results = crate::scanner::scan_path(p, &db, &opts, &guard);
                files_done += results.len() as u64;
                for r in &results {
                    match r.status {
                        crate::scanner::ScanStatus::Infected => threats += 1,
                        crate::scanner::ScanStatus::Suspicious => suspicious += 1,
                        _ => {}
                    }
                }
                with_state(|st| {
                    if let Some(s) = &mut st.scan {
                        s.threats = threats;
                        s.suspicious = suspicious;
                        s.files_done = files_done;
                    }
                });
                invalidate_main();
            }
            let cancelled = with_state(|st| st.scan.as_ref().map(|s| s.cancelled).unwrap_or(false));
            with_state(|st| {
                if let Some(s) = &mut st.scan {
                    s.done = true;
                    s.files_done = files_done;
                }
            });
            invalidate_main();
            let hw = hwnd_main();
            if !hw.is_null() {
                tray_balloon(hw, "Aether",
                    &format!("Сканирование завершено: угроз {}, подозрительных {}",
                        threats, suspicious));
            }
            let _ = cancelled;
        });
    }

    // ---------------- drawing ----------------

    use std::cell::RefCell;
    use std::collections::HashMap;

    const NAV_W: i32 = 226;
    const PAD: i32 = 22;
    const NAV_ITEMS: &[&str] = &["Обзор", "Сканирование", "Карантин", "История", "Настройки", "Справка"];

    thread_local! {
        static FONT_CACHE: RefCell<HashMap<(i32, i32), HGDIOBJ>> = RefCell::new(HashMap::new());
        static PAINT_BUF: RefCell<Vec<Rgba>> = RefCell::new(Vec::new());
    }

    fn font_for(size_px: i32, weight: i32) -> HGDIOBJ {
        FONT_CACHE.with(|fc| {
            let mut cache = fc.borrow_mut();
            if let Some(&h) = cache.get(&(size_px, weight)) { return h; }
            let face = wide("Segoe UI");
            let h = unsafe {
                CreateFontW(-size_px, 0, 0, 0, weight, 0, 0, 0, 0, 0, 0, 0, 0, face.as_ptr())
            };
            cache.insert((size_px, weight), h);
            h
        })
    }

    fn colorref(hex: u32) -> DWORD {
        let r = (hex >> 16) & 0xFF;
        let g = (hex >> 8) & 0xFF;
        let b = hex & 0xFF;
        (b << 16) | (g << 8) | r
    }

    fn gdi_text(dc: HDC, text: &str, rc: RECT, rgb: DWORD, size_px: i32, weight: i32, flags: u32) {
        unsafe {
            let font = font_for(size_px, weight);
            let old = SelectObject(dc, font);
            SetBkMode(dc, TRANSPARENT);
            SetTextColor(dc, rgb);
            let wt = wide(text);
            let mut r = rc;
            DrawTextW(dc, wt.as_ptr(), -1, &mut r, flags);
            SelectObject(dc, old);
        }
    }

    fn text_width(dc: HDC, text: &str, size_px: i32, weight: i32) -> i32 {
        unsafe {
            let font = font_for(size_px, weight);
            let old = SelectObject(dc, font);
            let wt = wide(text);
            let mut pt = POINT { x: 0, y: 0 };
            GetTextExtentPoint32W(dc, wt.as_ptr(), wt.len() as i32, &mut pt);
            SelectObject(dc, old);
            pt.x
        }
    }

    fn pref_in(prefs: &[bool], key: &str) -> bool {
        match crate::config::SETTINGS.iter().position(|d| d.key == key) {
            Some(i) if i < prefs.len() => prefs[i],
            _ => crate::config::pref(key),
        }
    }

    fn paint(hwnd: HWND) {
        let mut ps = PAINTSTRUCT {
            hdc: std::ptr::null_mut(), f_erase: 0,
            rc_paint: RECT { left: 0, top: 0, right: 0, bottom: 0 },
            f_restore: 0, f_inc_update: 0, rgb_reserved: [0u8; 32],
        };
        let dc = unsafe { BeginPaint(hwnd, &mut ps) };
        if dc.is_null() { return; }
        unsafe {
            let mut client = RECT { left: 0, top: 0, right: 0, bottom: 0 };
            GetClientRect(hwnd, &mut client);
            let w = client.w().max(1);
            let h = client.h().max(1);
            let mem = CreateCompatibleDC(dc);
            let bmi = BITMAPINFOHEADER {
                bi_size: std::mem::size_of::<BITMAPINFOHEADER>() as DWORD,
                bi_width: w, bi_height: -h, bi_planes: 1, bi_bit_count: 32,
                bi_compression: 0, bi_size_image: 0, bi_x_pels_per_meter: 0,
                bi_y_pels_per_meter: 0, bi_clr_used: 0, bi_clr_important: 0,
            };
            let mut bits: *mut core::ffi::c_void = std::ptr::null_mut();
            let dib = CreateDIBSection(mem, &bmi, 0, &mut bits, std::ptr::null_mut(), 0);
            if dib.is_null() || bits.is_null() {
                DeleteDC(mem);
                EndPaint(hwnd, &ps);
                return;
            }
            let old_bmp = SelectObject(mem, dib);
            let total = (w * h) as usize;
            PAINT_BUF.with(|b| {
                let mut buf = b.borrow_mut();
                buf.clear();
                buf.resize(total, Rgba { r: 0, g: 0, b: 0, a: 255 });
                render_frame(&mut buf, w, h, mem);
                let slice = std::slice::from_raw_parts_mut(bits as *mut u32, total);
                for i in 0..total {
                    let c = buf[i];
                    slice[i] = 0xFF00_0000u32
                        | ((c.r as u32) << 16) | ((c.g as u32) << 8) | (c.b as u32);
                }
            });
            BitBlt(dc, 0, 0, w, h, mem, 0, 0, SRCCOPY);
            SelectObject(mem, old_bmp);
            DeleteObject(dib);
            DeleteDC(mem);
            EndPaint(hwnd, &ps);
        }
    }

    fn card(buf: &mut [Rgba], w: i32, h: i32, rc: RECT, hover: bool, accent: bool) {
        let fill = if accent { col(0x0A2E66) } else if hover { col(0x161616) } else { col(0x0C0C0C) };
        fill_rrect_into(buf, w, h, &rc, 12, fill);
        let border = if accent { col(0x0066FF) } else { col(0x1F1F1F) };
        stroke_rrect_into(buf, w, h, &rc, 12, border);
    }

    fn render_frame(buf: &mut [Rgba], w: i32, h: i32, dc: HDC) {
        maybe_refresh_caches();
        let (page, hov_nav, hov_set, down_set, hov_card, scroll_set, scan_snap, blink, prefs, hist, quar) =
            with_state(|st| {
                (
                    st.page, st.hov_nav, st.hov_set, st.down_set, st.hov_card, st.scroll_set,
                    st.scan.clone(), st.blink, st.prefs.clone(), st.hist.clone(), st.quar.clone(),
                )
            });
        let full = RECT { left: 0, top: 0, right: w, bottom: h };
        fill_rect_into(buf, w, h, &full, col(0x000000));

        // sidebar
        let sidebar = RECT { left: 0, top: 0, right: NAV_W, bottom: h };
        fill_rect_into(buf, w, h, &sidebar, col(0x050505));
        fill_rect_into(buf, w, h, &RECT { left: NAV_W - 1, top: 0, right: NAV_W, bottom: h }, col(0x1F1F1F));

        // logo block
        let logo_rect = RECT { left: 14, top: 14, right: NAV_W - 14, bottom: 78 };
        fill_rrect_into(buf, w, h, &logo_rect, 10, col(0x0D0D0D));
        stroke_rrect_into(buf, w, h, &logo_rect, 10, col(0x1F1F1F));
        let badge = RECT { left: 24, top: 24, right: 56, bottom: 56 };
        fill_rrect_into(buf, w, h, &badge, 8, col(0x0066FF));
        gdi_text(dc, "A", RECT { left: 24, top: 25, right: 56, bottom: 56 },
            colorref(0xFFFFFF), 20, FW_BOLD, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
        gdi_text(dc, "AETHER", RECT { left: 66, top: 24, right: NAV_W - 16, bottom: 46 },
            colorref(0xFFFFFF), 17, FW_BOLD, DT_LEFT | DT_VCENTER | DT_SINGLELINE);
        gdi_text(dc, "антивирус", RECT { left: 66, top: 46, right: NAV_W - 16, bottom: 66 },
            colorref(0x8A8A8A), 12, FW_NORMAL, DT_LEFT | DT_VCENTER | DT_SINGLELINE);

        // nav items
        let nav_top = 96;
        let item_h = 36;
        let gap = 4;
        for (i, label) in NAV_ITEMS.iter().enumerate() {
            let y = nav_top + (i as i32) * (item_h + gap);
            let rc = RECT { left: 12, top: y, right: NAV_W - 12, bottom: y + item_h };
            let active = page == i;
            let hover = hov_nav == i as i32;
            if active {
                fill_rrect_into(buf, w, h, &rc, 8, col(0x0A2E66));
                let bar = RECT { left: rc.left, top: rc.top + 6, right: rc.left + 4, bottom: rc.bottom - 6 };
                fill_rrect_into(buf, w, h, &bar, 2, col(0x0066FF));
            } else if hover {
                fill_rrect_into(buf, w, h, &rc, 8, col(0x141414));
            }
            let icon_rc = RECT { left: rc.left + 12, top: rc.top + 10, right: rc.left + 28, bottom: rc.bottom - 10 };
            let icon_col = if active || hover { col(0x0066FF) } else { col(0x5A5A5A) };
            fill_rrect_into(buf, w, h, &icon_rc, 4, icon_col);
            gdi_text(dc, label, RECT { left: rc.left + 40, top: rc.top, right: rc.right - 10, bottom: rc.bottom },
                if active { colorref(0xFFFFFF) } else if hover { colorref(0xD8D8D8) } else { colorref(0x9A9A9A) },
                14, if active { FW_SEMIBOLD } else { FW_NORMAL },
                DT_LEFT | DT_VCENTER | DT_SINGLELINE);
        }

        // sidebar footer
        let foot_y = h - 64;
        let dot_rc = RECT { left: 22, top: foot_y + 4, right: 34, bottom: foot_y + 16 };
        fill_rrect_into(buf, w, h, &dot_rc, 6, col(0x0066FF));
        gdi_text(dc, "Защита активна", RECT { left: 42, top: foot_y, right: NAV_W - 12, bottom: foot_y + 24 },
            colorref(0xC8C8C8), 12, FW_NORMAL, DT_LEFT | DT_VCENTER | DT_SINGLELINE);
        gdi_text(dc, &format!("v{}", env!("CARGO_PKG_VERSION")),
            RECT { left: 42, top: foot_y + 22, right: NAV_W - 12, bottom: foot_y + 42 },
            colorref(0x6A6A6A), 11, FW_NORMAL, DT_LEFT | DT_VCENTER | DT_SINGLELINE);

        let cx = NAV_W + PAD;
        let cy = PAD;
        let cw = w - NAV_W - 2 * PAD;
        match page {
            0 => paint_overview(buf, w, h, dc, cx, cy, cw, &prefs, &hist, &quar, hov_card),
            1 => paint_scan(buf, w, h, dc, cx, cy, cw, &scan_snap, blink, hov_card),
            2 => paint_quarantine(buf, w, h, dc, cx, cy, cw, &quar),
            3 => paint_history(buf, w, h, dc, cx, cy, cw, &hist),
            4 => paint_settings(buf, w, h, dc, cx, cy, cw, &prefs, hov_set, down_set, scroll_set),
            _ => paint_help(buf, w, h, dc, cx, cy, cw),
        }
    }

    fn paint_overview(buf: &mut [Rgba], w: i32, h: i32, dc: HDC, cx: i32, cy: i32, cw: i32,
        prefs: &[bool], hist: &[crate::history::Event],
        quar: &[(String, String, String, String)], hov_card: i32) {
        gdi_text(dc, "Обзор", RECT { left: cx, top: cy, right: cx + cw, bottom: cy + 40 },
            colorref(0xFFFFFF), 26, FW_BOLD, DT_LEFT | DT_VCENTER | DT_SINGLELINE);
        gdi_text(dc, "Состояние защиты и быстрые действия",
            RECT { left: cx, top: cy + 38, right: cx + cw, bottom: cy + 62 },
            colorref(0x8A8A8A), 13, FW_NORMAL, DT_LEFT | DT_VCENTER | DT_SINGLELINE);

        let hero = RECT { left: cx, top: cy + 78, right: cx + cw, bottom: cy + 78 + 150 };
        card(buf, w, h, hero, false, true);
        let b = RECT { left: hero.left + 26, top: hero.top + 28, right: hero.left + 122, bottom: hero.bottom - 28 };
        fill_rrect_into(buf, w, h, &b, 18, col(0x0066FF));
        gdi_text(dc, "A", RECT { left: b.left, top: b.top, right: b.right, bottom: b.bottom },
            colorref(0xFFFFFF), 52, FW_BOLD, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
        gdi_text(dc, "Ваша система защищена",
            RECT { left: b.right + 24, top: hero.top + 24, right: hero.right - 24, bottom: hero.top + 66 },
            colorref(0xFFFFFF), 24, FW_BOLD, DT_LEFT | DT_VCENTER | DT_SINGLELINE);
        gdi_text(dc, "Сигнатуры, эвристика, нейросеть, YARA и ClamAV-совместимые базы работают вместе.",
            RECT { left: b.right + 24, top: hero.top + 64, right: hero.right - 24, bottom: hero.top + 96 },
            colorref(0xBCD4FF), 13, FW_NORMAL, DT_LEFT | DT_VCENTER | DT_SINGLELINE);

        // engine chips
        let chip_y = hero.bottom + 18;
        let labels: Vec<(&str, Option<&str>)> = vec![
            ("Сигнатуры", None),
            ("Эвристика", Some("heuristics")),
            ("Нейросеть", Some("neural")),
            ("YARA", Some("yara_engine")),
            ("ClamAV", Some("clam_engine")),
        ];
        let mut x = cx;
        for (lab, key) in labels.iter() {
            let on = key.map(|k| pref_in(prefs, k)).unwrap_or(true);
            let tw = text_width(dc, lab, 12, FW_SEMIBOLD) + 28;
            let rc = RECT { left: x, top: chip_y, right: x + tw, bottom: chip_y + 34 };
            fill_rrect_into(buf, w, h, &rc, 17, if on { col(0x0A2E66) } else { col(0x141414) });
            stroke_rrect_into(buf, w, h, &rc, 17, if on { col(0x0066FF) } else { col(0x2A2A2A) });
            let dot = RECT { left: rc.left + 12, top: rc.top + 12, right: rc.left + 22, bottom: rc.top + 22 };
            fill_rrect_into(buf, w, h, &dot, 5, if on { col(0x0066FF) } else { col(0x555555) });
            gdi_text(dc, lab, RECT { left: rc.left + 28, top: rc.top, right: rc.right - 8, bottom: rc.bottom },
                if on { colorref(0xFFFFFF) } else { colorref(0x8A8A8A) },
                12, FW_SEMIBOLD, DT_LEFT | DT_VCENTER | DT_SINGLELINE);
            x += tw + 10;
        }

        // quick scan cards
        let qy = chip_y + 52;
        let targets = quick_targets();
        let card_w = (cw - 20) / 3;
        for (i, (label, path)) in targets.iter().enumerate() {
            let x0 = cx + (i as i32) * (card_w + 10);
            let rc = RECT { left: x0, top: qy, right: x0 + card_w, bottom: qy + 104 };
            card(buf, w, h, rc, hov_card == i as i32, hov_card == i as i32);
            gdi_text(dc, &format!("Сканировать {}", label),
                RECT { left: rc.left + 18, top: rc.top + 16, right: rc.right - 18, bottom: rc.top + 44 },
                colorref(0xFFFFFF), 16, FW_SEMIBOLD, DT_LEFT | DT_VCENTER | DT_SINGLELINE);
            gdi_text(dc, &path.to_string_lossy(),
                RECT { left: rc.left + 18, top: rc.top + 44, right: rc.right - 18, bottom: rc.top + 70 },
                colorref(0x8A8A8A), 12, FW_NORMAL, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);
            gdi_text(dc, "Нажмите, чтобы запустить →",
                RECT { left: rc.left + 18, top: rc.bottom - 34, right: rc.right - 18, bottom: rc.bottom - 12 },
                colorref(0x0066FF), 12, FW_SEMIBOLD, DT_LEFT | DT_VCENTER | DT_SINGLELINE);
        }
        if targets.is_empty() {
            gdi_text(dc, "Папки пользователя не найдены (нет USERPROFILE).",
                RECT { left: cx, top: qy + 20, right: cx + cw, bottom: qy + 50 },
                colorref(0x8A8A8A), 13, FW_NORMAL, DT_LEFT | DT_VCENTER | DT_SINGLELINE);
        }

        // stats row
        let sy = qy + 104 + 18;
        let now = crate::timeutil::now_unix();
        let stats = crate::history::stats(hist, now);
        let stat_cards: Vec<(String, String)> = vec![
            ("Событий сегодня".into(), format!("{}", stats.today)),
            ("Всего событий".into(), format!("{}", stats.total)),
            ("В карантине".into(), format!("{}", quar.len())),
            ("Заблокировано".into(), format!("{}", stats.blocked)),
        ];
        let sw = (cw - 30) / 4;
        for (i, (lab, val)) in stat_cards.iter().enumerate() {
            let x0 = cx + (i as i32) * (sw + 10);
            let rc = RECT { left: x0, top: sy, right: x0 + sw, bottom: sy + 96 };
            card(buf, w, h, rc, false, false);
            gdi_text(dc, val, RECT { left: rc.left + 18, top: rc.top + 14, right: rc.right - 18, bottom: rc.top + 52 },
                colorref(0xFFFFFF), 26, FW_BOLD, DT_LEFT | DT_VCENTER | DT_SINGLELINE);
            gdi_text(dc, lab, RECT { left: rc.left + 18, top: rc.top + 52, right: rc.right - 18, bottom: rc.top + 76 },
                colorref(0x8A8A8A), 12, FW_NORMAL, DT_LEFT | DT_VCENTER | DT_SINGLELINE);
        }
    }

    fn target_label(label: &str, path: &PathBuf) -> String {
        let fname = path.file_name().map(|s| s.to_string_lossy().to_string()).unwrap_or_default();
        if fname.is_empty() { label.to_string() } else { format!("{}: {}", label, fname) }
    }

    fn paint_scan(buf: &mut [Rgba], w: i32, h: i32, dc: HDC, cx: i32, cy: i32, cw: i32,
        scan: &Option<ScanProgress>, blink: bool, _hov_card: i32) {
        gdi_text(dc, "Сканирование", RECT { left: cx, top: cy, right: cx + cw, bottom: cy + 40 },
            colorref(0xFFFFFF), 26, FW_BOLD, DT_LEFT | DT_VCENTER | DT_SINGLELINE);
        let by = cy + 56;
        let targets = quick_targets();
        let mut x = cx;
        for (_i, (label, path)) in targets.iter().enumerate() {
            let lab = target_label(label, path);
            let rc = RECT { left: x, top: by, right: x + 244, bottom: by + 42 };
            card(buf, w, h, rc, false, false);
            gdi_text(dc, &lab, RECT { left: rc.left + 14, top: rc.top, right: rc.right - 14, bottom: rc.bottom },
                colorref(0xFFFFFF), 13, FW_SEMIBOLD, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);
            x += 244 + 10;
        }
        let panel = RECT { left: cx, top: by + 62, right: cx + cw, bottom: by + 62 + 320 };
        card(buf, w, h, panel, false, false);
        match scan {
            None => {
                gdi_text(dc, "Выберите папку для сканирования выше или на экране «Обзор».",
                    RECT { left: panel.left + 26, top: panel.top + 30, right: panel.right - 26, bottom: panel.top + 80 },
                    colorref(0xC8C8C8), 15, FW_NORMAL, DT_LEFT | DT_WORDBREAK);
                let btn = RECT { left: panel.left + 26, top: panel.top + 110, right: panel.left + 26 + 250, bottom: panel.top + 110 + 48 };
                fill_rrect_into(buf, w, h, &btn, 10, col(0x0066FF));
                gdi_text(dc, "Сканировать Downloads",
                    RECT { left: btn.left, top: btn.top, right: btn.right, bottom: btn.bottom },
                    colorref(0xFFFFFF), 15, FW_BOLD, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
            }
            Some(s) => {
                let pct = if s.files_total > 0 {
                    ((s.files_done as f64 / s.files_total as f64) * 100.0) as i32
                } else if s.done { 100 } else { 0 };
                let status = if s.done { "Завершено" } else { "Сканирование…" };
                gdi_text(dc, status,
                    RECT { left: panel.left + 26, top: panel.top + 26, right: panel.right - 180, bottom: panel.top + 62 },
                    colorref(0xFFFFFF), 20, FW_BOLD, DT_LEFT | DT_VCENTER | DT_SINGLELINE);
                if !s.done {
                    let phase = if blink { "●" } else { "○" };
                    gdi_text(dc, phase,
                        RECT { left: panel.right - 70, top: panel.top + 26, right: panel.right - 26, bottom: panel.top + 62 },
                        colorref(0x0066FF), 18, FW_NORMAL, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
                }
                let bar = RECT { left: panel.left + 26, top: panel.top + 84, right: panel.right - 26, bottom: panel.top + 106 };
                fill_rrect_into(buf, w, h, &bar, 11, col(0x1A1A1A));
                if pct > 0 {
                    let fillw = ((bar.w() as f64) * (pct as f64 / 100.0)) as i32;
                    let fr = RECT { left: bar.left, top: bar.top, right: bar.left + fillw.max(22), bottom: bar.bottom };
                    fill_rrect_into(buf, w, h, &fr, 11, col(0x0066FF));
                }
                gdi_text(dc, &format!("{}%", pct),
                    RECT { left: panel.left + 26, top: panel.top + 112, right: panel.left + 26 + 120, bottom: panel.top + 138 },
                    colorref(0x0066FF), 16, FW_BOLD, DT_LEFT | DT_VCENTER | DT_SINGLELINE);
                let shown_path = if s.paths_total == 0 { 0 } else { (s.path_idx + 1).min(s.paths_total) };
                gdi_text(dc, &format!("Файлов: {} из {} · Путь {}/{} · Угроз: {} · Подозрительных: {}",
                        s.files_done, s.files_total, shown_path, s.paths_total, s.threats, s.suspicious),
                    RECT { left: panel.left + 26, top: panel.top + 140, right: panel.right - 26, bottom: panel.top + 166 },
                    colorref(0xC8C8C8), 13, FW_NORMAL, DT_LEFT | DT_VCENTER | DT_SINGLELINE);
                if !s.current.is_empty() {
                    gdi_text(dc, &s.current,
                        RECT { left: panel.left + 26, top: panel.top + 170, right: panel.right - 26, bottom: panel.top + 196 },
                        colorref(0x8A8A8A), 12, FW_NORMAL, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);
                }
                if !s.done {
                    let btn = RECT { left: panel.left + 26, top: panel.bottom - 84, right: panel.left + 26 + 210, bottom: panel.bottom - 84 + 46 };
                    fill_rrect_into(buf, w, h, &btn, 10, col(0x1A1A1A));
                    stroke_rrect_into(buf, w, h, &btn, 10, col(0x333333));
                    gdi_text(dc, "Отменить",
                        RECT { left: btn.left, top: btn.top, right: btn.right, bottom: btn.bottom },
                        colorref(0xFFFFFF), 14, FW_SEMIBOLD, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
                } else {
                    let msg = if s.cancelled {
                        "Отменено"
                    } else if s.threats > 0 || s.suspicious > 0 {
                        "Обнаружены угрозы — см. историю"
                    } else {
                        "Угроз не найдено"
                    };
                    gdi_text(dc, msg,
                        RECT { left: panel.left + 26, top: panel.bottom - 84, right: panel.right - 26, bottom: panel.bottom - 40 },
                        colorref(0x0066FF), 16, FW_BOLD, DT_LEFT | DT_VCENTER | DT_SINGLELINE);
                }
            }
        }
    }

    fn paint_quarantine(buf: &mut [Rgba], w: i32, h: i32, dc: HDC, cx: i32, cy: i32, cw: i32,
        quar: &[(String, String, String, String)]) {
        gdi_text(dc, "Карантин", RECT { left: cx, top: cy, right: cx + cw, bottom: cy + 40 },
            colorref(0xFFFFFF), 26, FW_BOLD, DT_LEFT | DT_VCENTER | DT_SINGLELINE);
        let panel = RECT { left: cx, top: cy + 56, right: cx + cw, bottom: cy + 56 + 420 };
        card(buf, w, h, panel, false, false);
        if quar.is_empty() {
            gdi_text(dc, "Карантин пуст. Файлы попадут сюда после обнаружения угроз.",
                RECT { left: panel.left + 24, top: panel.top + 24, right: panel.right - 24, bottom: panel.top + 80 },
                colorref(0x8A8A8A), 14, FW_NORMAL, DT_LEFT | DT_WORDBREAK);
            return;
        }
        let mut y = panel.top + 16;
        for (id, original_path, detections, _date) in quar.iter().take(12) {
            let row = RECT { left: panel.left + 16, top: y, right: panel.right - 16, bottom: y + 52 };
            fill_rrect_into(buf, w, h, &row, 10, col(0x101010));
            gdi_text(dc, original_path,
                RECT { left: row.left + 14, top: row.top + 6, right: row.right - 260, bottom: row.top + 28 },
                colorref(0xFFFFFF), 13, FW_SEMIBOLD, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);
            gdi_text(dc, &format!("{} · {}", detections, id),
                RECT { left: row.left + 14, top: row.top + 26, right: row.right - 260, bottom: row.top + 48 },
                colorref(0x8A8A8A), 12, FW_NORMAL, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);
            let rb = RECT { left: row.right - 230, top: row.top + 10, right: row.right - 120, bottom: row.bottom - 10 };
            let db = RECT { left: row.right - 110, top: row.top + 10, right: row.right - 14, bottom: row.bottom - 10 };
            fill_rrect_into(buf, w, h, &rb, 8, col(0x0A2E66));
            stroke_rrect_into(buf, w, h, &rb, 8, col(0x0066FF));
            gdi_text(dc, "Восстановить", RECT { left: rb.left, top: rb.top, right: rb.right, bottom: rb.bottom },
                colorref(0xFFFFFF), 12, FW_SEMIBOLD, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
            fill_rrect_into(buf, w, h, &db, 8, col(0x1A1A1A));
            stroke_rrect_into(buf, w, h, &db, 8, col(0x333333));
            gdi_text(dc, "Удалить", RECT { left: db.left, top: db.top, right: db.right, bottom: db.bottom },
                colorref(0xFFFFFF), 12, FW_SEMIBOLD, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
            y += 60;
        }
    }

    fn paint_history(buf: &mut [Rgba], w: i32, h: i32, dc: HDC, cx: i32, cy: i32, cw: i32,
        hist: &[crate::history::Event]) {
        gdi_text(dc, "История", RECT { left: cx, top: cy, right: cx + cw, bottom: cy + 40 },
            colorref(0xFFFFFF), 26, FW_BOLD, DT_LEFT | DT_VCENTER | DT_SINGLELINE);
        let panel = RECT { left: cx, top: cy + 56, right: cx + cw, bottom: cy + 56 + 420 };
        card(buf, w, h, panel, false, false);
        if hist.is_empty() {
            gdi_text(dc, "История пуста.",
                RECT { left: panel.left + 24, top: panel.top + 24, right: panel.right - 24, bottom: panel.top + 60 },
                colorref(0x8A8A8A), 14, FW_NORMAL, DT_LEFT | DT_VCENTER | DT_SINGLELINE);
            return;
        }
        let mut y = panel.top + 14;
        for ev in hist.iter().rev().take(14) {
            let row = RECT { left: panel.left + 16, top: y, right: panel.right - 16, bottom: y + 36 };
            fill_rrect_into(buf, w, h, &row, 8, col(0x101010));
            let badge_col = match ev.action.as_str() {
                "blocked" | "quarantined" => 0xFF3333u32,
                "alert" => 0x0066FFu32,
                _ => 0x5A5A5Au32,
            };
            let dot = RECT { left: row.left + 12, top: row.top + 12, right: row.left + 24, bottom: row.top + 24 };
            fill_rrect_into(buf, w, h, &dot, 6, col(badge_col));
            let when = crate::timeutil::format_iso(ev.ts);
            gdi_text(dc, &format!("{}  {}", when, ev.kind),
                RECT { left: row.left + 34, top: row.top, right: row.left + 34 + 340, bottom: row.bottom },
                colorref(0xC8C8C8), 12, FW_NORMAL, DT_LEFT | DT_VCENTER | DT_SINGLELINE);
            gdi_text(dc, &ev.path,
                RECT { left: row.left + 34 + 350, top: row.top, right: row.right - 14, bottom: row.bottom },
                colorref(0xFFFFFF), 12, FW_NORMAL, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);
            y += 42;
        }
    }

    fn settings_total_height() -> i32 {
        let mut total = 28;
        let mut last = "";
        for def in crate::config::SETTINGS.iter() {
            if def.group != last {
                last = def.group;
                total += 30;
            }
            total += 46;
        }
        total
    }

    fn paint_settings(buf: &mut [Rgba], w: i32, h: i32, dc: HDC, cx: i32, cy: i32, cw: i32,
        prefs: &[bool], hov_set: i32, down_set: i32, scroll_set: i32) {
        gdi_text(dc, "Настройки", RECT { left: cx, top: cy, right: cx + cw, bottom: cy + 40 },
            colorref(0xFFFFFF), 26, FW_BOLD, DT_LEFT | DT_VCENTER | DT_SINGLELINE);
        gdi_text(dc, "Включайте только нужные компоненты — лишнее можно выключить одним переключателем.",
            RECT { left: cx, top: cy + 38, right: cx + cw, bottom: cy + 62 },
            colorref(0x8A8A8A), 13, FW_NORMAL, DT_LEFT | DT_VCENTER | DT_SINGLELINE);
        let panel = RECT { left: cx, top: cy + 78, right: cx + cw, bottom: cy + 78 + 460 };
        card(buf, w, h, panel, false, false);
        let mut y = panel.top + 14 - scroll_set;
        let mut idx: i32 = 0;
        let mut last_group = "";
        for def in crate::config::SETTINGS.iter() {
            if def.group != last_group {
                last_group = def.group;
                if y + 30 >= panel.top && y < panel.bottom {
                    gdi_text(dc, &format!("— {} —", def.group),
                        RECT { left: panel.left + 20, top: y, right: panel.right - 20, bottom: y + 26 },
                        colorref(0x0066FF), 12, FW_BOLD, DT_LEFT | DT_VCENTER | DT_SINGLELINE);
                }
                y += 30;
            }
            let row_h = 46;
            if y + row_h > panel.top && y < panel.bottom {
                let row = RECT { left: panel.left + 14, top: y, right: panel.right - 14, bottom: y + row_h };
                if hov_set == idx {
                    fill_rrect_into(buf, w, h, &row, 10, col(0x141414));
                }
                let on = pref_in(prefs, def.key);
                gdi_text(dc, def.label,
                    RECT { left: row.left + 16, top: row.top + 4, right: row.right - 110, bottom: row.top + 26 },
                    colorref(0xFFFFFF), 14, FW_SEMIBOLD, DT_LEFT | DT_VCENTER | DT_SINGLELINE);
                let desc = if def.key == "tray_autostart" && on {
                    format!("{} · автозапуск включён", def.desc)
                } else {
                    def.desc.to_string()
                };
                gdi_text(dc, &desc,
                    RECT { left: row.left + 16, top: row.top + 24, right: row.right - 110, bottom: row.top + 42 },
                    colorref(0x8A8A8A), 11, FW_NORMAL, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);
                let sw = RECT { left: row.right - 70, top: row.top + 10, right: row.right - 70 + 52, bottom: row.top + 10 + 26 };
                let track = if on { col(0x0066FF) } else { col(0x2A2A2A) };
                fill_rrect_into(buf, w, h, &sw, 13, track);
                let knob_x = if on { sw.right - 24 } else { sw.left + 3 };
                let knob = RECT { left: knob_x, top: sw.top + 3, right: knob_x + 20, bottom: sw.bottom - 3 };
                let kc = if down_set == idx && hov_set == idx { col(0xD8D8D8) } else { col(0xFFFFFF) };
                fill_rrect_into(buf, w, h, &knob, 10, kc);
            }
            y += row_h;
            idx += 1;
        }
        // scrollbar
        let total_h = settings_total_height();
        let view_h = panel.bottom - panel.top;
        if total_h > view_h {
            let thumb_h = (((view_h as f64) * (view_h as f64 / total_h as f64)) as i32).max(30);
            let max_scroll = total_h - view_h;
            let frac = if max_scroll > 0 { scroll_set as f64 / max_scroll as f64 } else { 0.0 };
            let thumb_y = panel.top + 8 + ((view_h - 16 - thumb_h) as f64 * frac) as i32;
            let track = RECT { left: panel.right - 10, top: panel.top + 8, right: panel.right - 4, bottom: panel.bottom - 8 };
            fill_rrect_into(buf, w, h, &track, 3, col(0x1A1A1A));
            let thumb = RECT { left: panel.right - 10, top: thumb_y.max(panel.top + 8), right: panel.right - 4, bottom: thumb_y + thumb_h };
            fill_rrect_into(buf, w, h, &thumb, 3, col(0x0066FF));
        }
    }

    fn paint_help(buf: &mut [Rgba], w: i32, h: i32, dc: HDC, cx: i32, cy: i32, cw: i32) {
        gdi_text(dc, "Справка", RECT { left: cx, top: cy, right: cx + cw, bottom: cy + 40 },
            colorref(0xFFFFFF), 26, FW_BOLD, DT_LEFT | DT_VCENTER | DT_SINGLELINE);
        let panel = RECT { left: cx, top: cy + 56, right: cx + cw, bottom: cy + 56 + 460 };
        card(buf, w, h, panel, false, false);
        let lines: Vec<String> = vec![
            "Aether — антивирус с несколькими независимыми движками.".into(),
            "".into(),
            "Движки: сигнатурная база, эвристика, глубокий анализ PE,".into(),
            "нейросеть (дополнительный слой), YARA-правила и ClamAV-совместимые базы (hdb/hsb/ndb).".into(),
            "".into(),
            "• Нейросеть не заменяет сигнатуры: это ещё один сигнал тревоги.".into(),
            "• Отключайте ненужные модули в Настройках, чтобы снизить нагрузку.".into(),
            "• Автозапуск добавляет Aether в раздел Run текущего пользователя.".into(),
            "• Трей: правый клик — открыть, сканировать, настройки, выход.".into(),
            "• Закрытие окна сворачивает приложение в трей.".into(),
            "".into(),
            "Командная строка: aether scan <путь> · aether settings · aether engines".into(),
            "aether standards · aether nn info · aether app · aether --tray".into(),
            "".into(),
            "Пользовательские YARA-правила: папка yara/ рядом с данными приложения.".into(),
            "ClamAV-базы: data/engines/clamav/ (*.hdb, *.hsb, *.ndb).".into(),
            "".into(),
            "Внимание: this is a small open-source project, not a certified".into(),
            "commercial product. Проверяйте подозрительные файлы дополнительно.".into(),
        ];
        let mut y = panel.top + 18;
        for ln in lines.iter() {
            gdi_text(dc, ln,
                RECT { left: panel.left + 22, top: y, right: panel.right - 22, bottom: y + 22 },
                colorref(0xC8C8C8), 13, FW_NORMAL, DT_LEFT | DT_VCENTER | DT_SINGLELINE);
            y += 22;
        }
        gdi_text(dc, &format!("Aether v{} · https://github.com/keelspar/Aether", env!("CARGO_PKG_VERSION")),
            RECT { left: panel.left + 22, top: panel.bottom - 40, right: panel.right - 22, bottom: panel.bottom - 14 },
            colorref(0x6A6A6A), 11, FW_NORMAL, DT_LEFT | DT_VCENTER | DT_SINGLELINE);
    }

    // ---------------- hit testing (mirrors paint layout) ----------------

    fn low16(v: i32) -> i32 {
        let u = (v & 0xFFFF) as u16;
        u as i16 as i32
    }

    fn nav_hit(x: i32, y: i32) -> Option<usize> {
        let nav_top = 96;
        let item_h = 36;
        let gap = 4;
        for i in 0..NAV_ITEMS.len() {
            let yy = nav_top + (i as i32) * (item_h + gap);
            if x >= 12 && x < NAV_W - 12 && y >= yy && y < yy + item_h {
                return Some(i);
            }
        }
        None
    }

    fn settings_panel_rect(client_w: i32) -> RECT {
        let cx = NAV_W + PAD;
        let cw = client_w - NAV_W - 2 * PAD;
        RECT { left: cx, top: PAD + 78, right: cx + cw, bottom: PAD + 78 + 460 }
    }

    fn settings_hit(x: i32, y: i32, client_w: i32) -> Option<i32> {
        let panel = settings_panel_rect(client_w);
        let scroll = with_state(|st| st.scroll_set);
        let mut yy = panel.top + 14 - scroll;
        let mut idx: i32 = 0;
        let mut last = "";
        for def in crate::config::SETTINGS.iter() {
            if def.group != last {
                last = def.group;
                yy += 30;
            }
            let row_h = 46;
            if x >= panel.left + 14 && x < panel.right - 14 && y >= yy && y < yy + row_h {
                return Some(idx);
            }
            yy += row_h;
            idx += 1;
        }
        None
    }

    fn settings_max_scroll() -> i32 {
        (settings_total_height() - 460).max(0)
    }

    fn quick_card_hit(x: i32, y: i32, client_w: i32) -> Option<i32> {
        let cx = NAV_W + PAD;
        let cy = PAD;
        let cw = client_w - NAV_W - 2 * PAD;
        let qy = cy + 78 + 150 + 18 + 52;
        let targets = quick_targets();
        let card_w = (cw - 20) / 3;
        for (i, _) in targets.iter().enumerate() {
            let x0 = cx + (i as i32) * (card_w + 10);
            if x >= x0 && x < x0 + card_w && y >= qy && y < qy + 104 {
                return Some(i as i32);
            }
        }
        None
    }

    #[derive(Clone, Copy, PartialEq)]
    enum ScanHit { Target(usize), ScanDownloads, Cancel }

    fn scan_button_hit(x: i32, y: i32, client_w: i32) -> Option<ScanHit> {
        let cx = NAV_W + PAD;
        let cy = PAD;
        let cw = client_w - NAV_W - 2 * PAD;
        let by = cy + 56;
        let targets = quick_targets();
        let mut xx = cx;
        for (i, _) in targets.iter().enumerate() {
            if x >= xx && x < xx + 244 && y >= by && y < by + 42 {
                return Some(ScanHit::Target(i));
            }
            xx += 244 + 10;
        }
        let panel_top = by + 62;
        let btn = RECT { left: cx + 26, top: panel_top + 110, right: cx + 26 + 250, bottom: panel_top + 110 + 48 };
        if x >= btn.left && x < btn.right && y >= btn.top && y < btn.bottom {
            return Some(ScanHit::ScanDownloads);
        }
        let panel = RECT { left: cx, top: panel_top, right: cx + cw, bottom: panel_top + 320 };
        let cbtn = RECT { left: panel.left + 26, top: panel.bottom - 84, right: panel.left + 26 + 210, bottom: panel.bottom - 84 + 46 };
        if x >= cbtn.left && x < cbtn.right && y >= cbtn.top && y < cbtn.bottom {
            return Some(ScanHit::Cancel);
        }
        None
    }

    fn quarantine_buttons_hit(x: i32, y: i32, client_w: i32) -> Option<(usize, bool)> {
        let cx = NAV_W + PAD;
        let cy = PAD;
        let cw = client_w - NAV_W - 2 * PAD;
        let panel = RECT { left: cx, top: cy + 56, right: cx + cw, bottom: cy + 56 + 420 };
        let quar = with_state(|st| st.quar.clone());
        let mut y0 = panel.top + 16;
        for (i, _) in quar.iter().take(12).enumerate() {
            let row = RECT { left: panel.left + 16, top: y0, right: panel.right - 16, bottom: y0 + 52 };
            let rb = RECT { left: row.right - 230, top: row.top + 10, right: row.right - 120, bottom: row.bottom - 10 };
            let db = RECT { left: row.right - 110, top: row.top + 10, right: row.right - 14, bottom: row.bottom - 10 };
            if x >= rb.left && x < rb.right && y >= rb.top && y < rb.bottom {
                return Some((i, true));
            }
            if x >= db.left && x < db.right && y >= db.top && y < db.bottom {
                return Some((i, false));
            }
            y0 += 60;
        }
        None
    }

    // ---------------- window procedure ----------------

    fn client_rect(hwnd: HWND) -> RECT {
        let mut rc = RECT { left: 0, top: 0, right: 0, bottom: 0 };
        unsafe { GetClientRect(hwnd, &mut rc); }
        rc
    }

    fn msg_box(hwnd: HWND, text: &str, icon_error: bool) {
        let t = wide(text);
        let c = wide("Aether");
        let flags = MB_OK | MB_TOPMOST | if icon_error { MB_ICONERROR } else { MB_ICONINFORMATION };
        unsafe { MessageBoxW(hwnd, t.as_ptr(), c.as_ptr(), flags); }
    }

    extern "system" fn wnd_proc(hwnd: HWND, msg: UINT, w: WPARAM, l: LPARAM) -> LRESULT {
        // A panic anywhere in message handling must never take the tray
        // process down (unwinding across an FFI boundary aborts it).
        match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            wnd_proc_inner(hwnd, msg, w, l)
        })) {
            Ok(r) => r,
            Err(_) => unsafe { DefWindowProcW(hwnd, msg, w, l) },
        }
    }

    fn wnd_proc_inner(hwnd: HWND, msg: UINT, w: WPARAM, l: LPARAM) -> LRESULT {
        match msg {
            WM_CREATE => 0,
            WM_PAINT => {
                paint(hwnd);
                0
            }
            WM_ERASEBKGND => 1,
            WM_TIMER => {
                if w == ID_TIMER_ANIM {
                    let page = with_state(|st| {
                        st.blink = !st.blink;
                        st.page
                    });
                    if page == 1 {
                        unsafe { InvalidateRect(hwnd, std::ptr::null(), 0); }
                    }
                } else if w == ID_TIMER_STATE {
                    maybe_refresh_caches();
                    if LOLBIN_TICK.fetch_add(1, Ordering::SeqCst) % 5 == 4 {
                        lolbin_check_tick();
                    }
                    unsafe { InvalidateRect(hwnd, std::ptr::null(), 0); }
                }
                0
            }
            WM_MOUSEMOVE => {
                let x = low16(l as i32);
                let y = low16((l as i32) >> 16);
                let client = client_rect(hwnd);
                let page = with_state(|st| st.page);
                let mut changed = false;
                with_state(|st| {
                    let nh = nav_hit(x, y).map(|i| i as i32).unwrap_or(-1);
                    if st.hov_nav != nh { st.hov_nav = nh; changed = true; }
                    if page == 4 {
                        let sh = settings_hit(x, y, client.w()).unwrap_or(-1);
                        if st.hov_set != sh { st.hov_set = sh; changed = true; }
                    } else if st.hov_set != -1 {
                        st.hov_set = -1; changed = true;
                    }
                    if page == 0 {
                        let qc = quick_card_hit(x, y, client.w()).unwrap_or(-1);
                        if st.hov_card != qc { st.hov_card = qc; changed = true; }
                    } else if st.hov_card != -1 {
                        st.hov_card = -1; changed = true;
                    }
                });
                if changed {
                    unsafe { InvalidateRect(hwnd, std::ptr::null(), 0); }
                }
                let over = with_state(|st| st.hov_nav >= 0 || st.hov_set >= 0 || st.hov_card >= 0);
                if over {
                    unsafe {
                        let hand = LoadCursorW(std::ptr::null_mut(), 32649usize as LPCWSTR);
                        SetCursor(hand);
                    }
                }
                0
            }
            WM_LBUTTONDOWN => {
                let x = low16(l as i32);
                let y = low16((l as i32) >> 16);
                let client = client_rect(hwnd);
                if with_state(|st| st.page) == 4 {
                    if let Some(idx) = settings_hit(x, y, client.w()) {
                        with_state(|st| st.down_set = idx);
                        unsafe { InvalidateRect(hwnd, std::ptr::null(), 0); }
                    }
                }
                0
            }
            WM_LBUTTONUP => {
                let x = low16(l as i32);
                let y = low16((l as i32) >> 16);
                let client = client_rect(hwnd);
                if let Some(i) = nav_hit(x, y) {
                    with_state(|st| { st.page = i; st.down_set = -1; });
                    unsafe { InvalidateRect(hwnd, std::ptr::null(), 0); }
                    return 0;
                }
                let page = with_state(|st| st.page);
                match page {
                    0 => {
                        if let Some(idx) = quick_card_hit(x, y, client.w()) {
                            let targets = quick_targets();
                            if let Some((_, p)) = targets.get(idx as usize) {
                                let p = p.clone();
                                with_state(|st| st.page = 1);
                                start_scan(vec![p]);
                                unsafe { InvalidateRect(hwnd, std::ptr::null(), 0); }
                            }
                        }
                    }
                    1 => {
                        match scan_button_hit(x, y, client.w()) {
                            Some(ScanHit::Target(idx)) => {
                                let targets = quick_targets();
                                if let Some((_, p)) = targets.get(idx) {
                                    start_scan(vec![p.clone()]);
                                }
                            }
                            Some(ScanHit::ScanDownloads) => {
                                let targets = quick_targets();
                                if let Some((_, p)) = targets.first() {
                                    start_scan(vec![p.clone()]);
                                } else {
                                    msg_box(hwnd, "Папка Downloads не найдена (нет USERPROFILE).", true);
                                }
                            }
                            Some(ScanHit::Cancel) => {
                                with_state(|st| {
                                    if let Some(s) = &mut st.scan {
                                        if !s.done { s.cancelled = true; }
                                    }
                                });
                            }
                            None => {}
                        }
                    }
                    2 => {
                        if let Some((idx, is_restore)) = quarantine_buttons_hit(x, y, client.w()) {
                            let id = with_state(|st| {
                                st.quar.get(idx).map(|q| q.0.clone())
                            });
                            if let Some(id) = id {
                                if is_restore {
                                    match crate::quarantine::restore(&id) {
                                        Ok(_) => msg_box(hwnd, "Файл восстановлен из карантина.", false),
                                        Err(e) => msg_box(hwnd, &format!("Не удалось восстановить:\n{}", e), true),
                                    }
                                } else {
                                    let _ = crate::quarantine::delete_entry(&id);
                                }
                                with_state(|st| st.quar_ts = 0);
                                unsafe { InvalidateRect(hwnd, std::ptr::null(), 0); }
                            }
                        }
                    }
                    4 => {
                        let hit = settings_hit(x, y, client.w());
                        with_state(|st| st.down_set = -1);
                        if let Some(idx) = hit {
                            let defs = crate::config::SETTINGS;
                            if idx >= 0 && (idx as usize) < defs.len() {
                                let def = &defs[idx as usize];
                                let cur = crate::config::pref(def.key);
                                let next = !cur;
                                if def.key == "tray_autostart" {
                                    match set_autostart(next) {
                                        Ok(()) => { let _ = crate::config::set_pref(def.key, next); }
                                        Err(e) => {
                                            msg_box(hwnd, &format!(
                                                "Не удалось {} автозапуск:\n{}",
                                                if next { "включить" } else { "выключить" }, e), true);
                                        }
                                    }
                                } else {
                                    let _ = crate::config::set_pref(def.key, next);
                                }
                                with_state(|st| st.prefs_ts = 0);
                                unsafe { InvalidateRect(hwnd, std::ptr::null(), 0); }
                            }
                        }
                    }
                    _ => {}
                }
                0
            }
            WM_LBUTTONDBLCLK => {
                if with_state(|st| st.page) == 0 {
                    let targets = quick_targets();
                    if let Some((_, p)) = targets.first() {
                        let p = p.clone();
                        with_state(|st| st.page = 1);
                        start_scan(vec![p]);
                    }
                }
                0
            }
            WM_MOUSEWHEEL => {
                if with_state(|st| st.page) == 4 {
                    let delta = ((w >> 16) & 0xFFFF) as u16 as i16 as i32;
                    let steps = delta / 120;
                    with_state(|st| {
                        let max_scroll = settings_max_scroll();
                        st.scroll_set = (st.scroll_set - steps * 60).clamp(0, max_scroll);
                    });
                    unsafe { InvalidateRect(hwnd, std::ptr::null(), 0); }
                }
                0
            }
            WM_SETCURSOR => {
                let over = with_state(|st| st.hov_nav >= 0 || st.hov_set >= 0 || st.hov_card >= 0);
                if over {
                    unsafe {
                        let hand = LoadCursorW(std::ptr::null_mut(), 32649usize as LPCWSTR);
                        SetCursor(hand);
                    }
                }
                0
            }
            WM_RBUTTONUP => {
                let mut pt = POINT { x: low16(l as i32), y: low16((l as i32) >> 16) };
                unsafe { ClientToScreen(hwnd, &mut pt); }
                show_context_menu_at(hwnd, pt.x, pt.y);
                0
            }
            WM_CONTEXTMENU => {
                let x = low16(l as i32);
                let y = low16((l as i32) >> 16);
                show_context_menu_at(hwnd, x, y);
                0
            }
            WM_CLIPBOARDUPDATE => {
                on_clipboard_update(hwnd);
                0
            }
            WM_USER_TRAY => {
                handle_tray_message(w, l);
                0
            }
            WM_CLOSE => {
                if TRAY_VISIBLE.load(Ordering::SeqCst) {
                    hide_main_window();
                } else {
                    unsafe { DestroyWindow(hwnd); }
                }
                0
            }
            WM_SYSCOMMAND => {
                if w == SC_MINIMIZE {
                    hide_main_window();
                    0
                } else {
                    unsafe { DefWindowProcW(hwnd, msg, w, l) }
                }
            }
            WM_DESTROY => {
                unsafe {
                    KillTimer(hwnd, ID_TIMER_ANIM);
                    KillTimer(hwnd, ID_TIMER_STATE);
                }
                tray_delete(hwnd);
                unsafe { PostQuitMessage(0); }
                0
            }
            _ => unsafe { DefWindowProcW(hwnd, msg, w, l) },
        }
    }

    fn show_context_menu_at(hwnd: HWND, x: i32, y: i32) {
        unsafe {
            let menu = CreatePopupMenu();
            if menu.is_null() { return; }
            let items: [(UINT, usize, &str); 5] = [
                (MF_STRING, 1001, "Открыть Aether"),
                (MF_STRING, 1002, "Сканировать Downloads"),
                (MF_STRING, 1004, "Настройки"),
                (MF_STRING, 1003, "Показать / скрыть иконку в трее"),
                (MF_STRING, 1005, "Выход"),
            ];
            for (i, (flags, id, text)) in items.iter().enumerate() {
                if i == 3 {
                    AppendMenuW(menu, MF_SEPARATOR, 0, std::ptr::null());
                }
                let wt = wide(text);
                AppendMenuW(menu, *flags, *id, wt.as_ptr());
            }
            SetForegroundWindow(hwnd);
            let cmd = TrackPopupMenu(menu, TPM_RIGHTBUTTON | TPM_RETURNCMD, x, y, 0, std::ptr::null_mut(), 0);
            DestroyMenu(menu);
            handle_tray_command(cmd as i32, hwnd);
        }
    }

    fn handle_tray_command(cmd: i32, hwnd: HWND) {
        match cmd {
            1001 => {
                show_main_window();
                with_state(|st| st.page = 0);
            }
            1002 => {
                show_main_window();
                let targets = quick_targets();
                if let Some((_, p)) = targets.first() {
                    let p = p.clone();
                    with_state(|st| st.page = 1);
                    start_scan(vec![p]);
                }
            }
            1003 => {
                toggle_tray_visibility();
            }
            1004 => {
                show_main_window();
                with_state(|st| st.page = 4);
            }
            1005 => {
                unsafe { DestroyWindow(hwnd); }
            }
            _ => {}
        }
        unsafe { InvalidateRect(hwnd, std::ptr::null(), 0); }
    }

    fn handle_tray_message(_w: WPARAM, l: LPARAM) {
        let evt = (l as u32) & 0xFFFF;
        const WM_LBUTTONUP_M: u32 = 0x0202;
        const WM_RBUTTONUP_M: u32 = 0x0205;
        const WM_LBUTTONDBLCLK_M: u32 = 0x0203;
        match evt {
            WM_LBUTTONDBLCLK_M | WM_LBUTTONUP_M => {
                show_main_window();
            }
            WM_RBUTTONUP_M => {
                let hw = hwnd_main();
                if !hw.is_null() {
                    let mut pt = POINT { x: 0, y: 0 };
                    unsafe { GetCursorPos(&mut pt); }
                    show_context_menu_at(hw, pt.x, pt.y);
                }
            }
            _ => {}
        }
    }

    fn create_main_window(tray_only: bool) -> Option<HWND> {
        unsafe {
            let hinst = GetModuleHandleW(std::ptr::null());
            let class_name = wide("AetherMainWindow");
            let wc = WNDCLASSW {
                style: CS_HREDRAW | CS_VREDRAW,
                lpfn_wnd_proc: Some(wnd_proc),
                cb_cls_extra: 0,
                cb_wnd_extra: 0,
                h_instance: hinst,
                h_icon: icon_handle(),
                h_cursor: LoadCursorW(std::ptr::null_mut(), 32649usize as LPCWSTR),
                h_brushed: CreateSolidBrush(C_BG),
                lpsz_menu_name: std::ptr::null(),
                lpsz_class_name: class_name.as_ptr(),
            };
            let _ = RegisterClassW(&wc);
            let title = wide("Aether");
            let hwnd = CreateWindowExW(
                0, class_name.as_ptr(), title.as_ptr(),
                WS_OVERLAPPEDWINDOW | WS_VISIBLE | WS_CLIPCHILDREN,
                CW_USEDEFAULT, CW_USEDEFAULT, 1060, 720,
                std::ptr::null_mut(), std::ptr::null_mut(), hinst, std::ptr::null_mut(),
            );
            if hwnd.is_null() { return None; }
            set_hwnd_main(hwnd);
            let _ = tray_add(hwnd);
            let _ = AddClipboardFormatListener(hwnd);
            if tray_only {
                ShowWindow(hwnd, SW_HIDE);
            } else {
                ShowWindow(hwnd, SW_SHOWNORMAL);
            }
            UpdateWindow(hwnd);
            Some(hwnd)
        }
    }

    fn message_loop() -> ExitCode {
        let mut msg = MSG {
            hwnd: std::ptr::null_mut(), message: 0, w_param: 0, l_param: 0,
            time: 0, pt: POINT { x: 0, y: 0 }, l_private: 0,
        };
        loop {
            let r = unsafe { GetMessageW(&mut msg, std::ptr::null_mut(), 0, 0) };
            if r == 0 || r == -1 { break; }
            unsafe {
                TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
        }
        ExitCode::from(0)
    }


    // ---------------- realtime protection: native watcher / clipboard / LOLBins / game mode / service ----------------

    static WATCH_STOP: AtomicBool = AtomicBool::new(false);
    static SERVICE_STOP: AtomicBool = AtomicBool::new(false);
    static SERVICE_HANDLE: std::sync::Mutex<usize> = std::sync::Mutex::new(0);
    static LOLBIN_SEEN: std::sync::OnceLock<std::sync::Mutex<std::collections::HashSet<u32>>> =
        std::sync::OnceLock::new();
    static LOLBIN_TICK: AtomicU32 = AtomicU32::new(0);
    static LAST_CLIP: std::sync::Mutex<String> = std::sync::Mutex::new(String::new());

    fn game_mode_active() -> bool {
        if !crate::config::pref("game_mode") {
            return false;
        }
        unsafe {
            let fg = GetForegroundWindow();
            if fg.is_null() || fg == hwnd_main() {
                return false;
            }
            let mut wr = RECT { left: 0, top: 0, right: 0, bottom: 0 };
            if GetWindowRect(fg, &mut wr) == 0 {
                return false;
            }
            let mon = MonitorFromWindow(fg, MONITOR_DEFAULTTOPRIMARY);
            if mon.is_null() {
                return false;
            }
            let zero_rect = RECT { left: 0, top: 0, right: 0, bottom: 0 };
            let mut mi = MONITORINFO {
                cb_size: std::mem::size_of::<MONITORINFO>() as DWORD,
                rc_monitor: zero_rect,
                rc_work: zero_rect,
                dw_flags: 0,
            };
            if GetMonitorInfoW(mon, &mut mi) == 0 {
                return false;
            }
            let m = &mi.rc_monitor;
            let covers = wr.left <= m.left + 4
                && wr.top <= m.top + 4
                && wr.right >= m.right - 4
                && wr.bottom >= m.bottom - 4;
            if !covers {
                return false;
            }
            let mut cls = [0u16; 128];
            let n = GetClassNameW(fg, cls.as_mut_ptr(), 128);
            if n > 0 {
                let name = String::from_utf16_lossy(&cls[..n as usize]);
                if matches!(name.as_str(), "Shell_TrayWnd" | "Progman" | "WorkerW" | "DV2ControlHost") {
                    return false;
                }
            }
            true
        }
    }

    fn start_native_watchers() {
        WATCH_STOP.store(false, Ordering::SeqCst);
        for (_, dir) in quick_targets() {
            let root = dir.clone();
            std::thread::spawn(move || watch_dir_loop(root));
        }
    }

    fn stop_native_watchers() {
        WATCH_STOP.store(true, Ordering::SeqCst);
    }

    fn watch_dir_loop(root: PathBuf) {
        let root_w = wide(&root.to_string_lossy());
        let hfile = unsafe {
            CreateFileW(
                root_w.as_ptr(),
                FILE_LIST_DIRECTORY,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                std::ptr::null_mut(),
                OPEN_EXISTING,
                FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OVERLAPPED,
                std::ptr::null_mut(),
            )
        };
        if hfile.is_null() || hfile == INVALID_HANDLE_VALUE {
            return;
        }
        let event = unsafe { CreateEventW(std::ptr::null_mut(), 1, 0, std::ptr::null()) };
        let mut buf = vec![0u8; 64 * 1024];
        while !WATCH_STOP.load(Ordering::SeqCst) {
            let mut ov: OVERLAPPED = unsafe { std::mem::zeroed() };
            ov.h_event = event;
            let ok = unsafe {
                ReadDirectoryChangesW(
                    hfile,
                    buf.as_mut_ptr() as *mut core::ffi::c_void,
                    buf.len() as DWORD,
                    1,
                    FILE_NOTIFY_CHANGE_FILE_NAME
                        | FILE_NOTIFY_CHANGE_SIZE
                        | FILE_NOTIFY_CHANGE_LAST_WRITE,
                    std::ptr::null_mut(),
                    &mut ov,
                    std::ptr::null_mut(),
                )
            };
            if ok == 0 {
                break;
            }
            let w = unsafe { WaitForSingleObject(event, 1000) };
            if w == WAIT_TIMEOUT {
                continue;
            }
            if w != WAIT_OBJECT_0 {
                break;
            }
            let mut bytes: DWORD = 0;
            let ok2 = unsafe { GetOverlappedResult(hfile, &ov, &mut bytes, 0) };
            if ok2 == 0 || bytes == 0 {
                continue;
            }
            let total = bytes as usize;
            let mut paths: Vec<PathBuf> = Vec::new();
            let mut off = 0usize;
            while off + 12 <= total {
                let next = u32::from_ne_bytes(
                    buf[off..off + 4].try_into().unwrap_or([0; 4]),
                ) as usize;
                let action = u32::from_ne_bytes(
                    buf[off + 4..off + 8].try_into().unwrap_or([0; 4]),
                );
                let name_len = u32::from_ne_bytes(
                    buf[off + 8..off + 12].try_into().unwrap_or([0; 4]),
                ) as usize;
                if (action == 1 || action == 3 || action == 5)
                    && off + 12 + name_len <= total
                    && name_len >= 2
                {
                    let mut units: Vec<u16> = Vec::with_capacity(name_len / 2);
                    let mut i = off + 12;
                    while i + 1 < off + 12 + name_len {
                        units.push(u16::from_ne_bytes([buf[i], buf[i + 1]]));
                        i += 2;
                    }
                    let name = String::from_utf16_lossy(&units);
                    if !name.is_empty() {
                        paths.push(root.join(name));
                    }
                }
                if next == 0 {
                    break;
                }
                off += next;
            }
            if paths.is_empty() {
                continue;
            }
            std::thread::sleep(std::time::Duration::from_millis(700));
            process_watch_batch(paths);
        }
        unsafe {
            CloseHandle(hfile);
            if !event.is_null() {
                CloseHandle(event);
            }
        }
    }

    fn process_watch_batch(paths: Vec<PathBuf>) {
        if !crate::config::pref("realtime_watch") {
            return;
        }
        if game_mode_active() {
            return;
        }
        let db = match load_db() {
            Ok(d) => d,
            Err(_) => return,
        };
        let guard = crate::self_protection::TamperGuard::new();
        let opts = scan_options_from_prefs();
        let mut seen: Vec<PathBuf> = Vec::new();
        for p in paths {
            if seen.contains(&p) {
                continue;
            }
            seen.push(p.clone());
            if !p.is_file() || crate::scanner::is_protected_path(&p) {
                continue;
            }
            let results = crate::scanner::scan_path(&p, &db, &opts, &guard);
            for r in &results {
                if r.status == crate::scanner::ScanStatus::Clean
                    || r.status == crate::scanner::ScanStatus::Skipped
                {
                    continue;
                }
                let infected = r.status == crate::scanner::ScanStatus::Infected;
                let detail = r.detections.join("; ");
                let action = if infected { "quarantined" } else { "alert" };
                if infected {
                    let _ = crate::quarantine::quarantine_file(&r.path, &r.sha256, &r.detections);
                }
                crate::history::record("watch", &r.path.to_string_lossy(), &detail, action);
                let hw = hwnd_main();
                if !hw.is_null() {
                    tray_balloon(
                        hw,
                        "Aether: обнаружена угроза",
                        &format!("{} — {}", r.path.display(), detail),
                    );
                }
            }
        }
    }

    fn read_clipboard_text(hwnd: HWND) -> Option<String> {
        unsafe {
            if OpenClipboard(hwnd) == 0 {
                return None;
            }
            let h = GetClipboardData(CF_UNICODETEXT);
            if h.is_null() {
                CloseClipboard();
                return None;
            }
            let ptr = GlobalLock(h);
            if ptr.is_null() {
                CloseClipboard();
                return None;
            }
            let size = GlobalSize(h);
            let count = size / 2;
            let slice = std::slice::from_raw_parts(ptr as *const u16, count);
            let end = slice.iter().position(|&c| c == 0).unwrap_or(slice.len());
            let text = String::from_utf16_lossy(&slice[..end]);
            GlobalUnlock(h);
            CloseClipboard();
            Some(text)
        }
    }

    fn is_crypto_token(t: &str) -> bool {
        let alnum = t.chars().all(|c| c.is_ascii_alphanumeric());
        if !alnum {
            return false;
        }
        if t.len() == 42 && t.starts_with("0x") && t[2..].chars().all(|c| c.is_ascii_hexdigit()) {
            return true; // ETH / EVM
        }
        if (42..=62).contains(&t.len()) && (t.starts_with("bc1q") || t.starts_with("bc1p")) {
            return true; // BTC bech32/taproot
        }
        if (26..=35).contains(&t.len())
            && (t.starts_with('1') || t.starts_with('3'))
            && !t.contains(['0', 'O', 'I', 'l'])
        {
            return true; // BTC legacy base58
        }
        if t.len() == 34 && t.starts_with('T') {
            return true; // TRON
        }
        false
    }

    fn looks_like_crypto_address(s: &str) -> bool {
        s.split_whitespace()
            .map(|tok| tok.trim_matches(|c: char| !c.is_ascii_alphanumeric() && c != ':'))
            .any(is_crypto_token)
    }

    fn on_clipboard_update(hwnd: HWND) {
        if !crate::config::pref("clipboard_guard") || game_mode_active() {
            return;
        }
        let text = match read_clipboard_text(hwnd) {
            Some(t) => t,
            None => return,
        };
        {
            let mut last = LAST_CLIP.lock().unwrap_or_else(|e| e.into_inner());
            if *last == text {
                return;
            }
            *last = text.clone();
        }
        let hits = crate::promptguard::analyze_text(&text);
        if !hits.is_empty() {
            crate::history::record("clipboard", "<clipboard>", &hits.join(", "), "alert");
            tray_balloon(
                hwnd,
                "Aether: Prompt Injection",
                &format!("В буфере обмена признаки атаки на ИИ: {}", hits.join(", ")),
            );
            return;
        }
        if looks_like_crypto_address(&text) {
            crate::history::record("clipboard", "<clipboard>", "crypto address copied", "alert");
            tray_balloon(
                hwnd,
                "Aether: криптоадрес",
                "Текст похож на криптоадрес. Проверьте адрес перед отправкой: клипперы подменяют его после копирования.",
            );
            return;
        }
        if text.len() <= 8192 {
            for tok in text.split_whitespace() {
                let t = tok.trim();
                if t.starts_with("http://") || t.starts_with("https://") {
                    let (score, reasons) = crate::urlscan::lexical_score(t);
                    if score >= 50 {
                        crate::history::record("clipboard", t, &reasons.join("; "), "alert");
                        tray_balloon(
                            hwnd,
                            "Aether: подозрительная ссылка",
                            &format!("{} — {}", t, reasons.join("; ")),
                        );
                        break;
                    }
                }
            }
        }
    }

    fn lolbin_check_tick() {
        if !crate::config::pref("lolbin_guard") || game_mode_active() {
            return;
        }
        const OFFICE: &[&str] = &["winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe", "onenote.exe"];
        const BROWSERS: &[&str] = &["chrome.exe", "msedge.exe", "firefox.exe", "brave.exe", "opera.exe"];
        const LOLBINS: &[&str] = &[
            "rundll32.exe", "mshta.exe", "certutil.exe", "regsvr32.exe", "wscript.exe",
            "cscript.exe", "bitsadmin.exe", "powershell.exe", "pwsh.exe", "curl.exe",
        ];
        let procs = crate::procscan::list_processes();
        for p in &procs {
            let name = p.name.to_lowercase();
            if !LOLBINS.contains(&name.as_str()) {
                continue;
            }
            let parent = p.parent.to_lowercase();
            if !OFFICE.contains(&parent.as_str()) && !BROWSERS.contains(&parent.as_str()) {
                continue;
            }
            let fresh = {
                let seen_map = LOLBIN_SEEN
                    .get_or_init(|| std::sync::Mutex::new(std::collections::HashSet::new()));
                let mut seen = seen_map.lock().unwrap_or_else(|e| e.into_inner());
                if seen.len() > 4096 {
                    seen.clear();
                }
                seen.insert(p.pid)
            };
            if !fresh {
                continue;
            }
            let detail = format!("{} (pid {}) запущен из {}", p.name, p.pid, p.parent);
            crate::history::record("lolbin", &p.image, &detail, "alert");
            let hw = hwnd_main();
            if !hw.is_null() {
                tray_balloon(hw, "Aether: LOLBin", &detail);
            }
        }
    }

    fn service_report(state: u32) {
        let h = {
            let g = SERVICE_HANDLE.lock().unwrap_or_else(|e| e.into_inner());
            *g
        };
        if h == 0 {
            return;
        }
        let st = SERVICE_STATUS {
            dw_service_type: 0x10, // SERVICE_WIN32_OWN_PROCESS
            dw_current_state: state,
            dw_controls_accepted: if state == 4 { 0x1 | 0x4 } else { 0 },
            dw_win32_exit_code: 0,
            dw_service_specific_exit_code: 0,
            dw_checkpoint: 0,
            dw_wait_hint: 3000,
        };
        unsafe {
            SetServiceStatus(h as HANDLE, &st);
        }
    }

    extern "system" fn service_ctrl_handler(code: u32) {
        match code {
            1 | 5 => {
                SERVICE_STOP.store(true, Ordering::SeqCst);
            }
            4 => service_report(4), // SERVICE_CONTROL_INTERROGATE
            _ => {}
        }
    }

    extern "system" fn service_main(_argc: u32, _argv: *mut LPCWSTR) {
        unsafe {
            let name = wide("AetherService");
            let handle = RegisterServiceCtrlHandlerW(name.as_ptr(), Some(service_ctrl_handler));
            if !handle.is_null() {
                let mut g = SERVICE_HANDLE.lock().unwrap_or_else(|e| e.into_inner());
                *g = handle as usize;
            }
        }
        service_report(2); // START_PENDING
        ensure_data();
        start_native_watchers();
        std::thread::spawn(|| {
            while !SERVICE_STOP.load(Ordering::SeqCst) {
                lolbin_check_tick();
                std::thread::sleep(std::time::Duration::from_secs(10));
            }
        });
        service_report(4); // RUNNING
        while !SERVICE_STOP.load(Ordering::SeqCst) {
            std::thread::sleep(std::time::Duration::from_millis(500));
        }
        stop_native_watchers();
        service_report(1); // STOPPED
    }

    pub fn run_service() -> ExitCode {
        detach_console();
        SERVICE_STOP.store(false, Ordering::SeqCst);
        let name = wide("AetherService");
        let entry = SERVICE_TABLE_ENTRYW {
            lp_service_name: name.as_ptr(),
            lp_service_proc: Some(service_main),
        };
        let null_entry = SERVICE_TABLE_ENTRYW {
            lp_service_name: std::ptr::null(),
            lp_service_proc: None,
        };
        let table = [entry, null_entry];
        let ok = unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) };
        if ok != 0 {
            ExitCode::from(0)
        } else {
            eprintln!("Aether: StartServiceCtrlDispatcherW failed (must be started by SCM)");
            ExitCode::from(1)
        }
    }

    pub fn run_app() -> ExitCode {
        detach_console();
        if claim_single_instance() { return ExitCode::from(0); }
        ensure_data();
        let hwnd = match create_main_window(false) {
            Some(h) => h,
            None => {
                let code = unsafe { GetLastError() };
                msg_box(std::ptr::null_mut(), &format!("Не удалось создать окно Aether (ошибка Windows {code}).\nЗапустите aether.exe из командной строки, чтобы увидеть подробности."), true);
                return ExitCode::from(1);
            }
        };
        unsafe {
            SetTimer(hwnd, ID_TIMER_ANIM, TIMER_ANIM_MS, std::ptr::null_mut());
            SetTimer(hwnd, ID_TIMER_STATE, TIMER_STATE_MS, std::ptr::null_mut());
        }
        with_state(|st| st.page = 0);
        message_loop()
    }

    pub fn run_tray() -> ExitCode {
        detach_console();
        if claim_single_instance() { return ExitCode::from(0); }
        ensure_data();
        let hwnd = match create_main_window(true) {
            Some(h) => h,
            None => {
                let code = unsafe { GetLastError() };
                msg_box(std::ptr::null_mut(), &format!("Не удалось запустить Aether в трее (ошибка Windows {code}).\nЗапустите aether.exe из командной строки, чтобы увидеть подробности."), true);
                return ExitCode::from(1);
            }
        };
        unsafe {
            SetTimer(hwnd, ID_TIMER_ANIM, TIMER_ANIM_MS, std::ptr::null_mut());
            SetTimer(hwnd, ID_TIMER_STATE, TIMER_STATE_MS, std::ptr::null_mut());
        }
        start_native_watchers();
        tray_modify_tip(hwnd, "Aether — защита включена");
        tray_balloon(hwnd, "Aether работает в трее", "Защита активна. Двойной клик по значку у часов открывает окно; правый клик — меню.");
        message_loop()
    }
}

#[cfg(windows)]
pub fn run_app() -> std::process::ExitCode {
    imp::run_app()
}

#[cfg(windows)]
pub fn run_tray() -> std::process::ExitCode {
    imp::run_tray()
}

#[cfg(windows)]
pub fn run_service() -> std::process::ExitCode {
    imp::run_service()
}
