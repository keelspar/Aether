//! Minimal Windows AMSI client: load AMSI providers (Defender etc.) through
//! the official AmsiScanString API and ask them about script content.
//! AMSI is a *client* API here — we scan text with Microsoft's providers,
//! we do not register our own provider. Loaded dynamically, so absence of
//! amsi.dll is a clean no-op. Non-Windows: always None.

#[cfg(not(windows))]
pub fn scan_text(_text: &str, _content_name: &str) -> Option<bool> {
    None
}

#[cfg(windows)]
pub fn scan_text(text: &str, content_name: &str) -> Option<bool> {
    imp::scan_text(text, content_name)
}

#[cfg(windows)]
mod imp {
    use std::sync::OnceLock;

    type HMODULE = *mut core::ffi::c_void;
    type HAMSICONTEXT = *mut core::ffi::c_void;

    extern "system" {
        fn LoadLibraryW(lp_lib_file_name: *const u16) -> HMODULE;
        fn GetProcAddress(h_module: HMODULE, lp_proc_name: *const u8) -> *mut core::ffi::c_void;
    }

    type FnInit = unsafe extern "system" fn(*const u16, *mut HAMSICONTEXT) -> i32;
    type FnScan = unsafe extern "system" fn(
        HAMSICONTEXT,
        *const u16,
        *const u16,
        *mut core::ffi::c_void,
        *mut u32,
    ) -> i32;

    struct Amsi {
        ctx: usize,
        scan: usize,
    }

    static AMSI: OnceLock<Option<Amsi>> = OnceLock::new();

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn get() -> Option<&'static Amsi> {
        AMSI.get_or_init(|| unsafe { init() }).as_ref()
    }

    unsafe fn init() -> Option<Amsi> {
        let dll = wide("amsi.dll");
        let module = LoadLibraryW(dll.as_ptr());
        if module.is_null() {
            return None;
        }
        let p_init = GetProcAddress(module, b"AmsiInitialize\0".as_ptr());
        let p_scan = GetProcAddress(module, b"AmsiScanString\0".as_ptr());
        if p_init.is_null() || p_scan.is_null() {
            return None;
        }
        let init_fn: FnInit = std::mem::transmute(p_init);
        let app_id = wide("Aether");
        let mut ctx: HAMSICONTEXT = std::ptr::null_mut();
        if init_fn(app_id.as_ptr(), &mut ctx) != 0 || ctx.is_null() {
            return None;
        }
        // Intentionally never FreeLibrary/Uninitialize: process-lifetime client.
        Some(Amsi {
            ctx: ctx as usize,
            scan: p_scan as usize,
        })
    }

    pub fn scan_text(text: &str, content_name: &str) -> Option<bool> {
        let a = get()?;
        let scan_fn: FnScan = unsafe { std::mem::transmute(a.scan) };
        let wtext = wide(text);
        let wname = wide(content_name);
        let mut result: u32 = 0;
        let hr = unsafe {
            scan_fn(
                a.ctx as HAMSICONTEXT,
                wtext.as_ptr(),
                wname.as_ptr(),
                std::ptr::null_mut(),
                &mut result,
            )
        };
        if hr != 0 {
            return None;
        }
        // AMSI_RESULT_DETECTED = 0x8000; AmsiResultIsMalware(result) is result >= 0x8000.
        Some(result >= 0x8000)
    }
}
