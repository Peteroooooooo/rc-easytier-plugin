use super::{Config, Engine};
use std::{
    ffi::{CStr, CString, c_char},
    panic::{AssertUnwindSafe, catch_unwind},
    ptr,
    sync::{LazyLock, Mutex},
};
use tokio::runtime::Runtime;

static STATE: LazyLock<(Runtime, Mutex<Engine>)> = LazyLock::new(|| {
    (
        Runtime::new().expect("cannot start room runtime"),
        Mutex::new(Engine::default()),
    )
});
fn guarded<T>(fallback: T, f: impl FnOnce() -> Option<T>) -> T {
    catch_unwind(AssertUnwindSafe(f))
        .ok()
        .flatten()
        .unwrap_or(fallback)
}
unsafe fn string<'a>(p: *const c_char) -> Option<&'a str> {
    if p.is_null() {
        None
    } else {
        unsafe { CStr::from_ptr(p) }.to_str().ok()
    }
}
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rc_et_start(config_json: *const c_char) -> i32 {
    guarded(-1, || {
        let (rt, state) = &*STATE;
        let mut e = state.lock().ok()?;
        let Some(raw) = (unsafe { string(config_json) }) else {
            e.set_error("invalid utf8 config".to_owned());
            return Some(-1);
        };
        let c: Config = match serde_json::from_str(raw) {
            Ok(c) => c,
            Err(err) => {
                e.set_error(format!("json: {err}"));
                return Some(-1);
            }
        };
        match rt.block_on(e.start(c)) {
            Ok(()) => Some(0),
            Err(err) => {
                e.set_error(format!("{err:#}"));
                Some(-1)
            }
        }
    })
}
#[unsafe(no_mangle)]
pub extern "C" fn rc_et_stop() -> i32 {
    guarded(-1, || {
        let (rt, s) = &*STATE;
        rt.block_on(s.lock().ok()?.stop()).ok().map(|_| 0)
    })
}
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rc_et_ensure_forward(name: *const c_char) -> i32 {
    guarded(-1, || {
        let (rt, s) = &*STATE;
        rt.block_on(s.lock().ok()?.ensure_forward(unsafe { string(name) }?))
            .ok()
            .map(i32::from)
    })
}
#[unsafe(no_mangle)]
pub extern "C" fn rc_et_status_json() -> *mut c_char {
    guarded(ptr::null_mut(), || {
        let (rt, s) = &*STATE;
        let status = rt.block_on(s.lock().ok()?.status()).ok()?;
        Some(CString::new(status.to_string()).ok()?.into_raw())
    })
}
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rc_et_free_string(p: *mut c_char) {
    if !p.is_null() {
        let _ = catch_unwind(|| drop(unsafe { CString::from_raw(p) }));
    }
}
