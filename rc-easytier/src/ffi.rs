use super::{Config, Engine};
use std::{
    ffi::{CStr, CString, c_char},
    panic::{AssertUnwindSafe, catch_unwind},
    ptr,
    sync::LazyLock,
};
use tokio::{
    runtime::{Builder, Runtime},
    sync::Mutex,
};

static STATE: LazyLock<(Runtime, Mutex<Engine>)> = LazyLock::new(|| {
    (
        Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .expect("cannot start room runtime"),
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
        rt.block_on(async {
            let mut e = state.lock().await;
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
            match e.start(c).await {
                Ok(()) => Some(0),
                Err(err) => {
                    e.set_error(format!("{err:#}"));
                    Some(-1)
                }
            }
        })
    })
}
#[unsafe(no_mangle)]
pub extern "C" fn rc_et_stop() -> i32 {
    guarded(-1, || {
        let (rt, s) = &*STATE;
        rt.block_on(async { s.lock().await.stop().await })
            .ok()
            .map(|_| 0)
    })
}
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rc_et_ensure_forward(name: *const c_char) -> i32 {
    guarded(-1, || {
        let (rt, s) = &*STATE;
        let name = unsafe { string(name) }?;
        rt.block_on(async { s.lock().await.ensure_forward(name).await })
            .ok()
            .map(i32::from)
    })
}
#[unsafe(no_mangle)]
pub extern "C" fn rc_et_status_json() -> *mut c_char {
    guarded(ptr::null_mut(), || {
        let (rt, s) = &*STATE;
        let status = rt.block_on(async { s.lock().await.status().await }).ok()?;
        Some(CString::new(status.to_string()).ok()?.into_raw())
    })
}
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rc_et_free_string(p: *mut c_char) {
    if !p.is_null() {
        let _ = catch_unwind(|| drop(unsafe { CString::from_raw(p) }));
    }
}
