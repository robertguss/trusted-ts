use std::ffi::{CString, c_char, c_void};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::ptr;

use tts_vm::{
    CompiledEval, Session, Step, Vm, format_eval_outcome, format_step_json, parse_options_json,
};

type NapiEnv = *mut c_void;
type NapiValue = *mut c_void;
type NapiCallbackInfo = *mut c_void;
type NapiRef = *mut c_void;
type NapiStatus = i32;
type NapiValuetype = i32;

const NAPI_OK: NapiStatus = 0;
const NAPI_OBJECT: NapiValuetype = 6;
const NAPI_AUTO_LENGTH: usize = usize::MAX;

#[repr(C)]
struct NapiTypeTag {
    lower: u64,
    upper: u64,
}

const COMPILED_TAG: NapiTypeTag = NapiTypeTag {
    lower: 0x7474_735f_636f_6d70,
    upper: 0x0000_0001_564d_4345,
};

const SESSION_TAG: NapiTypeTag = NapiTypeTag {
    lower: 0x7474_735f_7365_7373,
    upper: 0x0000_0001_564d_5345,
};

type NapiCallback = unsafe extern "C" fn(env: NapiEnv, info: NapiCallbackInfo) -> NapiValue;
type NapiFinalize = unsafe extern "C" fn(env: NapiEnv, data: *mut c_void, hint: *mut c_void);

unsafe extern "C" {
    fn napi_create_function(
        env: NapiEnv,
        utf8name: *const c_char,
        length: usize,
        cb: NapiCallback,
        data: *mut c_void,
        result: *mut NapiValue,
    ) -> NapiStatus;
    fn napi_set_named_property(
        env: NapiEnv,
        object: NapiValue,
        utf8name: *const c_char,
        value: NapiValue,
    ) -> NapiStatus;
    fn napi_get_cb_info(
        env: NapiEnv,
        cbinfo: NapiCallbackInfo,
        argc: *mut usize,
        argv: *mut NapiValue,
        this_arg: *mut NapiValue,
        data: *mut *mut c_void,
    ) -> NapiStatus;
    fn napi_get_value_string_utf8(
        env: NapiEnv,
        value: NapiValue,
        buf: *mut c_char,
        bufsize: usize,
        result: *mut usize,
    ) -> NapiStatus;
    fn napi_create_string_utf8(
        env: NapiEnv,
        str: *const c_char,
        length: usize,
        result: *mut NapiValue,
    ) -> NapiStatus;
    fn napi_create_object(env: NapiEnv, result: *mut NapiValue) -> NapiStatus;
    fn napi_wrap(
        env: NapiEnv,
        js_object: NapiValue,
        native_object: *mut c_void,
        finalize_cb: NapiFinalize,
        finalize_hint: *mut c_void,
        result: *mut NapiRef,
    ) -> NapiStatus;
    fn napi_unwrap(env: NapiEnv, js_object: NapiValue, result: *mut *mut c_void) -> NapiStatus;
    fn napi_type_tag_object(
        env: NapiEnv,
        value: NapiValue,
        type_tag: *const NapiTypeTag,
    ) -> NapiStatus;
    fn napi_check_object_type_tag(
        env: NapiEnv,
        value: NapiValue,
        type_tag: *const NapiTypeTag,
        result: *mut bool,
    ) -> NapiStatus;
    fn napi_typeof(env: NapiEnv, value: NapiValue, result: *mut NapiValuetype) -> NapiStatus;
    fn napi_get_undefined(env: NapiEnv, result: *mut NapiValue) -> NapiStatus;
    fn napi_throw_error(env: NapiEnv, code: *const c_char, msg: *const c_char) -> NapiStatus;
}

fn throw_js_error(env: NapiEnv, msg: &str) -> NapiValue {
    let clean = msg.replace('\0', " ");
    let cstr = CString::new(clean).unwrap_or_else(|_| CString::new("tts-napi error").unwrap());
    // SAFETY: `env` is a valid Node-API environment from the current callback and `cstr` is a valid NUL-terminated UTF-8 string.
    unsafe {
        napi_throw_error(env, ptr::null(), cstr.as_ptr());
    }
    ptr::null_mut()
}

fn js_undefined(env: NapiEnv) -> Result<NapiValue, String> {
    let mut out = ptr::null_mut();
    // SAFETY: `env` is a valid Node-API environment and `out` is a valid stack slot.
    let status = unsafe { napi_get_undefined(env, &mut out) };
    if status != NAPI_OK {
        return Err("failed to read JS undefined".to_string());
    }
    Ok(out)
}

fn js_string(env: NapiEnv, text: &str) -> Result<NapiValue, String> {
    let mut out = ptr::null_mut();
    // SAFETY: `text` provides a valid UTF-8 byte buffer of length `text.len()` for the duration of the call.
    let status = unsafe {
        napi_create_string_utf8(env, text.as_ptr().cast::<c_char>(), text.len(), &mut out)
    };
    if status != NAPI_OK {
        return Err("failed to create JS string".to_string());
    }
    Ok(out)
}

fn read_js_string(env: NapiEnv, val: NapiValue, label: &str) -> Result<String, String> {
    let mut len = 0usize;
    // SAFETY: Passing null buffer and 0 length queries the UTF-8 byte length of `val` per Node-API spec.
    let status = unsafe { napi_get_value_string_utf8(env, val, ptr::null_mut(), 0, &mut len) };
    if status != NAPI_OK {
        return Err(format!("{label} must be a string"));
    }
    let mut buf = vec![0u8; len + 1];
    let mut copied = 0usize;
    // SAFETY: `buf` has capacity `len + 1`, matching the size passed to `napi_get_value_string_utf8`.
    let status = unsafe {
        napi_get_value_string_utf8(
            env,
            val,
            buf.as_mut_ptr().cast::<c_char>(),
            buf.len(),
            &mut copied,
        )
    };
    if status != NAPI_OK {
        return Err(format!("failed to decode string argument {label}"));
    }
    buf.truncate(copied);
    String::from_utf8(buf).map_err(|_| format!("{label} contains invalid UTF-8"))
}

fn read_args<const N: usize>(
    env: NapiEnv,
    info: NapiCallbackInfo,
    min_required: usize,
) -> Result<([NapiValue; N], usize), String> {
    let mut argc = N;
    let mut argv = [ptr::null_mut(); N];
    // SAFETY: `argv` holds `N` mutable `NapiValue` slots matching `argc`.
    let status = unsafe {
        napi_get_cb_info(
            env,
            info,
            &mut argc,
            argv.as_mut_ptr(),
            ptr::null_mut(),
            ptr::null_mut(),
        )
    };
    if status != NAPI_OK {
        return Err("failed to read callback arguments".to_string());
    }
    if argc < min_required {
        return Err(format!("expected at least {min_required} argument(s)"));
    }
    Ok((argv, argc))
}

unsafe extern "C" fn finalize_box<T>(_env: NapiEnv, data: *mut c_void, _hint: *mut c_void) {
    if !data.is_null() {
        let _ = catch_unwind(AssertUnwindSafe(|| {
            // SAFETY: `data` was allocated by `Box::into_raw` in `wrap_tagged` and Node invokes finalizers once.
            unsafe {
                drop(Box::from_raw(data.cast::<T>()));
            }
        }));
    }
}

fn wrap_tagged<T>(env: NapiEnv, value: T, tag: &NapiTypeTag) -> Result<NapiValue, String> {
    let mut obj = ptr::null_mut();
    // SAFETY: `env` is a valid Node-API environment and `obj` is a valid out-pointer.
    if unsafe { napi_create_object(env, &mut obj) } != NAPI_OK {
        return Err("failed to allocate handle object".to_string());
    }
    // SAFETY: `obj` is a newly created JS object and `tag` is a valid static `NapiTypeTag`.
    if unsafe { napi_type_tag_object(env, obj, tag) } != NAPI_OK {
        return Err("failed to tag handle object".to_string());
    }
    let raw = Box::into_raw(Box::new(value));
    // SAFETY: `raw` is a unique heap allocation whose ownership transfers to `finalize_box::<T>` on `NAPI_OK`.
    let status = unsafe {
        napi_wrap(
            env,
            obj,
            raw.cast::<c_void>(),
            finalize_box::<T>,
            ptr::null_mut(),
            ptr::null_mut(),
        )
    };
    if status != NAPI_OK {
        // SAFETY: `napi_wrap` failed so Node does not own `raw`; reclaim it immediately.
        unsafe {
            drop(Box::from_raw(raw));
        }
        return Err("failed to wrap native handle".to_string());
    }
    Ok(obj)
}

fn unwrap_tagged_mut<'a, T>(
    env: NapiEnv,
    val: NapiValue,
    tag: &NapiTypeTag,
    label: &str,
) -> Result<&'a mut T, String> {
    let mut ty = 0;
    // SAFETY: `env` and `val` are valid Node-API values from the active JS call.
    if unsafe { napi_typeof(env, val, &mut ty) } != NAPI_OK || ty != NAPI_OBJECT {
        return Err(format!("invalid {label} handle"));
    }
    let mut matches = false;
    // SAFETY: `val` is a JS object and `tag` is a valid static `NapiTypeTag`.
    if unsafe { napi_check_object_type_tag(env, val, tag, &mut matches) } != NAPI_OK || !matches {
        return Err(format!("invalid {label} handle"));
    }
    let mut raw = ptr::null_mut();
    // SAFETY: `val` matched `tag`, ensuring any wrapped pointer has concrete type `T`.
    if unsafe { napi_unwrap(env, val, &mut raw) } != NAPI_OK || raw.is_null() {
        return Err(format!("invalid {label} handle"));
    }
    // SAFETY: Node-API executes JS on a single thread per `env`, and `raw` points to a live `Box<T>` owned by `val`.
    Ok(unsafe { &mut *raw.cast::<T>() })
}

fn guard(
    env: NapiEnv,
    info: NapiCallbackInfo,
    f: impl FnOnce(NapiEnv, NapiCallbackInfo) -> Result<NapiValue, String>,
) -> NapiValue {
    match catch_unwind(AssertUnwindSafe(|| f(env, info))) {
        Ok(Ok(val)) => val,
        Ok(Err(msg)) => throw_js_error(env, &msg),
        Err(payload) => {
            let msg = payload
                .downcast_ref::<&str>()
                .copied()
                .or_else(|| payload.downcast_ref::<String>().map(String::as_str))
                .unwrap_or("unexpected native panic");
            throw_js_error(env, msg)
        }
    }
}

unsafe extern "C" fn eval_sync(env: NapiEnv, info: NapiCallbackInfo) -> NapiValue {
    guard(env, info, |env, info| {
        let (argv, argc) = read_args::<3>(env, info, 1)?;
        let source = read_js_string(env, argv[0], "source")?;
        let input_json = if argc >= 2 {
            read_js_string(env, argv[1], "inputJson")?
        } else {
            "null".to_string()
        };
        let opts_json = if argc >= 3 {
            read_js_string(env, argv[2], "optionsJson")?
        } else {
            String::new()
        };
        let opts = parse_options_json(&opts_json)?;
        let outcome = Vm::new().eval(&source, &input_json, &opts);
        js_string(env, &format_eval_outcome(&outcome))
    })
}

unsafe extern "C" fn compile_fn(env: NapiEnv, info: NapiCallbackInfo) -> NapiValue {
    guard(env, info, |env, info| {
        let (argv, argc) = read_args::<2>(env, info, 1)?;
        let source = read_js_string(env, argv[0], "source")?;
        let opts_json = if argc >= 2 {
            read_js_string(env, argv[1], "optionsJson")?
        } else {
            String::new()
        };
        let opts = parse_options_json(&opts_json)?;
        match Vm::new().compile(&source, &opts) {
            Ok(compiled) => wrap_tagged(env, compiled, &COMPILED_TAG),
            Err(err) => js_string(env, &format_eval_outcome(&Err(err))),
        }
    })
}

unsafe extern "C" fn session_start(env: NapiEnv, info: NapiCallbackInfo) -> NapiValue {
    guard(env, info, |env, info| {
        let (argv, argc) = read_args::<2>(env, info, 1)?;
        let compiled = unwrap_tagged_mut::<CompiledEval>(env, argv[0], &COMPILED_TAG, "compiled")?;
        let input_json = if argc >= 2 {
            read_js_string(env, argv[1], "inputJson")?
        } else {
            "null".to_string()
        };
        let mut session = compiled.session();
        let step = session.start(&input_json);
        let step_val = js_string(env, &format_step_json(&step))?;
        let handle_val = if matches!(step, Step::Call { .. }) {
            wrap_tagged::<Option<Session>>(env, Some(session), &SESSION_TAG)?
        } else {
            session.close();
            js_undefined(env)?
        };
        let mut out = ptr::null_mut();
        // SAFETY: `env` is valid and `out` is a valid stack pointer.
        if unsafe { napi_create_object(env, &mut out) } != NAPI_OK {
            return Err("failed to create session result object".to_string());
        }
        // SAFETY: `out`, `step_val`, and `handle_val` are valid `NapiValue`s and keys are static NUL-terminated ASCII strings.
        unsafe {
            if napi_set_named_property(env, out, c"step".as_ptr(), step_val) != NAPI_OK
                || napi_set_named_property(env, out, c"handle".as_ptr(), handle_val) != NAPI_OK
            {
                return Err("failed to populate session result object".to_string());
            }
        }
        Ok(out)
    })
}

unsafe extern "C" fn session_resume(env: NapiEnv, info: NapiCallbackInfo) -> NapiValue {
    guard(env, info, |env, info| {
        let (argv, argc) = read_args::<3>(env, info, 2)?;
        let slot = unwrap_tagged_mut::<Option<Session>>(env, argv[0], &SESSION_TAG, "session")?;
        let payload = read_js_string(env, argv[1], "payload")?;
        let mode = if argc >= 3 {
            read_js_string(env, argv[2], "mode")?
        } else {
            "ok".to_string()
        };
        let Some(session) = slot.as_mut() else {
            return Err("session is closed".to_string());
        };
        let step = if mode == "error" {
            session.resume_error(&payload)
        } else {
            session.resume(&payload)
        };
        if !matches!(step, Step::Call { .. })
            && let Some(finished) = slot.take()
        {
            finished.close();
        }
        js_string(env, &format_step_json(&step))
    })
}

unsafe extern "C" fn session_close(env: NapiEnv, info: NapiCallbackInfo) -> NapiValue {
    guard(env, info, |env, info| {
        let (argv, _) = read_args::<1>(env, info, 1)?;
        let slot = unwrap_tagged_mut::<Option<Session>>(env, argv[0], &SESSION_TAG, "session")?;
        if let Some(session) = slot.take() {
            session.close();
        }
        js_undefined(env)
    })
}

fn export_fn(
    env: NapiEnv,
    exports: NapiValue,
    name: &std::ffi::CStr,
    cb: NapiCallback,
) -> Result<(), String> {
    let mut func = ptr::null_mut();
    // SAFETY: `env` and `name` are valid and `cb` is a static `extern "C"` Node-API callback.
    let status = unsafe {
        napi_create_function(
            env,
            name.as_ptr(),
            NAPI_AUTO_LENGTH,
            cb,
            ptr::null_mut(),
            &mut func,
        )
    };
    if status != NAPI_OK {
        return Err("failed to create exported function".to_string());
    }
    // SAFETY: `exports` and `func` are valid `NapiValue`s and `name` is a static NUL-terminated C string.
    if unsafe { napi_set_named_property(env, exports, name.as_ptr(), func) } != NAPI_OK {
        return Err("failed to set exported function property".to_string());
    }
    Ok(())
}

#[unsafe(no_mangle)]
pub extern "C" fn napi_register_module_v1(env: NapiEnv, exports: NapiValue) -> NapiValue {
    let res = catch_unwind(AssertUnwindSafe(|| -> Result<(), String> {
        export_fn(env, exports, c"evalSync", eval_sync)?;
        export_fn(env, exports, c"compile", compile_fn)?;
        export_fn(env, exports, c"sessionStart", session_start)?;
        export_fn(env, exports, c"sessionResume", session_resume)?;
        export_fn(env, exports, c"sessionClose", session_close)?;
        Ok(())
    }));
    match res {
        Ok(Ok(())) => exports,
        Ok(Err(msg)) => throw_js_error(env, &msg),
        Err(_) => throw_js_error(env, "panic during module initialization"),
    }
}
