use crate::{ProtectSocketFn, TunnelEngine};
use jni::objects::{GlobalRef, JClass, JString};
use jni::sys::{jboolean, jstring, JNI_FALSE, JNI_TRUE};
use jni::{JNIEnv, JavaVM};
use rustveil_protocol::config::ClientConfig;
use std::sync::{Arc, Mutex, OnceLock};
use std::thread;

struct RuntimeHandle {
    engine: Arc<TunnelEngine>,
}

static HANDLE: OnceLock<Mutex<Option<RuntimeHandle>>> = OnceLock::new();

fn handle_slot() -> &'static Mutex<Option<RuntimeHandle>> {
    HANDLE.get_or_init(|| Mutex::new(None))
}

fn make_protect_callback(vm: JavaVM, service_ref: GlobalRef) -> ProtectSocketFn {
    Arc::new(move |fd: i32| -> bool {
        let Ok(mut env) = vm.attach_current_thread() else {
            return false;
        };
        let res = env.call_method(service_ref.as_obj(), "protect", "(I)Z", &[fd.into()]);
        match res {
            Ok(val) => val.z().unwrap_or(false),
            Err(_) => {
                let _ = env.exception_clear();
                false
            }
        }
    })
}

fn to_jstring(env: &mut JNIEnv, s: &str) -> jstring {
    env.new_string(s)
        .map(|js| js.into_raw())
        .unwrap_or(std::ptr::null_mut())
}

#[no_mangle]
pub extern "system" fn Java_com_rustveil_vpn_RustVeilCore_startClient(
    mut env: JNIEnv,
    _class: JClass,
    config_json: JString,
    vpn_service_obj: jni::objects::JObject,
) -> jboolean {
    let Ok(raw_json) = env.get_string(&config_json) else {
        return JNI_FALSE;
    };
    let config: ClientConfig = match serde_json::from_str(&raw_json.to_string_lossy()) {
        Ok(c) => c,
        Err(_) => return JNI_FALSE,
    };

    let Ok(engine) = TunnelEngine::new(config) else {
        return JNI_FALSE;
    };

    if !vpn_service_obj.is_null() {
        if let (Ok(vm), Ok(gref)) = (env.get_java_vm(), env.new_global_ref(vpn_service_obj)) {
            engine.set_protect_callback(Some(make_protect_callback(vm, gref)));
        }
    }

    // Stop any previous instance cleanly.
    if let Some(prev) = handle_slot().lock().unwrap().take() {
        prev.engine.shutdown();
    }

    let bg_engine = Arc::clone(&engine);
    thread::spawn(move || {
        if let Ok(rt) = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
        {
            let _ = rt.block_on(bg_engine.run());
        }
    });

    *handle_slot().lock().unwrap() = Some(RuntimeHandle { engine });
    JNI_TRUE
}

#[no_mangle]
pub extern "system" fn Java_com_rustveil_vpn_RustVeilCore_stopClient(
    _env: JNIEnv,
    _class: JClass,
) {
    if let Some(h) = handle_slot().lock().unwrap().take() {
        h.engine.shutdown();
    }
}

#[no_mangle]
pub extern "system" fn Java_com_rustveil_vpn_RustVeilCore_getStatsJson(
    mut env: JNIEnv,
    _class: JClass,
) -> jstring {
    let json = if let Some(h) = handle_slot().lock().unwrap().as_ref() {
        serde_json::to_string(&h.engine.stats.snapshot()).unwrap_or_else(|_| "{}".into())
    } else {
        r#"{"state":"disconnected","tx_bytes":0,"rx_bytes":0,"active_streams":0}"#.into()
    };
    to_jstring(&mut env, &json)
}

#[no_mangle]
pub extern "system" fn Java_com_rustveil_vpn_RustVeilCore_switchProfile(
    mut env: JNIEnv,
    _class: JClass,
    profile_id: JString,
) -> jboolean {
    let Ok(id) = env.get_string(&profile_id) else {
        return JNI_FALSE;
    };
    let ok = handle_slot()
        .lock()
        .unwrap()
        .as_ref()
        .map(|h| h.engine.switch_profile(&id.to_string_lossy()).is_ok())
        .unwrap_or(false);
    if ok { JNI_TRUE } else { JNI_FALSE }
}

#[no_mangle]
pub extern "system" fn Java_com_rustveil_vpn_RustVeilCore_setKillSwitch(
    _env: JNIEnv,
    _class: JClass,
    enabled: jboolean,
) {
    if let Some(h) = handle_slot().lock().unwrap().as_ref() {
        h.engine.set_kill_switch(enabled == JNI_TRUE);
    }
}

#[no_mangle]
pub extern "system" fn Java_com_rustveil_vpn_RustVeilCore_setDohEnabled(
    _env: JNIEnv,
    _class: JClass,
    enabled: jboolean,
) {
    if let Some(h) = handle_slot().lock().unwrap().as_ref() {
        h.engine.set_doh_enabled(enabled == JNI_TRUE);
    }
}
