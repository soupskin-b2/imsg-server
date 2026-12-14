//! On-device Android JNI wrapper (`libimsg_core.so`) around the reusable `imsg-core` engine.
//!
//! Runs natively inside `com.android.mms` on the Sonim XP3800 (`armv7-linux-androideabi`, API 27)
//! so the phone can talk directly to Apple iMessage and/or Google RCS (Tachygram) without
//! requiring a separate `imsg-server` VPS — while using Android's `AlarmManager` (`WakeupClock`)
//! for deep-sleep battery preservation.

use anyhow::Result;
use async_trait::async_trait;
use imsg_core::apple;
use imsg_core::body::AppBody;
use imsg_core::media::MediaStore;
use imsg_core::rcs::{self, RcsHandle};
use imsg_core::router;
use imsg_core::sink::{
    ApnsKeepAlivePolicy, AppleControlEvent, AppleCoreConfig, IncomingClientMsg, MessageSink,
    RcsCoreConfig, RcsPowerMode, RelayStatusSource, StaticRelaySource, WakeupDriver,
};
use jni::objects::{GlobalRef, JByteArray, JClass, JObject, JString, JValue};
use jni::sys::{jboolean, jint, jlong, jstring, JNI_FALSE, JNI_TRUE};
use jni::{JNIEnv, JavaVM};
use log::{debug, info, warn};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Once};
use tokio::sync::{broadcast, mpsc};

static INIT_LOG: Once = Once::new();
const LOCAL_CLIENT_ID: &str = "local";

fn init_logging() {
    INIT_LOG.call_once(|| {
        #[cfg(target_os = "android")]
        {
            android_logger::init_once(
                android_logger::Config::default()
                    .with_max_level(log::LevelFilter::Info)
                    .with_tag("WaveLocalCore"),
            );
        }
    });
}

/// Bridges `imsg-core` wakeup / wakelock requests back to `WaveLocalCore` (`AndroidWakeupClock`).
struct JniWakeupDriver {
    vm: Arc<JavaVM>,
    callback: Arc<GlobalRef>,
}

impl WakeupDriver for JniWakeupDriver {
    fn schedule_wakeup(&self, key: &str, delay_ms: u64) {
        let Ok(mut env) = self.vm.attach_current_thread() else {
            return;
        };
        if let Ok(jkey) = env.new_string(key) {
            let _ = env.call_method(
                self.callback.as_obj(),
                "onNativeScheduleWakeup",
                "(Ljava/lang/String;J)V",
                &[JValue::Object(&jkey), JValue::Long(delay_ms as i64)],
            );
            let _ = env.exception_clear();
        }
    }

    fn cancel_wakeup(&self, key: &str) {
        let Ok(mut env) = self.vm.attach_current_thread() else {
            return;
        };
        if let Ok(jkey) = env.new_string(key) {
            let _ = env.call_method(
                self.callback.as_obj(),
                "onNativeCancelWakeup",
                "(Ljava/lang/String;)V",
                &[JValue::Object(&jkey)],
            );
            let _ = env.exception_clear();
        }
    }

    fn acquire_wakelock(&self, holder: &str, max_ms: u64) {
        let Ok(mut env) = self.vm.attach_current_thread() else {
            return;
        };
        if let Ok(jholder) = env.new_string(holder) {
            let _ = env.call_method(
                self.callback.as_obj(),
                "onNativeAcquireWakeLock",
                "(Ljava/lang/String;J)V",
                &[JValue::Object(&jholder), JValue::Long(max_ms as i64)],
            );
            let _ = env.exception_clear();
        }
    }

    fn release_wakelock(&self, holder: &str) {
        let Ok(mut env) = self.vm.attach_current_thread() else {
            return;
        };
        if let Ok(jholder) = env.new_string(holder) {
            let _ = env.call_method(
                self.callback.as_obj(),
                "onNativeReleaseWakeLock",
                "(Ljava/lang/String;)V",
                &[JValue::Object(&jholder)],
            );
            let _ = env.exception_clear();
        }
    }
}

/// Implements `MessageSink` by delivering encoded `AppBody` frames directly to `WaveLocalCore.onNativeBody(byte[])`.
struct LocalSink {
    vm: Arc<JavaVM>,
    callback: Arc<GlobalRef>,
    connect_tx: broadcast::Sender<String>,
    media: Arc<MediaStore>,
}

impl LocalSink {
    fn emit_body(&self, body: &[u8]) {
        let Ok(mut env) = self.vm.attach_current_thread() else {
            warn!("[local-core] failed to attach JNI thread for onNativeBody");
            return;
        };
        match env.byte_array_from_slice(body) {
            Ok(arr) => {
                if let Err(e) = env.call_method(
                    self.callback.as_obj(),
                    "onNativeBody",
                    "([B)V",
                    &[JValue::Object(&arr)],
                ) {
                    warn!("[local-core] onNativeBody JNI call failed: {:?}", e);
                    let _ = env.exception_clear();
                }
            }
            Err(e) => {
                warn!("[local-core] byte_array_from_slice failed: {:?}", e);
                let _ = env.exception_clear();
            }
        }
    }
}

#[async_trait]
impl MessageSink for LocalSink {
    async fn deliver(&self, _client_id: &str, body: Vec<u8>) -> Result<()> {
        self.emit_body(&body);
        Ok(())
    }

    async fn deliver_all(&self, body: Vec<u8>) -> Result<()> {
        self.emit_body(&body);
        Ok(())
    }

    async fn deliver_connected(&self, body: Vec<u8>) {
        self.emit_body(&body);
    }

    fn subscribe_connects(&self) -> broadcast::Receiver<String> {
        self.connect_tx.subscribe()
    }

    fn connected_client_ids(&self) -> Vec<String> {
        vec![LOCAL_CLIENT_ID.to_string()]
    }

    fn media(&self) -> &Arc<MediaStore> {
        &self.media
    }
}

struct LocalCoreHandle {
    rt: tokio::runtime::Runtime,
    incoming_tx: mpsc::Sender<IncomingClientMsg>,
    apple_ctrl_tx: Option<mpsc::Sender<AppleControlEvent>>,
    rcs_handle: Option<RcsHandle>,
    media: Arc<MediaStore>,
    seq: AtomicU64,
}

fn jstring_to_rust(env: &mut JNIEnv, s: JString) -> String {
    if s.is_null() {
        return String::new();
    }
    env.get_string(&s)
        .map(|js| js.into())
        .unwrap_or_default()
}

#[no_mangle]
pub extern "system" fn Java_com_android_mms_wave_WaveLocalCore_nativeVersion(
    env: JNIEnv,
    _class: JClass,
) -> jstring {
    init_logging();
    env.new_string("imsg-core-0.1.0")
        .map(|s| s.into_raw())
        .unwrap_or(std::ptr::null_mut())
}

#[allow(clippy::too_many_arguments)]
#[no_mangle]
pub extern "system" fn Java_com_android_mms_wave_WaveLocalCore_nativeStart(
    mut env: JNIEnv,
    _class: JClass,
    j_state_dir: JString,
    j_enable_apple: jboolean,
    j_enable_rcs: jboolean,
    j_relay_host: JString,
    j_relay_code: JString,
    j_rcs_sleep_poll_secs: jint,
    j_callback: JObject,
) -> jlong {
    init_logging();

    let state_dir_str = jstring_to_rust(&mut env, j_state_dir);
    let relay_host = jstring_to_rust(&mut env, j_relay_host);
    let relay_code = jstring_to_rust(&mut env, j_relay_code);
    let enable_apple = j_enable_apple != JNI_FALSE;
    let enable_rcs = j_enable_rcs != JNI_FALSE;
    let rcs_sleep_poll_secs = (j_rcs_sleep_poll_secs.max(30)) as u64;

    if state_dir_str.is_empty() || j_callback.is_null() {
        warn!("[local-core] nativeStart called with empty stateDir or null callback");
        return 0;
    }

    let Ok(vm) = env.get_java_vm() else {
        warn!("[local-core] get_java_vm failed");
        return 0;
    };
    let Ok(cb_ref) = env.new_global_ref(j_callback) else {
        warn!("[local-core] new_global_ref failed");
        return 0;
    };
    let vm = Arc::new(vm);
    let callback = Arc::new(cb_ref);

    let base_dir = PathBuf::from(&state_dir_str);
    let state_dir = base_dir.join("state");
    let apple_dir = base_dir.join("apple");
    let rcs_dir = base_dir.join("rcs");
    if let Err(e) = std::fs::create_dir_all(&state_dir) {
        warn!("[local-core] failed to create state_dir: {}", e);
        return 0;
    }

    let media = match MediaStore::new(&state_dir, None, 30) {
        Ok(m) => Arc::new(m),
        Err(e) => {
            warn!("[local-core] MediaStore::new failed: {:#}", e);
            return 0;
        }
    };

    let rt = match tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .thread_name("imsg-core")
        .enable_all()
        .build()
    {
        Ok(r) => r,
        Err(e) => {
            warn!("[local-core] tokio runtime build failed: {}", e);
            return 0;
        }
    };

    let (connect_tx, _) = broadcast::channel(16);
    let sink_concrete = Arc::new(LocalSink {
        vm: Arc::clone(&vm),
        callback: Arc::clone(&callback),
        connect_tx: connect_tx.clone(),
        media: Arc::clone(&media),
    });
    let sink: Arc<dyn MessageSink> = sink_concrete;
    let wakeup: Arc<dyn WakeupDriver> = Arc::new(JniWakeupDriver {
        vm: Arc::clone(&vm),
        callback: Arc::clone(&callback),
    });

    let (incoming_tx, incoming_rx) = mpsc::channel::<IncomingClientMsg>(128);

    // Optional on-device Google RCS backend (power-aware: stream on screen-on, PullMessages on Doze)
    let rcs_handle = if enable_rcs {
        let rcs_cfg = RcsCoreConfig {
            rcs_dir,
            strip_media_metadata: true,
            sanitize_filenames: true,
            send_delivery_receipts: true,
            power_mode: RcsPowerMode::PowerAware {
                sleep_poll_secs: rcs_sleep_poll_secs,
            },
            wakeup: Arc::clone(&wakeup),
        };
        match RcsHandle::new(&rcs_cfg, Arc::clone(&sink)) {
            Ok((rh, reload_rx)) => {
                let rh_loop = rh.clone();
                rt.spawn(async move {
                    if let Err(e) = rcs::run_rcs(rh_loop, reload_rx).await {
                        warn!("[local-core][rcs] exited: {:#}", e);
                    }
                });
                Some(rh)
            }
            Err(e) => {
                warn!("[local-core][rcs] init failed: {:#}", e);
                None
            }
        }
    } else {
        None
    };

    // Optional on-device Apple iMessage backend (adaptive mobile APNs keepalive up to 25 min)
    let (apple_tx, apple_ctrl_tx) = if enable_apple {
        let (atx, arx) = mpsc::channel::<IncomingClientMsg>(128);
        let (ctx, crx) = mpsc::channel::<AppleControlEvent>(32);
        let apple_cfg = AppleCoreConfig {
            apple_dir,
            state_dir: state_dir.clone(),
            renewal_lead_days: 7,
            preferred_handle: None,
            apns_keepalive: ApnsKeepAlivePolicy::MobileAdaptive {
                initial_secs: 300,
                max_secs: 1500,
            },
            wakeup: Arc::clone(&wakeup),
        };
        let relay_ready = !relay_host.is_empty();
        let relay_src: Arc<dyn RelayStatusSource> = Arc::new(StaticRelaySource::new(relay_ready));
        let apple_sink = Arc::clone(&sink);
        let relay_pair = (relay_host, relay_code);
        rt.spawn(async move {
            if let Err(e) = apple::run_apple_with_control(
                &apple_cfg,
                apple_sink,
                relay_src,
                relay_pair,
                arx,
                Some(crx),
            )
            .await
            {
                warn!("[local-core][apple] exited: {:#}", e);
            }
        });
        (Some(atx), Some(ctx))
    } else {
        (None, None)
    };

    let router_sink = Arc::clone(&sink);
    let rcs_for_router = rcs_handle.clone();
    rt.spawn(async move {
        router::run_router(router_sink, apple_tx, rcs_for_router, incoming_rx).await;
    });

    // Notify subscribed tasks that the local phone client is connected.
    let _ = connect_tx.send(LOCAL_CLIENT_ID.to_string());

    // Tell the phone what this core understands beyond the base protocol (CHECK_TARGETS_FOR).
    if let Ok(features) = AppBody::server_features().encode() {
        let features_sink = Arc::clone(&sink);
        rt.spawn(async move {
            let _ = features_sink.deliver(LOCAL_CLIENT_ID, features).await;
        });
    }

    info!(
        "[local-core] started (apple={}, rcs={}, rcs_sleep_poll_s={})",
        enable_apple, enable_rcs, rcs_sleep_poll_secs
    );

    let handle = Box::new(LocalCoreHandle {
        rt,
        incoming_tx,
        apple_ctrl_tx,
        rcs_handle,
        media,
        seq: AtomicU64::new(1),
    });
    Box::into_raw(handle) as jlong
}

#[no_mangle]
pub extern "system" fn Java_com_android_mms_wave_WaveLocalCore_nativeStop(
    _env: JNIEnv,
    _class: JClass,
    handle: jlong,
) {
    if handle == 0 {
        return;
    }
    info!("[local-core] stopping native runtime");
    let boxed = unsafe { Box::from_raw(handle as *mut LocalCoreHandle) };
    boxed.rt.shutdown_background();
}

#[no_mangle]
pub extern "system" fn Java_com_android_mms_wave_WaveLocalCore_nativeSendBody(
    env: JNIEnv,
    _class: JClass,
    handle: jlong,
    j_body: JByteArray,
) -> jboolean {
    if handle == 0 || j_body.is_null() {
        return JNI_FALSE;
    }
    let core = unsafe { &*(handle as *const LocalCoreHandle) };
    let Ok(bytes) = env.convert_byte_array(j_body) else {
        return JNI_FALSE;
    };
    let seq = core.seq.fetch_add(1, Ordering::Relaxed);
    let msg = IncomingClientMsg {
        client_id: LOCAL_CLIENT_ID.to_string(),
        seq,
        body: bytes,
    };
    match core.incoming_tx.try_send(msg) {
        Ok(()) => JNI_TRUE,
        Err(e) => {
            warn!("[local-core] nativeSendBody dropped: {}", e);
            JNI_FALSE
        }
    }
}

#[no_mangle]
pub extern "system" fn Java_com_android_mms_wave_WaveLocalCore_nativeSetScreenInteractive(
    _env: JNIEnv,
    _class: JClass,
    handle: jlong,
    interactive: jboolean,
) {
    if handle == 0 {
        return;
    }
    let core = unsafe { &*(handle as *const LocalCoreHandle) };
    let active = interactive != JNI_FALSE;
    debug!("[local-core] screen interactive={}", active);
    if let Some(ref rcs) = core.rcs_handle {
        rcs.set_screen_interactive(active);
    }
    if let Some(ref atx) = core.apple_ctrl_tx {
        let _ = atx.try_send(AppleControlEvent::ScreenInteractive(active));
    }
}

#[no_mangle]
pub extern "system" fn Java_com_android_mms_wave_WaveLocalCore_nativeOnWakeupTick(
    mut env: JNIEnv,
    _class: JClass,
    handle: jlong,
    j_key: JString,
) {
    if handle == 0 {
        return;
    }
    let core = unsafe { &*(handle as *const LocalCoreHandle) };
    let key = jstring_to_rust(&mut env, j_key);
    debug!("[local-core] wakeup tick key={}", key);
    if key == "rcs_poll" || key.is_empty() {
        if let Some(ref rcs) = core.rcs_handle {
            rcs.trigger_pull_now();
        }
    }
    if key == "apns" || key.is_empty() {
        if let Some(ref atx) = core.apple_ctrl_tx {
            let _ = atx.try_send(AppleControlEvent::KeepAliveTick);
        }
    }
}

/// Resolves an incoming attachment (`preview` or `full`) directly from `MediaStore` and returns
/// JSON `{"path":"...","mime":"...","name":"..."}`, or `null` on failure.
#[no_mangle]
pub extern "system" fn Java_com_android_mms_wave_WaveLocalCore_nativeGetMediaVariant(
    mut env: JNIEnv,
    _class: JClass,
    handle: jlong,
    j_media_id: JString,
    j_full: jboolean,
) -> jstring {
    if handle == 0 {
        return std::ptr::null_mut();
    }
    let core = unsafe { &*(handle as *const LocalCoreHandle) };
    let media_id = jstring_to_rust(&mut env, j_media_id);
    let full = j_full != JNI_FALSE;
    let media = Arc::clone(&core.media);
    let res = core.rt.block_on(async move { media.variant(&media_id, full).await });
    match res {
        Ok(v) => {
            let json = serde_json::json!({
                "path": v.path.to_string_lossy(),
                "mime": v.mime,
                "name": v.name,
                "len": v.len,
            })
            .to_string();
            env.new_string(json)
                .map(|s| s.into_raw())
                .unwrap_or(std::ptr::null_mut())
        }
        Err(e) => {
            warn!("[local-core] nativeGetMediaVariant failed: {:#}", e);
            std::ptr::null_mut()
        }
    }
}

/// Copies a local file into `MediaStore`'s upload staging folder and returns its `upload_id`.
#[no_mangle]
pub extern "system" fn Java_com_android_mms_wave_WaveLocalCore_nativeStageUpload(
    mut env: JNIEnv,
    _class: JClass,
    handle: jlong,
    j_src_path: JString,
) -> jstring {
    if handle == 0 {
        return std::ptr::null_mut();
    }
    let core = unsafe { &*(handle as *const LocalCoreHandle) };
    let src_path = jstring_to_rust(&mut env, j_src_path);
    let upload_id = uuid::Uuid::new_v4().to_string();
    let Ok(dst) = core.media.upload_path(&upload_id) else {
        return std::ptr::null_mut();
    };
    if let Some(parent) = dst.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    if let Err(e) = std::fs::copy(&src_path, &dst) {
        warn!("[local-core] nativeStageUpload copy failed: {}", e);
        return std::ptr::null_mut();
    }
    env.new_string(upload_id)
        .map(|s| s.into_raw())
        .unwrap_or(std::ptr::null_mut())
}
