//! ブラウザ版のための `tauri` の代替。
//!
//! 共有コード(ui/src-tauri/src の app.rs と engine/)は Tauri のコマンドとして書かれている。
//! ブラウザ版はそれを WebAssembly にして Web Worker の中で動かすので、使っている
//! わずかな API(`State`・`AppHandle`・`Manager::state`・`#[command]`)だけをここで用意する。
//!
//! - `#[command]` は元の関数をそのまま残し、JSON の引数で呼べる包み
//!   (`__web_cmd_<名前>`)を隣に生成する。引数名は Tauri と同じく camelCase で受ける。
//! - `generate_handler![...]` はコマンド名から包みを呼ぶ振り分け関数を作る。
//! - 状態は `manage` で 1 つ登録し、`AppHandle::state` で取り出す(Worker は 1 スレッド)。

use std::any::Any;
use std::sync::OnceLock;

pub use kamelio_tauri_shim_macros::{command, generate_handler};

#[doc(hidden)]
pub use serde_json as __serde_json;

/// 登録済みの状態(アプリの寿命の間生きる)。
static MANAGED: OnceLock<&'static (dyn Any + Send + Sync)> = OnceLock::new();

/// アプリの状態を登録する(1 回だけ。2 回目は false)。
pub fn manage<T: Any + Send + Sync>(value: T) -> bool {
    let leaked: &'static T = Box::leak(Box::new(value));
    MANAGED.set(leaked).is_ok()
}

fn managed<T: Any + Send + Sync>() -> &'static T {
    MANAGED
        .get()
        .and_then(|v| v.downcast_ref::<T>())
        .expect("app state is not managed")
}

/// `tauri::State` の代替(登録済みの状態への参照)。
pub struct State<'r, T: Send + Sync + 'static>(&'r T);

impl<T: Send + Sync + 'static> Clone for State<'_, T> {
    fn clone(&self) -> Self {
        *self
    }
}
impl<T: Send + Sync + 'static> Copy for State<'_, T> {}

impl<T: Send + Sync + 'static> std::ops::Deref for State<'_, T> {
    type Target = T;
    fn deref(&self) -> &T {
        self.0
    }
}

/// `tauri::AppHandle` の代替(状態の取り出し口)。
#[derive(Clone, Default, Debug)]
pub struct AppHandle;

/// `tauri::Manager` の代替。
pub trait Manager {
    fn state<T: Any + Send + Sync>(&self) -> State<'static, T>;
}

impl Manager for AppHandle {
    fn state<T: Any + Send + Sync>(&self) -> State<'static, T> {
        State(managed::<T>())
    }
}

/// コマンドの振り分け関数の型(未知のコマンドは None)。
pub type Handler = fn(&str, &AppHandle, &serde_json::Value) -> Option<Result<serde_json::Value, String>>;

#[doc(hidden)]
pub fn __arg<T: serde::de::DeserializeOwned>(args: &serde_json::Value, key: &str) -> Result<T, String> {
    let v = args.get(key).cloned().unwrap_or(serde_json::Value::Null);
    serde_json::from_value(v).map_err(|e| format!("invalid args `{key}`: {e}"))
}

#[doc(hidden)]
pub fn __ok<T: serde::Serialize>(v: T) -> Result<serde_json::Value, String> {
    serde_json::to_value(v).map_err(|e| format!("serialize: {e}"))
}

#[doc(hidden)]
pub fn __result<T: serde::Serialize, E: std::fmt::Display>(r: Result<T, E>) -> Result<serde_json::Value, String> {
    match r {
        Ok(v) => __ok(v),
        Err(e) => Err(e.to_string()),
    }
}


// `tauri::Emitter` の代替。Worker 内のエンジンからメインスレッドへイベントを運ぶ。
use wasm_bindgen::prelude::wasm_bindgen;

#[wasm_bindgen]
extern "C" {
    #[wasm_bindgen(js_namespace = __kamelioHost, js_name = emit)]
    fn host_emit(event: &str, payload_json: &str);
}

pub trait Emitter {
    fn emit<S: serde::Serialize>(&self, event: &str, payload: S) -> Result<(), serde_json::Error>;
}

impl Emitter for AppHandle {
    fn emit<S: serde::Serialize>(&self, event: &str, payload: S) -> Result<(), serde_json::Error> {
        let json = serde_json::to_string(&payload)?;
        host_emit(event, &json);
        Ok(())
    }
}
