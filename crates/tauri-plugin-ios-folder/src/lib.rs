use serde::{Deserialize, Serialize};
use tauri::{
    plugin::{Builder, TauriPlugin},
    Manager, Runtime,
};

#[cfg(target_os = "ios")]
use tauri::plugin::PluginHandle;

#[cfg(not(target_os = "ios"))]
use tauri::AppHandle;

#[cfg(target_os = "ios")]
tauri::ios_plugin_binding!(init_plugin_ios_folder);

#[derive(Debug, Deserialize)]
#[allow(dead_code)]
struct PickFolderResponse {
    path: Option<String>,
}

#[derive(Debug, Serialize)]
#[allow(dead_code)]
struct PickFilesRequest {
    multiple: bool,
}

#[derive(Debug, Deserialize)]
#[allow(dead_code)]
struct PickFilesResponse {
    paths: Vec<String>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
#[allow(dead_code)]
struct SetAppIconRequest {
    icon_name: Option<String>,
}

#[derive(Debug, Deserialize)]
#[allow(dead_code)]
struct SetAppIconResponse {
    applied: bool,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
#[allow(dead_code)]
struct StoreBiometricKeyRequest {
    account: String,
    key_b64: String,
}

#[derive(Debug, Deserialize)]
#[allow(dead_code)]
struct StoreBiometricKeyResponse {
    stored: bool,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
#[allow(dead_code)]
struct LoadBiometricKeyRequest {
    account: String,
    reason: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
#[allow(dead_code)]
struct LoadBiometricKeyResponse {
    key_b64: String,
}

#[derive(Debug, Serialize)]
#[allow(dead_code)]
struct DeleteBiometricKeyRequest {
    account: String,
}

#[derive(Debug, Deserialize)]
#[allow(dead_code)]
struct DeleteBiometricKeyResponse {
    deleted: bool,
}

#[derive(Debug, Deserialize)]
#[allow(dead_code)]
struct CleanupResponse {
    cleaned: bool,
}

pub struct IosFolder<R: Runtime> {
    #[cfg(target_os = "ios")]
    handle: PluginHandle<R>,
    #[cfg(not(target_os = "ios"))]
    _app: AppHandle<R>,
}

impl<R: Runtime> IosFolder<R> {
    #[cfg(target_os = "ios")]
    pub fn pick_folder(&self) -> Result<Option<String>, String> {
        let res: PickFolderResponse = self
            .handle
            .run_mobile_plugin("pickFolder", ())
            .map_err(|e| format!("iOS folder picker failed: {e}"))?;
        Ok(res.path)
    }

    #[cfg(not(target_os = "ios"))]
    pub fn pick_folder(&self) -> Result<Option<String>, String> {
        Ok(None)
    }

    #[cfg(target_os = "ios")]
    pub fn pick_files(&self, multiple: bool) -> Result<Vec<String>, String> {
        let res: PickFilesResponse = self
            .handle
            .run_mobile_plugin("pickFiles", PickFilesRequest { multiple })
            .map_err(|e| format!("iOS file picker failed: {e}"))?;
        Ok(res.paths)
    }

    #[cfg(not(target_os = "ios"))]
    pub fn pick_files(&self, _multiple: bool) -> Result<Vec<String>, String> {
        Ok(Vec::new())
    }

    #[cfg(target_os = "ios")]
    pub fn set_app_icon(&self, icon_name: Option<String>) -> Result<bool, String> {
        let res: SetAppIconResponse = self
            .handle
            .run_mobile_plugin("setAppIcon", SetAppIconRequest { icon_name })
            .map_err(|e| format!("iOS icon switch failed: {e}"))?;
        Ok(res.applied)
    }

    #[cfg(not(target_os = "ios"))]
    pub fn set_app_icon(&self, _icon_name: Option<String>) -> Result<bool, String> {
        Ok(false)
    }

    #[cfg(target_os = "ios")]
    pub fn store_biometric_key(&self, account: String, key_b64: String) -> Result<bool, String> {
        let res: StoreBiometricKeyResponse = self
            .handle
            .run_mobile_plugin(
                "storeBiometricKey",
                StoreBiometricKeyRequest { account, key_b64 },
            )
            .map_err(|e| format!("iOS Keychain biometric key store failed: {e}"))?;
        Ok(res.stored)
    }

    #[cfg(not(target_os = "ios"))]
    pub fn store_biometric_key(&self, _account: String, _key_b64: String) -> Result<bool, String> {
        Err("iOS Keychain biometric key storage is only available on iOS".to_string())
    }

    #[cfg(target_os = "ios")]
    pub fn load_biometric_key(&self, account: String, reason: String) -> Result<String, String> {
        let res: LoadBiometricKeyResponse = self
            .handle
            .run_mobile_plugin(
                "loadBiometricKey",
                LoadBiometricKeyRequest { account, reason },
            )
            .map_err(|e| format!("iOS Keychain biometric unlock failed: {e}"))?;
        Ok(res.key_b64)
    }

    #[cfg(not(target_os = "ios"))]
    pub fn load_biometric_key(&self, _account: String, _reason: String) -> Result<String, String> {
        Err("iOS Keychain biometric unlock is only available on iOS".to_string())
    }

    #[cfg(target_os = "ios")]
    pub fn delete_biometric_key(&self, account: String) -> Result<bool, String> {
        let res: DeleteBiometricKeyResponse = self
            .handle
            .run_mobile_plugin("deleteBiometricKey", DeleteBiometricKeyRequest { account })
            .map_err(|e| format!("iOS Keychain delete failed: {e}"))?;
        Ok(res.deleted)
    }

    #[cfg(not(target_os = "ios"))]
    pub fn delete_biometric_key(&self, _account: String) -> Result<bool, String> {
        Ok(false)
    }

    #[cfg(target_os = "ios")]
    pub fn cleanup_picked_files(&self) -> Result<bool, String> {
        let res: CleanupResponse = self
            .handle
            .run_mobile_plugin("cleanupPickedFiles", ())
            .map_err(|e| format!("iOS temp cleanup failed: {e}"))?;
        Ok(res.cleaned)
    }

    #[cfg(not(target_os = "ios"))]
    pub fn cleanup_picked_files(&self) -> Result<bool, String> {
        Ok(false)
    }
}

pub trait IosFolderExt<R: Runtime> {
    fn ios_folder(&self) -> &IosFolder<R>;
}

impl<R: Runtime, T: Manager<R>> IosFolderExt<R> for T {
    fn ios_folder(&self) -> &IosFolder<R> {
        self.state::<IosFolder<R>>().inner()
    }
}

pub fn init<R: Runtime>() -> TauriPlugin<R> {
    Builder::new("ios-folder")
        .setup(|app, api| {
            #[cfg(target_os = "ios")]
            let state: IosFolder<R> = {
                let handle = api.register_ios_plugin(init_plugin_ios_folder)?;
                IosFolder { handle }
            };
            #[cfg(not(target_os = "ios"))]
            let state: IosFolder<R> = {
                let _ = api;
                IosFolder { _app: app.clone() }
            };
            app.manage(state);
            Ok(())
        })
        .build()
}
