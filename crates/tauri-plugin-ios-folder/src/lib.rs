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
