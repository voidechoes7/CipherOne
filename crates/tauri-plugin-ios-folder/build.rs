fn main() {
    tauri_plugin::Builder::new(&[])
        .ios_path("ios")
        .try_build()
        .expect("failed to build tauri-plugin-ios-folder");
}
