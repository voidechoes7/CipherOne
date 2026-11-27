import Foundation
import LocalAuthentication
import MobileCoreServices
import Security
import SwiftRs
import Tauri
import UIKit
import UniformTypeIdentifiers
import WebKit

private let kBookmarksKey = "cipherone_ios_folder_bookmarks_v1"
private let kKeychainService = "com.voidechoes7.cipherone.biometric-vault"

final class FolderPickerDelegate: NSObject, UIDocumentPickerDelegate {
  private let onPicked: ([URL]) -> Void

  init(onPicked: @escaping ([URL]) -> Void) {
    self.onPicked = onPicked
  }

  func documentPicker(_ controller: UIDocumentPickerViewController, didPickDocumentsAt urls: [URL]) {
    onPicked(urls)
  }

  func documentPickerWasCancelled(_ controller: UIDocumentPickerViewController) {
    onPicked([])
  }
}

struct PickFilesArgs: Decodable {
  let multiple: Bool?
}

struct SetAppIconArgs: Decodable {
  let iconName: String?
}

struct StoreBiometricKeyArgs: Decodable {
  let account: String
  let keyB64: String
}

struct LoadBiometricKeyArgs: Decodable {
  let account: String
  let reason: String
}

struct DeleteBiometricKeyArgs: Decodable {
  let account: String
}

class IosFolderPlugin: Plugin {
  private var activeDelegate: FolderPickerDelegate?
  private var activeScopedUrls: [String: URL] = [:]
  private var privacyOverlay: UIVisualEffectView?
  private var observersRegistered = false

  deinit {
    for (_, url) in activeScopedUrls {
      url.stopAccessingSecurityScopedResource()
    }
    activeScopedUrls.removeAll()
    NotificationCenter.default.removeObserver(self)
  }

  public override func load(webview: WKWebView) {
    restoreSavedBookmarks()
    purgePickedStagingDirectory()
    registerPrivacyScreenObservers()
  }

  // MARK: - M-02: iOS App Switcher Privacy Blur Overlay

  private func registerPrivacyScreenObservers() {
    guard !observersRegistered else { return }
    observersRegistered = true
    NotificationCenter.default.addObserver(
      self,
      selector: #selector(handleWillResignActive),
      name: UIApplication.willResignActiveNotification,
      object: nil
    )
    NotificationCenter.default.addObserver(
      self,
      selector: #selector(handleDidBecomeActive),
      name: UIApplication.didBecomeActiveNotification,
      object: nil
    )
  }

  @objc private func handleWillResignActive() {
    DispatchQueue.main.async { [weak self] in
      guard let self = self, self.privacyOverlay == nil else { return }
      let hostView: UIView? =
        (self.manager.viewController?.view.window as UIView?)
        ?? self.manager.viewController?.view
      guard let hostView = hostView else {
        return
      }
      let blur = UIBlurEffect(style: .systemUltraThinMaterialDark)
      let overlay = UIVisualEffectView(effect: blur)
      overlay.frame = hostView.bounds
      overlay.autoresizingMask = [.flexibleWidth, .flexibleHeight]
      overlay.tag = 0xC1F0_5E1D
      hostView.addSubview(overlay)
      self.privacyOverlay = overlay
    }
  }

  @objc private func handleDidBecomeActive() {
    DispatchQueue.main.async { [weak self] in
      self?.privacyOverlay?.removeFromSuperview()
      self?.privacyOverlay = nil
    }
  }

  // MARK: - M-01: Temporary Picked-File Staging Cleanup & Scoped Bookmark Hygiene

  private func purgePickedStagingDirectory() {
    let stagingRoot = FileManager.default.temporaryDirectory
      .appendingPathComponent("cipherone_picked", isDirectory: true)
    guard FileManager.default.fileExists(atPath: stagingRoot.path) else { return }
    if let enumerator = FileManager.default.enumerator(at: stagingRoot, includingPropertiesForKeys: nil) {
      for case let fileUrl as URL in enumerator {
        var isDir: ObjCBool = false
        if FileManager.default.fileExists(atPath: fileUrl.path, isDirectory: &isDir), !isDir.boolValue {
          if let attrs = try? FileManager.default.attributesOfItem(atPath: fileUrl.path),
             let size = attrs[.size] as? Int, size > 0, size <= 32 * 1024 * 1024,
             let handle = try? FileHandle(forWritingTo: fileUrl) {
            let zeros = Data(count: min(size, 1024 * 1024))
            var remaining = size
            while remaining > 0 {
              let chunk = min(remaining, zeros.count)
              try? handle.write(contentsOf: zeros.prefix(chunk))
              remaining -= chunk
            }
            try? handle.synchronize()
            try? handle.close()
          }
        }
      }
    }
    try? FileManager.default.removeItem(at: stagingRoot)
  }

  private func restoreSavedBookmarks() {
    guard let stored = UserDefaults.standard.dictionary(forKey: kBookmarksKey) as? [String: Data] else {
      return
    }
    var updated: [String: Data] = [:]
    for (key, data) in stored {
      var isStale = false
      if let url = try? URL(
        resolvingBookmarkData: data,
        options: [],
        relativeTo: nil,
        bookmarkDataIsStale: &isStale
      ) {
        if activeScopedUrls[url.path] == nil {
          if url.startAccessingSecurityScopedResource() {
            activeScopedUrls[url.path] = url
          }
        }
        if isStale,
          let refreshed = try? url.bookmarkData(
            options: [],
            includingResourceValuesForKeys: nil,
            relativeTo: nil
          )
        {
          updated[url.path] = refreshed
        } else {
          updated[key] = data
        }
      }
      // Broken/revoked bookmarks are pruned automatically by omitting them from `updated`.
    }
    if updated.count != stored.count || updated != stored {
      UserDefaults.standard.set(updated, forKey: kBookmarksKey)
    }
  }

  private func persistBookmark(for url: URL) {
    guard
      let data = try? url.bookmarkData(
        options: [],
        includingResourceValuesForKeys: nil,
        relativeTo: nil
      )
    else {
      return
    }
    var stored =
      (UserDefaults.standard.dictionary(forKey: kBookmarksKey) as? [String: Data]) ?? [:]
    stored[url.path] = data
    UserDefaults.standard.set(stored, forKey: kBookmarksKey)
  }

  // MARK: - Folder & File Pickers

  @objc public func pickFolder(_ invoke: Invoke) {
    DispatchQueue.main.async { [weak self] in
      guard let self = self else {
        invoke.reject("Plugin instance deallocated")
        return
      }
      guard let presenter = self.manager.viewController else {
        invoke.reject("No active iOS view controller to present folder picker")
        return
      }

      let picker: UIDocumentPickerViewController
      if #available(iOS 14.0, *) {
        picker = UIDocumentPickerViewController(forOpeningContentTypes: [UTType.folder])
      } else {
        picker = UIDocumentPickerViewController(
          documentTypes: [kUTTypeFolder as String],
          in: .open
        )
      }

      picker.allowsMultipleSelection = false
      picker.modalPresentationStyle = .fullScreen

      let delegate = FolderPickerDelegate { [weak self] urls in
        guard let self = self else { return }
        self.activeDelegate = nil
        guard let url = urls.first else {
          invoke.resolve(["path": NSNull()])
          return
        }
        if self.activeScopedUrls[url.path] == nil {
          if url.startAccessingSecurityScopedResource() {
            self.activeScopedUrls[url.path] = url
          }
        }
        self.persistBookmark(for: url)
        invoke.resolve(["path": url.path])
      }

      self.activeDelegate = delegate
      picker.delegate = delegate
      presenter.present(picker, animated: true, completion: nil)
    }
  }

  /// Picks one or more files using `asCopy: true` so iOS materializes iCloud Drive /
  /// File Provider documents into readable local temp copies before Rust reads them.
  @objc public func pickFiles(_ invoke: Invoke) {
    let args = try? invoke.parseArgs(PickFilesArgs.self)
    let allowMultiple = args?.multiple ?? false

    DispatchQueue.main.async { [weak self] in
      guard let self = self else {
        invoke.reject("Plugin instance deallocated")
        return
      }
      guard let presenter = self.manager.viewController else {
        invoke.reject("No active iOS view controller to present file picker")
        return
      }

      let picker: UIDocumentPickerViewController
      if #available(iOS 14.0, *) {
        picker = UIDocumentPickerViewController(
          forOpeningContentTypes: [UTType.item, UTType.data, UTType.archive],
          asCopy: true
        )
      } else {
        picker = UIDocumentPickerViewController(
          documentTypes: [kUTTypeItem as String, kUTTypeData as String],
          in: .import
        )
      }

      picker.allowsMultipleSelection = allowMultiple
      picker.modalPresentationStyle = .fullScreen

      let delegate = FolderPickerDelegate { [weak self] urls in
        guard let self = self else { return }
        self.activeDelegate = nil
        if urls.isEmpty {
          invoke.resolve(["paths": []])
          return
        }
        var copiedPaths: [String] = []
        let stagingRoot = FileManager.default.temporaryDirectory
          .appendingPathComponent("cipherone_picked", isDirectory: true)
        try? FileManager.default.createDirectory(
          at: stagingRoot,
          withIntermediateDirectories: true,
          attributes: nil
        )
        let batchDir = stagingRoot.appendingPathComponent(UUID().uuidString, isDirectory: true)
        try? FileManager.default.createDirectory(
          at: batchDir,
          withIntermediateDirectories: true,
          attributes: nil
        )

        for url in urls {
          let scoped = url.startAccessingSecurityScopedResource()
          defer {
            if scoped {
              url.stopAccessingSecurityScopedResource()
            }
          }
          let safeName = url.lastPathComponent.isEmpty ? "file" : url.lastPathComponent
          let dst = batchDir.appendingPathComponent(safeName)
          do {
            if FileManager.default.fileExists(atPath: dst.path) {
              try FileManager.default.removeItem(at: dst)
            }
            try FileManager.default.copyItem(at: url, to: dst)
            copiedPaths.append(dst.path)
          } catch {
            copiedPaths.append(url.path)
          }
        }
        invoke.resolve(["paths": copiedPaths])
      }

      self.activeDelegate = delegate
      picker.delegate = delegate
      presenter.present(picker, animated: true, completion: nil)
    }
  }

  @objc public func cleanupPickedFiles(_ invoke: Invoke) {
    purgePickedStagingDirectory()
    invoke.resolve(["cleaned": true])
  }

  // MARK: - C-01: Hardware-Backed iOS Keychain (BiometryCurrentSet + ThisDeviceOnly)

  @objc public func storeBiometricKey(_ invoke: Invoke) {
    guard let args = try? invoke.parseArgs(StoreBiometricKeyArgs.self),
          !args.account.isEmpty,
          let secretData = Data(base64Encoded: args.keyB64),
          secretData.count == 32
    else {
      invoke.reject("Invalid biometric Keychain key payload")
      return
    }

    var cfErr: Unmanaged<CFError>?
    guard let accessControl = SecAccessControlCreateWithFlags(
      kCFAllocatorDefault,
      kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly,
      .biometryCurrentSet,
      &cfErr
    ) else {
      invoke.reject("Failed to create Secure Enclave biometry access control")
      return
    }

    // Delete any pre-existing item for this vault account
    let deleteQuery: [String: Any] = [
      kSecClass as String: kSecClassGenericPassword,
      kSecAttrService as String: kKeychainService,
      kSecAttrAccount as String: args.account,
    ]
    SecItemDelete(deleteQuery as CFDictionary)

    let addQuery: [String: Any] = [
      kSecClass as String: kSecClassGenericPassword,
      kSecAttrService as String: kKeychainService,
      kSecAttrAccount as String: args.account,
      kSecValueData as String: secretData,
      kSecAttrAccessControl as String: accessControl,
    ]
    let status = SecItemAdd(addQuery as CFDictionary, nil)
    if status == errSecSuccess {
      invoke.resolve(["stored": true])
    } else {
      invoke.reject("iOS Keychain store failed (OSStatus \(status))")
    }
  }

  @objc public func loadBiometricKey(_ invoke: Invoke) {
    guard let args = try? invoke.parseArgs(LoadBiometricKeyArgs.self),
          !args.account.isEmpty
    else {
      invoke.reject("Invalid biometric Keychain query")
      return
    }

    let context = LAContext()
    context.localizedReason = args.reason
    context.localizedFallbackTitle = "Use Master Password"

    let query: [String: Any] = [
      kSecClass as String: kSecClassGenericPassword,
      kSecAttrService as String: kKeychainService,
      kSecAttrAccount as String: args.account,
      kSecReturnData as String: true,
      kSecMatchLimit as String: kSecMatchLimitOne,
      kSecUseAuthenticationContext as String: context,
    ]

    DispatchQueue.global(qos: .userInitiated).async {
      var item: CFTypeRef?
      let status = SecItemCopyMatching(query as CFDictionary, &item)
      if status == errSecSuccess, var data = item as? Data, data.count == 32 {
        let b64 = data.base64EncodedString()
        data.resetBytes(in: 0..<data.count)
        invoke.resolve(["keyB64": b64])
      } else if status == errSecUserCanceled {
        invoke.reject("Biometric authentication cancelled by user")
      } else if status == errSecItemNotFound {
        invoke.reject("No Keychain biometric key found for this vault (re-enable Face ID in Settings)")
      } else {
        invoke.reject("iOS Keychain biometric unlock failed (OSStatus \(status))")
      }
    }
  }

  @objc public func deleteBiometricKey(_ invoke: Invoke) {
    guard let args = try? invoke.parseArgs(DeleteBiometricKeyArgs.self),
          !args.account.isEmpty
    else {
      invoke.resolve(["deleted": false])
      return
    }
    let query: [String: Any] = [
      kSecClass as String: kSecClassGenericPassword,
      kSecAttrService as String: kKeychainService,
      kSecAttrAccount as String: args.account,
    ]
    let status = SecItemDelete(query as CFDictionary)
    invoke.resolve(["deleted": status == errSecSuccess || status == errSecItemNotFound])
  }

  // MARK: - Dynamic Home Screen App Icon

  /// Changes the native iOS SpringBoard Home Screen icon using `CFBundleAlternateIcons`.
  /// Pass `nil` or empty string to restore the primary app icon.
  @objc public func setAppIcon(_ invoke: Invoke) {
    let args = try? invoke.parseArgs(SetAppIconArgs.self)
    let rawName = args?.iconName?.trimmingCharacters(in: .whitespacesAndNewlines)
    let targetName: String? = (rawName == nil || rawName!.isEmpty) ? nil : rawName

    DispatchQueue.main.async {
      guard UIApplication.shared.supportsAlternateIcons else {
        invoke.reject("Alternate app icons are not supported on this iOS device")
        return
      }
      UIApplication.shared.setAlternateIconName(targetName) { error in
        if let error = error {
          invoke.reject("Failed to switch iOS Home Screen icon: \(error.localizedDescription)")
        } else {
          invoke.resolve([
            "applied": true,
            "iconName": targetName ?? NSNull(),
          ])
        }
      }
    }
  }
}

@_cdecl("init_plugin_ios_folder")
public func initPlugin() -> Plugin {
  return IosFolderPlugin()
}
