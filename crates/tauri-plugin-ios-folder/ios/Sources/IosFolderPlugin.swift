import Foundation
import MobileCoreServices
import SwiftRs
import Tauri
import UIKit
import UniformTypeIdentifiers
import WebKit

private let kBookmarksKey = "cipherone_ios_folder_bookmarks_v1"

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

class IosFolderPlugin: Plugin {
  private var activeDelegate: FolderPickerDelegate?
  private var activeScopedUrls: [URL] = []

  public override func load(webview: WKWebView) {
    restoreSavedBookmarks()
  }

  private func restoreSavedBookmarks() {
    guard let stored = UserDefaults.standard.dictionary(forKey: kBookmarksKey) as? [String: Data] else {
      return
    }
    var updated = stored
    for (key, data) in stored {
      var isStale = false
      if let url = try? URL(
        resolvingBookmarkData: data,
        options: [],
        relativeTo: nil,
        bookmarkDataIsStale: &isStale
      ) {
        if url.startAccessingSecurityScopedResource() {
          activeScopedUrls.append(url)
        }
        if isStale,
          let refreshed = try? url.bookmarkData(
            options: [],
            includingResourceValuesForKeys: nil,
            relativeTo: nil
          )
        {
          updated[key] = refreshed
        }
      }
    }
    if updated != stored {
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
        if url.startAccessingSecurityScopedResource() {
          self.activeScopedUrls.append(url)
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
            // Fallback to direct path if already materialized in app temp container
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
