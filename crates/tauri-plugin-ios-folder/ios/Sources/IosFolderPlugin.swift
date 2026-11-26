import Foundation
import MobileCoreServices
import SwiftRs
import Tauri
import UIKit
import UniformTypeIdentifiers
import WebKit

private let kBookmarksKey = "cipherone_ios_folder_bookmarks_v1"

final class FolderPickerDelegate: NSObject, UIDocumentPickerDelegate {
  private let onPicked: (URL?) -> Void

  init(onPicked: @escaping (URL?) -> Void) {
    self.onPicked = onPicked
  }

  func documentPicker(_ controller: UIDocumentPickerViewController, didPickDocumentsAt urls: [URL]) {
    onPicked(urls.first)
  }

  func documentPickerWasCancelled(_ controller: UIDocumentPickerViewController) {
    onPicked(nil)
  }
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

      let delegate = FolderPickerDelegate { [weak self] pickedUrl in
        guard let self = self else { return }
        self.activeDelegate = nil
        guard let url = pickedUrl else {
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
}

@_cdecl("init_plugin_ios_folder")
public func initPlugin() -> Plugin {
  return IosFolderPlugin()
}
