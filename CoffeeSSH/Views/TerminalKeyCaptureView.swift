import SwiftUI
import UniformTypeIdentifiers

#if os(iOS) || os(visionOS)
import UIKit
#elseif os(macOS)
import AppKit
#endif

// MARK: - Cross-Platform Clipboard & Haptics Helpers

enum ClipboardHelper {
    /// Standard clipboard copy for non-secret values such as OpenSSH public keys or fingerprints.
    static func copy(_ string: String) {
        #if os(iOS) || os(visionOS)
        UIPasteboard.general.string = string
        #elseif os(macOS)
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(string, forType: .string)
        #endif
    }

    /// Local-only, auto-expiring copy for sensitive terminal output so it does not sync over
    /// Universal Clipboard / Handoff and clears automatically after `expirationSeconds`.
    static func copySensitive(_ string: String, expirationSeconds: TimeInterval = 60) {
        #if os(iOS) || os(visionOS)
        let options: [UIPasteboard.OptionsKey: Any] = [
            .localOnly: true,
            .expirationDate: Date().addingTimeInterval(expirationSeconds)
        ]
        UIPasteboard.general.setItems([[UTType.plainText.identifier: string]], options: options)
        #elseif os(macOS)
        let pasteboard = NSPasteboard.general
        pasteboard.clearContents()
        pasteboard.setString(string, forType: .string)
        // Mark transient & concealed per nspasteboard.org convention so clipboard managers skip it.
        pasteboard.setData(Data(), forType: NSPasteboard.PasteboardType("org.nspasteboard.TransientType"))
        pasteboard.setData(Data(), forType: NSPasteboard.PasteboardType("org.nspasteboard.ConcealedType"))
        let expectedChangeCount = pasteboard.changeCount
        Task { @MainActor in
            try? await Task.sleep(for: .seconds(expirationSeconds))
            if NSPasteboard.general.changeCount == expectedChangeCount {
                NSPasteboard.general.clearContents()
            }
        }
        #endif
    }

    static func paste() -> String? {
        #if os(iOS) || os(visionOS)
        return UIPasteboard.general.string
        #elseif os(macOS)
        return NSPasteboard.general.string(forType: .string)
        #else
        return nil
        #endif
    }
}

enum HapticsHelper {
    @MainActor
    static func lightImpact(enabled: Bool) {
        guard enabled else { return }
        #if os(iOS)
        let generator = UIImpactFeedbackGenerator(style: .light)
        generator.impactOccurred()
        #endif
    }
}

// MARK: - Platform-Native Direct Terminal Key Input Bridge

#if os(iOS) || os(visionOS)

/// Invisible `UIKeyInput` view that captures every software & hardware keystroke directly
/// for real-time SSH PTY interaction (including Backspace, Return, Tab, Escape, Arrows, and Ctrl+key)
/// without autocorrect, smart quotes, or line-buffering lag.
struct TerminalKeyCaptureView: UIViewRepresentable {
    @Binding var isFocused: Bool
    var onText: (String) -> Void
    var onPaste: ((String) -> Void)? = nil
    var onBackspace: () -> Void
    var onReturn: () -> Void
    var onSpecialKey: (TerminalSpecialKey) -> Void
    var onRawBytes: (Data) -> Void

    func makeUIView(context: Context) -> TerminalKeyInputUIView {
        let view = TerminalKeyInputUIView()
        view.onText = onText
        view.onBackspace = onBackspace
        view.onReturn = onReturn
        view.onSpecialKey = onSpecialKey
        view.onRawBytes = onRawBytes
        view.onFocusChange = { focused in
            DispatchQueue.main.async {
                if self.isFocused != focused {
                    self.isFocused = focused
                }
            }
        }
        return view
    }

    func updateUIView(_ uiView: TerminalKeyInputUIView, context: Context) {
        uiView.onText = onText
        uiView.onBackspace = onBackspace
        uiView.onReturn = onReturn
        uiView.onSpecialKey = onSpecialKey
        uiView.onRawBytes = onRawBytes

        if isFocused && !uiView.isFirstResponder {
            DispatchQueue.main.async {
                _ = uiView.becomeFirstResponder()
            }
        } else if !isFocused && uiView.isFirstResponder {
            DispatchQueue.main.async {
                _ = uiView.resignFirstResponder()
            }
        }
    }
}

final class TerminalKeyInputUIView: UIView, UIKeyInput, UITextInputTraits {
    var onText: ((String) -> Void)?
    var onBackspace: (() -> Void)?
    var onReturn: (() -> Void)?
    var onSpecialKey: ((TerminalSpecialKey) -> Void)?
    var onRawBytes: ((Data) -> Void)?
    var onFocusChange: ((Bool) -> Void)?

    // Disable all smart text rewriting for terminal accuracy
    var autocorrectionType: UITextAutocorrectionType = .no
    var autocapitalizationType: UITextAutocapitalizationType = .none
    var spellCheckingType: UITextSpellCheckingType = .no
    var smartQuotesType: UITextSmartQuotesType = .no
    var smartDashesType: UITextSmartDashesType = .no
    var smartInsertDeleteType: UITextSmartInsertDeleteType = .no
    var keyboardType: UIKeyboardType = .asciiCapable
    var keyboardAppearance: UIKeyboardAppearance = .dark
    var returnKeyType: UIReturnKeyType = .default

    override var canBecomeFirstResponder: Bool { true }

    var hasText: Bool { true }

    override func becomeFirstResponder() -> Bool {
        let result = super.becomeFirstResponder()
        if result { onFocusChange?(true) }
        return result
    }

    override func resignFirstResponder() -> Bool {
        let result = super.resignFirstResponder()
        if result { onFocusChange?(false) }
        return result
    }

    func insertText(_ text: String) {
        if text == "\n" || text == "\r" {
            onReturn?()
        } else {
            onText?(text)
        }
    }

    func deleteBackward() {
        onBackspace?()
    }

    // Hardware keyboard support (iPad Magic Keyboard / Bluetooth keyboards)
    override func pressesBegan(_ presses: Set<UIPress>, with event: UIPressesEvent?) {
        var handled = false
        for press in presses {
            guard let key = press.key else { continue }

            // Handle Ctrl + letter on hardware keyboards
            if key.modifierFlags.contains(.control), let ch = key.charactersIgnoringModifiers.first {
                if let ascii = ch.uppercased().first?.asciiValue, ascii >= 64 && ascii <= 95 {
                    onRawBytes?(Data([ascii - 64]))
                    handled = true
                    continue
                }
            }

            switch key.keyCode {
            case .keyboardEscape:
                onSpecialKey?(.esc); handled = true
            case .keyboardTab:
                onSpecialKey?(.tab); handled = true
            case .keyboardUpArrow:
                onSpecialKey?(.up); handled = true
            case .keyboardDownArrow:
                onSpecialKey?(.down); handled = true
            case .keyboardLeftArrow:
                onSpecialKey?(.left); handled = true
            case .keyboardRightArrow:
                onSpecialKey?(.right); handled = true
            case .keyboardHome:
                onSpecialKey?(.home); handled = true
            case .keyboardEnd:
                onSpecialKey?(.end); handled = true
            case .keyboardPageUp:
                onSpecialKey?(.pgUp); handled = true
            case .keyboardPageDown:
                onSpecialKey?(.pgDn); handled = true
            default:
                break
            }
        }

        if !handled {
            super.pressesBegan(presses, with: event)
        }
    }
}

#elseif os(macOS)

/// macOS `NSViewRepresentable` direct keystroke capture so the app also works seamlessly when run on Mac.
struct TerminalKeyCaptureView: NSViewRepresentable {
    @Binding var isFocused: Bool
    var onText: (String) -> Void
    var onPaste: ((String) -> Void)? = nil
    var onBackspace: () -> Void
    var onReturn: () -> Void
    var onSpecialKey: (TerminalSpecialKey) -> Void
    var onRawBytes: (Data) -> Void

    func makeNSView(context: Context) -> TerminalKeyInputNSView {
        let view = TerminalKeyInputNSView()
        view.onText = onText
        view.onPaste = onPaste
        view.onBackspace = onBackspace
        view.onReturn = onReturn
        view.onSpecialKey = onSpecialKey
        view.onRawBytes = onRawBytes
        return view
    }

    func updateNSView(_ nsView: TerminalKeyInputNSView, context: Context) {
        nsView.onText = onText
        nsView.onPaste = onPaste
        nsView.onBackspace = onBackspace
        nsView.onReturn = onReturn
        nsView.onSpecialKey = onSpecialKey
        nsView.onRawBytes = onRawBytes

        if isFocused, let window = nsView.window, window.firstResponder !== nsView {
            DispatchQueue.main.async {
                window.makeFirstResponder(nsView)
            }
        }
    }
}

final class TerminalKeyInputNSView: NSView {
    var onText: ((String) -> Void)?
    var onPaste: ((String) -> Void)?
    var onBackspace: (() -> Void)?
    var onReturn: (() -> Void)?
    var onSpecialKey: ((TerminalSpecialKey) -> Void)?
    var onRawBytes: ((Data) -> Void)?

    override var acceptsFirstResponder: Bool { true }

    override func keyDown(with event: NSEvent) {
        // Cmd+V paste support (routed through safe paste / bracketed paste handler when supplied)
        if event.modifierFlags.contains(.command),
           event.charactersIgnoringModifiers?.lowercased() == "v" {
            if let pasted = ClipboardHelper.paste(), !pasted.isEmpty {
                if let onPaste {
                    onPaste(pasted)
                } else {
                    onText?(pasted)
                }
            }
            return
        }

        // Ctrl+key support
        if event.modifierFlags.contains(.control),
           let ch = event.charactersIgnoringModifiers?.first,
           let ascii = ch.uppercased().first?.asciiValue,
           ascii >= 64 && ascii <= 95 {
            onRawBytes?(Data([ascii - 64]))
            return
        }

        switch event.keyCode {
        case 36, 76: // Return / Enter
            onReturn?()
        case 51: // Backspace
            onBackspace?()
        case 48: // Tab
            onSpecialKey?(.tab)
        case 53: // Escape
            onSpecialKey?(.esc)
        case 126: // Up
            onSpecialKey?(.up)
        case 125: // Down
            onSpecialKey?(.down)
        case 123: // Left
            onSpecialKey?(.left)
        case 124: // Right
            onSpecialKey?(.right)
        case 115: // Home
            onSpecialKey?(.home)
        case 119: // End
            onSpecialKey?(.end)
        case 116: // Page Up
            onSpecialKey?(.pgUp)
        case 121: // Page Down
            onSpecialKey?(.pgDn)
        default:
            if let chars = event.characters, !chars.isEmpty {
                onText?(chars)
            }
        }
    }
}

#endif
