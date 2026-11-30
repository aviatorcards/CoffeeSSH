import SwiftUI

/// Two-row hardware-style extended terminal accessory keyboard bar.
/// Row 1: Esc | / | | | \ | Home | ↑ | End | PgUp | Fn  (switches to F1–F10 when Fn is active)
/// Row 2: Tab | Ctrl | Alt | ← | ↓ | → | PgDn | Paste | [Hide Keyboard]
struct CoffeeSSHKeyboardBar: View {
    @Bindable var session: TerminalSession
    let enableHaptics: Bool
    let isKeyboardVisible: Bool
    let onToggleKeyboard: () -> Void
    var onPaste: () -> Void = {}

    private let row1Standard: [TerminalSpecialKey] = [
        .esc, .slash, .pipe, .backslash, .home, .up, .end, .pgUp, .fn
    ]

    private let row1FunctionKeys: [TerminalSpecialKey] = [
        .f1, .f2, .f3, .f4, .f5, .f6, .f7, .f8, .f9, .f10
    ]

    private let row2Keys: [TerminalSpecialKey] = [
        .tab, .ctrl, .alt, .left, .down, .right, .pgDn
    ]

    var body: some View {
        VStack(spacing: 4) {
            // Row 1 (Standard symbols/navigation OR F1-F10 when Fn is toggled)
            HStack(spacing: 4) {
                if session.isFnActive {
                    ForEach(row1FunctionKeys) { key in
                        TerminalKeyCap(
                            title: key.rawValue,
                            isActive: false
                        ) {
                            HapticsHelper.lightImpact(enabled: enableHaptics)
                            session.sendSpecialKey(key)
                            session.isFnActive = false
                        }
                    }
                    TerminalKeyCap(title: "Fn", isActive: true) {
                        HapticsHelper.lightImpact(enabled: enableHaptics)
                        session.sendSpecialKey(.fn)
                    }
                } else {
                    ForEach(row1Standard) { key in
                        TerminalKeyCap(
                            title: key.rawValue,
                            isActive: key == .fn && session.isFnActive
                        ) {
                            HapticsHelper.lightImpact(enabled: enableHaptics)
                            session.sendSpecialKey(key)
                        }
                    }
                }
            }

            // Row 2 (Modifiers + Arrow Keys + Dismiss/Show Keyboard)
            HStack(spacing: 4) {
                ForEach(row2Keys) { key in
                    TerminalKeyCap(
                        title: key.rawValue,
                        isActive: (key == .ctrl && session.isCtrlActive)
                            || (key == .alt && session.isAltActive)
                    ) {
                        HapticsHelper.lightImpact(enabled: enableHaptics)
                        session.sendSpecialKey(key)
                    }
                }

                Button {
                    HapticsHelper.lightImpact(enabled: enableHaptics)
                    onPaste()
                } label: {
                    Image(systemName: "doc.on.clipboard")
                        .font(.system(size: 13, weight: .semibold))
                        .frame(maxWidth: .infinity, minHeight: 34)
                        .background(Color(white: 0.22))
                        .foregroundStyle(.white)
                        .clipShape(RoundedRectangle(cornerRadius: 5, style: .continuous))
                        .overlay(
                            RoundedRectangle(cornerRadius: 5, style: .continuous)
                                .stroke(Color.white.opacity(0.12), lineWidth: 0.5)
                        )
                }
                .buttonStyle(.plain)
                .accessibilityLabel("Paste")

                Button {
                    HapticsHelper.lightImpact(enabled: enableHaptics)
                    onToggleKeyboard()
                } label: {
                    Image(systemName: isKeyboardVisible ? "keyboard.chevron.compact.down" : "keyboard")
                        .font(.system(size: 13, weight: .semibold))
                        .frame(maxWidth: .infinity, minHeight: 34)
                        .background(Color(white: 0.22))
                        .foregroundStyle(.white)
                        .clipShape(RoundedRectangle(cornerRadius: 5, style: .continuous))
                        .overlay(
                            RoundedRectangle(cornerRadius: 5, style: .continuous)
                                .stroke(Color.white.opacity(0.12), lineWidth: 0.5)
                        )
                }
                .buttonStyle(.plain)
                .accessibilityLabel(isKeyboardVisible ? "Hide keyboard" : "Show keyboard")
            }
        }
        .padding(.horizontal, 5)
        .padding(.vertical, 5)
        .background(Color(white: 0.11))
        .overlay(alignment: .top) {
            Rectangle()
                .fill(Color.white.opacity(0.12))
                .frame(height: 0.5)
        }
    }
}

private struct TerminalKeyCap: View {
    let title: String
    let isActive: Bool
    let action: () -> Void

    var body: some View {
        Button(action: action) {
            Text(title)
                .font(.system(size: 12, weight: .semibold, design: .monospaced))
                .lineLimit(1)
                .minimumScaleFactor(0.65)
                .frame(maxWidth: .infinity, minHeight: 34)
                .background(isActive ? Color.accentColor : Color(white: 0.24))
                .foregroundStyle(isActive ? Color.white : Color(white: 0.92))
                .clipShape(RoundedRectangle(cornerRadius: 5, style: .continuous))
                .overlay(
                    RoundedRectangle(cornerRadius: 5, style: .continuous)
                        .stroke(Color.white.opacity(isActive ? 0.35 : 0.10), lineWidth: 0.5)
                )
        }
        .buttonStyle(.plain)
    }
}
