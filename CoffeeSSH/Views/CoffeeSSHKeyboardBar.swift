import SwiftUI

/// Accessory keyboard under the terminal.
///
/// A 390pt phone cannot fit nine 44pt keys on one row, which is why Home, PgUp,
/// Tab, Ctrl, Alt, and PgDn were truncating. The standard keys are three rows of
/// six, each at least 44pt tall, with the full word on the cap.
///
/// Row 1: Esc, /, |, \, Tab, Fn
/// Row 2: Ctrl, Alt, Left, Up, Down, Right
/// Row 3: Home, End, PgUp, PgDn, Paste, Keyboard
///
/// Fn replaces row 1 with F1–F10 (scrolling) and a fixed Fn key.
struct CoffeeSSHKeyboardBar: View {
    @Bindable var session: TerminalSession
    let enableHaptics: Bool
    let isKeyboardVisible: Bool
    let onToggleKeyboard: () -> Void
    var onPaste: () -> Void = {}

    @Environment(\.accessibilityReduceTransparency) private var reduceTransparency
    @Environment(\.accessibilityContrast) private var accessibilityContrast

    private let symbolRow: [TerminalSpecialKey] = [
        .esc, .slash, .pipe, .backslash, .tab, .fn
    ]

    private let modifierRow: [TerminalSpecialKey] = [
        .ctrl, .alt, .left, .up, .down, .right
    ]

    private let navigationRow: [TerminalSpecialKey] = [
        .home, .end, .pgUp, .pgDn
    ]

    private let functionKeys: [TerminalSpecialKey] = [
        .f1, .f2, .f3, .f4, .f5, .f6, .f7, .f8, .f9, .f10
    ]

    private var usesGlass: Bool {
        if reduceTransparency { return false }
        return TerminalChrome.usesSystemGlass
    }

    var body: some View {
        Group {
            if #available(iOS 26.0, macOS 26.0, visionOS 26.0, *), usesGlass {
                GlassControlGroup(spacing: 6) {
                    keyRows
                }
            } else {
                keyRows
            }
        }
        .padding(.horizontal, 6)
        .padding(.vertical, 6)
        .background {
            if !usesGlass {
                // Solid bar behind the iOS 17 caps. A light theme only lifts it when
                // Reduce Transparency has already switched the keys to a light chip.
                let lightBar = reduceTransparency && !session.theme.isDark
                Color(white: lightBar ? 0.90 : 0.11)
            }
        }
        .overlay(alignment: .top) {
            if !usesGlass {
                Rectangle()
                    .fill(Color.primary.opacity(0.12))
                    .frame(height: 0.5)
            }
        }
        .dynamicTypeSize(.xSmall ... .xxLarge)
        .environment(\.colorScheme, session.theme.isDark ? .dark : .light)
    }

    private var keyRows: some View {
        VStack(spacing: 6) {
            if session.isFnActive {
                functionKeyRow
            } else {
                equalRow(symbolRow)
            }
            equalRow(modifierRow)
            navigationAndActionsRow
        }
    }

    private func equalRow(_ keys: [TerminalSpecialKey]) -> some View {
        HStack(spacing: 6) {
            ForEach(keys) { key in
                keyCap(key, fillsRow: true)
            }
        }
    }

    /// F1–F10 scroll so each cap stays wide enough for "F10". Fn stays on screen.
    private var functionKeyRow: some View {
        HStack(spacing: 6) {
            ScrollView(.horizontal, showsIndicators: false) {
                HStack(spacing: 6) {
                    ForEach(functionKeys) { key in
                        keyCap(key, fillsRow: false)
                    }
                }
            }
            .fixedSize(horizontal: false, vertical: true)
            keyCap(.fn, fillsRow: false)
                .fixedSize(horizontal: true, vertical: false)
                .layoutPriority(1)
        }
    }

    private var navigationAndActionsRow: some View {
        HStack(spacing: 6) {
            ForEach(navigationRow) { key in
                keyCap(key, fillsRow: true)
            }
            iconCap(
                systemImage: "doc.on.clipboard",
                accessibilityLabel: "Paste",
                isActive: false,
                fillsRow: true,
                action: {
                    HapticsHelper.lightImpact(enabled: enableHaptics)
                    onPaste()
                }
            )
            iconCap(
                systemImage: isKeyboardVisible ? "keyboard.chevron.compact.down" : "keyboard",
                accessibilityLabel: isKeyboardVisible ? "Hide keyboard" : "Show keyboard",
                isActive: false,
                fillsRow: true,
                action: {
                    HapticsHelper.lightImpact(enabled: enableHaptics)
                    onToggleKeyboard()
                }
            )
        }
    }

    private func keyCap(_ key: TerminalSpecialKey, fillsRow: Bool) -> some View {
        let isActive = (key == .ctrl && session.isCtrlActive)
            || (key == .alt && session.isAltActive)
            || (key == .fn && session.isFnActive)
        return AccessoryKeyCap(
            title: key.accessorySymbolName == nil ? key.accessoryTitle : nil,
            systemImage: key.accessorySymbolName,
            accessibilityLabel: key.accessoryAccessibilityLabel,
            isActive: isActive,
            isDarkTheme: session.theme.isDark,
            fillsRow: fillsRow,
            increaseContrast: accessibilityContrast == .increased,
            action: { press(key) }
        )
    }

    private func iconCap(
        systemImage: String,
        accessibilityLabel: String,
        isActive: Bool,
        fillsRow: Bool,
        action: @escaping () -> Void
    ) -> some View {
        AccessoryKeyCap(
            title: nil,
            systemImage: systemImage,
            accessibilityLabel: accessibilityLabel,
            isActive: isActive,
            isDarkTheme: session.theme.isDark,
            fillsRow: fillsRow,
            increaseContrast: accessibilityContrast == .increased,
            action: action
        )
    }

    private func press(_ key: TerminalSpecialKey) {
        HapticsHelper.lightImpact(enabled: enableHaptics)
        session.sendSpecialKey(key)
        if session.isFnActive, functionKeys.contains(key) {
            session.isFnActive = false
        }
    }
}

private struct AccessoryKeyCap: View {
    var title: String?
    var systemImage: String?
    var accessibilityLabel: String
    var isActive: Bool
    var isDarkTheme: Bool
    var fillsRow: Bool
    var increaseContrast: Bool
    var action: () -> Void

    @Environment(\.accessibilityReduceTransparency) private var reduceTransparency

    var body: some View {
        Button(action: action) {
            face
                .foregroundStyle(labelColor)
                .frame(maxWidth: fillsRow ? .infinity : nil, minHeight: 44)
                .frame(minWidth: fillsRow ? 0 : 48)
                .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .modifier(AccessoryKeyChrome(
            isActive: isActive,
            isDarkTheme: isDarkTheme,
            increaseContrast: increaseContrast,
            reduceTransparency: reduceTransparency
        ))
        .accessibilityLabel(accessibilityLabel)
        .accessibilityAddTraits(isActive ? .isSelected : [])
    }

    private var labelColor: Color {
        if isActive { return .white }
        if #available(iOS 26.0, macOS 26.0, visionOS 26.0, *), !reduceTransparency {
            return .primary
        }
        if reduceTransparency, !isDarkTheme { return .primary }
        return .white
    }

    @ViewBuilder
    private var face: some View {
        if let systemImage {
            Image(systemName: systemImage)
                .font(.body.weight(.semibold))
                .imageScale(.medium)
                .accessibilityHidden(true)
        } else {
            Text(title ?? "")
                .font(.body.weight(.semibold))
                .lineLimit(1)
                .minimumScaleFactor(0.75)
                .allowsTightening(true)
                .accessibilityHidden(true)
        }
    }
}

private struct AccessoryKeyChrome: ViewModifier {
    var isActive: Bool
    var isDarkTheme: Bool
    var increaseContrast: Bool
    var reduceTransparency: Bool

    func body(content: Content) -> some View {
        if #available(iOS 26.0, macOS 26.0, visionOS 26.0, *), !reduceTransparency {
            content.modifier(RegularGlassKeySurface(
                isActive: isActive,
                isDarkTheme: isDarkTheme,
                increaseContrast: increaseContrast
            ))
        } else {
            content.modifier(SolidKeySurface(
                isActive: isActive,
                isDarkTheme: isDarkTheme,
                increaseContrast: increaseContrast,
                adaptToTheme: reduceTransparency
            ))
        }
    }
}

/// Regular glass, not clear, with a solid plate behind it so a teal terminal
/// does not show through the label.
@available(iOS 26.0, macOS 26.0, visionOS 26.0, *)
private struct RegularGlassKeySurface: ViewModifier {
    var isActive: Bool
    var isDarkTheme: Bool
    var increaseContrast: Bool

    func body(content: Content) -> some View {
        let shape = RoundedRectangle(cornerRadius: 12, style: .continuous)
        content
            .background {
                shape.fill(backing)
            }
            .glassEffect(glass, in: shape)
            .overlay {
                if increaseContrast {
                    shape.strokeBorder(Color.primary, lineWidth: 1.5)
                }
            }
    }

    private var glass: Glass {
        var value = Glass.regular
        if isActive {
            value = value.tint(Color.accentColor)
        }
        return value.interactive()
    }

    private var backing: Color {
        if isDarkTheme {
            return Color.black.opacity(increaseContrast ? 0.88 : 0.72)
        }
        return Color.white.opacity(increaseContrast ? 0.94 : 0.78)
    }
}

/// iOS 17 key caps, and the solid chips used when Reduce Transparency is on.
private struct SolidKeySurface: ViewModifier {
    var isActive: Bool
    var isDarkTheme: Bool
    var increaseContrast: Bool
    var adaptToTheme: Bool

    func body(content: Content) -> some View {
        let shape = RoundedRectangle(cornerRadius: 10, style: .continuous)
        content
            .background {
                shape.fill(fill)
            }
            .overlay {
                shape.strokeBorder(
                    Color.primary.opacity(isActive ? 0.35 : (increaseContrast ? 0.85 : 0.16)),
                    lineWidth: increaseContrast ? 1.5 : 0.5
                )
            }
    }

    private var fill: Color {
        if isActive { return Color.accentColor }
        if adaptToTheme && !isDarkTheme { return Color(white: 0.94) }
        return Color(white: increaseContrast ? 0.36 : 0.28)
    }
}
