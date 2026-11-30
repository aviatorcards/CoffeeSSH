import SwiftUI

/// Liquid Glass is available on the iOS 26 / macOS 26 / visionOS 26 SDKs.
/// Deployment targets stay lower, so every call site keeps the previous material as a fallback.
enum TerminalChrome {
    static var usesSystemGlass: Bool {
        if #available(iOS 26.0, macOS 26.0, visionOS 26.0, *) {
            return true
        }
        return false
    }
}

/// Capsule glass for a floating pill. Older systems keep the thin material.
/// `interactive` is for controls the user taps. Static pills leave it off.
struct FloatingGlassCapsule: ViewModifier {
    var tint: Color?
    var interactive: Bool = false

    func body(content: Content) -> some View {
        if #available(iOS 26.0, macOS 26.0, visionOS 26.0, *) {
            content.modifier(GlassCapsuleEffect(tint: tint, interactive: interactive))
        } else {
            content
                .background(.ultraThinMaterial)
                .clipShape(Capsule())
        }
    }
}

/// Session-tab capsule. Tint is reserved for the selected tab.
struct AdaptiveCapsuleChrome: ViewModifier {
    var prominent: Bool

    func body(content: Content) -> some View {
        if #available(iOS 26.0, macOS 26.0, visionOS 26.0, *) {
            content.modifier(GlassCapsuleEffect(tint: prominent ? .accentColor : nil, interactive: true))
        } else {
            content
                .background(prominent ? Color.white.opacity(0.18) : Color.white.opacity(0.06))
                .foregroundStyle(.white)
                .clipShape(Capsule())
        }
    }
}

/// One glass plate for the compose field. Not used behind terminal text.
struct ComposeBarChrome: ViewModifier {
    func body(content: Content) -> some View {
        if #available(iOS 26.0, macOS 26.0, visionOS 26.0, *) {
            content.modifier(GlassRoundedEffect())
        } else {
            content.background(Color.black.opacity(0.45))
        }
    }
}

/// Opaque custom bar fill used before Liquid Glass. System bars supply their own material.
struct LegacyBarBackground: ViewModifier {
    var color: Color

    func body(content: Content) -> some View {
        if #available(iOS 26.0, macOS 26.0, visionOS 26.0, *) {
            content
        } else {
            content.background(color)
        }
    }
}

/// Drops the custom navigation-bar fill on iOS 26 so the system bar can use Liquid Glass.
struct TerminalToolbarMaterial: ViewModifier {
    var background: Color
    var isDark: Bool

    func body(content: Content) -> some View {
        #if os(iOS)
        if #available(iOS 26.0, *) {
            content.toolbarColorScheme(isDark ? .dark : .light, for: .navigationBar)
        } else {
            content
                .toolbarBackground(background, for: .navigationBar)
                .toolbarBackground(.visible, for: .navigationBar)
                .toolbarColorScheme(isDark ? .dark : .light, for: .navigationBar)
        }
        #else
        content
        #endif
    }
}

@available(iOS 26.0, macOS 26.0, visionOS 26.0, *)
struct GlassControlGroup<Content: View>: View {
    var spacing: CGFloat = 4
    @ViewBuilder var content: () -> Content

    var body: some View {
        GlassEffectContainer(spacing: spacing) {
            content()
        }
    }
}

@available(iOS 26.0, macOS 26.0, visionOS 26.0, *)
private struct GlassCapsuleEffect: ViewModifier {
    var tint: Color?
    var interactive: Bool

    func body(content: Content) -> some View {
        var glass = Glass.regular
        if let tint {
            glass = glass.tint(tint)
        }
        if interactive {
            glass = glass.interactive()
        }
        content.glassEffect(glass, in: Capsule())
    }
}

@available(iOS 26.0, macOS 26.0, visionOS 26.0, *)
private struct GlassRoundedEffect: ViewModifier {
    func body(content: Content) -> some View {
        content.glassEffect(.regular, in: RoundedRectangle(cornerRadius: 14, style: .continuous))
    }
}
