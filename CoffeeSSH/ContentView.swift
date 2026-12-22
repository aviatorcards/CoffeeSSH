import LocalAuthentication
import Observation
import SwiftUI

#if os(iOS) || os(visionOS)
import UIKit
#elseif os(macOS)
import AppKit
#endif

private struct AppLockedKey: EnvironmentKey {
    static let defaultValue = false
}

extension EnvironmentValues {
    /// True while the biometric app lock is engaged. Terminal input must ignore keys in this state.
    var isAppLocked: Bool {
        get { self[AppLockedKey.self] }
        set { self[AppLockedKey.self] = newValue }
    }
}

/// Manages optional biometric / device-passcode App Lock and the app-switcher privacy screen.
@MainActor
@Observable
final class AppSecurityLockManager {
    var isLocked: Bool = false
    var isAuthenticating: Bool = false
    var authErrorMessage: String?

    private var wasBackgrounded: Bool = false
    private var didEvaluateLaunchLock: Bool = false
    /// macOS reports `.inactive` for an unfocused app and rarely reaches `.background`.
    /// Ignore that until the scene has actually been active, so launch doesn't lock twice.
    private var hasEnteredForeground: Bool = false

    func handleAppear(requireLock: Bool) {
        guard !didEvaluateLaunchLock else { return }
        didEvaluateLaunchLock = true
        if requireLock {
            isLocked = true
            Task { await authenticate() }
        }
    }

    func handleScenePhaseChange(_ newPhase: ScenePhase, requireLock: Bool) {
        switch newPhase {
        case .background:
            armLock(requireLock)
        case .inactive:
            #if os(macOS)
            // Switching to another app does not background a Mac scene. Lock there
            // once the user has actually used this window.
            guard hasEnteredForeground else { break }
            armLock(requireLock)
            #endif
        case .active:
            let shouldAuthenticate = wasBackgrounded && requireLock && isLocked && !isAuthenticating
            wasBackgrounded = false
            hasEnteredForeground = true
            if shouldAuthenticate {
                Task { await authenticate() }
            }
        @unknown default:
            break
        }
    }

    func authenticate() async {
        guard !isAuthenticating else { return }
        isAuthenticating = true
        authErrorMessage = nil
        defer { isAuthenticating = false }

        let context = LAContext()
        context.localizedCancelTitle = "Cancel"

        var policyError: NSError?
        guard context.canEvaluatePolicy(.deviceOwnerAuthentication, error: &policyError) else {
            // If the device has no passcode or biometrics configured, do not lock the user out permanently.
            authErrorMessage = policyError?.localizedDescription ?? "Device authentication is not configured."
            isLocked = false
            return
        }

        do {
            let success = try await context.evaluatePolicy(
                .deviceOwnerAuthentication,
                localizedReason: "Unlock CoffeeSSH to access your SSH sessions and credentials."
            )
            if success {
                isLocked = false
                authErrorMessage = nil
            }
        } catch {
            authErrorMessage = error.localizedDescription
        }
    }

    /// Used before turning the app lock off. Returns false when the user cancels or the device cannot authenticate.
    static func confirmDeviceOwner(reason: String) async -> Bool {
        let context = LAContext()
        context.localizedCancelTitle = "Cancel"
        var policyError: NSError?
        guard context.canEvaluatePolicy(.deviceOwnerAuthentication, error: &policyError) else {
            return false
        }
        do {
            return try await context.evaluatePolicy(.deviceOwnerAuthentication, localizedReason: reason)
        } catch {
            return false
        }
    }

    private func armLock(_ requireLock: Bool) {
        wasBackgrounded = true
        if requireLock {
            isLocked = true
            authErrorMessage = nil
        }
    }
}

private struct AppSecurityShieldView: View {
    let isLocked: Bool
    let isAuthenticating: Bool
    let authErrorMessage: String?
    let onUnlock: () -> Void

    var body: some View {
        ZStack {
            Rectangle()
                .fill(.ultraThinMaterial)
            Color.black.opacity(0.65)

            VStack(spacing: 16) {
                Image(systemName: isLocked ? "lock.shield.fill" : "eye.slash.fill")
                    .font(.system(size: 46))
                    .foregroundStyle(.teal)

                Text("CoffeeSSH")
                    .font(.title2.weight(.semibold))
                    .foregroundStyle(.white)

                if isLocked {
                    Text("Authentication required to view sessions and keys.")
                        .font(.subheadline)
                        .foregroundStyle(.white.opacity(0.75))
                        .multilineTextAlignment(.center)
                        .padding(.horizontal, 24)

                    if let authErrorMessage {
                        Text(authErrorMessage)
                            .font(.caption)
                            .foregroundStyle(.orange)
                            .multilineTextAlignment(.center)
                            .padding(.horizontal, 24)
                    }

                    Button(action: onUnlock) {
                        Label(
                            isAuthenticating ? "Authenticating..." : "Unlock CoffeeSSH",
                            systemImage: "faceid"
                        )
                        .padding(.horizontal, 12)
                        .padding(.vertical, 6)
                    }
                    .buttonStyle(.borderedProminent)
                    .tint(.teal)
                    .disabled(isAuthenticating)
                    .padding(.top, 4)
                }
            }
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .ignoresSafeArea()
    }
}

#if os(iOS) || os(visionOS)

private final class ShieldAnchorUIView: UIView {
    var onWindowChange: (() -> Void)?

    override func didMoveToWindow() {
        super.didMoveToWindow()
        onWindowChange?()
    }
}

/// Presents the lock and app-switcher cover in its own window, above sheets and alerts.
private struct AppSecurityShieldAnchor: UIViewRepresentable {
    var isPresented: Bool
    var isLocked: Bool
    var stealKeyboard: Bool
    var isAuthenticating: Bool
    var authErrorMessage: String?
    var onUnlock: () -> Void

    func makeUIView(context: Context) -> ShieldAnchorUIView {
        let view = ShieldAnchorUIView()
        view.isUserInteractionEnabled = false
        view.backgroundColor = .clear
        view.onWindowChange = { [weak coordinator = context.coordinator] in
            coordinator?.apply()
        }
        return view
    }

    func updateUIView(_ uiView: ShieldAnchorUIView, context: Context) {
        context.coordinator.onUnlock = onUnlock
        context.coordinator.anchor = uiView
        context.coordinator.state = Coordinator.ShieldPresentation(
            isPresented: isPresented,
            isLocked: isLocked,
            stealKeyboard: stealKeyboard,
            isAuthenticating: isAuthenticating,
            authErrorMessage: authErrorMessage
        )
        context.coordinator.apply()
    }

    static func dismantleUIView(_ uiView: ShieldAnchorUIView, coordinator: Coordinator) {
        coordinator.teardown()
    }

    func makeCoordinator() -> Coordinator { Coordinator() }

    final class Coordinator {
        struct ShieldPresentation {
            var isPresented: Bool
            var isLocked: Bool
            var stealKeyboard: Bool
            var isAuthenticating: Bool
            var authErrorMessage: String?
        }

        var onUnlock: () -> Void = {}
        weak var anchor: ShieldAnchorUIView?
        var state: ShieldPresentation?
        private var window: UIWindow?
        private var host: UIHostingController<AppSecurityShieldView>?

        func apply() {
            guard let state, let anchor else { return }
            guard state.isPresented else {
                teardown()
                return
            }
            guard let scene = anchor.window?.windowScene else { return }

            let content = AppSecurityShieldView(
                isLocked: state.isLocked,
                isAuthenticating: state.isAuthenticating,
                authErrorMessage: state.authErrorMessage,
                onUnlock: onUnlock
            )

            if window?.windowScene !== scene {
                teardown()
            }

            if window == nil {
                let window = UIWindow(windowScene: scene)
                // Above SwiftUI sheets and UIAlertController, under the system Face ID / passcode UI.
                window.windowLevel = UIWindow.Level(rawValue: UIWindow.Level.alert.rawValue + 1)
                window.backgroundColor = .clear
                let host = UIHostingController(rootView: content)
                host.view.backgroundColor = .clear
                host.safeAreaRegions = []
                window.rootViewController = host
                self.window = window
                self.host = host
            } else {
                host?.rootView = content
            }

            guard let window else { return }
            window.isHidden = false
            if state.stealKeyboard {
                window.makeKeyAndVisible()
            }
        }

        func teardown() {
            window?.isHidden = true
            window?.rootViewController = nil
            window = nil
            host = nil
        }
    }
}

#elseif os(macOS)

private final class ShieldAnchorNSView: NSView {
    var onWindowChange: (() -> Void)?

    override func viewDidMoveToWindow() {
        super.viewDidMoveToWindow()
        onWindowChange?()
    }
}

/// Covers the app window, including sheets, without activating the app when it is in the background.
private struct AppSecurityShieldAnchor: NSViewRepresentable {
    var isPresented: Bool
    var isLocked: Bool
    var stealKeyboard: Bool
    var isAuthenticating: Bool
    var authErrorMessage: String?
    var onUnlock: () -> Void

    func makeNSView(context: Context) -> ShieldAnchorNSView {
        let view = ShieldAnchorNSView(frame: .zero)
        view.onWindowChange = { [weak coordinator = context.coordinator] in
            coordinator?.apply()
        }
        return view
    }

    func updateNSView(_ nsView: ShieldAnchorNSView, context: Context) {
        context.coordinator.onUnlock = onUnlock
        context.coordinator.anchor = nsView
        context.coordinator.state = Coordinator.ShieldPresentation(
            isPresented: isPresented,
            isLocked: isLocked,
            stealKeyboard: stealKeyboard,
            isAuthenticating: isAuthenticating,
            authErrorMessage: authErrorMessage
        )
        context.coordinator.apply()
    }

    static func dismantleNSView(_ nsView: ShieldAnchorNSView, coordinator: Coordinator) {
        coordinator.teardown()
    }

    func makeCoordinator() -> Coordinator { Coordinator() }

    final class Coordinator {
        struct ShieldPresentation {
            var isPresented: Bool
            var isLocked: Bool
            var stealKeyboard: Bool
            var isAuthenticating: Bool
            var authErrorMessage: String?
        }

        var onUnlock: () -> Void = {}
        weak var anchor: ShieldAnchorNSView?
        var state: ShieldPresentation?
        private var panel: NSPanel?
        private weak var parent: NSWindow?
        private var observers: [NSObjectProtocol] = []

        func apply() {
            guard let state, let anchor else { return }
            guard state.isPresented, let parentWindow = anchor.window else {
                teardown()
                return
            }

            let panel = ensurePanel(over: parentWindow)
            panel.setFrame(parentWindow.frame, display: true)
            let content = AppSecurityShieldView(
                isLocked: state.isLocked,
                isAuthenticating: state.isAuthenticating,
                authErrorMessage: state.authErrorMessage,
                onUnlock: onUnlock
            )
            if let host = panel.contentViewController as? NSHostingController<AppSecurityShieldView> {
                host.rootView = content
            }

            if state.stealKeyboard, NSApp.isActive {
                if !panel.isKeyWindow {
                    panel.makeKeyAndOrderFront(nil)
                }
            } else {
                // Visible over the app window, but does not pull CoffeeSSH forward.
                panel.orderFrontRegardless(nil)
            }
        }

        func teardown() {
            let center = NotificationCenter.default
            for observer in observers {
                center.removeObserver(observer)
            }
            observers.removeAll()
            panel?.orderOut(nil)
            panel = nil
            parent = nil
        }

        private func ensurePanel(over parentWindow: NSWindow) -> NSPanel {
            if let panel, parent === parentWindow {
                return panel
            }
            teardown()

            let panel = NSPanel(
                contentRect: parentWindow.frame,
                styleMask: [.borderless, .nonactivatingPanel, .fullSizeContentView],
                backing: .buffered,
                defer: false
            )
            panel.isOpaque = false
            panel.backgroundColor = .clear
            panel.hasShadow = false
            panel.hidesOnDeactivate = false
            panel.isFloatingPanel = true
            panel.worksWhenModal = true
            panel.becomesKeyOnlyIfNeeded = false
            panel.level = .popUpMenu
            panel.collectionBehavior = [.canJoinAllSpaces, .fullScreenAuxiliary]
            panel.isReleasedWhenClosed = false

            let host = NSHostingController(rootView: AppSecurityShieldView(
                isLocked: false,
                isAuthenticating: false,
                authErrorMessage: nil,
                onUnlock: {}
            ))
            host.view.wantsLayer = true
            host.safeAreaRegions = []
            panel.contentViewController = host
            // Not a child window: AppKit would clamp its level to the parent, and a sheet
            // opened later could order above the cover. Frame tracking keeps it aligned.

            let center = NotificationCenter.default
            for name in [NSWindow.didMoveNotification, NSWindow.didResizeNotification, NSWindow.didEndSheetNotification] {
                observers.append(center.addObserver(forName: name, object: parentWindow, queue: .main) { [weak self, weak parentWindow] _ in
                    MainActor.assumeIsolated {
                        guard let self, let panel = self.panel, let parentWindow else { return }
                        panel.setFrame(parentWindow.frame, display: true)
                    }
                })
            }

            self.panel = panel
            self.parent = parentWindow
            return panel
        }
    }
}

#endif

struct ContentView: View {
    @Environment(\.scenePhase) private var scenePhase
    @Environment(\.colorScheme) private var systemColorScheme
    @State private var store = SSHStore()
    @State private var sessionManager = SessionManager()
    @State private var lockManager = AppSecurityLockManager()

    private var effectiveColorScheme: ColorScheme {
        store.settings.appAppearance.effectiveColorScheme(system: systemColorScheme)
    }

    private var shouldShowShield: Bool {
        if lockManager.isLocked { return true }
        guard store.settings.hideScreenInAppSwitcher else { return false }
        #if os(macOS)
        // The app-switcher cover is an iOS snapshot. On the Mac, blur only when the app is hidden.
        return scenePhase == .background
        #else
        return scenePhase != .active
        #endif
    }

    private var shieldShouldTakeKeyboard: Bool {
        lockManager.isLocked && scenePhase == .active
    }

    var body: some View {
        platformRoot
            .environment(\.isAppLocked, lockManager.isLocked)
            .background {
                AppSecurityShieldAnchor(
                    isPresented: shouldShowShield,
                    isLocked: lockManager.isLocked,
                    stealKeyboard: shieldShouldTakeKeyboard,
                    isAuthenticating: lockManager.isAuthenticating,
                    authErrorMessage: lockManager.authErrorMessage,
                    onUnlock: { Task { await lockManager.authenticate() } }
                )
                .frame(width: 0, height: 0)
                .allowsHitTesting(false)
            }
            .preferredColorScheme(store.settings.appAppearance.preferredColorScheme)
            .onAppear {
                lockManager.handleAppear(requireLock: store.settings.requireBiometricAppLock)
            }
            .onChange(of: scenePhase) { _, newPhase in
                lockManager.handleScenePhaseChange(newPhase, requireLock: store.settings.requireBiometricAppLock)
            }
            .onChange(of: effectiveColorScheme) { _, newScheme in
                sessionManager.syncThemes(for: newScheme)
            }
            .onChange(of: store.settings) { _, _ in
                sessionManager.syncThemes(for: effectiveColorScheme)
            }
    }

    @ViewBuilder
    private var platformRoot: some View {
        #if os(iOS)
        DashboardView(store: store, sessionManager: sessionManager)
            .environment(\.isAppLocked, lockManager.isLocked)
            .fullScreenCover(isPresented: $sessionManager.isPresentingTerminal) {
                TerminalWorkspaceView(store: store, sessionManager: sessionManager)
                    .environment(\.isAppLocked, lockManager.isLocked)
                    .preferredColorScheme(store.settings.appAppearance.preferredColorScheme)
            }
        #else
        Group {
            if sessionManager.isPresentingTerminal {
                TerminalWorkspaceView(store: store, sessionManager: sessionManager)
            } else {
                DashboardView(store: store, sessionManager: sessionManager)
            }
        }
        .environment(\.isAppLocked, lockManager.isLocked)
        #endif
    }
}

#Preview {
    ContentView()
}
