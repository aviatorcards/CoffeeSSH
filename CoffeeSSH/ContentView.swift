import LocalAuthentication
import Observation
import SwiftUI

/// Manages optional biometric / device-passcode App Lock and the app-switcher privacy screen.
@MainActor
@Observable
final class AppSecurityLockManager {
    var isLocked: Bool = false
    var isAuthenticating: Bool = false
    var authErrorMessage: String?

    private var wasBackgrounded: Bool = false
    private var didEvaluateLaunchLock: Bool = false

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
            wasBackgrounded = true
            if requireLock {
                isLocked = true
                authErrorMessage = nil
            }
        case .active:
            if wasBackgrounded {
                wasBackgrounded = false
                if requireLock && isLocked && !isAuthenticating {
                    Task { await authenticate() }
                }
            }
        case .inactive:
            break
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
}

private struct AppSecurityOverlayModifier: ViewModifier {
    @Environment(\.scenePhase) private var scenePhase
    let lockManager: AppSecurityLockManager
    let hideInAppSwitcher: Bool

    private var shouldShowPrivacyShield: Bool {
        lockManager.isLocked || (hideInAppSwitcher && scenePhase != .active)
    }

    func body(content: Content) -> some View {
        content
            .overlay {
                if shouldShowPrivacyShield {
                    ZStack {
                        Rectangle()
                            .fill(.ultraThinMaterial)
                            .ignoresSafeArea()
                        Color.black.opacity(0.65)
                            .ignoresSafeArea()

                        VStack(spacing: 16) {
                            Image(systemName: lockManager.isLocked ? "lock.shield.fill" : "eye.slash.fill")
                                .font(.system(size: 46))
                                .foregroundStyle(.teal)

                            Text("CoffeeSSH")
                                .font(.title2.weight(.semibold))
                                .foregroundStyle(.white)

                            if lockManager.isLocked {
                                Text("Authentication required to view sessions and keys.")
                                    .font(.subheadline)
                                    .foregroundStyle(.white.opacity(0.75))
                                    .multilineTextAlignment(.center)
                                    .padding(.horizontal, 24)

                                if let err = lockManager.authErrorMessage {
                                    Text(err)
                                        .font(.caption)
                                        .foregroundStyle(.orange)
                                        .multilineTextAlignment(.center)
                                        .padding(.horizontal, 24)
                                }

                                Button {
                                    Task { await lockManager.authenticate() }
                                } label: {
                                    Label(
                                        lockManager.isAuthenticating ? "Authenticating..." : "Unlock CoffeeSSH",
                                        systemImage: "faceid"
                                    )
                                    .padding(.horizontal, 12)
                                    .padding(.vertical, 6)
                                }
                                .buttonStyle(.borderedProminent)
                                .tint(.teal)
                                .disabled(lockManager.isAuthenticating)
                                .padding(.top, 4)
                            }
                        }
                    }
                    .transition(.opacity)
                }
            }
            .animation(.easeInOut(duration: 0.16), value: shouldShowPrivacyShield)
    }
}

struct ContentView: View {
    @Environment(\.scenePhase) private var scenePhase
    @State private var store = SSHStore()
    @State private var sessionManager = SessionManager()
    @State private var lockManager = AppSecurityLockManager()

    var body: some View {
        #if os(iOS)
        DashboardView(store: store, sessionManager: sessionManager)
            .modifier(AppSecurityOverlayModifier(
                lockManager: lockManager,
                hideInAppSwitcher: store.settings.hideScreenInAppSwitcher
            ))
            .fullScreenCover(isPresented: $sessionManager.isPresentingTerminal) {
                TerminalWorkspaceView(store: store, sessionManager: sessionManager)
                    .modifier(AppSecurityOverlayModifier(
                        lockManager: lockManager,
                        hideInAppSwitcher: store.settings.hideScreenInAppSwitcher
                    ))
            }
            .onAppear {
                lockManager.handleAppear(requireLock: store.settings.requireBiometricAppLock)
            }
            .onChange(of: scenePhase) { _, newPhase in
                lockManager.handleScenePhaseChange(newPhase, requireLock: store.settings.requireBiometricAppLock)
            }
        #else
        Group {
            if sessionManager.isPresentingTerminal {
                TerminalWorkspaceView(store: store, sessionManager: sessionManager)
            } else {
                DashboardView(store: store, sessionManager: sessionManager)
            }
        }
        .modifier(AppSecurityOverlayModifier(
            lockManager: lockManager,
            hideInAppSwitcher: store.settings.hideScreenInAppSwitcher
        ))
        .onAppear {
            lockManager.handleAppear(requireLock: store.settings.requireBiometricAppLock)
        }
        .onChange(of: scenePhase) { _, newPhase in
            lockManager.handleScenePhaseChange(newPhase, requireLock: store.settings.requireBiometricAppLock)
        }
        #endif
    }
}

#Preview {
    ContentView()
}
