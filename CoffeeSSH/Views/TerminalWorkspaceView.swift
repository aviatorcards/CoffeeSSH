import SwiftUI

#if os(iOS) || os(visionOS)
import UIKit
#endif

/// Full-screen multi-session terminal workspace.
struct TerminalWorkspaceView: View {
    @Bindable var store: SSHStore
    @Bindable var sessionManager: SessionManager

    @State private var isKeyboardFocused: Bool = true
    @State private var showSnippetsBar: Bool = true
    @State private var showComposeBar: Bool = false
    @State private var composeText: String = ""
    @State private var showSessionOptions: Bool = false
    @State private var showSFTPBrowser: Bool = false
    @State private var copiedToastVisible: Bool = false

    // Pinch-to-zoom state
    @State private var zoomBaseFontSize: CGFloat?
    @State private var isZooming: Bool = false

    @FocusState private var isComposeFocused: Bool

    var body: some View {
        Group {
            if let session = sessionManager.activeSession {
                activeTerminalScaffold(for: session)
            } else {
                emptySessionsView
            }
        }
        .onAppear {
            showSnippetsBar = store.settings.showSnippetsBarByDefault
            updateIdleTimer(active: true)
        }
        .onDisappear {
            updateIdleTimer(active: false)
        }
    }

    // MARK: - Active Session Scaffold

    @ViewBuilder
    private func activeTerminalScaffold(for session: TerminalSession) -> some View {
        let theme = session.theme

        NavigationStack {
            VStack(spacing: 0) {
                // Multi-session tab bar (when 2+ sessions are running)
                if sessionManager.sessions.count > 1 {
                    sessionTabStrip(activeSession: session)
                }

                // Connection status banner when connecting, failed, or disconnected
                if !session.state.isConnected {
                    connectionStatusBanner(for: session)
                }

                // Collapsible Snippets bar
                if showSnippetsBar && !store.snippets.isEmpty {
                    snippetsStrip(for: session)
                }

                // Main VT100/ANSI Terminal Canvas + Native Key Input Bridge
                ZStack(alignment: .topTrailing) {
                    // Hidden zero-lag native key capture view
                    if !showComposeBar {
                        TerminalKeyCaptureView(
                            isFocused: $isKeyboardFocused,
                            onText: { session.sendTextInput($0) },
                            onBackspace: { session.sendBackspace() },
                            onReturn: { session.sendReturn() },
                            onSpecialKey: { session.sendSpecialKey($0) },
                            onRawBytes: { session.sendRawBytes($0) }
                        )
                        .frame(width: 1, height: 1)
                        .opacity(0.01)
                        .allowsHitTesting(false)
                    }

                    terminalCanvas(for: session)

                    // Floating zoom indicator pill during pinch-to-zoom
                    if isZooming {
                        Text("\(Int(session.fontSize.rounded())) pt  •  \(session.emulator.columns)×\(session.emulator.rows)")
                            .font(.system(size: 12, weight: .semibold, design: .monospaced))
                            .padding(.horizontal, 10)
                            .padding(.vertical, 5)
                            .background(.ultraThinMaterial)
                            .clipShape(Capsule())
                            .padding(10)
                    }

                    // Toast when output copied
                    if copiedToastVisible {
                        Label("Copied Output", systemImage: "checkmark.circle.fill")
                            .font(.caption.weight(.semibold))
                            .padding(.horizontal, 12)
                            .padding(.vertical, 6)
                            .background(.ultraThinMaterial)
                            .clipShape(Capsule())
                            .padding(10)
                            .transition(.opacity)
                    }
                }
                .frame(maxWidth: .infinity, maxHeight: .infinity)
                .background(theme.background.color)

                // Optional Compose / Paste bar
                if showComposeBar {
                    composeCommandBar(for: session)
                }

                // Two-row hardware accessory keyboard bar
                CoffeeSSHKeyboardBar(
                    session: session,
                    enableHaptics: store.settings.enableHaptics,
                    isKeyboardVisible: showComposeBar ? isComposeFocused : isKeyboardFocused,
                    onToggleKeyboard: {
                        if showComposeBar {
                            isComposeFocused.toggle()
                        } else {
                            isKeyboardFocused.toggle()
                        }
                    }
                )
            }
            .background(theme.background.color.ignoresSafeArea())
            .navigationTitle(session.displayTitle)
            #if os(iOS)
            .navigationBarTitleDisplayMode(.inline)
            .toolbarBackground(theme.background.color, for: .navigationBar)
            .toolbarBackground(.visible, for: .navigationBar)
            .toolbarColorScheme(theme.isDark ? .dark : .light, for: .navigationBar)
            #endif
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button {
                        isKeyboardFocused = false
                        sessionManager.isPresentingTerminal = false
                    } label: {
                        HStack(spacing: 4) {
                            Image(systemName: "chevron.down")
                                .font(.caption.weight(.bold))
                            Circle()
                                .fill(session.state.indicatorColor)
                                .frame(width: 8, height: 8)
                            Text("Hosts")
                                .font(.subheadline.weight(.medium))
                        }
                    }
                }

                ToolbarItemGroup(placement: .primaryAction) {
                    Button {
                        isKeyboardFocused = false
                        isComposeFocused = false
                        showSFTPBrowser = true
                    } label: {
                        Image(systemName: "folder")
                    }
                    .disabled(!session.state.isConnected)
                    .help("Browse files over SFTP")

                    Button {
                        if let pasted = ClipboardHelper.paste(), !pasted.isEmpty {
                            HapticsHelper.lightImpact(enabled: store.settings.enableHaptics)
                            session.sendTextInput(pasted)
                        }
                    } label: {
                        Image(systemName: "doc.on.clipboard")
                    }
                    .help("Paste to terminal")

                    Button {
                        withAnimation(.easeInOut(duration: 0.18)) {
                            showComposeBar.toggle()
                            if showComposeBar {
                                isKeyboardFocused = false
                                isComposeFocused = true
                            } else {
                                isComposeFocused = false
                                isKeyboardFocused = true
                            }
                        }
                    } label: {
                        Image(systemName: showComposeBar ? "text.cursor" : "character.cursor.ibeam")
                    }
                    .help("Toggle command compose bar")

                    Menu {
                        Button {
                            withAnimation { showSnippetsBar.toggle() }
                        } label: {
                            Label(
                                showSnippetsBar ? "Hide Snippets Bar" : "Show Snippets Bar",
                                systemImage: "bolt.horizontal"
                            )
                        }

                        Button {
                            showSessionOptions = true
                        } label: {
                            Label("Theme & Font Settings", systemImage: "paintbrush")
                        }

                        Button {
                            ClipboardHelper.copy(session.emulator.plainTextTranscript())
                            withAnimation { copiedToastVisible = true }
                            Task {
                                try? await Task.sleep(for: .seconds(1.5))
                                withAnimation { copiedToastVisible = false }
                            }
                        } label: {
                            Label("Copy Terminal Output", systemImage: "doc.on.doc")
                        }

                        Button {
                            session.clearScreen()
                        } label: {
                            Label("Clear Screen", systemImage: "trash")
                        }

                        Divider()

                        Button {
                            session.reconnect()
                        } label: {
                            Label("Reconnect", systemImage: "arrow.clockwise")
                        }

                        Button(role: .destructive) {
                            sessionManager.closeSession(session)
                        } label: {
                            Label("Close Session", systemImage: "xmark.circle")
                        }
                    } label: {
                        Image(systemName: "ellipsis.circle")
                    }
                }
            }
            .sheet(isPresented: $showSessionOptions) {
                SessionOptionsSheet(session: session, store: store)
            }
            .sheet(isPresented: $showSFTPBrowser) {
                SFTPBrowserView(
                    connection: session.connection,
                    store: store,
                    existingSSHClient: session.activeSSHClient
                )
            }
            .sheet(item: Binding(
                get: { session.pendingHostKeyPrompt },
                set: { newValue in
                    if newValue == nil, let pending = session.pendingHostKeyPrompt {
                        pending.resolve(false)
                    }
                }
            )) { prompt in
                HostKeyVerificationSheet(prompt: prompt)
                    .interactiveDismissDisabled()
            }
            .sheet(item: Binding(
                get: { session.pendingPasswordPrompt },
                set: { newValue in
                    if newValue == nil, let pending = session.pendingPasswordPrompt {
                        pending.resolve(nil)
                    }
                }
            )) { prompt in
                PasswordPromptSheet(prompt: prompt)
                    .interactiveDismissDisabled()
            }
            .sheet(item: Binding(
                get: { session.pendingInteractivePrompt },
                set: { newValue in
                    if newValue == nil, let pending = session.pendingInteractivePrompt {
                        pending.resolve(nil)
                    }
                }
            )) { prompt in
                KeyboardInteractiveSheet(prompt: prompt)
                    .interactiveDismissDisabled()
            }
        }
    }

    // MARK: - Subviews

    private func sessionTabStrip(activeSession: TerminalSession) -> some View {
        ScrollView(.horizontal, showsIndicators: false) {
            HStack(spacing: 6) {
                ForEach(sessionManager.sessions) { item in
                    let isSelected = item.id == activeSession.id
                    HStack(spacing: 6) {
                        Circle()
                            .fill(item.state.indicatorColor)
                            .frame(width: 7, height: 7)
                        Text(item.connection.name)
                            .font(.system(size: 12, weight: isSelected ? .semibold : .regular))
                            .lineLimit(1)
                        Button {
                            sessionManager.closeSession(item)
                        } label: {
                            Image(systemName: "xmark")
                                .font(.system(size: 9, weight: .bold))
                                .foregroundStyle(.secondary)
                        }
                        .buttonStyle(.plain)
                    }
                    .padding(.horizontal, 10)
                    .padding(.vertical, 6)
                    .background(isSelected ? Color.white.opacity(0.18) : Color.white.opacity(0.06))
                    .foregroundStyle(.white)
                    .clipShape(Capsule())
                    .onTapGesture {
                        sessionManager.focusSession(item)
                    }
                }
            }
            .padding(.horizontal, 10)
            .padding(.vertical, 6)
        }
        .background(Color.black.opacity(0.35))
    }

    private func connectionStatusBanner(for session: TerminalSession) -> some View {
        HStack(spacing: 10) {
            if session.state.isConnecting {
                ProgressView()
                    .controlSize(.small)
                    .tint(.white)
            } else {
                Image(systemName: session.state.indicatorColor == .red ? "exclamationmark.triangle.fill" : "bolt.slash.fill")
                    .foregroundStyle(session.state.indicatorColor)
            }

            Text(session.state.statusText)
                .font(.caption.weight(.medium))
                .foregroundStyle(.white)
                .lineLimit(2)

            Spacer()

            if !session.state.isConnecting {
                Button("Reconnect") {
                    session.reconnect()
                }
                .font(.caption.weight(.semibold))
                .buttonStyle(.borderedProminent)
                .controlSize(.mini)
            }
        }
        .padding(.horizontal, 12)
        .padding(.vertical, 8)
        .background(session.state.indicatorColor.opacity(0.22))
    }

    private func snippetsStrip(for session: TerminalSession) -> some View {
        ScrollView(.horizontal, showsIndicators: false) {
            HStack(spacing: 7) {
                ForEach(store.snippets) { snippet in
                    Button {
                        HapticsHelper.lightImpact(enabled: store.settings.enableHaptics)
                        session.sendSnippet(snippet)
                    } label: {
                        Text(snippet.title)
                            .font(.system(size: 11.5, weight: .medium, design: .monospaced))
                            .padding(.horizontal, 10)
                            .padding(.vertical, 5)
                            .background(Color.white.opacity(0.12))
                            .foregroundStyle(.white)
                            .clipShape(RoundedRectangle(cornerRadius: 6, style: .continuous))
                    }
                    .buttonStyle(.plain)
                }
            }
            .padding(.horizontal, 10)
            .padding(.vertical, 7)
        }
        .background(Color.black.opacity(0.25))
    }

    private func terminalCanvas(for session: TerminalSession) -> some View {
        GeometryReader { geo in
            ScrollViewReader { proxy in
                ScrollView([.vertical], showsIndicators: true) {
                    LazyVStack(alignment: .leading, spacing: 1.5) {
                        ForEach(session.renderedLines) { line in
                            Text(line.attributed)
                                .lineLimit(1)
                                .fixedSize(horizontal: true, vertical: false)
                                .frame(maxWidth: .infinity, alignment: .leading)
                                .id(line.id)
                        }
                    }
                    .padding(.horizontal, 8)
                    .padding(.vertical, 6)
                    .frame(minHeight: geo.size.height, alignment: .topLeading)
                }
                .contentShape(Rectangle())
                .onTapGesture {
                    if showComposeBar {
                        isComposeFocused = true
                    } else {
                        isKeyboardFocused = true
                    }
                }
                .gesture(
                    MagnifyGesture()
                        .onChanged { value in
                            if zoomBaseFontSize == nil {
                                zoomBaseFontSize = session.fontSize
                            }
                            isZooming = true
                            if let base = zoomBaseFontSize {
                                session.updateFontSize(base * value.magnification)
                                recalculatePTYSize(for: session, in: geo.size)
                            }
                        }
                        .onEnded { _ in
                            zoomBaseFontSize = nil
                            isZooming = false
                        }
                )
                .onChange(of: session.renderVersion) { _, _ in
                    if let lastID = session.renderedLines.last?.id {
                        proxy.scrollTo(lastID, anchor: .bottom)
                    }
                }
                .onChange(of: geo.size) { _, newSize in
                    recalculatePTYSize(for: session, in: newSize)
                }
                .onAppear {
                    recalculatePTYSize(for: session, in: geo.size)
                }
            }
        }
    }

    private func composeCommandBar(for session: TerminalSession) -> some View {
        HStack(spacing: 8) {
            Text("$")
                .font(.system(size: 14, weight: .bold, design: .monospaced))
                .foregroundStyle(.green)

            TextField("Compose command...", text: $composeText)
                .font(.system(size: 14, design: .monospaced))
                .foregroundStyle(.white)
                .autocorrectionDisabled()
                #if os(iOS)
                .textInputAutocapitalization(.never)
                #endif
                .focused($isComposeFocused)
                .onSubmit {
                    sendComposedCommand(to: session)
                }

            Button {
                sendComposedCommand(to: session)
            } label: {
                Image(systemName: "arrow.up.circle.fill")
                    .font(.system(size: 22))
                    .foregroundStyle(.green)
            }
            .buttonStyle(.plain)
        }
        .padding(.horizontal, 12)
        .padding(.vertical, 8)
        .background(Color.black.opacity(0.45))
    }

    private var emptySessionsView: some View {
        ContentUnavailableView {
            Label("No Active Sessions", systemImage: "terminal")
        } description: {
            Text("Select a host from Connections to open a terminal.")
        } actions: {
            Button("Back to Connections") {
                sessionManager.isPresentingTerminal = false
            }
            .buttonStyle(.borderedProminent)
        }
    }

    // MARK: - Helpers

    private func sendComposedCommand(to session: TerminalSession) {
        let payload = composeText + "\r"
        composeText = ""
        session.sendRawBytes(Data(payload.utf8))
    }

    private func recalculatePTYSize(for session: TerminalSession, in size: CGSize) {
        let usableWidth = max(120, size.width - 16)
        let usableHeight = max(80, size.height - 12)
        let charWidth = max(5.5, session.fontSize * 0.605)
        let lineHeight = max(12.0, session.fontSize * 1.28)
        let cols = Int(floor(usableWidth / charWidth))
        let rows = Int(floor(usableHeight / lineHeight))
        session.updateSize(columns: cols, rows: rows)
    }

    private func updateIdleTimer(active: Bool) {
        #if os(iOS) || os(visionOS)
        UIApplication.shared.isIdleTimerDisabled = active && store.settings.keepScreenAwake
        #endif
    }
}

// MARK: - Host Key Verification Sheet (TOFU)

private struct HostKeyVerificationSheet: View {
    let prompt: PendingHostKeyPrompt

    var body: some View {
        NavigationStack {
            VStack(alignment: .leading, spacing: 18) {
                HStack(spacing: 12) {
                    Image(systemName: prompt.isMismatch ? "exclamationmark.shield.fill" : "checkmark.shield")
                        .font(.system(size: 36))
                        .foregroundStyle(prompt.isMismatch ? .red : .teal)

                    VStack(alignment: .leading, spacing: 4) {
                        Text(prompt.isMismatch ? "Host Key Changed!" : "Verify Server Host Key")
                            .font(.headline)
                            .foregroundStyle(prompt.isMismatch ? .red : .primary)
                        Text(prompt.challenge.hostIdentifier)
                            .font(.subheadline.monospaced())
                            .foregroundStyle(.secondary)
                    }
                }

                if prompt.isMismatch {
                    Text("WARNING: This server's SSH host key does not match the previously trusted fingerprint. This could indicate a server reinstall or a man-in-the-middle attack.")
                        .font(.callout)
                        .padding(12)
                        .background(Color.red.opacity(0.12))
                        .clipShape(RoundedRectangle(cornerRadius: 10))
                } else {
                    Text("This is the first time connecting to this host. Confirm that the SHA-256 fingerprint matches your server before trusting it.")
                        .font(.callout)
                        .foregroundStyle(.secondary)
                }

                VStack(alignment: .leading, spacing: 8) {
                    LabeledContent("Algorithm", value: prompt.challenge.algorithm)
                        .font(.subheadline)
                    Text("SHA-256 Fingerprint")
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(.secondary)
                    Text(prompt.challenge.fingerprintSHA256)
                        .font(.system(.caption, design: .monospaced))
                        .textSelection(.enabled)
                        .padding(10)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .background(Color.secondary.opacity(0.12))
                        .clipShape(RoundedRectangle(cornerRadius: 8))

                    if let expected = prompt.mismatchExpectedFingerprint {
                        Text("Previously Trusted Fingerprint")
                            .font(.caption.weight(.semibold))
                            .foregroundStyle(.red)
                        Text(expected)
                            .font(.system(.caption, design: .monospaced))
                            .padding(10)
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .background(Color.red.opacity(0.08))
                            .clipShape(RoundedRectangle(cornerRadius: 8))
                    }
                }

                Spacer()

                HStack(spacing: 12) {
                    Button("Reject", role: .cancel) {
                        prompt.resolve(false)
                    }
                    .frame(maxWidth: .infinity)
                    .buttonStyle(.bordered)

                    Button(prompt.isMismatch ? "Trust New Key" : "Trust & Connect") {
                        prompt.resolve(true)
                    }
                    .frame(maxWidth: .infinity)
                    .buttonStyle(.borderedProminent)
                    .tint(prompt.isMismatch ? .red : .accentColor)
                }
            }
            .padding()
            .navigationTitle("SSH Security")
            #if os(iOS)
            .navigationBarTitleDisplayMode(.inline)
            #endif
        }
        .presentationDetents([.medium, .large])
    }
}

// MARK: - Password Prompt Sheet

private struct PasswordPromptSheet: View {
    let prompt: PendingPasswordPrompt
    @State private var password = ""
    @FocusState private var isFocused: Bool

    var body: some View {
        NavigationStack {
            Form {
                Section {
                    LabeledContent("Account", value: "\(prompt.username)@\(prompt.host)")
                    SecureField("SSH Password", text: $password)
                        .focused($isFocused)
                        .onSubmit {
                            prompt.resolve(password)
                        }
                } header: {
                    Text("Authentication Required")
                } footer: {
                    Text("This password is used for the current session only. Save an Identity to store credentials in Keychain.")
                }
            }
            .navigationTitle("SSH Password")
            #if os(iOS)
            .navigationBarTitleDisplayMode(.inline)
            #endif
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Cancel") {
                        prompt.resolve(nil)
                    }
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button("Connect") {
                        prompt.resolve(password)
                    }
                    .disabled(password.isEmpty)
                }
            }
            .onAppear { isFocused = true }
        }
        .presentationDetents([.medium])
    }
}

// MARK: - Keyboard-Interactive Auth Sheet (PAM / 2FA / OTP)

private struct KeyboardInteractiveSheet: View {
    let prompt: PendingInteractivePrompt
    @State private var answers: [String] = []

    var body: some View {
        NavigationStack {
            Form {
                if !prompt.challenge.instruction.isEmpty {
                    Section {
                        Text(prompt.challenge.instruction)
                            .font(.callout)
                    }
                }

                Section("Server Prompts") {
                    ForEach(Array(prompt.challenge.prompts.enumerated()), id: \.element.id) { index, item in
                        let binding = Binding<String>(
                            get: { index < answers.count ? answers[index] : "" },
                            set: { newValue in
                                while answers.count <= index { answers.append("") }
                                answers[index] = newValue
                            }
                        )
                        if item.echo {
                            TextField(item.prompt, text: binding)
                                .autocorrectionDisabled()
                        } else {
                            SecureField(item.prompt, text: binding)
                        }
                    }
                }
            }
            .navigationTitle(prompt.challenge.title)
            #if os(iOS)
            .navigationBarTitleDisplayMode(.inline)
            #endif
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Cancel") {
                        prompt.resolve(nil)
                    }
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button("Submit") {
                        prompt.resolve(answers)
                    }
                }
            }
            .onAppear {
                answers = Array(repeating: "", count: prompt.challenge.prompts.count)
            }
        }
        .presentationDetents([.medium])
    }
}

// MARK: - Live Session Options Sheet

private struct SessionOptionsSheet: View {
    @Environment(\.dismiss) private var dismiss
    @Bindable var session: TerminalSession
    @Bindable var store: SSHStore

    var body: some View {
        NavigationStack {
            Form {
                Section("Terminal Font Size") {
                    HStack {
                        Text("\(Int(session.fontSize.rounded())) pt")
                            .font(.body.monospacedDigit())
                            .frame(width: 48, alignment: .leading)
                        Slider(
                            value: Binding(
                                get: { Double(session.fontSize) },
                                set: { session.updateFontSize(CGFloat($0)) }
                            ),
                            in: 9...24,
                            step: 1
                        )
                    }
                    Text("Tip: You can also pinch-to-zoom directly on the terminal screen.")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }

                Section("Color Theme") {
                    ForEach(TerminalTheme.allThemes) { theme in
                        Button {
                            session.updateTheme(theme)
                        } label: {
                            HStack(spacing: 12) {
                                ThemePreviewSwatch(theme: theme)
                                Text(theme.name)
                                    .foregroundStyle(.primary)
                                Spacer()
                                if session.theme.id == theme.id {
                                    Image(systemName: "checkmark")
                                        .foregroundStyle(.tint)
                                }
                            }
                        }
                    }
                }

                Section("Session Details") {
                    LabeledContent("Host", value: "\(session.effectiveUsername)@\(session.connection.displayAddress)")
                    LabeledContent("Terminal Size", value: "\(session.emulator.columns) × \(session.emulator.rows)")
                    LabeledContent("TERM", value: store.settings.terminalType)
                    LabeledContent("Status", value: session.state.statusText)
                }
            }
            .navigationTitle("Terminal Options")
            #if os(iOS)
            .navigationBarTitleDisplayMode(.inline)
            #endif
            .toolbar {
                ToolbarItem(placement: .confirmationAction) {
                    Button("Done") { dismiss() }
                }
            }
        }
        .presentationDetents([.medium, .large])
    }
}

struct ThemePreviewSwatch: View {
    let theme: TerminalTheme

    var body: some View {
        HStack(spacing: 2) {
            Text(">_")
                .font(.system(size: 10, weight: .bold, design: .monospaced))
                .foregroundStyle(theme.foreground.color)
            Circle()
                .fill(theme.ansiColor(index: 2).color)
                .frame(width: 6, height: 6)
            Circle()
                .fill(theme.ansiColor(index: 4).color)
                .frame(width: 6, height: 6)
        }
        .padding(.horizontal, 7)
        .padding(.vertical, 5)
        .background(theme.background.color)
        .clipShape(RoundedRectangle(cornerRadius: 6, style: .continuous))
        .overlay(
            RoundedRectangle(cornerRadius: 6, style: .continuous)
                .stroke(Color.secondary.opacity(0.3), lineWidth: 0.75)
        )
    }
}
