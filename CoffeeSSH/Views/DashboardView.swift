import SwiftUI

struct DashboardView: View {
    @Bindable var store: SSHStore
    @Bindable var sessionManager: SessionManager

    var body: some View {
        TabView {
            ConnectionsTabView(store: store, sessionManager: sessionManager)
                .tabItem {
                    Label("Connections", systemImage: "server.rack")
                }

            IdentitiesTabView(store: store)
                .tabItem {
                    Label("Identities", systemImage: "key.fill")
                }

            SnippetsTabView(store: store)
                .tabItem {
                    Label("Snippets", systemImage: "bolt.horizontal.fill")
                }

            SettingsTabView(store: store)
                .tabItem {
                    Label("Settings", systemImage: "gearshape.fill")
                }
        }
    }
}

// MARK: - 1. Connections Tab

private struct ConnectionsTabView: View {
    @Environment(\.colorScheme) private var colorScheme
    @Bindable var store: SSHStore
    @Bindable var sessionManager: SessionManager

    @State private var searchText = ""
    @State private var quickConnectInput = ""
    @State private var showNewConnectionSheet = false
    @State private var editingConnection: SSHConnection?
    @State private var sftpConnection: SSHConnection?

    private var filteredConnections: [SSHConnection] {
        let query = searchText.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !query.isEmpty else { return store.connections }
        return store.connections.filter { conn in
            conn.name.localizedCaseInsensitiveContains(query)
                || conn.host.localizedCaseInsensitiveContains(query)
                || conn.groupName.localizedCaseInsensitiveContains(query)
                || store.effectiveUsername(for: conn).localizedCaseInsensitiveContains(query)
        }
    }

    private var groupedConnections: [(group: String, items: [SSHConnection])] {
        let dict = Dictionary(grouping: filteredConnections, by: \.groupName)
        return dict.keys.sorted().map { key in
            (group: key, items: dict[key] ?? [])
        }
    }

    var body: some View {
        NavigationStack {
            List {
                if let reason = store.knownHostsUnavailableReason {
                    Section {
                        Label(reason, systemImage: "exclamationmark.triangle.fill")
                            .foregroundStyle(.red)
                            .font(.subheadline)
                    } header: {
                        Text("Known Hosts Unavailable")
                    } footer: {
                        Text("CoffeeSSH will not connect, and it will not replace saved host keys, until the Keychain read succeeds.")
                    }
                }

                // Active Live Sessions Banner
                if !sessionManager.sessions.isEmpty {
                    Section {
                        ForEach(sessionManager.sessions) { session in
                            Button {
                                sessionManager.focusSession(session)
                            } label: {
                                HStack(spacing: 12) {
                                    Circle()
                                        .fill(session.state.indicatorColor)
                                        .frame(width: 10, height: 10)

                                    VStack(alignment: .leading, spacing: 2) {
                                        Text(session.connection.name)
                                            .font(.headline)
                                            .foregroundStyle(.primary)
                                        Text("\(session.effectiveUsername)@\(session.connection.displayAddress) • \(session.state.statusText)")
                                            .font(.caption.monospaced())
                                            .foregroundStyle(.secondary)
                                            .lineLimit(1)
                                    }

                                    Spacer()

                                    Image(systemName: "terminal.fill")
                                        .foregroundStyle(.tint)
                                }
                            }
                            .swipeActions(edge: .trailing) {
                                Button("Close", role: .destructive) {
                                    sessionManager.closeSession(session)
                                }
                            }
                        }
                    } header: {
                        HStack {
                            Text("Active Sessions (\(sessionManager.sessions.count))")
                            Spacer()
                            Button("Resume") {
                                sessionManager.isPresentingTerminal = true
                            }
                            .font(.caption.weight(.semibold))
                        }
                    }
                }

                // Quick Connect Section
                Section {
                    HStack(spacing: 8) {
                        Image(systemName: "bolt.fill")
                            .foregroundStyle(.teal)

                        TextField("user@host:port", text: $quickConnectInput)
                            .font(.system(.body, design: .monospaced))
                            .autocorrectionDisabled()
                            #if os(iOS)
                            .textInputAutocapitalization(.never)
                            .keyboardType(.URL)
                            #endif
                            .onSubmit { launchQuickConnect() }

                        Button("Go") {
                            launchQuickConnect()
                        }
                        .buttonStyle(.borderedProminent)
                        .controlSize(.small)
                        .disabled(quickConnectInput.trimmingCharacters(in: .whitespaces).isEmpty)
                    }
                } header: {
                    Text("Quick Connect")
                }

                // Grouped Saved Connections
                if groupedConnections.isEmpty {
                    ContentUnavailableView {
                        Label("No Matching Connections", systemImage: "server.rack")
                    } description: {
                        Text("Tap + to add an SSH server or use Quick Connect above.")
                    }
                } else {
                    ForEach(groupedConnections, id: \.group) { section in
                        Section(section.group) {
                            ForEach(section.items) { connection in
                                ConnectionRow(
                                    connection: connection,
                                    effectiveUser: store.effectiveUsername(for: connection),
                                    identity: store.identity(for: connection)
                                )
                                .contentShape(Rectangle())
                                .onTapGesture {
                                    sessionManager.openSession(for: connection, store: store, colorScheme: colorScheme)
                                }
                                .swipeActions(edge: .trailing, allowsFullSwipe: false) {
                                    Button("Delete", role: .destructive) {
                                        store.deleteConnection(connection)
                                    }
                                    Button("Edit") {
                                        editingConnection = connection
                                    }
                                    .tint(.blue)
                                }
                                .swipeActions(edge: .leading, allowsFullSwipe: true) {
                                    Button {
                                        sessionManager.openSession(for: connection, store: store, colorScheme: colorScheme)
                                    } label: {
                                        Label("Terminal", systemImage: "terminal")
                                    }
                                    .tint(.green)

                                    Button {
                                        sftpConnection = connection
                                    } label: {
                                        Label("SFTP", systemImage: "folder")
                                    }
                                    .tint(.blue)
                                }
                                .contextMenu {
                                    Button {
                                        sessionManager.openSession(for: connection, store: store, colorScheme: colorScheme)
                                    } label: {
                                        Label("Open Terminal", systemImage: "terminal")
                                    }
                                    Button {
                                        sftpConnection = connection
                                    } label: {
                                        Label("Browse Files (SFTP)", systemImage: "folder")
                                    }
                                    Button {
                                        editingConnection = connection
                                    } label: {
                                        Label("Edit", systemImage: "pencil")
                                    }
                                    Button {
                                        store.duplicateConnection(connection)
                                    } label: {
                                        Label("Duplicate", systemImage: "plus.square.on.square")
                                    }
                                    Divider()
                                    Button(role: .destructive) {
                                        store.deleteConnection(connection)
                                    } label: {
                                        Label("Delete", systemImage: "trash")
                                    }
                                }
                            }
                        }
                    }
                }
            }
            .searchable(text: $searchText, prompt: "Search hosts, users, or groups")
            .navigationTitle("CoffeeSSH")
            .toolbar {
                if !sessionManager.sessions.isEmpty {
                    ToolbarItem(placement: .cancellationAction) {
                        Button {
                            sessionManager.isPresentingTerminal = true
                        } label: {
                            Label("\(sessionManager.sessions.count)", systemImage: "terminal.fill")
                        }
                    }
                }

                ToolbarItem(placement: .primaryAction) {
                    Button {
                        showNewConnectionSheet = true
                    } label: {
                        Image(systemName: "plus")
                    }
                    .accessibilityLabel("Add Connection")
                }
            }
            .sheet(isPresented: $showNewConnectionSheet) {
                ConnectionEditorView(store: store)
            }
            .sheet(item: $editingConnection) { conn in
                ConnectionEditorView(store: store, connection: conn)
            }
            .sheet(item: $sftpConnection) { conn in
                SFTPBrowserView(connection: conn, store: store)
            }
        }
    }

    private func launchQuickConnect() {
        guard let quickConn = store.makeQuickConnection(from: quickConnectInput) else { return }
        quickConnectInput = ""
        sessionManager.openSession(for: quickConn, store: store, colorScheme: colorScheme)
    }
}

private struct ConnectionRow: View {
    let connection: SSHConnection
    let effectiveUser: String
    let identity: SSHIdentity?

    var body: some View {
        HStack(spacing: 12) {
            ZStack {
                RoundedRectangle(cornerRadius: 9, style: .continuous)
                    .fill(connection.badgeColor.swiftUIColor.opacity(0.18))
                    .frame(width: 38, height: 38)
                Image(systemName: connection.isLocalDemo ? "sparkles.rectangle.stack" : "terminal")
                    .font(.system(size: 16, weight: .semibold))
                    .foregroundStyle(connection.badgeColor.swiftUIColor)
            }

            VStack(alignment: .leading, spacing: 3) {
                HStack(spacing: 6) {
                    Text(connection.name)
                        .font(.headline)
                        .lineLimit(1)
                    if connection.isLocalDemo {
                        Text("DEMO")
                            .font(.system(size: 9, weight: .bold, design: .monospaced))
                            .padding(.horizontal, 5)
                            .padding(.vertical, 2)
                            .background(Color.green.opacity(0.2))
                            .foregroundStyle(.green)
                            .clipShape(Capsule())
                    }
                }

                Text("\(effectiveUser)@\(connection.displayAddress)")
                    .font(.system(.caption, design: .monospaced))
                    .foregroundStyle(.secondary)
                    .lineLimit(1)

                HStack(spacing: 8) {
                    if let identity {
                        Label(identity.nickname, systemImage: identity.authMethod.iconName)
                            .font(.caption2)
                            .foregroundStyle(.secondary)
                    }
                    if let last = connection.lastConnectedAt {
                        Text(last, style: .relative)
                            .font(.caption2)
                            .foregroundStyle(.tertiary)
                    }
                }
            }

            Spacer()

            Image(systemName: "chevron.right")
                .font(.caption.weight(.semibold))
                .foregroundStyle(.tertiary)
        }
        .padding(.vertical, 2)
    }
}

// MARK: - 2. Identities Tab

private struct IdentitiesTabView: View {
    @Bindable var store: SSHStore

    @State private var showNewIdentitySheet = false
    @State private var showQuickImportKeySheet = false
    @State private var editingIdentity: SSHIdentity?
    @State private var copiedIdentityID: UUID?

    var body: some View {
        NavigationStack {
            Group {
                if store.identities.isEmpty {
                    ContentUnavailableView {
                        Label("No Identities Yet", systemImage: "key.fill")
                    } description: {
                        Text("Save reusable SSH usernames, Keychain passwords, and generated Ed25519 keypairs so you can attach them to multiple hosts.")
                    } actions: {
                        Button("Create Identity") {
                            showNewIdentitySheet = true
                        }
                        .buttonStyle(.borderedProminent)
                    }
                } else {
                    List {
                        ForEach(store.identities) { identity in
                            HStack(spacing: 12) {
                                Image(systemName: identity.publicKeyOpenSSH != nil ? identity.effectiveKeyType.iconName : identity.authMethod.iconName)
                                    .font(.title3)
                                    .foregroundStyle(.teal)
                                    .frame(width: 30)

                                VStack(alignment: .leading, spacing: 3) {
                                    HStack(spacing: 6) {
                                        Text(identity.nickname)
                                            .font(.headline)
                                        if identity.publicKeyOpenSSH != nil && identity.effectiveKeyType == .secureEnclaveP256 {
                                            Text(identity.keyRequiresBiometrics ? "HARDWARE • BIOMETRIC" : "HARDWARE")
                                                .font(.system(size: 9, weight: .bold, design: .monospaced))
                                                .padding(.horizontal, 5)
                                                .padding(.vertical, 2)
                                                .background(Color.teal.opacity(0.18))
                                                .foregroundStyle(.teal)
                                                .clipShape(Capsule())
                                        }
                                    }
                                    Text("\(identity.username) • \(identity.authMethod.displayName)")
                                        .font(.caption)
                                        .foregroundStyle(.secondary)
                                    if let fp = identity.keyFingerprint {
                                        Text(fp)
                                            .font(.system(size: 10.5, design: .monospaced))
                                            .foregroundStyle(.tertiary)
                                            .lineLimit(1)
                                    }
                                }

                                Spacer()

                                if let pubKey = identity.publicKeyOpenSSH {
                                    Button {
                                        ClipboardHelper.copy(pubKey)
                                        copiedIdentityID = identity.id
                                    } label: {
                                        Image(systemName: copiedIdentityID == identity.id ? "checkmark.circle.fill" : "doc.on.doc")
                                            .foregroundStyle(copiedIdentityID == identity.id ? .green : .secondary)
                                    }
                                    .buttonStyle(.borderless)
                                    .help("Copy OpenSSH public key")
                                }
                            }
                            .contentShape(Rectangle())
                            .onTapGesture {
                                editingIdentity = identity
                            }
                            .swipeActions {
                                Button("Delete", role: .destructive) {
                                    store.deleteIdentity(identity)
                                }
                            }
                        }
                    }
                }
            }
            .navigationTitle("Identities")
            .toolbar {
                ToolbarItemGroup(placement: .primaryAction) {
                    Button {
                        showQuickImportKeySheet = true
                    } label: {
                        Image(systemName: "square.and.arrow.down")
                    }
                    .help("Import existing SSH key")
                    .accessibilityLabel("Import SSH Key")

                    Button {
                        showNewIdentitySheet = true
                    } label: {
                        Image(systemName: "plus")
                    }
                    .accessibilityLabel("Add Identity")
                }
            }
            .sheet(isPresented: $showNewIdentitySheet) {
                IdentityEditorView(store: store)
            }
            .sheet(isPresented: $showQuickImportKeySheet) {
                ImportSSHKeySheet { parsed in
                    let guessedUser: String
                    if let atIdx = parsed.comment.firstIndex(of: "@") {
                        let prefix = String(parsed.comment[..<atIdx]).trimmingCharacters(in: .whitespaces)
                        guessedUser = prefix.isEmpty ? "root" : prefix
                    } else {
                        guessedUser = "root"
                    }
                    let newIdentity = SSHIdentity(
                        nickname: parsed.comment.isEmpty ? "Imported Ed25519 Key" : parsed.comment,
                        username: guessedUser,
                        authMethod: .ed25519Key,
                        publicKeyOpenSSH: parsed.publicKeyOpenSSH,
                        keyFingerprint: parsed.fingerprintSHA256
                    )
                    try? store.upsertIdentity(newIdentity, password: nil, privateKeyData: parsed.ed25519PrivateKeyRaw)
                    editingIdentity = newIdentity
                }
            }
            .sheet(item: $editingIdentity) { item in
                IdentityEditorView(store: store, identity: item)
            }
        }
    }
}

// MARK: - 3. Snippets Tab

private struct SnippetsTabView: View {
    @Bindable var store: SSHStore

    @State private var showNewSnippetSheet = false
    @State private var editingSnippet: SSHSnippet?

    private var groupedSnippets: [(category: String, items: [SSHSnippet])] {
        let dict = Dictionary(grouping: store.snippets, by: \.category)
        return dict.keys.sorted().map { ($0, dict[$0] ?? []) }
    }

    var body: some View {
        NavigationStack {
            List {
                ForEach(groupedSnippets, id: \.category) { section in
                    Section(section.category) {
                        ForEach(section.items) { snippet in
                            VStack(alignment: .leading, spacing: 4) {
                                HStack {
                                    Text(snippet.title)
                                        .font(.headline)
                                    Spacer()
                                    if !snippet.sendNewline {
                                        Text("No Enter")
                                            .font(.caption2)
                                            .foregroundStyle(.secondary)
                                    }
                                }
                                Text(snippet.command)
                                    .font(.system(.caption, design: .monospaced))
                                    .foregroundStyle(.secondary)
                                    .lineLimit(2)
                            }
                            .contentShape(Rectangle())
                            .onTapGesture {
                                editingSnippet = snippet
                            }
                            .swipeActions {
                                Button("Delete", role: .destructive) {
                                    store.deleteSnippet(snippet)
                                }
                            }
                        }
                    }
                }
            }
            .navigationTitle("Snippets")
            .toolbar {
                ToolbarItem(placement: .primaryAction) {
                    Button {
                        showNewSnippetSheet = true
                    } label: {
                        Image(systemName: "plus")
                    }
                    .accessibilityLabel("Add Snippet")
                }
            }
            .sheet(isPresented: $showNewSnippetSheet) {
                SnippetEditorView(store: store)
            }
            .sheet(item: $editingSnippet) { item in
                SnippetEditorView(store: store, snippet: item)
            }
        }
    }
}

// MARK: - 4. Settings Tab

private struct SettingsTabView: View {
    @Environment(\.colorScheme) private var colorScheme
    @Bindable var store: SSHStore

    private var selectedTheme: TerminalTheme {
        store.settings.resolvedTheme(for: colorScheme)
    }

    var body: some View {
        NavigationStack {
            Form {
                Section("Appearance") {
                    Picker("App Appearance", selection: Binding(
                        get: { store.settings.appAppearance },
                        set: { store.settings.appAppearance = $0; store.save() }
                    )) {
                        ForEach(AppAppearance.allCases) { appearance in
                            Text(appearance.label).tag(appearance)
                        }
                    }
                    .pickerStyle(.segmented)
                }

                // Live Terminal Theme Preview
                Section("Terminal Preview") {
                    VStack(alignment: .leading, spacing: 4) {
                        Text("admin@prod-01:~$ ls -la")
                            .foregroundStyle(selectedTheme.ansiColor(index: 2).color)
                        Text("drwxr-xr-x  deploy/   nginx.conf   app.service")
                            .foregroundStyle(selectedTheme.foreground.color)
                        HStack(spacing: 6) {
                            Text("● healthy")
                                .foregroundStyle(selectedTheme.ansiColor(index: 2).color)
                            Text("● 24% CPU")
                                .foregroundStyle(selectedTheme.ansiColor(index: 6).color)
                            Text("● 1 warning")
                                .foregroundStyle(selectedTheme.ansiColor(index: 3).color)
                        }
                    }
                    .font(.system(size: CGFloat(store.settings.defaultFontSize), design: .monospaced))
                    .padding(12)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .background(selectedTheme.background.color)
                    .clipShape(RoundedRectangle(cornerRadius: 10, style: .continuous))
                    .listRowInsets(EdgeInsets(top: 10, leading: 16, bottom: 10, trailing: 16))

                    Toggle("Match App Appearance", isOn: Binding(
                        get: { store.settings.matchTerminalThemeToAppearance },
                        set: { store.settings.matchTerminalThemeToAppearance = $0; store.save() }
                    ))

                    if store.settings.matchTerminalThemeToAppearance {
                        Picker("Light Theme", selection: Binding(
                            get: { store.settings.lightThemeID },
                            set: { store.settings.lightThemeID = $0; store.save() }
                        )) {
                            ForEach(TerminalTheme.allThemes) { theme in
                                Text(theme.name).tag(theme.id)
                            }
                        }

                        Picker("Dark Theme", selection: Binding(
                            get: { store.settings.darkThemeID },
                            set: { store.settings.darkThemeID = $0; store.save() }
                        )) {
                            ForEach(TerminalTheme.allThemes) { theme in
                                Text(theme.name).tag(theme.id)
                            }
                        }
                    } else {
                        Picker("Default Theme", selection: Binding(
                            get: { store.settings.defaultThemeID },
                            set: { store.settings.defaultThemeID = $0; store.save() }
                        )) {
                            ForEach(TerminalTheme.allThemes) { theme in
                                Text(theme.name).tag(theme.id)
                            }
                        }
                    }

                    VStack(alignment: .leading) {
                        HStack {
                            Text("Default Font Size")
                            Spacer()
                            Text("\(Int(store.settings.defaultFontSize)) pt")
                                .foregroundStyle(.secondary)
                                .monospacedDigit()
                        }
                        Slider(
                            value: Binding(
                                get: { store.settings.defaultFontSize },
                                set: { store.settings.defaultFontSize = $0; store.save() }
                            ),
                            in: 9...22,
                            step: 1
                        )
                    }
                }

                Section("Terminal Behavior") {
                    Toggle("Haptic Feedback on Key Bar", isOn: Binding(
                        get: { store.settings.enableHaptics },
                        set: { store.settings.enableHaptics = $0; store.save() }
                    ))

                    Toggle("Keep Screen Awake in Session", isOn: Binding(
                        get: { store.settings.keepScreenAwake },
                        set: { store.settings.keepScreenAwake = $0; store.save() }
                    ))

                    Toggle("Show Snippets Bar by Default", isOn: Binding(
                        get: { store.settings.showSnippetsBarByDefault },
                        set: { store.settings.showSnippetsBarByDefault = $0; store.save() }
                    ))

                    Stepper(
                        "Keepalive: \(store.settings.keepAliveIntervalSeconds)s",
                        value: Binding(
                            get: { store.settings.keepAliveIntervalSeconds },
                            set: { store.settings.keepAliveIntervalSeconds = $0; store.save() }
                        ),
                        in: 0...300,
                        step: 15
                    )
                }

                Section {
                    Toggle("Lock App with Face ID / Passcode", isOn: Binding(
                        get: { store.settings.requireBiometricAppLock },
                        set: { newValue in
                            if newValue {
                                store.settings.requireBiometricAppLock = true
                                store.save()
                                return
                            }
                            Task {
                                let approved = await AppSecurityLockManager.confirmDeviceOwner(
                                    reason: "Turn off the CoffeeSSH app lock."
                                )
                                guard approved else { return }
                                store.settings.requireBiometricAppLock = false
                                store.save()
                            }
                        }
                    ))

                    Toggle("Hide Screen in App Switcher", isOn: Binding(
                        get: { store.settings.hideScreenInAppSwitcher },
                        set: { store.settings.hideScreenInAppSwitcher = $0; store.save() }
                    ))

                    Toggle("Confirm Multi-Line Paste", isOn: Binding(
                        get: { store.settings.confirmMultilinePaste },
                        set: { store.settings.confirmMultilinePaste = $0; store.save() }
                    ))
                } header: {
                    Text("Security & Privacy")
                } footer: {
                    Text("Terminal output copied to the clipboard is local-only and expires after 60 seconds. Bracketed Paste Mode is enforced when supported by the remote shell.")
                }

                Section {
                    if let reason = store.knownHostsUnavailableReason {
                        Text("Known hosts could not be read. Connections stay closed so a saved pin is not replaced.\n\(reason)")
                            .foregroundStyle(.red)
                            .font(.subheadline)
                    } else if store.knownHosts.isEmpty {
                        Text("No trusted SSH host keys saved yet.")
                            .foregroundStyle(.secondary)
                            .font(.subheadline)
                    } else {
                        ForEach(store.knownHosts) { host in
                            VStack(alignment: .leading, spacing: 3) {
                                HStack {
                                    Text(host.hostIdentifier)
                                        .font(.subheadline.weight(.semibold))
                                    Spacer()
                                    Text(host.algorithm)
                                        .font(.caption2.monospaced())
                                        .foregroundStyle(.secondary)
                                }
                                Text(host.fingerprintSHA256)
                                    .font(.system(size: 10.5, design: .monospaced))
                                    .foregroundStyle(.secondary)
                                    .lineLimit(1)
                            }
                            .swipeActions {
                                Button("Forget", role: .destructive) {
                                    store.removeKnownHost(host)
                                }
                            }
                        }
                    }
                } header: {
                    Text("Known Hosts (\(store.knownHosts.count))")
                } footer: {
                    Text("Trusted server fingerprints are stored in the device Keychain to protect against tampering.")
                }

                Section {
                    VStack(alignment: .leading, spacing: 6) {
                        Label("Free Apple ID Compatible", systemImage: "checkmark.seal.fill")
                            .font(.subheadline.weight(.semibold))
                            .foregroundStyle(.green)
                        Text("Powered by Apple SwiftNIO SSH, Network.framework, CryptoKit, Secure Enclave, LocalAuthentication, and Security Keychain with zero paid entitlements. Runs on Simulator, Mac, and your personal iPhone using a free Apple ID (7-day sideload). A paid Apple Developer account is only needed later for TestFlight/App Store, 1-year signing, or iCloud CloudSync.")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                    .padding(.vertical, 4)
                } header: {
                    Text("Signing & Capabilities")
                }
            }
            .navigationTitle("Settings")
        }
    }
}
