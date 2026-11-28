import SwiftUI

struct ConnectionEditorView: View {
    @Environment(\.dismiss) private var dismiss
    @Bindable var store: SSHStore

    private let existingConnection: SSHConnection?

    @State private var name: String
    @State private var host: String
    @State private var portText: String
    @State private var username: String
    @State private var selectedIdentityID: UUID?
    @State private var groupName: String
    @State private var badgeColor: ConnectionBadgeColor
    @State private var themeID: String
    @State private var startupCommand: String
    @State private var portForwards: [PortForwardRule]
    @State private var notes: String

    @State private var showAddPortForward = false

    init(store: SSHStore, connection: SSHConnection? = nil) {
        self.store = store
        self.existingConnection = connection
        _name = State(initialValue: connection?.name ?? "")
        _host = State(initialValue: connection?.host ?? "")
        _portText = State(initialValue: String(connection?.port ?? 22))
        _username = State(initialValue: connection?.username ?? "root")
        _selectedIdentityID = State(initialValue: connection?.identityID)
        _groupName = State(initialValue: connection?.groupName ?? "General")
        _badgeColor = State(initialValue: connection?.badgeColor ?? .teal)
        _themeID = State(initialValue: connection?.themeID ?? "")
        _startupCommand = State(initialValue: connection?.startupCommand ?? "")
        _portForwards = State(initialValue: connection?.portForwards ?? [])
        _notes = State(initialValue: connection?.notes ?? "")
    }

    private var canSave: Bool {
        !host.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
    }

    var body: some View {
        NavigationStack {
            Form {
                Section("Server") {
                    TextField("Nickname (e.g. Home Server)", text: $name)

                    TextField("Host or IP (e.g. 192.168.1.50)", text: $host)
                        .autocorrectionDisabled()
                        #if os(iOS)
                        .textInputAutocapitalization(.never)
                        .keyboardType(.URL)
                        #endif

                    HStack {
                        Text("Port")
                        Spacer()
                        TextField("22", text: $portText)
                            .multilineTextAlignment(.trailing)
                            .frame(width: 80)
                            #if os(iOS)
                            .keyboardType(.numberPad)
                            #endif
                    }
                }

                Section("Authentication & Identity") {
                    Picker("Saved Identity", selection: $selectedIdentityID) {
                        Text("None (Prompt on connect)").tag(UUID?.none)
                        ForEach(store.identities) { identity in
                            Text("\(identity.nickname) (\(identity.username))")
                                .tag(UUID?.some(identity.id))
                        }
                    }

                    if selectedIdentityID == nil {
                        TextField("Username", text: $username)
                            .autocorrectionDisabled()
                            #if os(iOS)
                            .textInputAutocapitalization(.never)
                            #endif
                    }
                }

                Section("Organization & Theme") {
                    TextField("Group (e.g. Production, Home Lab)", text: $groupName)

                    Picker("Badge Color", selection: $badgeColor) {
                        ForEach(ConnectionBadgeColor.allCases) { color in
                            Label {
                                Text(color.displayName)
                            } icon: {
                                Circle()
                                    .fill(color.swiftUIColor)
                                    .frame(width: 12, height: 12)
                            }
                            .tag(color)
                        }
                    }

                    Picker("Terminal Theme", selection: $themeID) {
                        Text("Use App Default").tag("")
                        ForEach(TerminalTheme.allThemes) { theme in
                            Text(theme.name).tag(theme.id)
                        }
                    }
                }

                Section {
                    TextField("Optional startup command (e.g. tmux attach)", text: $startupCommand)
                        .font(.system(.body, design: .monospaced))
                        .autocorrectionDisabled()
                        #if os(iOS)
                        .textInputAutocapitalization(.never)
                        #endif
                } header: {
                    Text("Startup Command")
                }

                Section {
                    if portForwards.isEmpty {
                        Text("No port forward presets configured.")
                            .foregroundStyle(.secondary)
                            .font(.subheadline)
                    } else {
                        ForEach(portForwards) { rule in
                            VStack(alignment: .leading, spacing: 2) {
                                HStack {
                                    Text(rule.name)
                                        .font(.subheadline.weight(.medium))
                                    Spacer()
                                    Text(rule.direction.shortLabel)
                                        .font(.caption.monospaced())
                                        .foregroundStyle(.secondary)
                                }
                                Text(rule.summary)
                                    .font(.caption.monospaced())
                                    .foregroundStyle(.secondary)
                            }
                        }
                        .onDelete { offsets in
                            portForwards.remove(atOffsets: offsets)
                        }
                    }

                    Button {
                        showAddPortForward = true
                    } label: {
                        Label("Add Port Forward Preset", systemImage: "plus.circle")
                    }
                } header: {
                    Text("Port Forwards")
                }

                Section("Notes") {
                    TextField("Server notes...", text: $notes, axis: .vertical)
                        .lineLimit(3...6)
                }
            }
            .navigationTitle(existingConnection == nil ? "New Connection" : "Edit Connection")
            #if os(iOS)
            .navigationBarTitleDisplayMode(.inline)
            #endif
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Cancel") { dismiss() }
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button("Save") {
                        saveConnection()
                        dismiss()
                    }
                    .disabled(!canSave)
                }
            }
            .sheet(isPresented: $showAddPortForward) {
                PortForwardEditorSheet { rule in
                    portForwards.append(rule)
                }
            }
        }
    }

    private func saveConnection() {
        let trimmedHost = host.trimmingCharacters(in: .whitespacesAndNewlines)
        let trimmedName = name.trimmingCharacters(in: .whitespacesAndNewlines)
        let parsedPort = Int(portText.trimmingCharacters(in: .whitespaces)) ?? 22
        let clampedPort = max(1, min(65535, parsedPort))
        let cleanGroup = groupName.trimmingCharacters(in: .whitespacesAndNewlines)

        let connection = SSHConnection(
            id: existingConnection?.id ?? UUID(),
            name: trimmedName.isEmpty ? trimmedHost : trimmedName,
            host: trimmedHost,
            port: clampedPort,
            username: username.trimmingCharacters(in: .whitespacesAndNewlines),
            identityID: selectedIdentityID,
            groupName: cleanGroup.isEmpty ? "General" : cleanGroup,
            badgeColor: badgeColor,
            themeID: themeID.isEmpty ? nil : themeID,
            startupCommand: startupCommand.trimmingCharacters(in: .whitespacesAndNewlines),
            portForwards: portForwards,
            notes: notes,
            lastConnectedAt: existingConnection?.lastConnectedAt,
            isLocalDemo: existingConnection?.isLocalDemo ?? false
        )
        store.upsertConnection(connection)
    }
}

private struct PortForwardEditorSheet: View {
    @Environment(\.dismiss) private var dismiss
    let onSave: (PortForwardRule) -> Void

    @State private var name = ""
    @State private var direction: PortForwardDirection = .local
    @State private var sourcePortText = "8080"
    @State private var destinationHost = "127.0.0.1"
    @State private var destinationPortText = "80"

    var body: some View {
        NavigationStack {
            Form {
                TextField("Label (e.g. Web Admin)", text: $name)
                Picker("Direction", selection: $direction) {
                    ForEach(PortForwardDirection.allCases) { item in
                        Text(item.shortLabel).tag(item)
                    }
                }
                TextField("Source Port", text: $sourcePortText)
                if direction != .dynamicSOCKS {
                    TextField("Destination Host", text: $destinationHost)
                        .autocorrectionDisabled()
                    TextField("Destination Port", text: $destinationPortText)
                }
            }
            .navigationTitle("Add Port Forward")
            #if os(iOS)
            .navigationBarTitleDisplayMode(.inline)
            #endif
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Cancel") { dismiss() }
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button("Add") {
                        let rule = PortForwardRule(
                            name: name.isEmpty ? "Tunnel \(sourcePortText)" : name,
                            direction: direction,
                            sourcePort: Int(sourcePortText) ?? 8080,
                            destinationHost: destinationHost.isEmpty ? "127.0.0.1" : destinationHost,
                            destinationPort: Int(destinationPortText) ?? 80
                        )
                        onSave(rule)
                        dismiss()
                    }
                }
            }
        }
        .presentationDetents([.medium])
    }
}
