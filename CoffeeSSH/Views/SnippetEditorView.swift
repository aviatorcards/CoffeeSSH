import SwiftUI

struct SnippetEditorView: View {
    @Environment(\.dismiss) private var dismiss
    @Bindable var store: SSHStore

    private let existingSnippet: SSHSnippet?

    @State private var title: String
    @State private var category: String
    @State private var command: String
    @State private var sendNewline: Bool

    init(store: SSHStore, snippet: SSHSnippet? = nil) {
        self.store = store
        self.existingSnippet = snippet
        _title = State(initialValue: snippet?.title ?? "")
        _category = State(initialValue: snippet?.category ?? "General")
        _command = State(initialValue: snippet?.command ?? "")
        _sendNewline = State(initialValue: snippet?.sendNewline ?? true)
    }

    private var canSave: Bool {
        !title.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
            && !command.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
    }

    var body: some View {
        NavigationStack {
            Form {
                Section("Snippet Details") {
                    TextField("Title (e.g. Restart Nginx)", text: $title)
                    TextField("Category (e.g. Docker, System, Dev)", text: $category)
                }

                Section {
                    TextField("Command...", text: $command, axis: .vertical)
                        .font(.system(.body, design: .monospaced))
                        .lineLimit(3...8)
                        .autocorrectionDisabled()
                        #if os(iOS)
                        .textInputAutocapitalization(.never)
                        #endif

                    Toggle("Press Enter automatically", isOn: $sendNewline)
                } header: {
                    Text("Shell Command")
                } footer: {
                    Text("Turn off \"Press Enter automatically\" if you want the snippet to insert a prefix so you can finish typing arguments before executing.")
                }
            }
            .navigationTitle(existingSnippet == nil ? "New Snippet" : "Edit Snippet")
            #if os(iOS)
            .navigationBarTitleDisplayMode(.inline)
            #endif
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Cancel") { dismiss() }
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button("Save") {
                        let cleanCat = category.trimmingCharacters(in: .whitespacesAndNewlines)
                        let snippet = SSHSnippet(
                            id: existingSnippet?.id ?? UUID(),
                            title: title.trimmingCharacters(in: .whitespacesAndNewlines),
                            command: command.trimmingCharacters(in: .whitespacesAndNewlines),
                            category: cleanCat.isEmpty ? "General" : cleanCat,
                            sendNewline: sendNewline
                        )
                        store.upsertSnippet(snippet)
                        dismiss()
                    }
                    .disabled(!canSave)
                }
            }
        }
    }
}
