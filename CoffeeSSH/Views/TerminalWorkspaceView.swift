import SwiftUI

#if os(iOS) || os(visionOS)
import UIKit
#endif

/// Full-screen multi-session terminal workspace.
struct TerminalWorkspaceView: View {
    @Environment(\.isAppLocked) private var isAppLocked
    @Bindable var store: SSHStore
    @Bindable var sessionManager: SessionManager

    @State private var isKeyboardFocused: Bool = true
    @State private var showSnippetsBar: Bool = true
    @State private var showComposeBar: Bool = false
    @State private var composeText: String = ""
    @State private var showSessionOptions: Bool = false
    @State private var showSFTPBrowser: Bool = false
    @State private var copiedToastVisible: Bool = false
    @State private var pendingMultilinePaste: String?

    // Pinch-to-zoom state
    @State private var zoomBaseFontSize: CGFloat?
    @State private var isZooming: Bool = false

    // Text selection. The anchor is the word or drag origin; handles move anchor/head.
    @State private var textSelection: TerminalTextSelection?
    @State private var selectionBase: TerminalTextSelection?
    @State private var isAdjustingSelection = false
    @State private var draggingAnchor = true
    @State private var cellMetrics: CGSize = .zero
    @State private var selectionMenuToken = 0
    @State private var selectionMenuPoint: CGPoint = .zero

    private let terminalLineSpacing: CGFloat = 1.5
    private let terminalHorizontalPadding: CGFloat = 8
    private let terminalVerticalPadding: CGFloat = 6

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
                            acceptsInput: !isAppLocked,
                            isDarkTheme: theme.isDark,
                            onText: { text in sendToTerminal(session) { session.sendTextInput(text) } },
                            onPaste: { handlePaste($0, to: session) },
                            onCopy: { copySelection(from: session) },
                            onBackspace: { sendToTerminal(session) { session.sendBackspace() } },
                            onReturn: { sendToTerminal(session) { session.sendReturn() } },
                            onSpecialKey: { key in sendToTerminal(session) { session.sendSpecialKey(key) } },
                            onRawBytes: { bytes in sendToTerminal(session) { session.sendRawBytes(bytes) } }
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
                            .modifier(FloatingGlassCapsule())
                            .padding(10)
                    }

                    // Toast when output copied
                    if copiedToastVisible {
                        Label("Copied (Local, 60s)", systemImage: "checkmark.circle.fill")
                            .font(.caption.weight(.semibold))
                            .padding(.horizontal, 12)
                            .padding(.vertical, 6)
                            .modifier(FloatingGlassCapsule())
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
                    },
                    onPaste: {
                        pasteFromClipboard(to: session)
                    }
                )
            }
            .background(theme.background.color.ignoresSafeArea())
            .navigationTitle(session.displayTitle)
            #if os(iOS)
            .navigationBarTitleDisplayMode(.inline)
            .modifier(TerminalToolbarMaterial(background: theme.background.color, isDark: theme.isDark))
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
                        HapticsHelper.lightImpact(enabled: store.settings.enableHaptics)
                        pasteFromClipboard(to: session)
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
                            ClipboardHelper.copySensitive(session.emulator.plainTextTranscript())
                            showCopiedToast()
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
            .alert(
                "Paste Multi-Line Text?",
                isPresented: Binding(
                    get: { pendingMultilinePaste != nil },
                    set: { if !$0 { pendingMultilinePaste = nil } }
                ),
                presenting: pendingMultilinePaste
            ) { text in
                Button("Paste") {
                    session.sendPastedText(text)
                }
                Button("Cancel", role: .cancel) {}
            } message: { text in
                Text(multilinePasteMessage(for: text, bracketedPasteActive: session.emulator.bracketedPasteMode))
            }
            .onAppear {
                session.inputSuppressed = isAppLocked
            }
            .onChange(of: isAppLocked) { _, locked in
                session.inputSuppressed = locked
                if locked {
                    isKeyboardFocused = false
                    isComposeFocused = false
                    textSelection = nil
                    selectionBase = nil
                } else {
                    isKeyboardFocused = true
                }
            }
            .onChange(of: session.id) { _, _ in
                session.inputSuppressed = isAppLocked
                textSelection = nil
                selectionBase = nil
            }
        }
    }

    // MARK: - Subviews

    private func sessionTabStrip(activeSession: TerminalSession) -> some View {
        ScrollView(.horizontal, showsIndicators: false) {
            Group {
                if #available(iOS 26.0, macOS 26.0, visionOS 26.0, *) {
                    GlassControlGroup(spacing: 6) {
                        sessionChips(activeSession: activeSession)
                    }
                } else {
                    sessionChips(activeSession: activeSession)
                }
            }
            .padding(.horizontal, 10)
            .padding(.vertical, 6)
        }
        .modifier(LegacyBarBackground(color: Color.black.opacity(0.35)))
    }

    private func sessionChips(activeSession: TerminalSession) -> some View {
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
                .modifier(AdaptiveCapsuleChrome(prominent: isSelected))
                .onTapGesture {
                    sessionManager.focusSession(item)
                }
            }
        }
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
            Group {
                if #available(iOS 26.0, macOS 26.0, visionOS 26.0, *) {
                    GlassControlGroup(spacing: 7) {
                        snippetChips(for: session)
                    }
                } else {
                    snippetChips(for: session)
                }
            }
            .padding(.horizontal, 10)
            .padding(.vertical, 7)
        }
        .modifier(LegacyBarBackground(color: Color.black.opacity(0.25)))
    }

    private func snippetChips(for session: TerminalSession) -> some View {
        HStack(spacing: 7) {
            ForEach(store.snippets) { snippet in
                snippetButton(snippet, session: session)
            }
        }
    }

    @ViewBuilder
    private func snippetButton(_ snippet: SSHSnippet, session: TerminalSession) -> some View {
        let label = Text(snippet.title)
            .font(.system(size: 11.5, weight: .medium, design: .monospaced))
            .padding(.horizontal, 10)
            .padding(.vertical, 5)
        if #available(iOS 26.0, macOS 26.0, visionOS 26.0, *) {
            Button {
                HapticsHelper.lightImpact(enabled: store.settings.enableHaptics)
                session.sendSnippet(snippet)
            } label: {
                label
            }
            .buttonStyle(.glass)
        } else {
            Button {
                HapticsHelper.lightImpact(enabled: store.settings.enableHaptics)
                session.sendSnippet(snippet)
            } label: {
                label
                    .background(Color.white.opacity(0.12))
                    .foregroundStyle(.white)
                    .clipShape(RoundedRectangle(cornerRadius: 6, style: .continuous))
            }
            .buttonStyle(.plain)
        }
    }

    private func terminalCanvas(for session: TerminalSession) -> some View {
        let lineHeight = resolvedLineHeight(for: session)
        let charWidth = resolvedCharWidth(for: session)
        return GeometryReader { geo in
            ScrollViewReader { proxy in
                ScrollView([.vertical], showsIndicators: true) {
                    LazyVStack(alignment: .leading, spacing: terminalLineSpacing) {
                        ForEach(session.renderedLines) { line in
                            Text(line.attributed)
                                .lineLimit(1)
                                .fixedSize(horizontal: true, vertical: false)
                                .frame(height: lineHeight, alignment: .leading)
                                .frame(maxWidth: .infinity, alignment: .leading)
                                .id(line.id)
                        }
                    }
                    .padding(.horizontal, terminalHorizontalPadding)
                    .padding(.vertical, terminalVerticalPadding)
                    .frame(maxWidth: .infinity, minHeight: geo.size.height, alignment: .topLeading)
                    .overlay {
                        TerminalSelectionSurface(
                            chrome: selectionChrome(
                                columns: session.emulator.columns,
                                lineCount: session.renderedLines.count,
                                charWidth: charWidth,
                                lineHeight: lineHeight
                            ),
                            menuToken: selectionMenuToken,
                            menuPoint: selectionMenuPoint,
                            canCopy: selectionString(for: session) != nil,
                            canPaste: clipboardHasText,
                            interactionsEnabled: !isAppLocked,
                            onTap: { point in
                                handleTerminalTap(
                                    at: point,
                                    session: session,
                                    charWidth: charWidth,
                                    lineHeight: lineHeight
                                )
                            },
                            onWordSelect: { point in
                                beginWordSelection(
                                    at: point,
                                    session: session,
                                    charWidth: charWidth,
                                    lineHeight: lineHeight
                                )
                            },
                            onDragBegan: { point in
                                beginDragSelection(
                                    at: point,
                                    session: session,
                                    charWidth: charWidth,
                                    lineHeight: lineHeight
                                )
                            },
                            onExtend: { point in
                                extendSelection(
                                    to: point,
                                    session: session,
                                    charWidth: charWidth,
                                    lineHeight: lineHeight
                                )
                            },
                            onGestureEnded: { point, dragged, showMenu in
                                isAdjustingSelection = false
                                guard !isAppLocked else { return }
                                if !dragged {
                                    handleTerminalTap(
                                        at: point,
                                        session: session,
                                        charWidth: charWidth,
                                        lineHeight: lineHeight
                                    )
                                    return
                                }
                                isKeyboardFocused = showComposeBar ? isKeyboardFocused : true
                                if showMenu {
                                    presentSelectionMenu(at: point, session: session)
                                }
                            },
                            onHandleDrag: { isStart, point, phase in
                                dragSelectionHandle(
                                    isStart: isStart,
                                    point: point,
                                    phase: phase,
                                    session: session,
                                    charWidth: charWidth,
                                    lineHeight: lineHeight
                                )
                            },
                            onPinchBegan: {
                                if zoomBaseFontSize == nil {
                                    zoomBaseFontSize = session.fontSize
                                }
                                isZooming = true
                            },
                            onPinchChanged: { scale in
                                if let base = zoomBaseFontSize {
                                    session.updateFontSize(base * scale)
                                    recalculatePTYSize(for: session, in: geo.size)
                                }
                            },
                            onPinchEnded: {
                                zoomBaseFontSize = nil
                                isZooming = false
                            },
                            onCopy: { copySelection(from: session) },
                            onPaste: { pasteFromClipboard(to: session) }
                        )
                    }
                    .background {
                        terminalCellProbe(fontSize: session.fontSize)
                    }
                }
                .scrollDisabled(isAdjustingSelection)
                .onChange(of: session.renderVersion) { _, _ in
                    // Leave the viewport alone while a selection is active so scrollback stays put.
                    guard textSelection == nil, !isAdjustingSelection else { return }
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
                .foregroundStyle(TerminalChrome.usesSystemGlass ? Color.primary : Color.white)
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
        .modifier(ComposeBarChrome())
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

    private func handlePaste(_ text: String, to session: TerminalSession) {
        guard !text.isEmpty else { return }
        textSelection = nil
        selectionBase = nil
        if store.settings.confirmMultilinePaste && TerminalSession.containsMultilineOrControlExecution(text) {
            pendingMultilinePaste = text
        } else {
            session.sendPastedText(text)
        }
    }

    private func multilinePasteMessage(for text: String, bracketedPasteActive: Bool) -> String {
        let lines = text.replacingOccurrences(of: "\r\n", with: "\n")
            .replacingOccurrences(of: "\r", with: "\n")
            .split(separator: "\n", omittingEmptySubsequences: false)
        let previewLines = lines.prefix(3).map { String($0.prefix(60)) }.joined(separator: "\n")
        let suffix = lines.count > 3 ? "\n…" : ""
        let modeNote = bracketedPasteActive
            ? "Bracketed Paste Mode is active."
            : "Line breaks may execute commands immediately."
        return "\(lines.count) lines (\(text.count) chars). \(modeNote)\n\n\(previewLines)\(suffix)"
    }

    private func sendComposedCommand(to session: TerminalSession) {
        let payload = composeText + "\r"
        composeText = ""
        session.sendRawBytes(Data(payload.utf8))
    }

    private var clipboardHasText: Bool {
        !(ClipboardHelper.paste()?.isEmpty ?? true)
    }

    private func resolvedLineHeight(for session: TerminalSession) -> CGFloat {
        cellMetrics.height > 1 ? cellMetrics.height : max(12, session.fontSize * 1.2)
    }

    private func resolvedCharWidth(for session: TerminalSession) -> CGFloat {
        cellMetrics.width > 1 ? cellMetrics.width : max(5.5, session.fontSize * 0.6)
    }

    private func terminalCellProbe(fontSize: CGFloat) -> some View {
        Color.clear
            .frame(width: 0, height: 0)
            .overlay(alignment: .topLeading) {
                Text("M")
                    .font(.system(size: fontSize, design: .monospaced))
                    .fixedSize()
                    .background {
                        GeometryReader { proxy in
                            Color.clear.preference(key: TerminalCellMetricKey.self, value: proxy.size)
                        }
                    }
                    .opacity(0)
                    .allowsHitTesting(false)
                    .accessibilityHidden(true)
            }
            .allowsHitTesting(false)
            .onPreferenceChange(TerminalCellMetricKey.self) { size in
                if size.width > 1, size.height > 1, size != cellMetrics {
                    cellMetrics = size
                }
            }
    }

    private func cell(
        at point: CGPoint,
        session: TerminalSession,
        charWidth: CGFloat,
        lineHeight: CGFloat
    ) -> TerminalPoint {
        let lineCount = session.renderedLines.count
        let columns = session.emulator.columns
        guard lineCount > 0, columns > 0, charWidth > 0 else {
            return TerminalPoint(line: 0, column: 0)
        }
        let stride = lineHeight + terminalLineSpacing
        let line = min(max(0, Int(floor((point.y - terminalVerticalPadding) / stride))), lineCount - 1)
        let column = min(max(0, Int(floor((point.x - terminalHorizontalPadding) / charWidth))), columns - 1)
        return TerminalPoint(line: line, column: column)
    }

    private func selectionChrome(
        columns: Int,
        lineCount: Int,
        charWidth: CGFloat,
        lineHeight: CGFloat
    ) -> TerminalSelectionChrome {
        guard let textSelection, lineCount > 0, columns > 0 else { return TerminalSelectionChrome() }
        let (start, end) = textSelection.normalized
        let firstLine = min(max(0, start.line), lineCount - 1)
        let lastLine = min(max(0, end.line), lineCount - 1)
        guard firstLine <= lastLine else { return TerminalSelectionChrome() }
        let stride = lineHeight + terminalLineSpacing
        var rects: [CGRect] = []
        for line in firstLine...lastLine {
            let startColumn = line == start.line ? min(max(0, start.column), columns - 1) : 0
            let endColumn = line == end.line ? min(max(0, end.column), columns - 1) : columns - 1
            let lower = min(startColumn, endColumn)
            let upper = max(startColumn, endColumn)
            rects.append(
                CGRect(
                    x: terminalHorizontalPadding + CGFloat(lower) * charWidth,
                    y: terminalVerticalPadding + CGFloat(line) * stride,
                    width: CGFloat(upper - lower + 1) * charWidth,
                    height: lineHeight
                )
            )
        }
        guard let first = rects.first, let last = rects.last else { return TerminalSelectionChrome() }
        return TerminalSelectionChrome(
            rects: rects,
            startHandle: CGPoint(x: first.minX, y: first.minY),
            endHandle: CGPoint(x: last.maxX, y: last.maxY),
            showsHandles: true
        )
    }

    private func beginWordSelection(
        at point: CGPoint,
        session: TerminalSession,
        charWidth: CGFloat,
        lineHeight: CGFloat
    ) {
        guard !isAppLocked else { return }
        let origin = cell(at: point, session: session, charWidth: charWidth, lineHeight: lineHeight)
        let word = session.emulator.wordSelection(at: origin)
        textSelection = word
        selectionBase = word
        isAdjustingSelection = true
        isKeyboardFocused = showComposeBar ? isKeyboardFocused : true
    }

    private func beginDragSelection(
        at point: CGPoint,
        session: TerminalSession,
        charWidth: CGFloat,
        lineHeight: CGFloat
    ) {
        guard !isAppLocked else { return }
        let origin = cell(at: point, session: session, charWidth: charWidth, lineHeight: lineHeight)
        let selection = TerminalTextSelection(anchor: origin, head: origin)
        textSelection = selection
        selectionBase = selection
        isAdjustingSelection = true
    }

    private func extendSelection(
        to point: CGPoint,
        session: TerminalSession,
        charWidth: CGFloat,
        lineHeight: CGFloat
    ) {
        guard !isAppLocked else { return }
        let target = cell(at: point, session: session, charWidth: charWidth, lineHeight: lineHeight)
        let base = selectionBase ?? textSelection
        guard let base else {
            textSelection = TerminalTextSelection(anchor: target, head: target)
            selectionBase = textSelection
            return
        }
        let (start, end) = base.normalized
        let points = [start, end, target]
        guard let lower = points.min(), let upper = points.max() else { return }
        textSelection = TerminalTextSelection(anchor: lower, head: upper)
    }

    private func dragSelectionHandle(
        isStart: Bool,
        point: CGPoint,
        phase: Int,
        session: TerminalSession,
        charWidth: CGFloat,
        lineHeight: CGFloat
    ) {
        guard !isAppLocked else { return }
        if phase == 0 {
            isAdjustingSelection = true
            guard let textSelection else { return }
            let startIsAnchor = textSelection.anchor <= textSelection.head
            draggingAnchor = isStart ? startIsAnchor : !startIsAnchor
            return
        }
        if phase == 2 {
            isAdjustingSelection = false
            presentSelectionMenu(at: point, session: session)
            return
        }
        guard var selection = textSelection else { return }
        let target = cell(at: point, session: session, charWidth: charWidth, lineHeight: lineHeight)
        if draggingAnchor {
            selection.anchor = target
        } else {
            selection.head = target
        }
        textSelection = selection
    }

    private func handleTerminalTap(
        at point: CGPoint,
        session: TerminalSession,
        charWidth: CGFloat,
        lineHeight: CGFloat
    ) {
        guard !isAppLocked else { return }
        if showComposeBar {
            isComposeFocused = true
        } else {
            isKeyboardFocused = true
        }
        if let textSelection,
           selectionContains(
               point,
               selection: textSelection,
               session: session,
               charWidth: charWidth,
               lineHeight: lineHeight
           ) {
            presentSelectionMenu(at: point, session: session)
            return
        }
        self.textSelection = nil
        selectionBase = nil
        presentSelectionMenu(at: point, session: session)
    }

    private func selectionContains(
        _ point: CGPoint,
        selection: TerminalTextSelection,
        session: TerminalSession,
        charWidth: CGFloat,
        lineHeight: CGFloat
    ) -> Bool {
        let target = cell(at: point, session: session, charWidth: charWidth, lineHeight: lineHeight)
        let (start, end) = selection.normalized
        return target >= start && target <= end
    }

    private func presentSelectionMenu(at point: CGPoint, session: TerminalSession) {
        let canCopy = selectionString(for: session) != nil
        guard canCopy || clipboardHasText else { return }
        if !showComposeBar {
            isKeyboardFocused = true
        }
        selectionMenuPoint = point
        selectionMenuToken += 1
    }

    private func selectionString(for session: TerminalSession) -> String? {
        guard let textSelection else { return nil }
        let text = session.emulator.selectedText(textSelection)
        return text.isEmpty ? nil : text
    }

    private func copySelection(from session: TerminalSession) {
        guard let text = selectionString(for: session) else { return }
        ClipboardHelper.copySensitive(text)
        showCopiedToast()
    }

    private func pasteFromClipboard(to session: TerminalSession) {
        guard let pasted = ClipboardHelper.paste(), !pasted.isEmpty else { return }
        handlePaste(pasted, to: session)
    }

    private func showCopiedToast() {
        withAnimation { copiedToastVisible = true }
        Task {
            try? await Task.sleep(for: .seconds(1.5))
            withAnimation { copiedToastVisible = false }
        }
    }

    private func sendToTerminal(_ session: TerminalSession, _ body: () -> Void) {
        textSelection = nil
        selectionBase = nil
        body()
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

// MARK: - Live Session Options Sheet

private struct SessionOptionsSheet: View {
    @Environment(\.dismiss) private var dismiss
    @Environment(\.colorScheme) private var colorScheme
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
                    if session.hasManualThemeOverride {
                        Button("Reset to Default Theme") {
                            session.resetThemeToAutomatic(for: colorScheme)
                        }
                    }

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

private struct TerminalCellMetricKey: PreferenceKey {
    static var defaultValue: CGSize = .zero
    static func reduce(value: inout CGSize, nextValue: () -> CGSize) {
        let next = nextValue()
        if next.width > 0, next.height > 0 {
            value = next
        }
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
