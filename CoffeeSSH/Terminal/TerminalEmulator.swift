import Foundation
import SwiftUI

// MARK: - Terminal Cell & Color Types

enum TerminalColor: Hashable, Sendable {
    case defaultForeground
    case defaultBackground
    case ansi(UInt8)        // 0...15
    case palette256(UInt8)  // 0...255
    case rgb(UInt8, UInt8, UInt8)

    func resolve(theme: TerminalTheme, isForeground: Bool) -> Color {
        switch self {
        case .defaultForeground:
            return theme.foreground.color
        case .defaultBackground:
            return theme.background.color
        case .ansi(let idx):
            return theme.ansiColor(index: Int(idx)).color
        case .palette256(let idx):
            return Self.resolve256(idx, theme: theme)
        case .rgb(let r, let g, let b):
            return Color(red: Double(r) / 255.0, green: Double(g) / 255.0, blue: Double(b) / 255.0)
        }
    }

    private static func resolve256(_ idx: UInt8, theme: TerminalTheme) -> Color {
        if idx < 16 {
            return theme.ansiColor(index: Int(idx)).color
        }
        if idx < 232 {
            let offset = Int(idx) - 16
            let r = offset / 36
            let g = (offset % 36) / 6
            let b = offset % 6
            let levels: [Double] = [0, 95, 135, 175, 215, 255].map { $0 / 255.0 }
            return Color(red: levels[r], green: levels[g], blue: levels[b])
        }
        let gray = Double(8 + Int(idx - 232) * 10) / 255.0
        return Color(red: gray, green: gray, blue: gray)
    }
}

struct TerminalAttributes: Hashable, Sendable {
    var foreground: TerminalColor = .defaultForeground
    var background: TerminalColor = .defaultBackground
    var isBold: Bool = false
    var isDim: Bool = false
    var isItalic: Bool = false
    var isUnderline: Bool = false
    var isInverse: Bool = false

    static let `default` = TerminalAttributes()
}

struct TerminalCell: Hashable, Sendable {
    var character: Character = " "
    var attributes: TerminalAttributes = .default
    /// Second cell of a double-width glyph. Selection and rendering skip it.
    var isWideContinuation: Bool = false
    /// Still the blank the grid was filled with, rather than a space the host wrote.
    var isPlaceholder: Bool = true

    static let blank = TerminalCell()
}

/// One screen or scrollback row. `softWrapped` means the next row is a continuation
/// of this one (the cursor autowrapped) rather than a hard line break.
private struct TerminalLine: Hashable, Sendable {
    var cells: [TerminalCell]
    var softWrapped: Bool = false

    var count: Int { cells.count }

    subscript(column: Int) -> TerminalCell {
        get { cells[column] }
        set { cells[column] = newValue }
    }
}

struct RenderedTerminalLine: Identifiable {
    let id: Int
    let attributed: AttributedString
}

// MARK: - VT100 / ANSI Terminal Emulator

/// Stateful ANSI / VT100 / xterm-256color terminal screen buffer & escape sequence parser.
/// Supports scrollback history, 2D cursor positioning, alternate screen buffer (`vim`, `htop`, `nano`),
/// scroll regions, and 16 / 256 / 24-bit TrueColor SGR styling.
@MainActor
final class TerminalEmulator {
    private(set) var columns: Int
    private(set) var rows: Int
    private(set) var cursorRow: Int = 0
    private(set) var cursorCol: Int = 0
    private(set) var cursorVisible: Bool = true
    private(set) var applicationCursorKeys: Bool = false
    private(set) var bracketedPasteMode: Bool = false
    private(set) var windowTitle: String = ""
    private(set) var isUsingAlternateScreen: Bool = false

    private var grid: [TerminalLine]
    private var scrollback: [TerminalLine] = []
    private let maxScrollbackLines = 1_500

    // Saved primary screen when switching to alternate screen (`CSI ?1049h`)
    private var savedPrimaryGrid: [TerminalLine]?
    private var savedPrimaryCursor: (row: Int, col: Int) = (0, 0)

    // Saved cursor (`ESC 7` / `ESC 8` / `CSI s` / `CSI u`)
    private var savedCursor: (row: Int, col: Int, attrs: TerminalAttributes) = (0, 0, .default)

    // Scroll region bounds (inclusive, 0-based)
    private var scrollTop: Int = 0
    private var scrollBottom: Int

    private var currentAttributes: TerminalAttributes = .default

    // Escape parser state
    private enum ParserState {
        case ground
        case escape
        case escapeIntermediate
        case csi
        case osc
        case oscEscape
    }

    private var parserState: ParserState = .ground
    private var csiBuffer: String = ""
    private var oscBuffer: String = ""
    private var pendingUTF8Bytes: [UInt8] = []

    /// Incremented whenever the visible buffer changes, allowing SwiftUI views to refresh cleanly.
    private(set) var revision: UInt64 = 0

    init(columns: Int = 80, rows: Int = 24) {
        let safeCols = max(20, columns)
        let safeRows = max(5, rows)
        self.columns = safeCols
        self.rows = safeRows
        self.scrollBottom = safeRows - 1
        self.grid = Self.makeBlankGrid(columns: safeCols, rows: safeRows)
    }

    // MARK: - Resizing & Reset

    func resize(columns newCols: Int, rows newRows: Int) {
        let safeCols = max(20, newCols)
        let safeRows = max(5, newRows)
        guard safeCols != columns || safeRows != rows else { return }

        var newGrid = Self.makeBlankGrid(columns: safeCols, rows: safeRows)
        let copyRows = min(rows, safeRows)
        let copyCols = min(columns, safeCols)
        for r in 0..<copyRows {
            for c in 0..<copyCols {
                newGrid[r][c] = grid[r][c]
            }
            newGrid[r].softWrapped = grid[r].softWrapped
        }

        grid = newGrid
        columns = safeCols
        rows = safeRows
        scrollTop = 0
        scrollBottom = safeRows - 1
        cursorRow = min(cursorRow, safeRows - 1)
        cursorCol = min(cursorCol, safeCols - 1)
        revision &+= 1
    }

    func clearAll() {
        scrollback.removeAll()
        grid = Self.makeBlankGrid(columns: columns, rows: rows)
        cursorRow = 0
        cursorCol = 0
        revision &+= 1
    }

    // MARK: - Byte Ingestion

    func feed(_ data: Data) {
        guard !data.isEmpty else { return }
        pendingUTF8Bytes.append(contentsOf: data)

        // Decode valid UTF-8 prefix, keeping trailing incomplete multi-byte sequences buffered
        var index = 0
        let count = pendingUTF8Bytes.count

        while index < count {
            let byte = pendingUTF8Bytes[index]
            if byte < 0x80 {
                processScalar(UnicodeScalar(byte))
                index += 1
            } else {
                let expectedLen = utf8SequenceLength(leadByte: byte)
                if expectedLen == 0 {
                    // Unexpected continuation or invalid lead byte
                    processCharacter("\u{FFFD}")
                    index += 1
                } else {
                    // Check available continuation bytes before waiting or decoding so a truncated
                    // multi-byte sequence never swallows a following ASCII/escape byte.
                    var validContCount = 1
                    let limit = min(count, index + expectedLen)
                    while index + validContCount < limit,
                          (pendingUTF8Bytes[index + validContCount] & 0xC0) == 0x80 {
                        validContCount += 1
                    }

                    if validContCount < expectedLen {
                        if index + validContCount == count {
                            // Still incomplete at chunk boundary; wait for more bytes.
                            break
                        }
                        // Truncated sequence interrupted by a non-continuation byte; resync at that byte.
                        processCharacter("\u{FFFD}")
                        index += validContCount
                    } else {
                        let slice = pendingUTF8Bytes[index ..< (index + expectedLen)]
                        if let decoded = String(bytes: slice, encoding: .utf8) {
                            for ch in decoded {
                                processCharacter(ch)
                            }
                            index += expectedLen
                        } else {
                            // Overlong encoding or invalid scalar range; emit replacement and resync.
                            processCharacter("\u{FFFD}")
                            index += 1
                        }
                    }
                }
            }
        }

        if index > 0 {
            pendingUTF8Bytes.removeFirst(index)
        }
        revision &+= 1
    }

    func feedString(_ string: String) {
        feed(Data(string.utf8))
    }

    // MARK: - Rendering

    func renderedLines(theme: TerminalTheme, fontSize: CGFloat, showCursor: Bool) -> [RenderedTerminalLine] {
        var result: [RenderedTerminalLine] = []
        let totalScrollback = isUsingAlternateScreen ? 0 : scrollback.count
        result.reserveCapacity(totalScrollback + rows)

        if !isUsingAlternateScreen {
            for (idx, line) in scrollback.enumerated() {
                result.append(
                    RenderedTerminalLine(
                        id: idx,
                        attributed: buildAttributedLine(line.cells, theme: theme, fontSize: fontSize, cursorCol: nil)
                    )
                )
            }
        }

        let maxVisibleRow = lastRenderedGridRow()

        for r in 0...maxVisibleRow {
            let activeCursorCol = (showCursor && cursorVisible && r == cursorRow) ? cursorCol : nil
            result.append(
                RenderedTerminalLine(
                    id: totalScrollback + r,
                    attributed: buildAttributedLine(grid[r].cells, theme: theme, fontSize: fontSize, cursorCol: activeCursorCol)
                )
            )
        }

        return result
    }

    func plainTextTranscript() -> String {
        var lines: [String] = []
        if !isUsingAlternateScreen {
            for row in scrollback {
                lines.append(rowToTrimmedString(row.cells))
            }
        }
        for row in grid {
            lines.append(rowToTrimmedString(row.cells))
        }
        while lines.last?.isEmpty == true {
            lines.removeLast()
        }
        return lines.joined(separator: "\n")
    }

    private func rowToTrimmedString(_ row: [TerminalCell]) -> String {
        var chars: [Character] = []
        chars.reserveCapacity(row.count)
        for cell in row where !cell.isWideContinuation {
            chars.append(cell.character)
        }
        while chars.last == " " {
            chars.removeLast()
        }
        return String(chars)
    }

    // MARK: - Selection

    /// Rows a selection can address, in the same order as `renderedLines`.
    var selectableLineCount: Int { selectableLines().count }

    func selectedText(_ selection: TerminalTextSelection) -> String {
        TerminalSelectionText.string(lines: selectableLines(), selection: selection)
    }

    func wordSelection(at point: TerminalPoint) -> TerminalTextSelection {
        TerminalSelectionText.wordSelection(lines: selectableLines(), at: point)
    }

    private func selectableLines() -> [TerminalSelectableLine] {
        var lines: [TerminalSelectableLine] = []
        if !isUsingAlternateScreen {
            lines.reserveCapacity(scrollback.count + rows)
            for line in scrollback {
                lines.append(TerminalSelectableLine(cells: line.cells, softWrapped: line.softWrapped))
            }
        }
        let lastRow = lastRenderedGridRow()
        for row in 0...lastRow {
            lines.append(TerminalSelectableLine(cells: grid[row].cells, softWrapped: grid[row].softWrapped))
        }
        return lines
    }

    /// Last grid row included in the on-screen transcript. Keeps the cursor row even
    /// when it is still blank, matching `renderedLines`.
    private func lastRenderedGridRow() -> Int {
        if isUsingAlternateScreen { return rows - 1 }
        var lastNonEmpty = cursorRow
        for row in stride(from: rows - 1, through: 0, by: -1) {
            let hasContent = grid[row].cells.contains { cell in
                !cell.isWideContinuation
                    && (cell.character != " " || cell.attributes.background != .defaultBackground)
            }
            if hasContent {
                lastNonEmpty = max(lastNonEmpty, row)
                break
            }
        }
        return min(rows - 1, lastNonEmpty)
    }

    private func buildAttributedLine(
        _ row: [TerminalCell],
        theme: TerminalTheme,
        fontSize: CGFloat,
        cursorCol: Int?
    ) -> AttributedString {
        // Trim trailing default-background spaces beyond cursor
        var effectiveLength = row.count
        while effectiveLength > 0 {
            let idx = effectiveLength - 1
            if let cursorCol, idx <= cursorCol {
                break
            }
            let cell = row[idx]
            if cell.character == " " && cell.attributes.background == .defaultBackground && !cell.attributes.isInverse && !cell.attributes.isUnderline {
                effectiveLength -= 1
            } else {
                break
            }
        }

        if effectiveLength == 0 {
            var space = AttributedString(" ")
            space.font = .system(size: fontSize, design: .monospaced)
            return space
        }

        var lineAttr = AttributedString()
        var runStart = 0

        while runStart < effectiveLength {
            if row[runStart].isWideContinuation {
                runStart += 1
                continue
            }
            let isCursorRun = (cursorCol == runStart)
            let baseAttrs = row[runStart].attributes
            var runEnd = runStart + 1

            if !isCursorRun {
                while runEnd < effectiveLength && runEnd != cursorCol && row[runEnd].attributes == baseAttrs {
                    runEnd += 1
                }
            }

            let segmentChars = row[runStart..<runEnd].filter { !$0.isWideContinuation }.map(\.character)
            var segment = AttributedString(String(segmentChars))

            var fg = baseAttrs.foreground.resolve(theme: theme, isForeground: true)
            var bg: Color? = baseAttrs.background == .defaultBackground
                ? nil
                : baseAttrs.background.resolve(theme: theme, isForeground: false)

            if baseAttrs.isInverse {
                let resolvedBG = baseAttrs.background.resolve(theme: theme, isForeground: false)
                let resolvedFG = baseAttrs.foreground.resolve(theme: theme, isForeground: true)
                fg = resolvedBG
                bg = resolvedFG
            }

            if isCursorRun {
                fg = theme.background.color
                bg = theme.cursor.color
            }

            if baseAttrs.isDim {
                fg = fg.opacity(0.6)
            }

            var font = Font.system(
                size: fontSize,
                weight: baseAttrs.isBold ? .bold : .regular,
                design: .monospaced
            )
            if baseAttrs.isItalic {
                font = font.italic()
            }

            segment.font = font
            segment.foregroundColor = fg
            if let bg {
                segment.backgroundColor = bg
            }
            if baseAttrs.isUnderline {
                segment.underlineStyle = .single
            }

            lineAttr.append(segment)
            runStart = runEnd
        }

        return lineAttr
    }

    // MARK: - Escape Sequence Parser

    private func processScalar(_ scalar: UnicodeScalar) {
        let code = scalar.value

        switch parserState {
        case .ground:
            switch code {
            case 0x07: // BEL
                break
            case 0x08: // BS
                if cursorCol > 0 { cursorCol -= 1 }
            case 0x09: // TAB
                let nextTab = ((cursorCol / 8) + 1) * 8
                cursorCol = min(columns - 1, nextTab)
            case 0x0A, 0x0B, 0x0C: // LF, VT, FF
                lineFeed()
            case 0x0D: // CR
                cursorCol = 0
            case 0x1B: // ESC
                parserState = .escape
            case 0x00...0x1F, 0x7F:
                break
            default:
                putCharacter(Character(scalar))
            }

        case .escape:
            switch code {
            case 0x5B: // '[' -> CSI
                csiBuffer = ""
                parserState = .csi
            case 0x5D: // ']' -> OSC
                oscBuffer = ""
                parserState = .osc
            case 0x28, 0x29, 0x2A, 0x2B: // Character set designation G0..G3
                parserState = .escapeIntermediate
            case 0x37: // '7' DECSC save cursor
                savedCursor = (cursorRow, cursorCol, currentAttributes)
                parserState = .ground
            case 0x38: // '8' DECRC restore cursor
                cursorRow = min(rows - 1, savedCursor.row)
                cursorCol = min(columns - 1, savedCursor.col)
                currentAttributes = savedCursor.attrs
                parserState = .ground
            case 0x4D: // 'M' RI Reverse Index
                reverseIndex()
                parserState = .ground
            case 0x44: // 'D' IND Index
                lineFeed()
                parserState = .ground
            case 0x45: // 'E' NEL Next Line
                cursorCol = 0
                lineFeed()
                parserState = .ground
            case 0x63: // 'c' RIS Full Reset
                clearAll()
                currentAttributes = .default
                applicationCursorKeys = false
                bracketedPasteMode = false
                parserState = .ground
            default:
                parserState = .ground
            }

        case .escapeIntermediate:
            parserState = .ground

        case .csi:
            if code >= 0x40 && code <= 0x7E {
                handleCSI(finalByte: Character(scalar), paramsRaw: csiBuffer)
                parserState = .ground
            } else if csiBuffer.count < 64 {
                csiBuffer.append(Character(scalar))
            } else {
                parserState = .ground
            }

        case .osc:
            if code == 0x07 { // BEL terminates OSC
                handleOSC(oscBuffer)
                parserState = .ground
            } else if code == 0x1B {
                parserState = .oscEscape
            } else if oscBuffer.count < 256 {
                oscBuffer.append(Character(scalar))
            }

        case .oscEscape:
            if code == 0x5C { // '\' (ST = ESC \)
                handleOSC(oscBuffer)
            }
            parserState = .ground
        }
    }

    private func processCharacter(_ character: Character) {
        if parserState == .ground {
            putCharacter(character)
        } else if parserState == .osc, oscBuffer.count < 256 {
            oscBuffer.append(character)
        }
    }

    // MARK: - CSI Command Dispatch

    private func handleCSI(finalByte: Character, paramsRaw: String) {
        let isPrivate = paramsRaw.hasPrefix("?")
        let cleaned = isPrivate ? String(paramsRaw.dropFirst()) : paramsRaw
        let parts = cleaned.split(separator: ";", omittingEmptySubsequences: false).map { Int($0) }

        func param(_ idx: Int, default defaultValue: Int) -> Int {
            guard idx < parts.count, let value = parts[idx], value != 0 else {
                return defaultValue
            }
            return value
        }

        if isPrivate {
            handlePrivateMode(finalByte: finalByte, params: parts.compactMap { $0 })
            return
        }

        switch finalByte {
        case "A": // Cursor Up
            cursorRow = max(0, cursorRow - param(0, default: 1))
        case "B": // Cursor Down
            cursorRow = min(rows - 1, cursorRow + param(0, default: 1))
        case "C": // Cursor Forward
            cursorCol = min(columns - 1, cursorCol + param(0, default: 1))
        case "D": // Cursor Back
            cursorCol = max(0, cursorCol - param(0, default: 1))
        case "E": // Cursor Next Line
            cursorRow = min(rows - 1, cursorRow + param(0, default: 1))
            cursorCol = 0
        case "F": // Cursor Previous Line
            cursorRow = max(0, cursorRow - param(0, default: 1))
            cursorCol = 0
        case "G": // Cursor Horizontal Absolute
            cursorCol = max(0, min(columns - 1, param(0, default: 1) - 1))
        case "H", "f": // Cursor Position
            let targetRow = param(0, default: 1) - 1
            let targetCol = param(1, default: 1) - 1
            cursorRow = max(0, min(rows - 1, targetRow))
            cursorCol = max(0, min(columns - 1, targetCol))
        case "d": // Vertical Line Position Absolute
            cursorRow = max(0, min(rows - 1, param(0, default: 1) - 1))
        case "J": // Erase in Display
            let mode = parts.first.flatMap { $0 } ?? 0
            eraseDisplay(mode: mode)
        case "K": // Erase in Line
            let mode = parts.first.flatMap { $0 } ?? 0
            eraseLine(mode: mode)
        case "L": // Insert Lines
            insertLines(count: param(0, default: 1))
        case "M": // Delete Lines
            deleteLines(count: param(0, default: 1))
        case "@": // Insert Characters
            insertChars(count: param(0, default: 1))
        case "P": // Delete Characters
            deleteChars(count: param(0, default: 1))
        case "X": // Erase Characters
            let count = param(0, default: 1)
            for c in cursorCol ..< min(columns, cursorCol + count) {
                eraseCell(row: cursorRow, col: c)
            }
        case "S": // Scroll Up
            scrollUp(lines: param(0, default: 1))
        case "T": // Scroll Down
            scrollDown(lines: param(0, default: 1))
        case "r": // Set Scroll Region (DECSTBM)
            let top = max(0, min(rows - 1, param(0, default: 1) - 1))
            let bottom = max(top, min(rows - 1, param(1, default: rows) - 1))
            scrollTop = top
            scrollBottom = bottom
            cursorRow = 0
            cursorCol = 0
        case "s": // Save Cursor
            savedCursor = (cursorRow, cursorCol, currentAttributes)
        case "u": // Restore Cursor
            cursorRow = min(rows - 1, savedCursor.row)
            cursorCol = min(columns - 1, savedCursor.col)
            currentAttributes = savedCursor.attrs
        case "m": // SGR Attributes & Colors
            applySGR(parts.map { $0 ?? 0 })
        default:
            break
        }
    }

    private func handlePrivateMode(finalByte: Character, params: [Int]) {
        let enable = (finalByte == "h")
        guard finalByte == "h" || finalByte == "l" else { return }

        for mode in params {
            switch mode {
            case 1: // DECCKM Application Cursor Keys
                applicationCursorKeys = enable
            case 25: // DECTCEM Cursor Visibility
                cursorVisible = enable
            case 47, 1047, 1049: // Alternate Screen Buffer
                if enable {
                    enterAlternateScreen()
                } else {
                    exitAlternateScreen()
                }
            case 2004: // Bracketed Paste Mode (xterm)
                bracketedPasteMode = enable
            default:
                break
            }
        }
    }

    private func handleOSC(_ content: String) {
        // OSC 0;<title> or OSC 2;<title>
        if let semi = content.firstIndex(of: ";") {
            let code = content[..<semi]
            if code == "0" || code == "2" {
                windowTitle = String(content[content.index(after: semi)...])
            }
        }
    }

    // MARK: - SGR Color & Style Handling

    private func applySGR(_ codes: [Int]) {
        if codes.isEmpty {
            currentAttributes = .default
            return
        }

        var idx = 0
        while idx < codes.count {
            let code = codes[idx]
            switch code {
            case 0:
                currentAttributes = .default
            case 1:
                currentAttributes.isBold = true
            case 2:
                currentAttributes.isDim = true
            case 3:
                currentAttributes.isItalic = true
            case 4:
                currentAttributes.isUnderline = true
            case 7:
                currentAttributes.isInverse = true
            case 22:
                currentAttributes.isBold = false
                currentAttributes.isDim = false
            case 23:
                currentAttributes.isItalic = false
            case 24:
                currentAttributes.isUnderline = false
            case 27:
                currentAttributes.isInverse = false
            case 30...37:
                currentAttributes.foreground = .ansi(UInt8(code - 30))
            case 38:
                if idx + 2 < codes.count && codes[idx + 1] == 5 {
                    currentAttributes.foreground = .palette256(UInt8(clamping: codes[idx + 2]))
                    idx += 2
                } else if idx + 4 < codes.count && codes[idx + 1] == 2 {
                    currentAttributes.foreground = .rgb(
                        UInt8(clamping: codes[idx + 2]),
                        UInt8(clamping: codes[idx + 3]),
                        UInt8(clamping: codes[idx + 4])
                    )
                    idx += 4
                }
            case 39:
                currentAttributes.foreground = .defaultForeground
            case 40...47:
                currentAttributes.background = .ansi(UInt8(code - 40))
            case 48:
                if idx + 2 < codes.count && codes[idx + 1] == 5 {
                    currentAttributes.background = .palette256(UInt8(clamping: codes[idx + 2]))
                    idx += 2
                } else if idx + 4 < codes.count && codes[idx + 1] == 2 {
                    currentAttributes.background = .rgb(
                        UInt8(clamping: codes[idx + 2]),
                        UInt8(clamping: codes[idx + 3]),
                        UInt8(clamping: codes[idx + 4])
                    )
                    idx += 4
                }
            case 49:
                currentAttributes.background = .defaultBackground
            case 90...97:
                currentAttributes.foreground = .ansi(UInt8(code - 90 + 8))
            case 100...107:
                currentAttributes.background = .ansi(UInt8(code - 100 + 8))
            default:
                break
            }
            idx += 1
        }
    }

    // MARK: - Grid Operations

    private func putCharacter(_ char: Character) {
        let width = TerminalDisplayWidth.columns(for: char)
        if width <= 0 {
            attachCombiningMark(char)
            return
        }
        if cursorCol >= columns || cursorCol + width > columns {
            // The next glyph does not fit. Mark a soft wrap so selection joins
            // this row to the next one instead of inserting a newline.
            grid[cursorRow].softWrapped = true
            cursorCol = 0
            lineFeed()
        }
        if cursorCol < columns, grid[cursorRow][cursorCol].isWideContinuation, cursorCol > 0 {
            cursorCol -= 1
        }
        clearWidePartner(row: cursorRow, col: cursorCol)
        if width == 2, cursorCol + 1 < columns {
            clearWidePartner(row: cursorRow, col: cursorCol + 1)
        }
        grid[cursorRow][cursorCol] = TerminalCell(
            character: char,
            attributes: currentAttributes,
            isWideContinuation: false,
            isPlaceholder: false
        )
        if width == 2, cursorCol + 1 < columns {
            grid[cursorRow][cursorCol + 1] = TerminalCell(
                character: " ",
                attributes: currentAttributes,
                isWideContinuation: true,
                isPlaceholder: false
            )
        }
        cursorCol += width
    }

    private func attachCombiningMark(_ mark: Character) {
        var column = cursorCol - 1
        guard column >= 0 else { return }
        if grid[cursorRow][column].isWideContinuation, column > 0 {
            column -= 1
        }
        var cell = grid[cursorRow][column]
        guard !cell.isPlaceholder else { return }
        cell.character = Character(String(cell.character) + String(mark))
        grid[cursorRow][column] = cell
    }

    /// Clears the other half of a wide glyph so a later write cannot leave a stale spacer.
    private func clearWidePartner(row: Int, col: Int) {
        guard col >= 0, col < columns else { return }
        let cell = grid[row][col]
        if cell.isWideContinuation, col > 0 {
            grid[row][col - 1] = blankCell()
            grid[row][col] = blankCell()
        } else if col + 1 < columns, grid[row][col + 1].isWideContinuation, !cell.isWideContinuation {
            grid[row][col + 1] = blankCell()
            grid[row][col] = blankCell()
        }
    }

    private func eraseCell(row: Int, col: Int) {
        clearWidePartner(row: row, col: col)
        if col >= 0, col < columns {
            grid[row][col] = blankCell()
        }
    }

    private func lineFeed() {
        if cursorRow == scrollBottom {
            scrollUp(lines: 1)
        } else if cursorRow < rows - 1 {
            cursorRow += 1
        }
    }

    private func reverseIndex() {
        if cursorRow == scrollTop {
            scrollDown(lines: 1)
        } else if cursorRow > 0 {
            cursorRow -= 1
        }
    }

    private func scrollUp(lines: Int) {
        let count = max(1, min(lines, scrollBottom - scrollTop + 1))
        for _ in 0..<count {
            let removed = grid.remove(at: scrollTop)
            if !isUsingAlternateScreen && scrollTop == 0 && scrollBottom == rows - 1 {
                scrollback.append(removed)
                if scrollback.count > maxScrollbackLines {
                    scrollback.removeFirst(scrollback.count - maxScrollbackLines)
                }
            }
            grid.insert(blankLine(), at: scrollBottom)
        }
    }

    private func scrollDown(lines: Int) {
        let count = max(1, min(lines, scrollBottom - scrollTop + 1))
        for _ in 0..<count {
            grid.remove(at: scrollBottom)
            grid.insert(blankLine(), at: scrollTop)
        }
    }

    private func eraseDisplay(mode: Int) {
        switch mode {
        case 0: // Cursor to end of screen
            eraseLine(mode: 0)
            if cursorRow + 1 < rows {
                for r in (cursorRow + 1)..<rows {
                    grid[r] = blankLine()
                }
            }
        case 1: // Start of screen to cursor
            for r in 0..<cursorRow {
                grid[r] = blankLine()
            }
            eraseLine(mode: 1)
        case 2: // Entire visible screen
            grid = Self.makeBlankGrid(columns: columns, rows: rows, template: blankCell())
        case 3: // Entire screen + scrollback
            scrollback.removeAll()
            grid = Self.makeBlankGrid(columns: columns, rows: rows, template: blankCell())
        default:
            break
        }
    }

    private func eraseLine(mode: Int) {
        switch mode {
        case 0:
            for c in cursorCol..<columns { eraseCell(row: cursorRow, col: c) }
        case 1:
            for c in 0...min(cursorCol, columns - 1) { eraseCell(row: cursorRow, col: c) }
        case 2:
            grid[cursorRow] = blankLine()
        default:
            break
        }
    }

    private func insertLines(count: Int) {
        guard cursorRow >= scrollTop && cursorRow <= scrollBottom else { return }
        let n = min(count, scrollBottom - cursorRow + 1)
        for _ in 0..<n {
            grid.remove(at: scrollBottom)
            grid.insert(blankLine(), at: cursorRow)
        }
    }

    private func deleteLines(count: Int) {
        guard cursorRow >= scrollTop && cursorRow <= scrollBottom else { return }
        let n = min(count, scrollBottom - cursorRow + 1)
        for _ in 0..<n {
            grid.remove(at: cursorRow)
            grid.insert(blankLine(), at: scrollBottom)
        }
    }

    private func insertChars(count: Int) {
        let n = min(count, columns - cursorCol)
        guard n > 0 else { return }
        for _ in 0..<n {
            grid[cursorRow].cells.removeLast()
            grid[cursorRow].cells.insert(blankCell(), at: cursorCol)
        }
    }

    private func deleteChars(count: Int) {
        let n = min(count, columns - cursorCol)
        guard n > 0 else { return }
        for _ in 0..<n {
            grid[cursorRow].cells.remove(at: cursorCol)
            grid[cursorRow].cells.append(blankCell())
        }
    }

    private func enterAlternateScreen() {
        guard !isUsingAlternateScreen else { return }
        savedPrimaryGrid = grid
        savedPrimaryCursor = (cursorRow, cursorCol)
        isUsingAlternateScreen = true
        grid = Self.makeBlankGrid(columns: columns, rows: rows)
        cursorRow = 0
        cursorCol = 0
        scrollTop = 0
        scrollBottom = rows - 1
    }

    private func exitAlternateScreen() {
        guard isUsingAlternateScreen else { return }
        if let saved = savedPrimaryGrid {
            grid = saved
            if grid.count != rows || grid.first?.count != columns {
                let oldRows = grid.count
                let oldCols = grid.first?.count ?? 0
                var resized = Self.makeBlankGrid(columns: columns, rows: rows)
                for r in 0..<min(oldRows, rows) {
                    for c in 0..<min(oldCols, columns) {
                        resized[r][c] = grid[r][c]
                    }
                    resized[r].softWrapped = grid[r].softWrapped
                }
                grid = resized
            }
            cursorRow = min(rows - 1, savedPrimaryCursor.row)
            cursorCol = min(columns - 1, savedPrimaryCursor.col)
        }
        savedPrimaryGrid = nil
        isUsingAlternateScreen = false
        scrollTop = 0
        scrollBottom = rows - 1
    }

    private func blankCell() -> TerminalCell {
        TerminalCell(
            character: " ",
            attributes: TerminalAttributes(background: currentAttributes.background),
            isWideContinuation: false,
            isPlaceholder: true
        )
    }

    private func blankLine() -> TerminalLine {
        TerminalLine(cells: Array(repeating: blankCell(), count: columns), softWrapped: false)
    }

    private static func makeBlankGrid(columns: Int, rows: Int, template: TerminalCell? = nil) -> [TerminalLine] {
        let line = TerminalLine(cells: Array(repeating: template ?? .blank, count: columns), softWrapped: false)
        return Array(repeating: line, count: rows)
    }

    private func utf8SequenceLength(leadByte: UInt8) -> Int {
        if leadByte & 0xE0 == 0xC0 { return 2 }
        if leadByte & 0xF0 == 0xE0 { return 3 }
        if leadByte & 0xF8 == 0xF0 { return 4 }
        return 0
    }
}
