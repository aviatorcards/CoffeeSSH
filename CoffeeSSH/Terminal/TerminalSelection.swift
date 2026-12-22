import Foundation

/// A cell in the selectable terminal buffer. Line 0 is the first rendered row
/// (scrollback, then the visible screen). Columns are display cells, so a
/// double-width glyph occupies two columns and the second is a continuation.
struct TerminalPoint: Hashable, Sendable, Comparable {
    var line: Int
    var column: Int

    static func < (lhs: TerminalPoint, rhs: TerminalPoint) -> Bool {
        if lhs.line != rhs.line { return lhs.line < rhs.line }
        return lhs.column < rhs.column
    }
}

/// Anchor/head selection, inclusive of both endpoints. The head may precede the anchor.
struct TerminalTextSelection: Hashable, Sendable {
    var anchor: TerminalPoint
    var head: TerminalPoint

    var normalized: (start: TerminalPoint, end: TerminalPoint) {
        if anchor <= head { return (anchor, head) }
        return (head, anchor)
    }
}

/// One rendered row as the selection extractor sees it.
struct TerminalSelectableLine: Hashable, Sendable {
    var cells: [TerminalCell]
    var softWrapped: Bool = false
}

/// Display columns for a glyph. Wide characters (CJK, emoji, fullwidth forms)
/// occupy two terminal cells; combining marks and zero-width joiners occupy none.
enum TerminalDisplayWidth {
    static func columns(for character: Character) -> Int {
        var width = 0
        for scalar in character.unicodeScalars {
            let scalarWidth = columns(for: scalar)
            if scalarWidth == 0 { continue }
            width = max(width, scalarWidth)
        }
        return width
    }

    static func columns(for scalar: UnicodeScalar) -> Int {
        if scalar.properties.canonicalCombiningClass != .notReordered { return 0 }
        switch scalar.value {
        case 0x00AD, 0x200B, 0x200C, 0x200D, 0x2060, 0xFEFF:
            return 0
        case 0xFE00...0xFE0F:
            return 0
        default:
            return isWide(scalar) ? 2 : 1
        }
    }

    private static func isWide(_ scalar: UnicodeScalar) -> Bool {
        switch scalar.value {
        case 0x1100...0x115F,
             0x2329...0x232A,
             0x2E80...0xA4CF,
             0xAC00...0xD7A3,
             0xF900...0xFAFF,
             0xFE10...0xFE19,
             0xFE30...0xFE6F,
             0xFF00...0xFF60,
             0xFFE0...0xFFE6,
             0x1F300...0x1F64F,
             0x1F900...0x1F9FF,
             0x1FA00...0x1FAFF,
             0x20000...0x3FFFD:
            return true
        default:
            return false
        }
    }
}

/// Copies a cell selection out of the screen buffer.
///
/// Soft-wrapped rows are joined without a newline. Hard line breaks become `\n`.
/// A wide glyph is emitted once even when the range starts or ends on its
/// continuation cell. Trailing whitespace is removed from each logical line;
/// spaces before a wrap, and spaces between words, stay.
enum TerminalSelectionText {
    static func string(lines: [TerminalSelectableLine], selection: TerminalTextSelection) -> String {
        guard !lines.isEmpty else { return "" }
        let lower = clamp(selection.normalized.start, to: lines)
        let upper = clamp(selection.normalized.end, to: lines)
        let start = min(lower, upper)
        let end = max(lower, upper)

        var logical = ""
        var finished: [String] = []
        for line in start.line...end.line {
            let row = lines[line]
            let from = line == start.line ? start.column : 0
            let through = line == end.line ? end.column : max(0, row.cells.count - 1)
            logical += piece(row.cells, from: from, through: through)
            let continues = row.softWrapped && line < end.line
            if !continues {
                finished.append(trimTrailingWhitespace(logical))
                logical = ""
            }
        }
        return finished.joined(separator: "\n")
    }

    /// Word at `point`, or the whole line when the point lands on whitespace.
    /// Wide glyphs are a single word unit, including their continuation cell.
    static func wordSelection(lines: [TerminalSelectableLine], at point: TerminalPoint) -> TerminalTextSelection {
        guard !lines.isEmpty else {
            let origin = TerminalPoint(line: 0, column: 0)
            return TerminalTextSelection(anchor: origin, head: origin)
        }
        let lineIndex = min(max(0, point.line), lines.count - 1)
        let cells = lines[lineIndex].cells
        guard !cells.isEmpty else {
            let origin = TerminalPoint(line: lineIndex, column: 0)
            return TerminalTextSelection(anchor: origin, head: origin)
        }

        var column = min(max(0, point.column), cells.count - 1)
        if cells[column].isWideContinuation, column > 0 {
            column -= 1
        }

        let klass = wordClass(cells[column])
        if klass == .whitespace {
            return TerminalTextSelection(
                anchor: TerminalPoint(line: lineIndex, column: 0),
                head: TerminalPoint(line: lineIndex, column: cells.count - 1)
            )
        }

        var start = column
        var previous = start - 1
        while previous >= 0 {
            if cells[previous].isWideContinuation {
                previous -= 1
                continue
            }
            if wordClass(cells[previous]) != klass { break }
            start = previous
            previous -= 1
        }

        var end = column
        if end + 1 < cells.count, cells[end + 1].isWideContinuation {
            end += 1
        }
        var next = end + 1
        while next < cells.count {
            if cells[next].isWideContinuation {
                next += 1
                continue
            }
            if wordClass(cells[next]) != klass { break }
            end = next
            if next + 1 < cells.count, cells[next + 1].isWideContinuation {
                end = next + 1
            }
            next = end + 1
        }

        return TerminalTextSelection(
            anchor: TerminalPoint(line: lineIndex, column: start),
            head: TerminalPoint(line: lineIndex, column: end)
        )
    }

    private static func clamp(_ point: TerminalPoint, to lines: [TerminalSelectableLine]) -> TerminalPoint {
        let line = min(max(0, point.line), lines.count - 1)
        let count = max(lines[line].cells.count, 1)
        let column = min(max(0, point.column), count - 1)
        return TerminalPoint(line: line, column: column)
    }

    /// Cells in `[from, through]`, skipping wide continuations and dropping
    /// unwritten placeholder cells that sit after the last real glyph.
    private static func piece(_ cells: [TerminalCell], from startCol: Int, through endCol: Int) -> String {
        guard !cells.isEmpty else { return "" }
        var start = min(max(0, startCol), cells.count - 1)
        var end = min(max(0, endCol), cells.count - 1)
        if start > end { swap(&start, &end) }
        if cells[start].isWideContinuation, start > 0 {
            start -= 1
        }

        var chars: [Character] = []
        var explicitCount = 0
        var column = start
        while column <= end {
            let cell = cells[column]
            if cell.isWideContinuation {
                column += 1
                continue
            }
            if cell.isPlaceholder {
                chars.append(" ")
            } else {
                chars.append(cell.character)
                explicitCount = chars.count
            }
            column += 1
        }
        if explicitCount < chars.count {
            chars.removeLast(chars.count - explicitCount)
        }
        return String(chars)
    }

    private static func trimTrailingWhitespace(_ text: String) -> String {
        var result = text
        while let last = result.last, isWhitespace(last) {
            result.removeLast()
        }
        return result
    }

    private enum WordClass {
        case word
        case whitespace
        case other
    }

    private static func wordClass(_ cell: TerminalCell) -> WordClass {
        if cell.isPlaceholder { return .whitespace }
        if isWordCharacter(cell.character) { return .word }
        if isWhitespace(cell.character) { return .whitespace }
        return .other
    }

    private static func isWordCharacter(_ character: Character) -> Bool {
        let scalars = character.unicodeScalars
        guard let first = scalars.first else { return false }
        if isWhitespace(character) { return false }
        if scalars.contains(where: { CharacterSet.alphanumerics.contains($0) }) { return true }
        return first.value > 0x7F
    }

    private static func isWhitespace(_ character: Character) -> Bool {
        !character.unicodeScalars.isEmpty
            && character.unicodeScalars.allSatisfy { CharacterSet.whitespaces.contains($0) }
    }
}
