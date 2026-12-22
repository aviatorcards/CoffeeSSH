import Foundation
import Observation
import SwiftUI

/// Manages multiple concurrent SSH/Demo terminal sessions.
@MainActor
@Observable
final class SessionManager {
    private(set) var sessions: [TerminalSession] = []
    var activeSessionID: UUID?
    var isPresentingTerminal: Bool = false

    var activeSession: TerminalSession? {
        if let activeSessionID, let match = sessions.first(where: { $0.id == activeSessionID }) {
            return match
        }
        return sessions.first
    }

    func openSession(for connection: SSHConnection, store: SSHStore, colorScheme: ColorScheme = .dark) {
        let session = TerminalSession(connection: connection, store: store, colorScheme: colorScheme)
        sessions.append(session)
        activeSessionID = session.id
        isPresentingTerminal = true
        session.start()
    }

    func syncThemes(for colorScheme: ColorScheme) {
        for session in sessions {
            session.syncAutomaticTheme(for: colorScheme)
        }
    }

    func focusSession(_ session: TerminalSession) {
        activeSessionID = session.id
        isPresentingTerminal = true
    }

    func closeSession(_ session: TerminalSession) {
        Task {
            await session.disconnect()
        }
        sessions.removeAll { $0.id == session.id }
        if activeSessionID == session.id {
            activeSessionID = sessions.last?.id
        }
        if sessions.isEmpty {
            isPresentingTerminal = false
        }
    }

    func closeAllSessions() {
        let toClose = sessions
        sessions.removeAll()
        activeSessionID = nil
        isPresentingTerminal = false
        Task {
            for session in toClose {
                await session.disconnect()
            }
        }
    }
}
