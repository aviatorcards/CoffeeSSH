import SwiftUI

struct ContentView: View {
    @State private var store = SSHStore()
    @State private var sessionManager = SessionManager()

    var body: some View {
        #if os(iOS)
        DashboardView(store: store, sessionManager: sessionManager)
            .fullScreenCover(isPresented: $sessionManager.isPresentingTerminal) {
                TerminalWorkspaceView(store: store, sessionManager: sessionManager)
            }
        #else
        Group {
            if sessionManager.isPresentingTerminal {
                TerminalWorkspaceView(store: store, sessionManager: sessionManager)
            } else {
                DashboardView(store: store, sessionManager: sessionManager)
            }
        }
        #endif
    }
}

#Preview {
    ContentView()
}
