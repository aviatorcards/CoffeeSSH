import Foundation

/// Interactive local ANSI/VT100 shell simulator for trying out the terminal UI, color themes,
/// JuiceSSH accessory keyboard bar, Tab completion, Ctrl+C, history navigation, and snippets
/// without needing an external SSH host.
@MainActor
final class DemoShellSession {
    private let username: String
    private let hostname: String
    private let onOutput: (Data) -> Void
    private let onExit: () -> Void

    private var currentDirectory = "/home/admin"
    private var lineBuffer = ""
    private var history: [String] = ["neofetch", "ls -la", "docker ps", "uptime && df -h"]
    private var historyIndex: Int = 4
    private var escapeAccum = ""

    private let knownCommands = [
        "help", "neofetch", "ls", "pwd", "cd", "cat", "uptime", "df",
        "free", "docker", "git", "htop", "ps", "ss", "uname", "whoami",
        "date", "echo", "colors", "clear", "exit"
    ]

    init(username: String, hostname: String, onOutput: @escaping (Data) -> Void, onExit: @escaping () -> Void) {
        self.username = username
        self.hostname = hostname
        self.onOutput = onOutput
        self.onExit = onExit
    }

    func start() {
        let banner = """
        \u{1B}[1;36m╔══════════════════════════════════════════════════════╗\u{1B}[0m
        \u{1B}[1;36m║\u{1B}[0m  \u{1B}[1;32mJuiceTerm iOS\u{1B}[0m \u{1B}[2m— Interactive Demo Sandbox Shell\u{1B}[0m     \u{1B}[1;36m║\u{1B}[0m
        \u{1B}[1;36m╚══════════════════════════════════════════════════════╝\u{1B}[0m
        \u{1B}[32m●\u{1B}[0m Connected to \u{1B}[1m\(hostname)\u{1B}[0m (Ubuntu 24.04.1 LTS x86_64)
        \u{1B}[2mType \u{1B}[0;33mhelp\u{1B}[0;2m, \u{1B}[0;33mneofetch\u{1B}[0;2m, \u{1B}[0;33mcolors\u{1B}[0;2m, or tap a snippet above.\u{1B}[0m\r\n
        """
        emit(banner)
        emitPrompt()
    }

    func receiveInput(_ data: Data) {
        guard let text = String(data: data, encoding: .utf8) else { return }

        for char in text {
            if !escapeAccum.isEmpty {
                escapeAccum.append(char)
                if escapeAccum == "\u{1B}[A" {
                    navigateHistory(-1)
                    escapeAccum = ""
                } else if escapeAccum == "\u{1B}[B" {
                    navigateHistory(1)
                    escapeAccum = ""
                } else if escapeAccum.count >= 4 || (escapeAccum.count >= 3 && char.isLetter) || char == "~" {
                    escapeAccum = ""
                }
                continue
            }

            switch char {
            case "\u{1B}": // ESC
                escapeAccum = "\u{1B}"
            case "\r", "\n":
                emit("\r\n")
                let cmd = lineBuffer.trimmingCharacters(in: .whitespaces)
                lineBuffer = ""
                if !cmd.isEmpty {
                    history.append(cmd)
                }
                historyIndex = history.count
                if execute(cmd) {
                    emitPrompt()
                }
            case "\u{7F}", "\u{08}": // Backspace
                if !lineBuffer.isEmpty {
                    lineBuffer.removeLast()
                    emit("\u{08} \u{08}")
                }
            case "\u{03}": // Ctrl+C
                lineBuffer = ""
                emit("^C\r\n")
                emitPrompt()
            case "\u{04}": // Ctrl+D
                if lineBuffer.isEmpty {
                    emit("logout\r\n")
                    onExit()
                    return
                }
            case "\u{0C}": // Ctrl+L
                emit("\u{1B}[2J\u{1B}[H")
                emitPrompt()
                emit(lineBuffer)
            case "\u{15}": // Ctrl+U
                clearCurrentInputLine()
            case "\t":
                handleTabCompletion()
            default:
                if let ascii = char.asciiValue, ascii < 32 {
                    continue
                }
                lineBuffer.append(char)
                emit(String(char))
            }
        }
    }

    private func emitPrompt() {
        let shortDir = currentDirectory == "/home/admin" ? "~" : currentDirectory
        emit("\u{1B}[1;32m\(username)@\(hostname)\u{1B}[0m:\u{1B}[1;34m\(shortDir)\u{1B}[0m$ ")
    }

    private func clearCurrentInputLine() {
        guard !lineBuffer.isEmpty else { return }
        let erase = String(repeating: "\u{08} \u{08}", count: lineBuffer.count)
        lineBuffer = ""
        emit(erase)
    }

    private func navigateHistory(_ delta: Int) {
        guard !history.isEmpty else { return }
        let next = max(0, min(history.count, historyIndex + delta))
        historyIndex = next
        clearCurrentInputLine()
        if next < history.count {
            lineBuffer = history[next]
            emit(lineBuffer)
        }
    }

    private func handleTabCompletion() {
        let matches = knownCommands.filter { $0.hasPrefix(lineBuffer) && !lineBuffer.isEmpty }
        if matches.count == 1, let match = matches.first {
            let suffix = String(match.dropFirst(lineBuffer.count)) + " "
            lineBuffer.append(contentsOf: suffix)
            emit(suffix)
        } else if matches.count > 1 {
            emit("\r\n" + matches.joined(separator: "  ") + "\r\n")
            emitPrompt()
            emit(lineBuffer)
        }
    }

    /// Returns `true` if a new prompt should be printed.
    private func execute(_ raw: String) -> Bool {
        guard !raw.isEmpty else { return true }

        // Support simple `&&` chained commands (e.g. from snippets)
        if raw.contains("&&") {
            let parts = raw.components(separatedBy: "&&")
            for part in parts {
                if !execute(part.trimmingCharacters(in: .whitespaces)) {
                    return false
                }
            }
            return true
        }

        let tokens = raw.split(separator: " ").map(String.init)
        guard let cmd = tokens.first?.lowercased() else { return true }

        switch cmd {
        case "help":
            emit("""
            \u{1B}[1;33mAvailable Sandbox Commands:\u{1B}[0m
              \u{1B}[36mneofetch\u{1B}[0m     System summary with ANSI colors
              \u{1B}[36mls -la\u{1B}[0m       List files with permissions & color coding
              \u{1B}[36muptime\u{1B}[0m       Show host uptime & load average
              \u{1B}[36mdf -h\u{1B}[0m        Show mounted filesystems
              \u{1B}[36mfree -h\u{1B}[0m      Show memory usage
              \u{1B}[36mdocker ps\u{1B}[0m    Show running containers
              \u{1B}[36mgit status\u{1B}[0m   Show repository status
              \u{1B}[36mhtop\u{1B}[0m         CPU / RAM / process snapshot
              \u{1B}[36mss\u{1B}[0m           Show listening network sockets
              \u{1B}[36mcolors\u{1B}[0m       Render ANSI 16 & 256-color test chart
              \u{1B}[36mclear\u{1B}[0m        Clear screen  |  \u{1B}[36mexit\u{1B}[0m  Close sandbox\r\n
            """)

        case "clear":
            emit("\u{1B}[2J\u{1B}[H")

        case "exit", "logout":
            emit("Connection to \(hostname) closed.\r\n")
            onExit()
            return false

        case "whoami":
            emit("\(username)\r\n")

        case "pwd":
            emit("\(currentDirectory)\r\n")

        case "cd":
            if tokens.count < 2 || tokens[1] == "~" {
                currentDirectory = "/home/admin"
            } else if tokens[1].hasPrefix("/") {
                currentDirectory = tokens[1]
            } else if tokens[1] == ".." {
                currentDirectory = "/home"
            } else {
                currentDirectory = currentDirectory == "/" ? "/\(tokens[1])" : "\(currentDirectory)/\(tokens[1])"
            }

        case "date":
            emit("\(Date().formatted(date: .complete, time: .standard))\r\n")

        case "uname":
            emit("Linux \(hostname) 6.8.0-49-generic #49-Ubuntu SMP PREEMPT_DYNAMIC x86_64 GNU/Linux\r\n")

        case "echo":
            emit(tokens.dropFirst().joined(separator: " ") + "\r\n")

        case "ls":
            emit("""
            total 48
            drwxr-xr-x 6 admin admin 4096 Nov 28 00:04 \u{1B}[1;34m.\u{1B}[0m
            drwxr-xr-x 3 root  root  4096 Oct 12 11:19 \u{1B}[1;34m..\u{1B}[0m
            -rw------- 1 admin admin  411 Nov 14 09:22 .bash_history
            drwx------ 2 admin admin 4096 Nov 20 18:10 \u{1B}[1;34m.ssh\u{1B}[0m
            -rwxr-xr-x 1 admin admin 1842 Nov 25 14:33 \u{1B}[1;32mdeploy.sh\u{1B}[0m
            -rw-r--r-- 1 admin admin 2048 Nov 27 21:05 docker-compose.yml
            drwxr-xr-x 8 admin admin 4096 Nov 27 23:40 \u{1B}[1;34mservices\u{1B}[0m\r\n
            """)

        case "cat":
            let target = tokens.dropFirst().first ?? "docker-compose.yml"
            emit("""
            \u{1B}[2m# \(target)\u{1B}[0m
            services:
              \u{1B}[36mproxy\u{1B}[0m:
                image: nginx:1.27-alpine
                ports: ["443:443"]
              \u{1B}[36mapi\u{1B}[0m:
                image: ghcr.io/acme/api:latest
                restart: unless-stopped\r\n
            """)

        case "uptime":
            emit(" 00:12:41 up 45 days, 14:20,  2 users,  load average: 0.14, 0.11, 0.08\r\n")

        case "df":
            emit("""
            \u{1B}[1mFilesystem      Size  Used Avail Use% Mounted on\u{1B}[0m
            /dev/nvme0n1p1   50G   18G   30G  \u{1B}[32m38%\u{1B}[0m /
            /dev/nvme0n1p2  200G  148G   42G  \u{1B}[33m78%\u{1B}[0m /var/lib/docker
            tmpfs           3.9G  1.2M  3.9G   1% /run\r\n
            """)

        case "free":
            emit("""
                           total        used        free      shared  buff/cache   available
            Mem:           7.8Gi       1.9Gi       3.4Gi       128Mi       2.5Gi       5.6Gi
            Swap:          2.0Gi          0B       2.0Gi\r\n
            """)

        case "docker":
            emit("""
            \u{1B}[1mNAMES            STATUS                   PORTS\u{1B}[0m
            nginx-proxy      \u{1B}[32mUp 12 days (healthy)\u{1B}[0m     0.0.0.0:80->80/tcp, 443->443/tcp
            postgres-db      \u{1B}[32mUp 12 days (healthy)\u{1B}[0m     5432/tcp
            redis-cache      \u{1B}[32mUp 12 days\u{1B}[0m               6379/tcp
            grafana          \u{1B}[32mUp 4 days\u{1B}[0m                0.0.0.0:3000->3000/tcp\r\n
            """)

        case "git":
            emit("""
            \u{1B}[1;32m## main...origin/main\u{1B}[0m
             \u{1B}[33mM\u{1B}[0m docker-compose.yml
            \u{1B}[31m??\u{1B}[0m scripts/backup.sh\r\n
            """)

        case "htop", "ps":
            emit("""
            \u{1B}[1;36mCPU\u{1B}[0m[\u{1B}[32m|||||||||\u{1B}[33m|||\u{1B}[0m                 24.2%]   Tasks: 42, 128 thr; 1 running
            \u{1B}[1;36mMem\u{1B}[0m[\u{1B}[32m|||||||||||\u{1B}[36m||||\u{1B}[0m              1.9G/7.8G] Load avg: 0.14 0.11 0.08
            \u{1B}[1;36mSwp\u{1B}[0m[                               0K/2.0G] Uptime: 45 days, 14:20:09
            \u{1B}[7m  PID USER      PRI  NI  VIRT   RES S CPU% MEM%   TIME+  Command            \u{1B}[0m
             1042 postgres   20   0  512M  148M S  4.2  1.9  8:14.22 postgres: writer
             1188 root       20   0 1240M  210M S  2.8  2.7 19:02.11 /usr/bin/dockerd
             2204 www-data   20   0  128M   34M S  0.7  0.4  1:45.03 nginx: worker\r\n
            """)

        case "ss", "netstat":
            emit("""
            \u{1B}[1mNetid  State   Local Address:Port   Process\u{1B}[0m
            tcp    LISTEN  0.0.0.0:22           sshd
            tcp    LISTEN  0.0.0.0:80           nginx
            tcp    LISTEN  0.0.0.0:443          nginx
            tcp    LISTEN  127.0.0.1:5432       postgres\r\n
            """)

        case "tail":
            emit("""
            Nov 28 00:09:11 \(hostname) sshd[4821]: Accepted publickey for admin from 192.168.1.42 port 51204 ssh2: ED25519
            Nov 28 00:10:02 \(hostname) systemd[1]: Started Daily apt download activities.
            Nov 28 00:11:45 \(hostname) nginx[2204]: 200 GET /healthz (0.4ms)\r\n
            """)

        case "neofetch":
            emit("""
            \u{1B}[1;36m       _,met$$$$$gg.          \u{1B}[1;32m\(username)\u{1B}[0m@\u{1B}[1;32m\(hostname)\u{1B}[0m
            \u{1B}[1;36m    ,g$$$$$$$$$$$$$$$P.       \u{1B}[0m─────────────────────────
            \u{1B}[1;36m  ,g$$P"     \"\"\"Y$$.".        \u{1B}[1;36mOS\u{1B}[0m: Ubuntu 24.04.1 LTS x86_64
            \u{1B}[1;36m ,$$P'              `$$$.     \u{1B}[1;36mKernel\u{1B}[0m: 6.8.0-49-generic
            \u{1B}[1;36m',$$P       ,ggs.     `$$b:   \u{1B}[1;36mUptime\u{1B}[0m: 45 days, 14 hours
            \u{1B}[1;36m`d$$'     ,$P"'   .    $$$    \u{1B}[1;36mShell\u{1B}[0m: bash 5.2.21
            \u{1B}[1;36m $$P      d$'     ,    $$P    \u{1B}[1;36mTerminal\u{1B}[0m: JuiceTerm iOS (xterm-256color)
            \u{1B}[1;36m $$:      $$.   -    ,d$$'    \u{1B}[1;36mCipher\u{1B}[0m: curve25519-sha256 / aes256-gcm
            \u{1B}[1;36m $$;      Y$b._   _,d$P'      \u{1B}[1;36mMemory\u{1B}[0m: 1945MiB / 7987MiB\r\n
            """)

        case "colors":
            emit("\u{1B}[1mStandard 16 ANSI Colors:\u{1B}[0m\r\n")
            var normal = ""
            var bright = ""
            for i in 0..<8 {
                normal += "\u{1B}[4\(i)m  \(i) \u{1B}[0m"
                bright += "\u{1B}[10\(i)m \(i + 8) \u{1B}[0m"
            }
            emit(normal + "\r\n" + bright + "\r\n\r\n")
            emit("\u{1B}[1m24-bit TrueColor Gradient:\u{1B}[0m\r\n")
            var grad = ""
            for step in 0..<36 {
                let r = Int(Double(step) / 35.0 * 255.0)
                let g = Int(sin(Double(step) / 35.0 * .pi) * 255.0)
                let b = 255 - r
                grad += "\u{1B}[48;2;\(r);\(g);\(b)m \u{1B}[0m"
            }
            emit(grad + "\r\n")

        default:
            emit("\u{1B}[31mbash: \(cmd): command not found\u{1B}[0m (type \u{1B}[33mhelp\u{1B}[0m for demo commands)\r\n")
        }

        return true
    }

    private func emit(_ string: String) {
        onOutput(Data(string.utf8))
    }
}
