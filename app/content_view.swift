import SwiftUI
import UIKit

@main
struct TerminusApp: App {
    var body: some Scene { WindowGroup { ContentView() } }
}

// MARK: - Tokens (BLACKLIST//27)
//
// Concept: a tombstone ledger for Apple's revoke databases. Read the names,
// press one red button, watch them die.
// Palette: tinted charcoal-greens (no pure black), one vermilion reserved
// for the irreversible act, green spent only on confirmed tombstones.
// Type: system mono throughout — this is a tool report, not a brochure.

private enum BL {
    static let bg = Color(hex: 0x0C0E0B)
    static let bgGlow = Color(hex: 0x182016)
    static let surface = Color(hex: 0x141711)
    static let surface2 = Color(hex: 0x1B1F1A)
    static let border = Color(hex: 0x2C332A)
    static let ink = Color(hex: 0xE7EBE0)
    static let muted = Color(hex: 0x9AA48F)
    static let faint = Color(hex: 0x6E7763)
    static let vermilion = Color(hex: 0xFF3B24)
    static let vermilionInk = Color(hex: 0xFFF1EC)
    static let amber = Color(hex: 0xE8B33C)
    static let tomb = Color(hex: 0x8CE99A)
    static let tombDim = Color(hex: 0x1E2B20)
    static let dangerDim = Color(hex: 0x33150F)

    static let mono = Font.system(size: 13, design: .monospaced)
    static let monoSmall = Font.system(size: 11, design: .monospaced)
    static let monoTiny = Font.system(size: 10, weight: .semibold, design: .monospaced)
    static let monoDisplay = Font.system(size: 42, weight: .bold, design: .monospaced)
    static let monoButton = Font.system(size: 16, weight: .bold, design: .monospaced)

    static let spring = Animation.spring(response: 0.45, dampingFraction: 0.88)
    static let pressSpring = Animation.spring(response: 0.25, dampingFraction: 0.7)
}

private extension Color {
    init(hex: UInt32) {
        self.init(red: Double((hex >> 16) & 0xFF) / 255,
                  green: Double((hex >> 8) & 0xFF) / 255,
                  blue: Double(hex & 0xFF) / 255)
    }
}

private enum BLTargetState: String {
    case live, running, dead, denied, failed
    var label: String {
        switch self {
        case .live: return "LIVE"
        case .running: return "WORKING"
        case .dead: return "DEAD"
        case .denied: return "DENIED"
        case .failed: return "FAILED"
        }
    }
    var color: Color {
        switch self {
        case .live: return BL.vermilion
        case .running, .denied: return BL.amber
        case .dead: return BL.tomb
        case .failed: return Color(hex: 0xFF6B57)
        }
    }
}

private struct BLTarget: Identifiable {
    let id: String
    var path: String
    var owner: String
    var note: String
    var state: BLTargetState = .live
    var detail: String = ""
}

private enum BLPhase { case idle, armed, running, finished }

private struct BLPressStyle: ButtonStyle {
    func makeBody(configuration: Configuration) -> some View {
        configuration.label
            .scaleEffect(configuration.isPressed ? 0.98 : 1)
            .animation(BL.pressSpring, value: configuration.isPressed)
    }
}

struct ContentView: View {
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @State private var targets: [BLTarget] = []
    @State private var phase: BLPhase = .idle
    @State private var runningDiag = false
    @State private var logLines: [String] = []
    @State private var appeared = false
    @State private var armToken = UUID()

    private var running: Bool { phase == .running || runningDiag }
    private var deadCount: Int { targets.filter { $0.state == .dead }.count }
    private var supported: Bool {
        let parts = UIDevice.current.systemVersion.split(separator: ".").compactMap { Int($0) }
        guard parts.count >= 2, parts[0] == 27 else { return false }
        return parts[1] <= 2
    }

    /// A19/A19 Pro (iPhone 17 family) and later carry MIE/EMTE tagging.
    /// Terminus has offset rows for them; its executor is not documented as
    /// validated there. Labelled, never hidden.
    private var machineID: String { sysctlString("hw.machine") }
    private var buildID: String { sysctlString("kern.osversion") }
    private var isMIETier: Bool {
        machineID.hasPrefix("iPhone18,") || machineID.hasPrefix("iPhone19,")
    }

    private func sysctlString(_ name: String) -> String {
        var size = 0
        guard sysctlbyname(name, nil, &size, nil, 0) == 0, size > 0 else { return "unknown" }
        var buffer = [CChar](repeating: 0, count: size)
        guard sysctlbyname(name, &buffer, &size, nil, 0) == 0 else { return "unknown" }
        return String(cString: buffer)
    }

    var body: some View {
        ZStack {
            BL.bg.ignoresSafeArea()
            RadialGradient(colors: [BL.bgGlow, BL.bg], center: .top, startRadius: 0, endRadius: 520)
                .ignoresSafeArea()

            ScrollView {
                VStack(alignment: .leading, spacing: 24) {
                    header
                    ledger
                    annihilate
                    if phase == .finished { banner }
                    console
                    diagnostics
                }
                .frame(maxWidth: 640)
                .padding(.horizontal, 20)
                .padding(.top, 36)
                .padding(.bottom, 32)
            }
        }
        .preferredColorScheme(.dark)
        .opacity(appeared ? 1 : 0)
        .animation(reduceMotion ? nil : BL.spring, value: appeared)
        .onAppear {
            loadLedger()
            withAnimation(reduceMotion ? nil : BL.spring) { appeared = true }
            appendLog("ready · Terminus covers iOS 27.0–27.2.1 on validated machine/build rows; anything else fails closed in the kernel layer.")
            if automatic("--krw-only") { runDiag(remoteCall: false) }
            else if automatic("--auto-run") { runDiag(remoteCall: true) }
            else if automatic("--wipe") { startWipe() }
        }
    }

    // MARK: Header

    private var header: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack(spacing: 8) {
                Text("REVOCATION DATABASE ANNIHILATOR")
                    .font(BL.monoTiny).tracking(2.2).foregroundStyle(BL.vermilion)
                Spacer()
                Text(supported ? "27.x COVERED" : "NOT 27.x")
                    .font(BL.monoTiny).tracking(1.2)
                    .foregroundStyle(supported ? BL.tomb : BL.amber)
                    .padding(.horizontal, 8).padding(.vertical, 4)
                    .overlay(RoundedRectangle(cornerRadius: 6).stroke(supported ? BL.tomb.opacity(0.5) : BL.amber.opacity(0.6), lineWidth: 1))
                Text(isMIETier ? "A19 · MIE" : "NON-MIE")
                    .font(BL.monoTiny).tracking(1.2)
                    .foregroundStyle(isMIETier ? BL.amber : BL.muted)
                    .padding(.horizontal, 8).padding(.vertical, 4)
                    .overlay(RoundedRectangle(cornerRadius: 6).stroke(isMIETier ? BL.amber.opacity(0.6) : BL.border, lineWidth: 1))
            }
            Text("BLACKLIST//27")
                .font(BL.monoDisplay).tracking(-1).foregroundStyle(BL.ink)
            Text("Omega's wipe, reborn on-device. Each database below is replaced with a directory of the same name — the daemon that owns it can never write a revoke over it again.")
                .font(BL.mono).foregroundStyle(BL.muted).lineSpacing(4)
            Text("\(machineID) (\(buildID)) · iOS \(UIDevice.current.systemVersion) · via Terminus ANE kernel R/W" + (isMIETier ? " · MIE tier: ladder is KRW POC → REMOTECALL → wipe" : ""))
                .font(BL.monoSmall).foregroundStyle(BL.faint)
        }
    }

    // MARK: Ledger

    private var ledger: some View {
        VStack(alignment: .leading, spacing: 0) {
            HStack {
                Text("THE LEDGER").font(BL.monoTiny).tracking(2).foregroundStyle(BL.muted)
                Spacer()
                Text("\(deadCount)/\(targets.count) DEAD").font(BL.monoTiny).tracking(1.2)
                    .foregroundStyle(deadCount == targets.count && !targets.isEmpty ? BL.tomb : BL.faint)
            }
            .padding(.bottom, 12)

            VStack(spacing: 0) {
                ForEach(targets) { target in
                    row(target)
                        .opacity(appeared ? 1 : 0)
                        .offset(y: appeared || reduceMotion ? 0 : 14)
                        .animation(reduceMotion ? nil : BL.spring.delay(Double(targets.firstIndex(where: { $0.id == target.id }) ?? 0) * 0.06), value: appeared)
                    if target.id != targets.last?.id {
                        Divider().background(BL.border).padding(.leading, 44)
                    }
                }
            }
            .background(BL.surface)
            .overlay(RoundedRectangle(cornerRadius: 16).stroke(BL.border, lineWidth: 1))
            .clipShape(RoundedRectangle(cornerRadius: 16))
        }
    }

    private func row(_ target: BLTarget) -> some View {
        HStack(alignment: .top, spacing: 12) {
            Circle()
                .fill(target.state.color)
                .frame(width: 9, height: 9)
                .padding(.top, 5)
                .opacity(target.state == .running && !reduceMotion ? 0.45 : 1)
            VStack(alignment: .leading, spacing: 3) {
                Text(target.path)
                    .font(BL.mono).foregroundStyle(target.state == .dead ? BL.faint : BL.ink)
                    .strikethrough(target.state == .dead, color: BL.faint)
                    .lineLimit(1).truncationMode(.middle)
                Text("\(target.owner) · \(target.note)")
                    .font(BL.monoSmall).foregroundStyle(BL.faint)
                if !target.detail.isEmpty {
                    Text(target.detail)
                        .font(BL.monoSmall).foregroundStyle(BL.muted).lineLimit(2)
                }
            }
            Spacer(minLength: 8)
            Text(target.state.label)
                .font(BL.monoTiny).tracking(1)
                .foregroundStyle(target.state.color)
                .padding(.horizontal, 8).padding(.vertical, 4)
                .background(target.state == .dead ? BL.tombDim : Color.clear)
                .overlay(RoundedRectangle(cornerRadius: 6)
                    .stroke(target.state == .dead ? Color.clear : target.state.color.opacity(0.55), lineWidth: 1))
                .clipShape(RoundedRectangle(cornerRadius: 6))
                .animation(reduceMotion ? nil : BL.spring, value: target.state)
        }
        .padding(.horizontal, 16)
        .padding(.vertical, 13)
    }

    // MARK: Annihilate

    private var annihilate: some View {
        VStack(alignment: .leading, spacing: 10) {
            Button(action: annihilateTapped) {
                HStack(spacing: 10) {
                    if phase == .running { ProgressView().tint(BL.vermilionInk) }
                    Text(buttonTitle)
                        .font(BL.monoButton).tracking(1.2)
                        .minimumScaleFactor(0.7).lineLimit(1)
                }
                .frame(maxWidth: .infinity, minHeight: 60)
                .foregroundStyle(phase == .armed ? Color(hex: 0x141005) : BL.vermilionInk)
                .background(phase == .armed ? BL.amber : BL.vermilion)
                .clipShape(RoundedRectangle(cornerRadius: 12))
            }
            .buttonStyle(BLPressStyle())
            .disabled(running)
            .opacity(running && phase != .running ? 0.55 : 1)
            .accessibilityLabel(buttonTitle)

            Text(phase == .armed
                 ? "Armed. Second tap fires. Daemons holding an open fd keep writing to the orphaned inode until reboot — reboot right after."
                 : "Plists become directories; trustd's database becomes a sanitized empty WAL file it can read but never write revocations into. No sparse restore, no computer.")
                .font(BL.monoSmall).foregroundStyle(phase == .armed ? BL.amber : BL.faint)
                .animation(reduceMotion ? nil : BL.spring, value: phase)
        }
    }

    private var buttonTitle: String {
        switch phase {
        case .running: return "ANNIHILATING"
        case .armed: return "CONFIRM — ANNIHILATE ALL \(targets.count)"
        case .finished: return deadCount == targets.count && !targets.isEmpty ? "ANNIHILATE AGAIN" : "RETRY ANNIHILATION"
        case .idle: return "ANNIHILATE REVOKES (\(targets.count))"
        }
    }

    private func annihilateTapped() {
        guard !running else { return }
        if phase == .armed {
            startWipe()
        } else {
            let token = UUID()
            armToken = token
            withAnimationExt { phase = .armed }
            appendLog("armed — tap CONFIRM within 4 seconds, or it stands down.")
            DispatchQueue.main.asyncAfter(deadline: .now() + 4) {
                if armToken == token && phase == .armed {
                    withAnimationExt { phase = .idle }
                    appendLog("stood down. ledger untouched.")
                }
            }
        }
    }

    // MARK: Banner / console / diagnostics

    @ViewBuilder private var banner: some View {
        let allDead = !targets.isEmpty && deadCount == targets.count
        HStack(alignment: .top, spacing: 12) {
            Rectangle().fill(allDead ? BL.tomb : BL.amber).frame(width: 3)
            Text(allDead
                 ? "Revokes annihilated — \(deadCount)/\(targets.count) tombstoned. Reboot now: persistence is only proven after restart."
                 : "Partial — \(deadCount)/\(targets.count) tombstoned. DENIED rows held their permissions even inside their own daemon; see the ledger, then reboot and retry once.")
                .font(BL.mono).foregroundStyle(BL.ink).lineSpacing(4)
        }
        .padding(16)
        .background(allDead ? BL.tombDim : BL.surface2)
        .clipShape(RoundedRectangle(cornerRadius: 12))
        .transition(reduceMotion ? .identity : .opacity.combined(with: .move(edge: .bottom)))
    }

    private var console: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack {
                Text("CONSOLE").font(BL.monoTiny).tracking(2).foregroundStyle(BL.muted)
                Spacer()
                Text("\(logLines.count) LINES").font(BL.monoTiny).foregroundStyle(BL.faint)
            }
            ScrollViewReader { proxy in
                ScrollView {
                    VStack(alignment: .leading, spacing: 4) {
                        if logLines.isEmpty {
                            Text("Nothing yet. The ledger is live.").font(BL.monoSmall).foregroundStyle(BL.faint)
                        }
                        ForEach(Array(logLines.enumerated()), id: \.offset) { index, line in
                            Text(line).font(BL.monoSmall).foregroundStyle(BL.muted)
                                .frame(maxWidth: .infinity, alignment: .leading).id(index)
                        }
                    }
                    .padding(14)
                }
                .frame(height: 170)
                .background(BL.surface2)
                .overlay(RoundedRectangle(cornerRadius: 16).stroke(BL.border, lineWidth: 1))
                .clipShape(RoundedRectangle(cornerRadius: 16))
                .onChange(of: logLines.count) { _, _ in
                    if let last = logLines.indices.last {
                        withAnimation(reduceMotion ? nil : BL.spring) { proxy.scrollTo(last, anchor: .bottom) }
                    }
                }
            }
        }
    }

    private var diagnostics: some View {
        HStack(spacing: 12) {
            diagButton("KRW POC") { runDiag(remoteCall: false) }
            diagButton("REMOTECALL") { runDiag(remoteCall: true) }
        }
    }

    private func diagButton(_ title: String, action: @escaping () -> Void) -> some View {
        Button(title, action: action)
            .font(BL.monoSmall.weight(.semibold)).tracking(1)
            .foregroundStyle(BL.muted)
            .frame(maxWidth: .infinity, minHeight: 46)
            .background(Color.clear)
            .overlay(RoundedRectangle(cornerRadius: 10).stroke(BL.border, lineWidth: 1))
            .clipShape(RoundedRectangle(cornerRadius: 10))
            .disabled(running)
            .opacity(running && phase != .running ? 0.5 : 1)
    }

    // MARK: Actions

    private func withAnimationExt(_ body: @escaping () -> Void) {
        if reduceMotion { body() } else { withAnimation(BL.spring) { body() } }
    }

    private func loadLedger() {
        targets = BLTargetLedger().map { entry in
            BLTarget(id: entry["path"] ?? "", path: entry["path"] ?? "",
                     owner: entry["owner"] ?? "?", note: entry["note"] ?? "")
        }
    }

    private func appendLog(_ line: String) {
        logLines.append(line)
        if logLines.count > 240 { logLines.removeFirst(logLines.count - 240) }
    }

    private func startWipe() {
        guard !running else { return }
        for index in targets.indices where targets[index].state != .dead {
            targets[index].state = .live
            targets[index].detail = ""
        }
        withAnimationExt { phase = .running }
        UIApplication.shared.isIdleTimerDisabled = true
        appendLog("full reboot before this run? upstream asks for one — a stale carrier fails closed, never silently.")
        BlacklistRunWipe({ event in
            DispatchQueue.main.async { handleWipeEvent(event) }
        }, { _ in
            DispatchQueue.main.async {
                UIApplication.shared.isIdleTimerDisabled = false
                withAnimationExt { phase = .finished }
            }
        })
    }

    private func handleWipeEvent(_ event: [String: Any]) {
        let type = event["type"] as? String ?? ""
        if type == "log", let line = event["line"] as? String {
            appendLog(line)
            return
        }
        guard type == "target", let path = event["path"] as? String,
              let stateRaw = event["state"] as? String,
              let index = targets.firstIndex(where: { $0.id == path }) else { return }
        let state: BLTargetState
        switch stateRaw {
        case "dead": state = .dead
        case "denied": state = .denied
        case "failed": state = .failed
        case "running": state = .running
        default: state = .live
        }
        withAnimationExt {
            targets[index].state = state
            if let detail = event["line"] as? String, !detail.isEmpty { targets[index].detail = detail }
        }
    }

    private func automatic(_ argument: String) -> Bool { CommandLine.arguments.contains(argument) }

    private func runDiag(remoteCall: Bool) {
        guard !running else { return }
        runningDiag = true
        UIApplication.shared.isIdleTimerDisabled = true
        appendLog(remoteCall ? "diagnostic: RemoteCall into SpringBoard…" : "diagnostic: KRW proof-of-concept…")
        DemoRun(remoteCall) { success in
            DispatchQueue.main.async {
                runningDiag = false
                UIApplication.shared.isIdleTimerDisabled = false
                appendLog(success ? (remoteCall ? "diagnostic: RemoteCall complete." : "diagnostic: KRW pass.") : "diagnostic: failed — see console/KRW log.")
                let automaticRun = automatic("--auto-run") || automatic("--krw-only")
                if !success { if automaticRun { exit(1) }; return }
                if !remoteCall { if automatic("--krw-only") { exit(0) }; return }
                DispatchQueue.main.asyncAfter(deadline: .now() + 1) {
                    UIApplication.shared.perform(NSSelectorFromString("suspend"))
                    DispatchQueue.main.asyncAfter(deadline: .now() + 0.5) { exit(0) }
                }
            }
        }
    }
}
