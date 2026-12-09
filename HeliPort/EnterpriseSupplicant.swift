//
//  EnterpriseSupplicant.swift
//  HeliPort
//
//  WPA/WPA2-Enterprise (802.1X) support. itlwm.kext only does the EAPOL-Key
//  handshake; the EAP login (PEAP/TTLS) is done by the bundled `itlwm-eapd`
//  helper, which hands the resulting PMK back to the kext.
//

/*
 * This program and the accompanying materials are licensed and made available
 * under the terms and conditions of the The 3-Clause BSD License
 * which accompanies this distribution. The full text of the license may be found at
 * https://opensource.org/licenses/BSD-3-Clause
 */

import AppKit

final class EnterpriseSupplicant {
    static let shared = EnterpriseSupplicant()

    static let enterpriseSecurityModes = [
        ITL80211_SECURITY_WPA2_ENTERPRISE,
        ITL80211_SECURITY_WPA_ENTERPRISE_MIXED,
        ITL80211_SECURITY_WPA_ENTERPRISE
    ]

    private static let helperName = "itlwm-eapd"
    private static let authTimeout: TimeInterval = 75
    private static let maxReconnects = 3

    private let lock = NSLock()
    private var process: Process?
    private var reconnects = 0
    private var generation = 0   // bumped by every connect(), so an older attempt can tell it was replaced

    private init() {}

    static var helperURL: URL? {
        let candidates = [
            Bundle.main.url(forAuxiliaryExecutable: helperName),
            URL(fileURLWithPath: "/usr/local/bin/\(helperName)")
        ]
        return candidates.compactMap { $0 }.first { FileManager.default.isExecutableFile(atPath: $0.path) }
    }

    /// Stops the running EAP session, if any.
    func stop() {
        lock.lock()
        let running = process
        process = nil
        lock.unlock()
        running?.terminate()
    }

    private enum HelperResult {
        case success
        case failure(String)
        case certificate(sha256: String, subject: String)
    }

    /// Starts itlwm-eapd with `config` and waits for its verdict. `keepRunning` leaves the
    /// helper alive after SUCCESS (it renews the session); otherwise it is stopped.
    private func runHelper(_ helper: URL, config: String) -> (HelperResult, Process) {
        let task = Process()
        task.executableURL = helper
        let stdin = Pipe()
        let stdout = Pipe()
        task.standardInput = stdin
        task.standardOutput = stdout
        task.standardError = FileHandle.nullDevice

        let done = DispatchSemaphore(value: 0)
        let state = NSLock()
        var lastStatus = ""
        var result: HelperResult?

        func finish(_ value: HelperResult) {
            state.lock(); defer { state.unlock() }
            guard result == nil else { return }
            result = value
            done.signal()
        }
        func failure() -> HelperResult {
            .failure(lastStatus.isEmpty ? NSLocalizedString("Authentication failed.") : lastStatus)
        }

        var buffer = Data()
        stdout.fileHandleForReading.readabilityHandler = { handle in
            let chunk = handle.availableData
            guard !chunk.isEmpty else { return }
            buffer.append(chunk)
            while let nl = buffer.firstIndex(of: 0x0A) {
                let line = String(decoding: buffer[buffer.startIndex..<nl], as: UTF8.self)
                buffer.removeSubrange(buffer.startIndex...nl)
                if line.hasPrefix("STATUS ") {
                    lastStatus = String(line.dropFirst(7))
                    Log.debug("eapd: \(lastStatus)")
                } else if line.hasPrefix("CERT ") {
                    let parts = line.dropFirst(5).split(separator: " ", maxSplits: 1, omittingEmptySubsequences: false)
                    finish(.certificate(sha256: String(parts[0]), subject: parts.count > 1 ? String(parts[1]) : ""))
                } else if line == "SUCCESS" {
                    finish(.success)
                } else if line == "FAILURE" || line == "TIMEOUT" {
                    finish(failure())
                }
            }
        }
        task.terminationHandler = { _ in
            // give the readability handler a moment to deliver the last line
            DispatchQueue.global().asyncAfter(deadline: .now() + 0.3) { finish(failure()) }
        }

        do {
            try task.run()
        } catch {
            return (.failure(error.localizedDescription), task)
        }
        lock.lock(); process = task; lock.unlock()

        stdin.fileHandleForWriting.write(Data(config.utf8))
        stdin.fileHandleForWriting.closeFile()

        if done.wait(timeout: .now() + Self.authTimeout) == .timedOut {
            finish(.failure(NSLocalizedString("Authentication timed out.") + (lastStatus.isEmpty ? "" : " (" + lastStatus + ")")))
        }
        state.lock(); defer { state.unlock() }
        return (result ?? failure(), task)
    }

    private func baseConfig(_ auth: NetworkAuth) -> String {
        var config = "method=\(auth.eapMethod ?? "PEAP")\nidentity=\(auth.username)\nphase2=auth=MSCHAPV2\n"
        if let ca = auth.caCertPath, !ca.isEmpty {
            config += "ca_cert=\(ca)\n"
        }
        if let pin = auth.pinnedCertSHA256, !pin.isEmpty {
            config += "pin_sha256=\(pin)\n"
        }
        return config
    }

    /// Joins `network` and authenticates. Blocks, call it from a background queue.
    /// Returns nil on success, otherwise a message for the user. When the user has not
    /// configured a CA certificate, the server certificate is shown once and then pinned
    /// (`network.auth.pinnedCertSHA256`), like the system does on other devices.
    func connect(_ network: NetworkInfo) -> String? {
        stop()
        lock.lock(); generation += 1; let gen = generation; lock.unlock()
        // An empty message means this attempt was replaced by a newer one: nothing to report.
        func superseded() -> Bool { lock.lock(); defer { lock.unlock() }; return gen != generation }

        guard let helper = Self.helperURL else {
            return NSLocalizedString("itlwm-eapd helper not found. See eapd/build.sh and copy it to /usr/local/bin.")
        }
        guard eap_supported() else {
            return NSLocalizedString("The loaded itlwm.kext has no WPA-Enterprise support. Update it.")
        }
        let auth = network.auth
        guard !auth.username.isEmpty, !auth.password.isEmpty else {
            return NSLocalizedString("Username and password are required.")
        }
        guard join_ssid_8021x(network.ssid) == KERN_SUCCESS else {
            return NSLocalizedString("Cannot join the network.")
        }

        let hasCA = !(auth.caCertPath ?? "").isEmpty
        if !hasCA && (auth.pinnedCertSHA256 ?? "").isEmpty {
            // First connection: learn the server certificate without sending the password.
            let (probe, _) = runHelper(helper, config: baseConfig(auth) + "probe=1\ngo\n")
            if superseded() { return "" }
            stop()
            switch probe {
            case .certificate(let sha256, let subject):
                var trusted = false
                DispatchQueue.main.sync { trusted = Self.askTrust(ssid: network.ssid, subject: subject, sha256: sha256) }
                guard trusted else {
                    return NSLocalizedString("Server certificate not trusted.")
                }
                auth.pinnedCertSHA256 = sha256
            case .failure(let message):
                return message
            case .success:
                return NSLocalizedString("Authentication failed.")
            }
            // start over with a clean association
            guard join_ssid_8021x(network.ssid) == KERN_SUCCESS else {
                return NSLocalizedString("Cannot join the network.")
            }
        }

        let (result, task) = runHelper(helper, config: baseConfig(auth) + "password=\(auth.password)\ngo\n")
        if superseded() { return "" }
        switch result {
        case .failure(let message):
            stop()
            return message
        case .certificate:
            stop()
            return NSLocalizedString("Authentication failed.")
        case .success:
            break
        }

        // Authenticated. If the helper dies later (link lost, roam), join again.
        task.terminationHandler = { [weak self] _ in
            guard let self = self else { return }
            self.lock.lock()
            let wasCurrent = self.process === task
            self.lock.unlock()
            guard wasCurrent else { return }
            self.reconnects += 1
            guard self.reconnects <= Self.maxReconnects else {
                Log.error("Enterprise session lost, giving up on \(network.ssid)")
                return
            }
            Log.debug("Enterprise session lost, reconnecting to \(network.ssid)")
            DispatchQueue.global().asyncAfter(deadline: .now() + 3) {
                if let error = self.connect(network) {
                    Log.error("Enterprise reconnect failed: \(error)")
                } else {
                    self.reconnects = 0
                }
            }
        }
        reconnects = 0
        return nil
    }

    private static func askTrust(ssid: String, subject: String, sha256: String) -> Bool {
        let alert = NSAlert()
        alert.messageText = String(format: NSLocalizedString("Trust the server of “%@”?"), ssid)
        alert.informativeText = String(format: NSLocalizedString(
            "The network presents this certificate. It will be remembered; if it changes later, the connection is refused.\n\n%@\n\nSHA-256:\n%@"),
            subject, sha256)
        alert.addButton(withTitle: NSLocalizedString("Trust"))
        alert.addButton(withTitle: NSLocalizedString("Cancel"))
        return alert.runModal() == .alertFirstButtonReturn
    }

    /// Asks for the credentials of an enterprise network. Must run on the main thread.
    static func promptCredentials(for network: NetworkInfo) -> NetworkAuth? {
        let alert = NSAlert()
        alert.messageText = String(format: NSLocalizedString("Enter the credentials for “%@”"), network.ssid)
        alert.informativeText = NSLocalizedString(
            "WPA Enterprise. Without a CA certificate you will be asked to trust the server certificate on first connection.")
        alert.addButton(withTitle: NSLocalizedString("Join"))
        alert.addButton(withTitle: NSLocalizedString("Cancel"))

        let method = NSPopUpButton(frame: NSRect(x: 0, y: 96, width: 300, height: 24))
        method.addItems(withTitles: ["PEAP (MSCHAPv2)", "TTLS (MSCHAPv2)"])
        let user = NSTextField(frame: NSRect(x: 0, y: 64, width: 300, height: 24))
        user.placeholderString = NSLocalizedString("Username")
        let pass = NSSecureTextField(frame: NSRect(x: 0, y: 32, width: 300, height: 24))
        pass.placeholderString = NSLocalizedString("Password")
        let ca = NSTextField(frame: NSRect(x: 0, y: 0, width: 300, height: 24))
        ca.placeholderString = NSLocalizedString("CA certificate .pem path (optional)")

        let box = NSView(frame: NSRect(x: 0, y: 0, width: 300, height: 120))
        [method, user, pass, ca].forEach { box.addSubview($0) }
        alert.accessoryView = box
        alert.window.initialFirstResponder = user

        guard alert.runModal() == .alertFirstButtonReturn,
              !user.stringValue.isEmpty, !pass.stringValue.isEmpty else {
            return nil
        }
        let auth = NetworkAuth()
        auth.security = network.auth.security
        auth.username = user.stringValue
        auth.password = pass.stringValue
        auth.eapMethod = method.indexOfSelectedItem == 1 ? "TTLS" : "PEAP"
        auth.caCertPath = ca.stringValue.isEmpty ? nil : (ca.stringValue as NSString).expandingTildeInPath
        return auth
    }
}
