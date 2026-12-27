import Foundation
import GBCodec

/// Device-side OTA (IF-12) callbacks. All closures run on the server queue.
public struct GBOTACallbacks {
    /// Returns the device's current firmware version for 0x64; nil or an
    /// invalid/empty version is answered with `NOT_SUPPORTED`.
    public var currentVersion: (() -> String?)?
    /// Handles a 0x66 Upgrade command. The server generates the non-zero
    /// `jobID` and passes it to the callback; the returned `retCode` and
    /// `decision` are sent back in 0x67 (ready values > 2 are normalized to 0).
    public var upgradeRequest: ((_ jobID: UInt32, _ request: GBOTAUpgradeRequest) -> (retCode: UInt8, decision: GBOTAUpgradeDecision))?
    /// Returns the task status for 0x6D; returning nil answers
    /// `ERR_OTA_JOB_NOT_FOUND`. When nil the server uses its internal state.
    public var queryStatus: (() -> GBOTAStatus?)?
    /// Invoked when the controller answers a 0x62 AvailableUpdateReq with a
    /// matching 0x63 AvailableUpdateRsp.
    public var availableResult: ((_ retCode: UInt8) -> Void)?

    public init(
        currentVersion: (() -> String?)? = nil,
        upgradeRequest: ((_ jobID: UInt32, _ request: GBOTAUpgradeRequest) -> (retCode: UInt8, decision: GBOTAUpgradeDecision))? = nil,
        queryStatus: (() -> GBOTAStatus?)? = nil,
        availableResult: ((_ retCode: UInt8) -> Void)? = nil
    ) {
        self.currentVersion = currentVersion
        self.upgradeRequest = upgradeRequest
        self.queryStatus = queryStatus
        self.availableResult = availableResult
    }
}

/// Internal IF-12 OTA server state (mirrors `gb_ota_server_state`).
struct GBOTAServerState {
    var callbacks = GBOTACallbacks()
    var nextTxid: UInt8 = 0
    var availablePending = false
    var availableTxid: UInt8 = 0
    var hasTask = false
    var jobID: UInt32 = 0
    var newVersion = ""
    var progress: UInt8 = 0
    var hasUpgradeStatus = false
    var upgradeStatus: UInt8 = 0
    var hasErrno = false
    var errnoCode: UInt16 = 0
    var progressPending = false
    var resultPending = false
}

extension GBDeviceServer {
    // MARK: - Callback registration / status APIs

    /// Registers (or clears) the IF-12 OTA callbacks.
    public func setOTACallbacks(_ callbacks: GBOTACallbacks?) {
        performOnQueue {
            ota.callbacks = callbacks ?? GBOTACallbacks()
        }
    }

    /// Restores OTA task status without transmitting a 0x6C report.
    public func setOTAStatus(_ status: GBOTAStatus) {
        performOnQueue {
            ota.hasTask = status.hasTask
            ota.jobID = status.jobID
            ota.newVersion = GBOTACodec.truncateUTF8(status.newVersion, maxBytes: GBOTALimits.versionMaxLength)
            ota.progress = min(status.progress, GBOTALimits.progressMax)
            ota.hasUpgradeStatus = status.hasUpgradeStatus
            ota.upgradeStatus = status.upgradeStatus
            ota.hasErrno = status.hasErrno
            ota.errnoCode = status.errnoCode
            ota.progressPending = false
            ota.resultPending = false
        }
    }

    /// Returns the internal OTA status, or nil when there is neither a task
    /// nor an upgrade result.
    public func getOTAStatus() -> GBOTAStatus? {
        performOnQueue { internalOTAStatus() }
    }

    // MARK: - 0x62 / 0x63 Available update

    /// Reports an available update to every active read-permission session via
    /// 0x62. Returns true when at least one session received it; only then is
    /// the pending 0x63 transaction armed.
    @discardableResult
    public func reportOTAAvailable(
        hasUpdate: Bool,
        newVersion: String? = nil,
        releaseNote: String? = nil
    ) -> Bool {
        performOnQueue {
            let versionBytes = (hasUpdate ? (newVersion.map { Data($0.utf8) }) : nil) ?? Data()
            let noteBytes = releaseNote.map { Data($0.utf8) } ?? Data()
            if hasUpdate && (versionBytes.isEmpty || versionBytes.count > GBOTALimits.versionMaxLength) {
                log(.warning, "OTA", "0x62 上报缺少或非法 NewVersion")
                return false
            }
            if noteBytes.count > GBOTALimits.releaseNoteMaxLength {
                return false
            }
            let txid = nextOTATxID()
            var payload = Data([
                GBOpCode.otaAvailableRequest,
                txid,
                hasUpdate ? 1 : 0,
            ])
            if hasUpdate {
                GBOTACodec.appendTLV(to: &payload, tag: GBOTAAvailableTag.newVersion.rawValue, value: versionBytes)
            }
            if !noteBytes.isEmpty {
                GBOTACodec.appendTLV(to: &payload, tag: GBOTAAvailableTag.releaseNote.rawValue, value: noteBytes)
            }
            let sentCount = sendToReadSessions(payload)
            if sentCount > 0 {
                ota.availablePending = true
                ota.availableTxid = txid
            }
            let detail = "HasUpdate \(hasUpdate ? 1 : 0)，TxID \(txid)，发送 \(sentCount)"
            log(
                sentCount > 0 ? .info : .warning,
                "OTA",
                sentCount > 0 ? "已上报可升级版本信息" : "无可用的读权限会话，未发送 0x62",
                detail
            )
            return sentCount > 0
        }
    }

    func handleOTAAvailableResponse(data: Data, context: IncomingContext) {
        guard data.count >= 2 else {
            log(.warning, "OTA", "0x63 响应格式错误", "", peer: context.peer)
            return
        }
        let start = data.startIndex
        let txid = data[start]
        let retCode = data[start + 1]
        let detail = "TxID \(txid)，RetCode \(retCode)"
        guard ota.availablePending, ota.availableTxid == txid else {
            log(.debug, "OTA", "忽略未匹配的 0x63 响应", detail, peer: context.peer)
            return
        }
        ota.availablePending = false
        log(.info, "OTA", "收到可升级版本上报响应 0x63", detail, peer: context.peer)
        ota.callbacks.availableResult?(retCode)
    }

    // MARK: - 0x64 / 0x65 Current version

    func handleOTAVersionRequest(data: Data, context: IncomingContext) {
        guard let session = context.session else { return }
        guard !data.isEmpty else {
            log(.warning, "OTA", "0x64 请求缺少 TxID", "", peer: context.peer)
            return
        }
        let txid = data[data.startIndex]
        var retCode = GBOTARetCode.success.rawValue
        var version = ""
        if !session.canRead {
            log(.warning, "OTA", "会话权限不足，拒绝 0x64", "", peer: context.peer)
            retCode = GBOTARetCode.unauthorized.rawValue
        } else if let provider = ota.callbacks.currentVersion {
            let raw = provider() ?? ""
            version = GBOTACodec.truncateUTF8(raw, maxBytes: GBOTALimits.versionMaxLength)
            if version.isEmpty {
                retCode = GBOTARetCode.notSupported.rawValue
            }
        } else {
            retCode = GBOTARetCode.notSupported.rawValue
        }

        var response = Data([txid, retCode])
        if retCode == GBOTARetCode.success.rawValue {
            GBOTACodec.appendTLV(
                to: &response,
                tag: GBOTAVersionResponseTag.currentVersion.rawValue,
                value: Data(version.utf8)
            )
        }
        _ = sendResponse(opcode: GBOpCode.otaVersionResponse, data: response, context: context)
        let detail = "TxID \(txid)，RetCode \(retCode)"
        log(
            retCode == GBOTARetCode.success.rawValue ? .info : .warning,
            "OTA",
            "回复读取当前软件版本",
            detail,
            peer: context.peer
        )
    }

    // MARK: - 0x66 / 0x67 Upgrade command

    func handleOTAUpgradeRequest(data: Data, context: IncomingContext) {
        guard let session = context.session else { return }
        guard !data.isEmpty else {
            log(.warning, "OTA", "0x66 请求缺少 TxID", "", peer: context.peer)
            return
        }
        let txid = data[data.startIndex]
        guard session.canControl else {
            log(.warning, "OTA", "会话权限不足，拒绝 0x66", "", peer: context.peer)
            sendOTAUpgradeResponse(txid: txid, retCode: GBOTARetCode.unauthorized.rawValue, context: context)
            return
        }

        let tlvBody = Data(data.dropFirst())
        let request: GBOTAUpgradeRequest
        do {
            request = try GBOTAUpgradeRequest.decode(tlvBody)
        } catch {
            let otaError = error as? GBOTAError
            let parseCode = otaError?.retCode ?? GBOTARetCode.missingParam.rawValue
            if case .nonHTTPSURL = otaError {
                log(.warning, "OTA", "0x66 下载地址不是 HTTPS，拒绝")
            }
            log(.warning, "OTA", "0x66 升级指令参数非法", "TxID \(txid)，RetCode \(parseCode)", peer: context.peer)
            sendOTAUpgradeResponse(txid: txid, retCode: parseCode, context: context)
            return
        }

        guard let callback = ota.callbacks.upgradeRequest else {
            sendOTAUpgradeResponse(txid: txid, retCode: GBOTARetCode.notSupported.rawValue, context: context)
            return
        }

        let jobID = nextOTAJobID()
        let reply = callback(jobID, request)
        let retCode = reply.retCode
        var decision = reply.decision
        var ready = retCode == GBOTARetCode.success.rawValue ? decision.upgradeReady : GBOTAReadyState.no.rawValue
        if ready > GBOTAReadyState.delay.rawValue {
            ready = GBOTAReadyState.no.rawValue
        }
        decision.upgradeReady = ready
        decision.reason = GBOTACodec.truncateUTF8(decision.reason, maxBytes: GBOTALimits.reasonMaxLength)

        if retCode == GBOTARetCode.success.rawValue && ready == GBOTAReadyState.now.rawValue {
            ota.hasTask = true
            ota.jobID = jobID
            ota.newVersion = GBOTACodec.truncateUTF8(
                request.newVersion ?? "",
                maxBytes: GBOTALimits.versionMaxLength
            )
            ota.progress = 0
            ota.hasUpgradeStatus = false
            ota.upgradeStatus = 0
            ota.hasErrno = false
            ota.errnoCode = 0
            ota.progressPending = false
            ota.resultPending = false
        }

        let readyForLog = retCode == GBOTARetCode.success.rawValue && ready == GBOTAReadyState.now.rawValue
        let detail = "TxID \(txid)，RetCode \(retCode)，Ready \(ready)，JobID \(readyForLog ? jobID : 0)"
        log(
            retCode == GBOTARetCode.success.rawValue ? .info : .warning,
            "OTA",
            "回复升级指令 0x67",
            detail,
            peer: context.peer
        )
        sendOTAUpgradeResponse(
            txid: txid,
            retCode: retCode,
            decision: retCode == GBOTARetCode.success.rawValue ? decision : nil,
            responseJobID: readyForLog ? jobID : nil,
            context: context
        )
    }

    private func sendOTAUpgradeResponse(
        txid: UInt8,
        retCode: UInt8,
        decision: GBOTAUpgradeDecision? = nil,
        responseJobID: UInt32? = nil,
        context: IncomingContext
    ) {
        var response = Data([txid, retCode])
        if retCode == GBOTARetCode.success.rawValue, let decision {
            let ready = min(decision.upgradeReady, GBOTAReadyState.delay.rawValue)
            GBOTACodec.appendTLV(to: &response, tag: GBOTAUpgradeResponseTag.upgradeReady.rawValue, value: Data([ready]))
            if ready == GBOTAReadyState.now.rawValue, let responseJobID {
                var value = Data()
                value.appendLE(responseJobID)
                GBOTACodec.appendTLV(to: &response, tag: GBOTAUpgradeResponseTag.jobID.rawValue, value: value)
            } else if ready == GBOTAReadyState.delay.rawValue {
                var value = Data()
                value.appendLE(decision.delaySeconds)
                GBOTACodec.appendTLV(to: &response, tag: GBOTAUpgradeResponseTag.delaySeconds.rawValue, value: value)
            }
            let reason = GBOTACodec.truncateUTF8(decision.reason, maxBytes: GBOTALimits.reasonMaxLength)
            if !reason.isEmpty {
                GBOTACodec.appendTLV(to: &response, tag: GBOTAUpgradeResponseTag.reason.rawValue, value: Data(reason.utf8))
            }
        }
        _ = sendResponse(opcode: GBOpCode.otaUpgradeResponse, data: response, context: context)
    }

    // MARK: - 0x68/0x69, 0x6A/0x6B Path A replies

    func handleOTAStartRequest(data: Data, context: IncomingContext) {
        guard let session = context.session else { return }
        guard !data.isEmpty else {
            log(.warning, "OTA", "0x68 请求缺少 TxID", "", peer: context.peer)
            return
        }
        let txid = data[data.startIndex]
        let retCode = session.canControl ? GBOTARetCode.notSupported.rawValue : GBOTARetCode.unauthorized.rawValue
        var response = Data([txid, retCode])
        response.append(configuration.did)
        response.append(1)
        _ = sendResponse(opcode: GBOpCode.otaStartResponse, data: response, context: context)
        log(.warning, "OTA", "路径 A 设备不支持 0x68", "TxID \(txid)，RetCode \(retCode)", peer: context.peer)
    }

    func handleOTATransferRequest(data: Data, context: IncomingContext) {
        guard let session = context.session else { return }
        guard !data.isEmpty else {
            log(.warning, "OTA", "0x6A 请求缺少 TxID", "", peer: context.peer)
            return
        }
        let txid = data[data.startIndex]
        let retCode = session.canControl ? GBOTARetCode.notSupported.rawValue : GBOTARetCode.unauthorized.rawValue
        var response = Data([txid, retCode])
        response.append(configuration.did)
        response.appendLE(UInt32(0))
        response.appendLE(UInt32(0))
        _ = sendResponse(opcode: GBOpCode.otaTransferResponse, data: response, context: context)
        log(.warning, "OTA", "路径 A 设备不支持 0x6A", "TxID \(txid)，RetCode \(retCode)", peer: context.peer)
    }

    // MARK: - 0x6D / 0x6E Status query

    func handleOTAStatusRequest(data: Data, context: IncomingContext) {
        guard let session = context.session else { return }
        guard !data.isEmpty else {
            log(.warning, "OTA", "0x6D 请求缺少 TxID", "", peer: context.peer)
            return
        }
        let txid = data[data.startIndex]
        var retCode = GBOTARetCode.success.rawValue
        var status = GBOTAStatus()
        if !session.canRead {
            retCode = GBOTARetCode.unauthorized.rawValue
        } else {
            let queried: GBOTAStatus?
            if let queryStatus = ota.callbacks.queryStatus {
                queried = queryStatus()
            } else {
                queried = internalOTAStatus()
            }
            if let queried {
                status = queried.normalized
                if status.progress > GBOTALimits.progressMax {
                    status.progress = GBOTALimits.progressMax
                }
                status.newVersion = GBOTACodec.truncateUTF8(
                    status.newVersion,
                    maxBytes: GBOTALimits.versionMaxLength
                )
            } else {
                status = GBOTAStatus()
                retCode = GBOTARetCode.jobNotFound.rawValue
            }
        }

        var response = Data([txid, retCode])
        response.append(configuration.did)
        response.append(retCode == GBOTARetCode.success.rawValue ? status.progress : 0)
        if retCode == GBOTARetCode.success.rawValue {
            if status.hasUpgradeStatus {
                GBOTACodec.appendTLV(to: &response, tag: GBOTAStatusTag.upgradeStatus.rawValue, value: Data([status.upgradeStatus]))
            }
            if status.hasTask && status.jobID != 0 {
                var value = Data()
                value.appendLE(status.jobID)
                GBOTACodec.appendTLV(to: &response, tag: GBOTAStatusTag.jobID.rawValue, value: value)
            }
            if status.hasUpgradeStatus,
               status.upgradeStatus == GBOTAUpgradeStatus.failed.rawValue,
               status.hasErrno {
                var value = Data()
                value.appendLE(status.errnoCode)
                GBOTACodec.appendTLV(to: &response, tag: GBOTAStatusTag.errno.rawValue, value: value)
            }
            let versionBytes = Data(status.newVersion.utf8)
            if status.hasUpgradeStatus,
               status.upgradeStatus == GBOTAUpgradeStatus.success.rawValue,
               !versionBytes.isEmpty {
                GBOTACodec.appendTLV(
                    to: &response,
                    tag: GBOTAStatusTag.newVersion.rawValue,
                    value: Data(versionBytes.prefix(GBOTALimits.versionMaxLength))
                )
            }
        }
        _ = sendResponse(opcode: GBOpCode.otaStatusResponse, data: response, context: context)
        let progress = retCode == GBOTARetCode.success.rawValue ? status.progress : 0
        log(.info, "OTA", "回复进度及升级状态查询 0x6E", "TxID \(txid)，RetCode \(retCode)，Progress \(progress)", peer: context.peer)
    }

    // MARK: - 0x6C Progress / result reports

    /// Reports non-final upgrade progress via 0x6C to every active
    /// read-permission session. Progress is clamped to 100. When no read
    /// session exists the latest progress is queued until one is established.
    @discardableResult
    public func reportOTAProgress(_ progress: UInt8) -> Bool {
        performOnQueue {
            ota.progress = min(progress, GBOTALimits.progressMax)
            let payload = buildOTAProgressPayload(final: false)
            let sentCount = sendToReadSessions(payload)
            ota.progressPending = sentCount == 0
            let detail = "Progress \(ota.progress)，发送 \(sentCount)"
            log(
                sentCount > 0 ? .info : .debug,
                "OTA",
                sentCount > 0 ? "已上报升级进度 0x6C" : "无读权限会话，0x6C 进度待发送",
                detail
            )
            return sentCount > 0
        }
    }

    /// Reports the final upgrade result (success or failure) via 0x6C.
    /// On success a non-empty `newVersion` is required; when the internal
    /// version is still empty the call logs a warning and returns false
    /// without reporting.
    @discardableResult
    public func reportOTAResult(success: Bool, errnoCode: UInt16 = 0, newVersion: String? = nil) -> Bool {
        performOnQueue {
            if success {
                if let newVersion, !newVersion.isEmpty {
                    ota.newVersion = GBOTACodec.truncateUTF8(newVersion, maxBytes: GBOTALimits.versionMaxLength)
                }
                if ota.newVersion.isEmpty {
                    log(.warning, "OTA", "成功结果缺少 NewVersion，未上报 0x6C")
                    return false
                }
                ota.progress = GBOTALimits.progressMax
                ota.hasUpgradeStatus = true
                ota.upgradeStatus = GBOTAUpgradeStatus.success.rawValue
                ota.hasErrno = false
                ota.errnoCode = 0
            } else {
                ota.hasUpgradeStatus = true
                ota.upgradeStatus = GBOTAUpgradeStatus.failed.rawValue
                ota.hasErrno = true
                ota.errnoCode = errnoCode
            }
            let payload = buildOTAProgressPayload(final: true)
            let sentCount = sendToReadSessions(payload)
            ota.resultPending = sentCount == 0
            if sentCount > 0 {
                ota.progressPending = false
            }
            let detail = "Progress \(ota.progress)，Status \(ota.upgradeStatus)，Errno \(success ? 0 : errnoCode)，发送 \(sentCount)"
            log(
                sentCount > 0 ? .info : .debug,
                "OTA",
                sentCount > 0 ? "已上报升级最终结果 0x6C" : "无读权限会话，0x6C 最终结果待发送",
                detail
            )
            return sentCount > 0
        }
    }

    /// Flushes a pending 0x6C final result or progress report when a new
    /// read-permission session becomes active (mirrors the C session hook).
    func otaOnSessionEstablished(_ session: SessionState) {
        guard !session.closed, session.canRead else { return }
        let finalReport = ota.resultPending
        if !finalReport && !ota.progressPending { return }
        let payload = buildOTAProgressPayload(final: finalReport)
        guard sendEncrypted(payload, session: session) else { return }
        if finalReport {
            ota.resultPending = false
            ota.progressPending = false
            log(.info, "OTA", "已补报升级最终结果 0x6C", "", peer: session.peer)
        } else {
            ota.progressPending = false
            log(.info, "OTA", "已补报升级进度 0x6C", "", peer: session.peer)
        }
    }

    // MARK: - OTA helpers

    private func internalOTAStatus() -> GBOTAStatus? {
        let status = GBOTAStatus(
            hasTask: ota.hasTask,
            jobID: ota.jobID,
            newVersion: ota.newVersion,
            progress: ota.progress,
            hasUpgradeStatus: ota.hasUpgradeStatus,
            upgradeStatus: ota.upgradeStatus,
            hasErrno: ota.hasErrno,
            errnoCode: ota.errnoCode
        ).normalized
        return (status.hasTask || status.hasUpgradeStatus) ? status : nil
    }

    private func nextOTATxID() -> UInt8 {
        var txid = ota.nextTxid
        if txid == 0 { txid = 1 }
        ota.nextTxid = txid == 255 ? 1 : txid &+ 1
        return txid
    }

    private func nextOTAJobID() -> UInt32 {
        for _ in 0..<16 {
            let bytes = randomBytes(4)
            guard bytes.count >= 4 else { continue }
            let start = bytes.startIndex
            var candidate = UInt32(bytes[start])
                | (UInt32(bytes[start + 1]) << 8)
                | (UInt32(bytes[start + 2]) << 16)
                | (UInt32(bytes[start + 3]) << 24)
            if candidate == 0 { continue }
            if ota.hasTask && candidate == ota.jobID { continue }
            return candidate
        }
        var fallback = ota.jobID &+ 1
        if fallback == 0 { fallback = 1 }
        return fallback
    }

    private func buildOTAProgressPayload(final: Bool) -> Data {
        var payload = Data([GBOpCode.otaProgressReport, min(ota.progress, GBOTALimits.progressMax)])
        if final && ota.hasUpgradeStatus {
            GBOTACodec.appendTLV(to: &payload, tag: GBOTAStatusTag.upgradeStatus.rawValue, value: Data([ota.upgradeStatus]))
        }
        if ota.hasTask && ota.jobID != 0 {
            var value = Data()
            value.appendLE(ota.jobID)
            GBOTACodec.appendTLV(to: &payload, tag: GBOTAStatusTag.jobID.rawValue, value: value)
        }
        if final && ota.hasUpgradeStatus {
            if ota.upgradeStatus == GBOTAUpgradeStatus.failed.rawValue && ota.hasErrno {
                var value = Data()
                value.appendLE(ota.errnoCode)
                GBOTACodec.appendTLV(to: &payload, tag: GBOTAStatusTag.errno.rawValue, value: value)
            }
            let versionBytes = Data(ota.newVersion.utf8)
            if ota.upgradeStatus == GBOTAUpgradeStatus.success.rawValue && !versionBytes.isEmpty {
                GBOTACodec.appendTLV(
                    to: &payload,
                    tag: GBOTAStatusTag.newVersion.rawValue,
                    value: Data(versionBytes.prefix(GBOTALimits.versionMaxLength))
                )
            }
        }
        return payload
    }

    private func sendToReadSessions(_ payload: Data) -> Int {
        var sentCount = 0
        for session in sessions.values where !session.closed && session.canRead {
            if sendEncrypted(payload, session: session) {
                sentCount += 1
            }
        }
        return sentCount
    }
}
