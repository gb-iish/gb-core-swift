import Foundation
import GBCodec

/// OTA RetCode values (Part 1 §8.12).
public enum GBOTARetCode: UInt8, CaseIterable, Sendable, Equatable {
    case success = 0
    case missingParam = 11
    case vendorNotFound = 12
    case productNotFound = 13
    case resourceNotFound = 14
    case unauthorized = 15
    case serviceUnavailable = 16
    case internalError = 17
    case rejected = 18
    case jobNotFound = 19
    case contextMismatch = 20
    case offsetError = 21
    case packageError = 22
    case versionNotFound = 23
    case noUpdate = 24
    case inProgress = 25
    case deviceOffline = 26
    case bridgeSubnetFail = 27
    case lowBattery = 28
    case insufficientStorage = 29
    case hashMismatch = 30
    case downloadFail = 31
    case flashWriteFail = 32
    case verifyFail = 33
    case versionIncompatible = 34
    case aborted = 35
    case timeout = 36
    case notSupported = 37
    case busy = 38
}

/// Hash algorithm identifiers used by the Upgrade command (0x66).
public enum GBOTAHashAlgorithm: UInt8, CaseIterable, Sendable, Equatable {
    case sm3 = 1
    case sha256 = 2
}

/// Upgrade readiness value in the 0x67 response.
public enum GBOTAReadyState: UInt8, CaseIterable, Sendable, Equatable {
    case no = 0
    case now = 1
    case delay = 2
}

/// Upgrade result status carried by 0x6C / 0x6E.
public enum GBOTAUpgradeStatus: UInt8, CaseIterable, Sendable, Equatable {
    case success = 0
    case failed = 1
}

/// IF-12 OTA limits.
public enum GBOTALimits {
    public static let hashLength = 32
    public static let versionMaxLength = 64
    public static let urlMaxLength = 255
    public static let releaseNoteMaxLength = 255
    public static let extendMaxLength = 255
    public static let reasonMaxLength = 255
    public static let progressMax: UInt8 = 100
}

/// OTA TLV8 tags (Part 1 §8.12).
public enum GBOTAUpgradeTag: UInt8, Sendable {
    case size = 0x01
    case hash = 0x02
    case hashAlg = 0x03
    case currentVersion = 0x04
    case newVersion = 0x05
    case url = 0x06
    case releaseNote = 0x07
    case extend = 0x08
}

public enum GBOTAUpgradeResponseTag: UInt8, Sendable {
    case upgradeReady = 0x01
    case jobID = 0x02
    case delaySeconds = 0x03
    case reason = 0x04
}

public enum GBOTAStatusTag: UInt8, Sendable {
    case upgradeStatus = 0x01
    case jobID = 0x02
    case errno = 0x03
    case newVersion = 0x04
}

public enum GBOTAAvailableTag: UInt8, Sendable {
    case newVersion = 0x01
    case releaseNote = 0x02
}

public enum GBOTAVersionResponseTag: UInt8, Sendable {
    case currentVersion = 0x01
}

public enum GBOTAError: Error, Equatable, Sendable {
    case invalidRequest(String)
    case malformedRequest(String)
    case malformedResponse(String)
    case malformedReport(String)
    case unsupportedHashAlgorithm(UInt8)
    case nonHTTPSURL(String)

    /// Device-side RetCode used when rejecting a malformed 0x66 request.
    public var retCode: UInt8 {
        switch self {
        case .unsupportedHashAlgorithm:
            return GBOTARetCode.notSupported.rawValue
        case .invalidRequest, .malformedRequest, .malformedResponse, .malformedReport,
             .nonHTTPSURL:
            return GBOTARetCode.missingParam.rawValue
        }
    }
}

extension GBOTAError: LocalizedError {
    public var errorDescription: String? {
        switch self {
        case .invalidRequest(let reason): return "Invalid OTA request: \(reason)"
        case .malformedRequest(let reason): return "Malformed OTA request: \(reason)"
        case .malformedResponse(let reason): return "Malformed OTA response: \(reason)"
        case .malformedReport(let reason): return "Malformed OTA report: \(reason)"
        case .unsupportedHashAlgorithm(let alg):
            return "Unsupported OTA hash algorithm: \(alg)"
        case .nonHTTPSURL(let url):
            return "OTA download URL must start with https://: \(url)"
        }
    }
}

enum GBOTACodec {
    static func tlv(_ items: [(GBOTAUpgradeTag?, UInt8, Data)]) throws -> Data {
        var out = Data()
        for item in items {
            guard item.2.count <= Int(UInt8.max) else {
                throw GBOTAError.invalidRequest("TLV field length \(item.2.count) exceeds 255")
            }
            out.append(item.1)
            out.append(UInt8(item.2.count))
            out.append(item.2)
        }
        return out
    }

    static func appendTLV(to out: inout Data, tag: UInt8, value: Data) {
        out.append(tag)
        out.append(UInt8(value.count))
        out.append(value)
    }

    static func decodeTLV(_ data: Data, makeError: (String) -> GBOTAError) throws -> [TLV8Item] {
        guard !data.isEmpty else { return [] }
        do {
            return try TLV8Item.decode(data)
        } catch {
            throw makeError("TLV8 decode failed: \(error)")
        }
    }

    static func truncateUTF8(_ string: String, maxBytes: Int) -> String {
        let bytes = Array(string.utf8)
        guard bytes.count > maxBytes else { return string }
        return String(decoding: bytes.prefix(maxBytes), as: UTF8.self)
    }

    static func text(_ data: Data) -> String {
        String(decoding: data, as: UTF8.self)
    }
}

// MARK: - 0x66 Upgrade request

/// Upgrade command (0x66) payload after TxID: TLV8 with all fields optional.
public struct GBOTAUpgradeRequest: Equatable, Sendable {
    public var size: UInt32?
    public var hash: Data?
    /// Raw HashAlg value; valid values are 1 (SM3) and 2 (SHA256).
    public var hashAlgorithm: UInt8?
    public var currentVersion: String?
    public var newVersion: String?
    public var url: String?
    public var releaseNote: String?
    public var extend: Data?

    public init(
        size: UInt32? = nil,
        hash: Data? = nil,
        hashAlgorithm: UInt8? = nil,
        currentVersion: String? = nil,
        newVersion: String? = nil,
        url: String? = nil,
        releaseNote: String? = nil,
        extend: Data? = nil
    ) {
        self.size = size
        self.hash = hash
        self.hashAlgorithm = hashAlgorithm
        self.currentVersion = currentVersion
        self.newVersion = newVersion
        self.url = url
        self.releaseNote = releaseNote
        self.extend = extend
    }

    public var hashAlgorithmType: GBOTAHashAlgorithm? {
        hashAlgorithm.flatMap(GBOTAHashAlgorithm.init(rawValue:))
    }

    /// Encodes the TLV8 fields (caller prefixes TxID) in tag order 0x01...0x08.
    public func encode() throws -> Data {
        var items: [(GBOTAUpgradeTag?, UInt8, Data)] = []
        if let size {
            var value = Data()
            value.appendLE(size)
            items.append((.size, 0x01, value))
        }
        if let hash {
            guard hash.count == GBOTALimits.hashLength else {
                throw GBOTAError.invalidRequest("Hash must be 32 bytes (got \(hash.count))")
            }
            items.append((.hash, 0x02, hash))
        }
        if let hashAlgorithm {
            guard GBOTAHashAlgorithm(rawValue: hashAlgorithm) != nil else {
                throw GBOTAError.unsupportedHashAlgorithm(hashAlgorithm)
            }
            items.append((.hashAlg, 0x03, Data([hashAlgorithm])))
        }
        if let currentVersion {
            let bytes = Data(currentVersion.utf8)
            guard (1...GBOTALimits.versionMaxLength).contains(bytes.count) else {
                throw GBOTAError.invalidRequest("CurrentVersion must be 1...64 bytes (got \(bytes.count))")
            }
            items.append((.currentVersion, 0x04, bytes))
        }
        if let newVersion {
            let bytes = Data(newVersion.utf8)
            guard (1...GBOTALimits.versionMaxLength).contains(bytes.count) else {
                throw GBOTAError.invalidRequest("NewVersion must be 1...64 bytes (got \(bytes.count))")
            }
            items.append((.newVersion, 0x05, bytes))
        }
        if let url {
            let bytes = Data(url.utf8)
            guard (1...GBOTALimits.urlMaxLength).contains(bytes.count) else {
                throw GBOTAError.invalidRequest("Url must be 1...255 bytes (got \(bytes.count))")
            }
            guard url.hasPrefix("https://") else {
                throw GBOTAError.nonHTTPSURL(url)
            }
            items.append((.url, 0x06, bytes))
        }
        if let releaseNote {
            let bytes = Data(releaseNote.utf8)
            guard bytes.count <= GBOTALimits.releaseNoteMaxLength else {
                throw GBOTAError.invalidRequest("ReleaseNote must be at most 255 bytes (got \(bytes.count))")
            }
            items.append((.releaseNote, 0x07, bytes))
        }
        if let extend {
            guard extend.count <= GBOTALimits.extendMaxLength else {
                throw GBOTAError.invalidRequest("Extend must be at most 255 bytes (got \(extend.count))")
            }
            items.append((.extend, 0x08, extend))
        }
        return try GBOTACodec.tlv(items)
    }

    /// Decodes the TLV8 fields (without TxID) with the same strictness as the
    /// C device stack: unknown tags are ignored, duplicate known tags and
    /// invalid lengths/semantics fail with the corresponding RetCode.
    public static func decode(_ data: Data) throws -> GBOTAUpgradeRequest {
        let items = try GBOTACodec.decodeTLV(data) { GBOTAError.malformedRequest($0) }
        var request = GBOTAUpgradeRequest()
        var seen = Set<UInt8>()
        for item in items {
            guard let tag = GBOTAUpgradeTag(rawValue: item.tag) else { continue }
            guard !seen.contains(tag.rawValue) else {
                throw GBOTAError.malformedRequest("duplicate tag 0x\(String(format: "%02X", tag.rawValue))")
            }
            seen.insert(tag.rawValue)
            let value = item.value
            switch tag {
            case .size:
                guard value.count == 4 else {
                    throw GBOTAError.malformedRequest("Size must be 4 bytes")
                }
                var reader = ByteReader(value)
                request.size = try! reader.readUInt32LE()
            case .hash:
                guard value.count == GBOTALimits.hashLength else {
                    throw GBOTAError.malformedRequest("Hash must be 32 bytes")
                }
                request.hash = value
            case .hashAlg:
                guard value.count == 1 else {
                    throw GBOTAError.malformedRequest("HashAlg must be 1 byte")
                }
                let alg = value[value.startIndex]
                guard GBOTAHashAlgorithm(rawValue: alg) != nil else {
                    throw GBOTAError.unsupportedHashAlgorithm(alg)
                }
                request.hashAlgorithm = alg
            case .currentVersion:
                guard (1...GBOTALimits.versionMaxLength).contains(value.count) else {
                    throw GBOTAError.malformedRequest("CurrentVersion must be 1...64 bytes")
                }
                request.currentVersion = GBOTACodec.text(value)
            case .newVersion:
                guard (1...GBOTALimits.versionMaxLength).contains(value.count) else {
                    throw GBOTAError.malformedRequest("NewVersion must be 1...64 bytes")
                }
                request.newVersion = GBOTACodec.text(value)
            case .url:
                guard (1...GBOTALimits.urlMaxLength).contains(value.count) else {
                    throw GBOTAError.malformedRequest("Url must be 1...255 bytes")
                }
                guard value.count >= 8, value.prefix(8) == Data("https://".utf8) else {
                    throw GBOTAError.nonHTTPSURL(GBOTACodec.text(value))
                }
                request.url = GBOTACodec.text(value)
            case .releaseNote:
                guard value.count <= GBOTALimits.releaseNoteMaxLength else {
                    throw GBOTAError.malformedRequest("ReleaseNote must be at most 255 bytes")
                }
                request.releaseNote = GBOTACodec.text(value)
            case .extend:
                guard value.count <= GBOTALimits.extendMaxLength else {
                    throw GBOTAError.malformedRequest("Extend must be at most 255 bytes")
                }
                request.extend = value
            }
        }
        return request
    }
}

// MARK: - 0x67 Upgrade response

/// Server callback decision for 0x67. Raw `upgradeReady` mirrors the C API;
/// values above 2 are normalized to 0 when sent.
public struct GBOTAUpgradeDecision: Equatable, Sendable {
    public var upgradeReady: UInt8
    public var delaySeconds: UInt32
    public var reason: String

    public init(upgradeReady: UInt8 = GBOTAReadyState.no.rawValue, delaySeconds: UInt32 = 0, reason: String = "") {
        self.upgradeReady = upgradeReady
        self.delaySeconds = delaySeconds
        self.reason = reason
    }

    public init(upgradeReady: GBOTAReadyState, delaySeconds: UInt32 = 0, reason: String = "") {
        self.init(upgradeReady: upgradeReady.rawValue, delaySeconds: delaySeconds, reason: reason)
    }
}

/// Decoded 0x67 Upgrade response `[TxID, RetCode]` + TLV8 on success.
public struct GBOTAUpgradeResponse: Equatable, Sendable {
    public var txid: UInt8
    public var retCode: UInt8
    public var upgradeReady: UInt8
    public var jobID: UInt32?
    public var delaySeconds: UInt32?
    public var reason: String?

    public init(
        txid: UInt8,
        retCode: UInt8,
        upgradeReady: UInt8 = 0,
        jobID: UInt32? = nil,
        delaySeconds: UInt32? = nil,
        reason: String? = nil
    ) {
        self.txid = txid
        self.retCode = retCode
        self.upgradeReady = upgradeReady
        self.jobID = jobID
        self.delaySeconds = delaySeconds
        self.reason = reason
    }

    public var readyState: GBOTAReadyState {
        GBOTAReadyState(rawValue: upgradeReady) ?? .no
    }

    public static func decode(_ body: Data) throws -> GBOTAUpgradeResponse {
        var reader = ByteReader(body)
        let txid: UInt8
        let retCode: UInt8
        do {
            txid = try reader.readUInt8()
            retCode = try reader.readUInt8()
        } catch {
            throw GBOTAError.malformedResponse("UpgradeRsp shorter than 2 bytes")
        }
        guard retCode == GBOTARetCode.success.rawValue else {
            return GBOTAUpgradeResponse(txid: txid, retCode: retCode)
        }
        let tlvData = reader.readRemaining()
        let items = try GBOTACodec.decodeTLV(tlvData) { GBOTAError.malformedResponse($0) }
        var response = GBOTAUpgradeResponse(txid: txid, retCode: retCode)
        var seen = Set<UInt8>()
        var sawReady = false
        for item in items {
            guard let tag = GBOTAUpgradeResponseTag(rawValue: item.tag) else { continue }
            guard !seen.contains(tag.rawValue) else {
                throw GBOTAError.malformedResponse("duplicate tag 0x\(String(format: "%02X", tag.rawValue))")
            }
            seen.insert(tag.rawValue)
            switch tag {
            case .upgradeReady:
                guard item.value.count == 1 else {
                    throw GBOTAError.malformedResponse("UpgradeReady must be 1 byte")
                }
                sawReady = true
                let raw = item.value[item.value.startIndex]
                response.upgradeReady = GBOTAReadyState(rawValue: raw)?.rawValue ?? GBOTAReadyState.no.rawValue
            case .jobID:
                guard item.value.count == 4 else {
                    throw GBOTAError.malformedResponse("JobID must be 4 bytes")
                }
                var r = ByteReader(item.value)
                response.jobID = try! r.readUInt32LE()
            case .delaySeconds:
                guard item.value.count == 4 else {
                    throw GBOTAError.malformedResponse("DelaySeconds must be 4 bytes")
                }
                var r = ByteReader(item.value)
                response.delaySeconds = try! r.readUInt32LE()
            case .reason:
                guard item.value.count <= GBOTALimits.reasonMaxLength else {
                    throw GBOTAError.malformedResponse("Reason exceeds 255 bytes")
                }
                response.reason = GBOTACodec.text(item.value)
            }
        }
        guard sawReady else {
            throw GBOTAError.malformedResponse("UpgradeRsp missing UpgradeReady")
        }
        return response
    }
}

// MARK: - 0x65 Version response

/// Decoded 0x65 CurrentVersion response `[TxID, RetCode]` + TLV8 on success.
public struct GBOTAVersionResponse: Equatable, Sendable {
    public var txid: UInt8
    public var retCode: UInt8
    public var currentVersion: String?

    public init(txid: UInt8, retCode: UInt8, currentVersion: String? = nil) {
        self.txid = txid
        self.retCode = retCode
        self.currentVersion = currentVersion
    }

    public static func decode(_ body: Data) throws -> GBOTAVersionResponse {
        var reader = ByteReader(body)
        let txid: UInt8
        let retCode: UInt8
        do {
            txid = try reader.readUInt8()
            retCode = try reader.readUInt8()
        } catch {
            throw GBOTAError.malformedResponse("VersionRsp shorter than 2 bytes")
        }
        guard retCode == GBOTARetCode.success.rawValue else {
            return GBOTAVersionResponse(txid: txid, retCode: retCode)
        }
        let items = try GBOTACodec.decodeTLV(reader.readRemaining()) { GBOTAError.malformedResponse($0) }
        var version: String?
        var seen = false
        for item in items where item.tag == GBOTAVersionResponseTag.currentVersion.rawValue {
            guard !seen else {
                throw GBOTAError.malformedResponse("duplicate CurrentVersion tag")
            }
            seen = true
            guard (1...GBOTALimits.versionMaxLength).contains(item.value.count) else {
                throw GBOTAError.malformedResponse("CurrentVersion must be 1...64 bytes")
            }
            version = GBOTACodec.text(item.value)
        }
        guard let version else {
            throw GBOTAError.malformedResponse("VersionRsp missing CurrentVersion")
        }
        return GBOTAVersionResponse(txid: txid, retCode: retCode, currentVersion: version)
    }
}

// MARK: - 0x6E Status

/// Internal OTA task status (mirrors `gb_ota_status`).
public struct GBOTAStatus: Equatable, Sendable {
    public var hasTask: Bool
    public var jobID: UInt32
    public var newVersion: String
    public var progress: UInt8
    public var hasUpgradeStatus: Bool
    public var upgradeStatus: UInt8
    public var hasErrno: Bool
    public var errnoCode: UInt16

    public init(
        hasTask: Bool = false,
        jobID: UInt32 = 0,
        newVersion: String = "",
        progress: UInt8 = 0,
        hasUpgradeStatus: Bool = false,
        upgradeStatus: UInt8 = GBOTAUpgradeStatus.success.rawValue,
        hasErrno: Bool = false,
        errnoCode: UInt16 = 0
    ) {
        self.hasTask = hasTask
        self.jobID = jobID
        self.newVersion = newVersion
        self.progress = progress
        self.hasUpgradeStatus = hasUpgradeStatus
        self.upgradeStatus = upgradeStatus
        self.hasErrno = hasErrno
        self.errnoCode = errnoCode
    }

    /// Status with the same normalization the C stack applies before sending.
    public var normalized: GBOTAStatus {
        var copy = self
        if copy.progress > GBOTALimits.progressMax {
            copy.progress = GBOTALimits.progressMax
        }
        copy.newVersion = GBOTACodec.truncateUTF8(copy.newVersion, maxBytes: GBOTALimits.versionMaxLength)
        return copy
    }
}

/// Decoded 0x6E response `[TxID, RetCode, DID11, Progress]` + TLVs on success.
public struct GBOTAStatusResponse: Equatable, Sendable {
    public var txid: UInt8
    public var retCode: UInt8
    public var deviceDID: Data
    public var progress: UInt8
    public var hasTask: Bool
    public var jobID: UInt32
    public var newVersion: String
    public var hasUpgradeStatus: Bool
    public var upgradeStatus: UInt8
    public var hasErrno: Bool
    public var errnoCode: UInt16

    public init(
        txid: UInt8,
        retCode: UInt8,
        deviceDID: Data = Data(),
        progress: UInt8 = 0,
        hasTask: Bool = false,
        jobID: UInt32 = 0,
        newVersion: String = "",
        hasUpgradeStatus: Bool = false,
        upgradeStatus: UInt8 = GBOTAUpgradeStatus.success.rawValue,
        hasErrno: Bool = false,
        errnoCode: UInt16 = 0
    ) {
        self.txid = txid
        self.retCode = retCode
        self.deviceDID = deviceDID
        self.progress = progress
        self.hasTask = hasTask
        self.jobID = jobID
        self.newVersion = newVersion
        self.hasUpgradeStatus = hasUpgradeStatus
        self.upgradeStatus = upgradeStatus
        self.hasErrno = hasErrno
        self.errnoCode = errnoCode
    }

    public var upgradeStatusState: GBOTAUpgradeStatus? {
        guard hasUpgradeStatus else { return nil }
        return GBOTAUpgradeStatus(rawValue: upgradeStatus)
    }

    public var status: GBOTAStatus {
        GBOTAStatus(
            hasTask: hasTask,
            jobID: jobID,
            newVersion: newVersion,
            progress: progress,
            hasUpgradeStatus: hasUpgradeStatus,
            upgradeStatus: upgradeStatus,
            hasErrno: hasErrno,
            errnoCode: errnoCode
        )
    }

    public static func decode(_ body: Data) throws -> GBOTAStatusResponse {
        var reader = ByteReader(body)
        let txid: UInt8
        let retCode: UInt8
        let did: Data
        let progress: UInt8
        do {
            txid = try reader.readUInt8()
            retCode = try reader.readUInt8()
            did = try reader.readBytes(11)
            progress = try reader.readUInt8()
        } catch {
            throw GBOTAError.malformedResponse("StatusRsp shorter than 14 bytes")
        }
        guard retCode == GBOTARetCode.success.rawValue else {
            return GBOTAStatusResponse(txid: txid, retCode: retCode, deviceDID: did, progress: 0)
        }
        let items = try GBOTACodec.decodeTLV(reader.readRemaining()) { GBOTAError.malformedResponse($0) }
        var response = GBOTAStatusResponse(txid: txid, retCode: retCode, deviceDID: did, progress: min(progress, GBOTALimits.progressMax))
        var seen = Set<UInt8>()
        for item in items {
            guard let tag = GBOTAStatusTag(rawValue: item.tag) else { continue }
            guard !seen.contains(tag.rawValue) else {
                throw GBOTAError.malformedResponse("duplicate tag 0x\(String(format: "%02X", tag.rawValue))")
            }
            seen.insert(tag.rawValue)
            switch tag {
            case .upgradeStatus:
                guard item.value.count == 1 else {
                    throw GBOTAError.malformedResponse("UpgradeStatus must be 1 byte")
                }
                response.hasUpgradeStatus = true
                response.upgradeStatus = item.value[item.value.startIndex]
            case .jobID:
                guard item.value.count == 4 else {
                    throw GBOTAError.malformedResponse("JobID must be 4 bytes")
                }
                var r = ByteReader(item.value)
                response.hasTask = true
                response.jobID = try! r.readUInt32LE()
            case .errno:
                guard item.value.count == 2 else {
                    throw GBOTAError.malformedResponse("Errno must be 2 bytes")
                }
                var r = ByteReader(item.value)
                response.hasErrno = true
                response.errnoCode = try! r.readUInt16LE()
            case .newVersion:
                guard (1...GBOTALimits.versionMaxLength).contains(item.value.count) else {
                    throw GBOTAError.malformedResponse("NewVersion must be 1...64 bytes")
                }
                response.newVersion = GBOTACodec.text(item.value)
            }
        }
        return response
    }
}

// MARK: - 0x62 / 0x63 Available update

/// Device-originated AvailableUpdateReq (0x62) payload.
public struct GBOTAAvailableReport: Equatable, Sendable {
    public var txid: UInt8
    public var hasUpdate: Bool
    public var newVersion: String?
    public var releaseNote: String?

    public init(txid: UInt8, hasUpdate: Bool, newVersion: String? = nil, releaseNote: String? = nil) {
        self.txid = txid
        self.hasUpdate = hasUpdate
        self.newVersion = newVersion
        self.releaseNote = releaseNote
    }

    public func encodeBody() throws -> Data {
        if hasUpdate {
            guard let newVersion, !newVersion.isEmpty, newVersion.utf8.count <= GBOTALimits.versionMaxLength else {
                throw GBOTAError.invalidRequest("HasUpdate requires NewVersion of 1...64 bytes")
            }
        }
        if let releaseNote, releaseNote.utf8.count > GBOTALimits.releaseNoteMaxLength {
            throw GBOTAError.invalidRequest("ReleaseNote exceeds 255 bytes")
        }
        var out = Data([txid, hasUpdate ? 1 : 0])
        if hasUpdate, let newVersion {
            GBOTACodec.appendTLV(to: &out, tag: GBOTAAvailableTag.newVersion.rawValue, value: Data(newVersion.utf8))
        }
        if let releaseNote, !releaseNote.isEmpty {
            GBOTACodec.appendTLV(to: &out, tag: GBOTAAvailableTag.releaseNote.rawValue, value: Data(releaseNote.utf8))
        }
        return out
    }

    public static func decode(_ body: Data) throws -> GBOTAAvailableReport {
        var reader = ByteReader(body)
        let txid: UInt8
        let hasUpdateByte: UInt8
        do {
            txid = try reader.readUInt8()
            hasUpdateByte = try reader.readUInt8()
        } catch {
            throw GBOTAError.malformedReport("AvailableUpdateReq shorter than 2 bytes")
        }
        let hasUpdate = hasUpdateByte != 0
        let items = try GBOTACodec.decodeTLV(reader.readRemaining()) { GBOTAError.malformedReport($0) }
        var report = GBOTAAvailableReport(txid: txid, hasUpdate: hasUpdate)
        var seen = Set<UInt8>()
        for item in items {
            guard let tag = GBOTAAvailableTag(rawValue: item.tag) else { continue }
            guard !seen.contains(tag.rawValue) else {
                throw GBOTAError.malformedReport("duplicate tag 0x\(String(format: "%02X", tag.rawValue))")
            }
            seen.insert(tag.rawValue)
            switch tag {
            case .newVersion:
                guard (1...GBOTALimits.versionMaxLength).contains(item.value.count) else {
                    throw GBOTAError.malformedReport("NewVersion must be 1...64 bytes")
                }
                report.newVersion = GBOTACodec.text(item.value)
            case .releaseNote:
                guard item.value.count <= GBOTALimits.releaseNoteMaxLength else {
                    throw GBOTAError.malformedReport("ReleaseNote exceeds 255 bytes")
                }
                report.releaseNote = GBOTACodec.text(item.value)
            }
        }
        return report
    }
}

/// 0x63 AvailableUpdateRsp payload `[TxID, RetCode]`.
public struct GBOTAAvailableResponse: Equatable, Sendable {
    public var txid: UInt8
    public var retCode: UInt8

    public init(txid: UInt8, retCode: UInt8) {
        self.txid = txid
        self.retCode = retCode
    }

    public init(txid: UInt8, retCode: GBOTARetCode) {
        self.init(txid: txid, retCode: retCode.rawValue)
    }

    public var encodeBody: Data {
        Data([txid, retCode])
    }

    public static func decode(_ body: Data) throws -> GBOTAAvailableResponse {
        guard body.count >= 2 else {
            throw GBOTAError.malformedResponse("AvailableUpdateRsp shorter than 2 bytes")
        }
        return GBOTAAvailableResponse(txid: body[body.startIndex], retCode: body[body.startIndex + 1])
    }
}

// MARK: - 0x6C Progress / result report

/// 0x6C ProgressReport payload after the opcode: `[Progress]` + TLV8.
/// Presence of `upgradeStatus` marks a final result report.
public struct GBOTAProgressReport: Equatable, Sendable {
    public var progress: UInt8
    public var jobID: UInt32?
    public var upgradeStatus: UInt8?
    public var errnoCode: UInt16?
    public var newVersion: String?

    public init(
        progress: UInt8,
        jobID: UInt32? = nil,
        upgradeStatus: UInt8? = nil,
        errnoCode: UInt16? = nil,
        newVersion: String? = nil
    ) {
        self.progress = progress
        self.jobID = jobID
        self.upgradeStatus = upgradeStatus
        self.errnoCode = errnoCode
        self.newVersion = newVersion
    }

    public var isFinal: Bool { upgradeStatus != nil }

    public var upgradeStatusState: GBOTAUpgradeStatus? {
        upgradeStatus.flatMap(GBOTAUpgradeStatus.init(rawValue:))
    }

    public func encodeBody() throws -> Data {
        if let newVersion, newVersion.utf8.count > GBOTALimits.versionMaxLength {
            throw GBOTAError.invalidRequest("NewVersion exceeds 64 bytes")
        }
        var out = Data([min(progress, GBOTALimits.progressMax)])
        if let upgradeStatus {
            GBOTACodec.appendTLV(to: &out, tag: GBOTAStatusTag.upgradeStatus.rawValue, value: Data([upgradeStatus]))
        }
        if let jobID {
            var value = Data()
            value.appendLE(jobID)
            GBOTACodec.appendTLV(to: &out, tag: GBOTAStatusTag.jobID.rawValue, value: value)
        }
        if let errnoCode {
            var value = Data()
            value.appendLE(errnoCode)
            GBOTACodec.appendTLV(to: &out, tag: GBOTAStatusTag.errno.rawValue, value: value)
        }
        if let newVersion, !newVersion.isEmpty {
            GBOTACodec.appendTLV(to: &out, tag: GBOTAStatusTag.newVersion.rawValue, value: Data(newVersion.utf8))
        }
        return out
    }

    public static func decode(_ body: Data) throws -> GBOTAProgressReport {
        var reader = ByteReader(body)
        let progress: UInt8
        do {
            progress = try reader.readUInt8()
        } catch {
            throw GBOTAError.malformedReport("ProgressReport missing Progress")
        }
        let items = try GBOTACodec.decodeTLV(reader.readRemaining()) { GBOTAError.malformedReport($0) }
        var report = GBOTAProgressReport(progress: min(progress, GBOTALimits.progressMax))
        var seen = Set<UInt8>()
        for item in items {
            guard let tag = GBOTAStatusTag(rawValue: item.tag) else { continue }
            guard !seen.contains(tag.rawValue) else {
                throw GBOTAError.malformedReport("duplicate tag 0x\(String(format: "%02X", tag.rawValue))")
            }
            seen.insert(tag.rawValue)
            switch tag {
            case .upgradeStatus:
                guard item.value.count == 1 else {
                    throw GBOTAError.malformedReport("UpgradeStatus must be 1 byte")
                }
                report.upgradeStatus = item.value[item.value.startIndex]
            case .jobID:
                guard item.value.count == 4 else {
                    throw GBOTAError.malformedReport("JobID must be 4 bytes")
                }
                var r = ByteReader(item.value)
                report.jobID = try! r.readUInt32LE()
            case .errno:
                guard item.value.count == 2 else {
                    throw GBOTAError.malformedReport("Errno must be 2 bytes")
                }
                var r = ByteReader(item.value)
                report.errnoCode = try! r.readUInt16LE()
            case .newVersion:
                guard (1...GBOTALimits.versionMaxLength).contains(item.value.count) else {
                    throw GBOTAError.malformedReport("NewVersion must be 1...64 bytes")
                }
                report.newVersion = GBOTACodec.text(item.value)
            }
        }
        return report
    }
}

// MARK: - 0x69 / 0x6B Path B/C responses

/// 0x69 StartRsp payload `[TxID, RetCode, DID11, UpgradeStatus]`.
public struct GBOTAStartResponse: Equatable, Sendable {
    public var txid: UInt8
    public var retCode: UInt8
    public var deviceDID: Data
    public var upgradeStatus: UInt8

    public init(txid: UInt8, retCode: UInt8, deviceDID: Data, upgradeStatus: UInt8) {
        self.txid = txid
        self.retCode = retCode
        self.deviceDID = deviceDID
        self.upgradeStatus = upgradeStatus
    }

    public static func decode(_ body: Data) throws -> GBOTAStartResponse {
        guard body.count >= 14 else {
            throw GBOTAError.malformedResponse("StartRsp shorter than 14 bytes")
        }
        let start = body.startIndex
        return GBOTAStartResponse(
            txid: body[start],
            retCode: body[start + 1],
            deviceDID: Data(body[(start + 2)..<(start + 13)]),
            upgradeStatus: body[start + 13]
        )
    }
}

/// 0x6B TransferRsp payload `[TxID, RetCode, DID11, JobID u32, Offset u32]`.
public struct GBOTATransferResponse: Equatable, Sendable {
    public var txid: UInt8
    public var retCode: UInt8
    public var deviceDID: Data
    public var jobID: UInt32
    public var offset: UInt32

    public init(txid: UInt8, retCode: UInt8, deviceDID: Data, jobID: UInt32, offset: UInt32) {
        self.txid = txid
        self.retCode = retCode
        self.deviceDID = deviceDID
        self.jobID = jobID
        self.offset = offset
    }

    public static func decode(_ body: Data) throws -> GBOTATransferResponse {
        guard body.count >= 21 else {
            throw GBOTAError.malformedResponse("TransferRsp shorter than 21 bytes")
        }
        var reader = ByteReader(body)
        let txid = try! reader.readUInt8()
        let retCode = try! reader.readUInt8()
        let did = try! reader.readBytes(11)
        let jobID = try! reader.readUInt32LE()
        let offset = try! reader.readUInt32LE()
        return GBOTATransferResponse(txid: txid, retCode: retCode, deviceDID: did, jobID: jobID, offset: offset)
    }
}
