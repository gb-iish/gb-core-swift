import XCTest
@testable import GBStack
@testable import GBCodec

final class GBOTATests: XCTestCase {
    func testUpgradeRequestRoundTripAndTagOrder() throws {
        let hash = Data((0..<32).map { UInt8($0) })
        let request = GBOTAUpgradeRequest(
            size: 0x11223344,
            hash: hash,
            hashAlgorithm: GBOTAHashAlgorithm.sha256.rawValue,
            currentVersion: "1.0.0",
            newVersion: "1.1.0",
            url: "https://example.com/fw.bin",
            releaseNote: "Bug fixes",
            extend: Data([0xAA, 0xBB])
        )
        let encoded = try request.encode()
        let decoded = try GBOTAUpgradeRequest.decode(encoded)
        XCTAssertEqual(decoded, request)
        XCTAssertEqual(decoded.hashAlgorithmType, .sha256)

        // Tag order 0x01..0x08 and little-endian Size.
        let bytes = [UInt8](encoded)
        var tags: [UInt8] = []
        var index = 0
        while index < bytes.count {
            tags.append(bytes[index])
            let len = Int(bytes[index + 1])
            if tags.last == 0x01 {
                XCTAssertEqual(Array(bytes[(index + 2)..<(index + 6)]), [0x44, 0x33, 0x22, 0x11])
            }
            index += 2 + len
        }
        XCTAssertEqual(tags, [0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08])

        // Empty request is valid (all tags optional).
        XCTAssertEqual(try GBOTAUpgradeRequest().encode(), Data())
        XCTAssertEqual(try GBOTAUpgradeRequest.decode(Data()), GBOTAUpgradeRequest())
    }

    func testUpgradeRequestValidationAndStrictDecode() throws {
        XCTAssertThrowsError(try GBOTAUpgradeRequest(hash: Data([1, 2, 3])).encode())
        XCTAssertThrowsError(try GBOTAUpgradeRequest(hashAlgorithm: 9).encode())
        XCTAssertThrowsError(try GBOTAUpgradeRequest(currentVersion: "").encode())
        XCTAssertThrowsError(try GBOTAUpgradeRequest(newVersion: String(repeating: "a", count: 65)).encode())
        XCTAssertThrowsError(try GBOTAUpgradeRequest(url: "http://example.com/fw.bin").encode())
        XCTAssertThrowsError(try GBOTAUpgradeRequest(url: "").encode())
        XCTAssertThrowsError(try GBOTAUpgradeRequest(releaseNote: String(repeating: "a", count: 256)).encode())
        XCTAssertThrowsError(try GBOTAUpgradeRequest(extend: Data(repeating: 1, count: 256)).encode())
        do {
            _ = try GBOTAUpgradeRequest(url: "http://example.com").encode()
            XCTFail("Expected nonHTTPSURL")
        } catch let error as GBOTAError {
            XCTAssertEqual(error, .nonHTTPSURL("http://example.com"))
            XCTAssertEqual(error.retCode, 11)
        }
        do {
            _ = try GBOTAUpgradeRequest(hashAlgorithm: 9).encode()
            XCTFail("Expected unsupportedHashAlgorithm")
        } catch let error as GBOTAError {
            XCTAssertEqual(error, .unsupportedHashAlgorithm(9))
            XCTAssertEqual(error.retCode, 37)
        }

        // Unknown tags are ignored; duplicate known tags fail.
        let withUnknown = Data([0x7F, 0x02, 0x01, 0x02, 0x05, 0x03]) + Array("1.2".utf8)
        let parsed = try GBOTAUpgradeRequest.decode(withUnknown)
        XCTAssertEqual(parsed.newVersion, "1.2")
        XCTAssertThrowsError(try GBOTAUpgradeRequest.decode(Data([0x05, 0x01, 0x31, 0x05, 0x01, 0x32])))
        // Invalid lengths and malformed TLV.
        XCTAssertThrowsError(try GBOTAUpgradeRequest.decode(Data([0x01, 0x03, 0x01, 0x02, 0x03])))
        XCTAssertThrowsError(try GBOTAUpgradeRequest.decode(Data([0x02, 0x02, 0x01, 0x02])))
        XCTAssertThrowsError(try GBOTAUpgradeRequest.decode(Data([0x03, 0x02, 0x01, 0x02])))
        XCTAssertThrowsError(try GBOTAUpgradeRequest.decode(Data([0x03, 0x01, 0x09])))
        XCTAssertThrowsError(try GBOTAUpgradeRequest.decode(Data([0x04, 0x00])))
        XCTAssertThrowsError(try GBOTAUpgradeRequest.decode(Data([0x06, 0x03]) + Array("abc".utf8)))
        XCTAssertThrowsError(try GBOTAUpgradeRequest.decode(Data([0x06, 0x08]) + Array("http://x".utf8)))
        XCTAssertThrowsError(try GBOTAUpgradeRequest.decode(Data([0x01, 0x04, 0x01])))
    }

    func testUpgradeResponseDecode() throws {
        // Failure: only TxID + RetCode.
        let failed = try GBOTAUpgradeResponse.decode(Data([7, 15]))
        XCTAssertEqual(failed, GBOTAUpgradeResponse(txid: 7, retCode: 15))
        XCTAssertEqual(failed.readyState, .no)

        // Success with ready=now and JobID.
        var body = Data([8, 0, 0x01, 0x01, 0x01, 0x02, 0x04])
        body.appendLE(UInt32(0x12345678))
        let now = try GBOTAUpgradeResponse.decode(body)
        XCTAssertEqual(now.upgradeReady, 1)
        XCTAssertEqual(now.jobID, 0x12345678)
        XCTAssertEqual(now.readyState, .now)

        // DelaySeconds + Reason; out-of-range ready normalizes to 0.
        var delayBody = Data([9, 0, 0x01, 0x01, 0x09, 0x03, 0x04])
        delayBody.appendLE(UInt32(30))
        delayBody += [0x04, 0x04] + Array("busy".utf8)
        let delay = try GBOTAUpgradeResponse.decode(delayBody)
        XCTAssertEqual(delay.upgradeReady, 0)
        XCTAssertEqual(delay.delaySeconds, 30)
        XCTAssertEqual(delay.reason, "busy")

        XCTAssertThrowsError(try GBOTAUpgradeResponse.decode(Data([1])))
        XCTAssertThrowsError(try GBOTAUpgradeResponse.decode(Data([1, 0]))) // missing UpgradeReady
        XCTAssertThrowsError(try GBOTAUpgradeResponse.decode(Data([1, 0, 0x01, 0x02, 0x00, 0x00])))
        XCTAssertThrowsError(try GBOTAUpgradeResponse.decode(Data([1, 0, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01])))
    }

    func testVersionResponseDecode() throws {
        let ok = try GBOTAVersionResponse.decode(Data([1, 0, 0x01, 0x05]) + Array("1.2.3".utf8))
        XCTAssertEqual(ok.currentVersion, "1.2.3")
        let fail = try GBOTAVersionResponse.decode(Data([1, 37]))
        XCTAssertEqual(fail.retCode, 37)
        XCTAssertNil(fail.currentVersion)
        // Unknown tag ignored, duplicate CurrentVersion rejected.
        let unknown = try GBOTAVersionResponse.decode(Data([1, 0, 0x7F, 0x01, 0xFF, 0x01, 0x01]) + Array("v".utf8))
        XCTAssertEqual(unknown.currentVersion, "v")
        XCTAssertThrowsError(try GBOTAVersionResponse.decode(Data([1, 0])))
        XCTAssertThrowsError(try GBOTAVersionResponse.decode(Data([1, 0, 0x01, 0x00])))
        XCTAssertThrowsError(try GBOTAVersionResponse.decode(Data([1, 0, 0x01, 0x01]) + Array("a".utf8) + [0x01, 0x01] + Array("b".utf8)))
        XCTAssertThrowsError(try GBOTAVersionResponse.decode(Data([1])))
    }

    func testAvailableReportAndResponse() throws {
        let report = GBOTAAvailableReport(txid: 5, hasUpdate: true, newVersion: "2.0.0", releaseNote: "Notes")
        let body = try report.encodeBody()
        XCTAssertEqual(body, Data([5, 1, 0x01, 0x05]) + Array("2.0.0".utf8) + [0x02, 0x05] + Array("Notes".utf8))
        XCTAssertEqual(try GBOTAAvailableReport.decode(body), report)

        let noUpdate = GBOTAAvailableReport(txid: 6, hasUpdate: false)
        XCTAssertEqual(try noUpdate.encodeBody(), Data([6, 0]))
        XCTAssertEqual(try GBOTAAvailableReport.decode(Data([6, 0])), noUpdate)
        XCTAssertThrowsError(try GBOTAAvailableReport(txid: 1, hasUpdate: true).encodeBody())
        XCTAssertThrowsError(try GBOTAAvailableReport(txid: 1, hasUpdate: true, newVersion: "").encodeBody())
        XCTAssertThrowsError(try GBOTAAvailableReport(txid: 1, hasUpdate: false, releaseNote: String(repeating: "a", count: 256)).encodeBody())
        XCTAssertThrowsError(try GBOTAAvailableReport.decode(Data([1])))
        XCTAssertThrowsError(try GBOTAAvailableReport.decode(Data([1, 1, 0x01, 0x00])))
        XCTAssertThrowsError(try GBOTAAvailableReport.decode(Data([1, 1, 0x01, 0x01, 0x41, 0x01, 0x01, 0x42])))

        let rsp = GBOTAAvailableResponse(txid: 5, retCode: GBOTARetCode.noUpdate)
        XCTAssertEqual(rsp.encodeBody, Data([5, 24]))
        XCTAssertEqual(try GBOTAAvailableResponse.decode(rsp.encodeBody), rsp)
        XCTAssertThrowsError(try GBOTAAvailableResponse.decode(Data([5])))
    }

    func testStatusAndProgressCodecs() throws {
        // Status response: header + TLVs, progress clamp.
        var body = Data([3, 0]) // txid, retCode
        body.append(Data(repeating: 0x44, count: 11))
        body.append(120)
        body += [0x01, 0x01, 0x01]
        body += [0x02, 0x04]
        body.appendLE(UInt32(77))
        body += [0x03, 0x02]
        body.appendLE(UInt16(33))
        body += [0x04, 0x05] + Array("2.0.0".utf8)
        let status = try GBOTAStatusResponse.decode(body)
        XCTAssertEqual(status.txid, 3)
        XCTAssertEqual(status.deviceDID, Data(repeating: 0x44, count: 11))
        XCTAssertEqual(status.progress, 100)
        XCTAssertTrue(status.hasTask)
        XCTAssertEqual(status.jobID, 77)
        XCTAssertTrue(status.hasUpgradeStatus)
        XCTAssertEqual(status.upgradeStatus, 1)
        XCTAssertEqual(status.upgradeStatusState, .failed)
        XCTAssertTrue(status.hasErrno)
        XCTAssertEqual(status.errnoCode, 33)
        XCTAssertEqual(status.newVersion, "2.0.0")

        let notFoundBody = Data([3, 19]) + Data(repeating: 0x44, count: 11) + [0]
        let notFound = try GBOTAStatusResponse.decode(notFoundBody)
        XCTAssertEqual(notFound.retCode, 19)
        XCTAssertFalse(notFound.hasTask)
        XCTAssertThrowsError(try GBOTAStatusResponse.decode(Data([3, 0, 0])))
        XCTAssertThrowsError(try GBOTAStatusResponse.decode(body + [0x01, 0x01, 0x00]))

        // Progress report body excludes opcode.
        let report = GBOTAProgressReport(progress: 42, jobID: 8)
        XCTAssertEqual(try report.encodeBody(), Data([42, 0x02, 0x04, 0x08, 0x00, 0x00, 0x00]))
        XCTAssertEqual(try GBOTAProgressReport.decode(try report.encodeBody()), report)
        let finalReport = GBOTAProgressReport(progress: 100, jobID: 8, upgradeStatus: 1, errnoCode: 30, newVersion: "2.0.0")
        let finalDecoded = try GBOTAProgressReport.decode(try finalReport.encodeBody())
        XCTAssertEqual(finalDecoded, finalReport)
        XCTAssertTrue(finalDecoded.isFinal)
        XCTAssertEqual(finalDecoded.upgradeStatusState, .failed)
        XCTAssertEqual(try GBOTAProgressReport.decode(Data([150])).progress, 100)
        XCTAssertThrowsError(try GBOTAProgressReport.decode(Data()))
        XCTAssertThrowsError(try GBOTAProgressReport.decode(Data([1, 0x01, 0x02, 0x00, 0x00])))
    }

    func testStartAndTransferResponsesAndRetCodeNames() throws {
        let did = Data(repeating: 0x22, count: 11)
        let start = try GBOTAStartResponse.decode(Data([4, 37]) + did + [1])
        XCTAssertEqual(start.txid, 4)
        XCTAssertEqual(start.retCode, 37)
        XCTAssertEqual(start.deviceDID, did)
        XCTAssertEqual(start.upgradeStatus, 1)
        XCTAssertThrowsError(try GBOTAStartResponse.decode(Data([4, 37])))

        var transferBody = Data([5, 37]) + did
        transferBody.appendLE(UInt32(9))
        transferBody.appendLE(UInt32(0))
        let transfer = try GBOTATransferResponse.decode(transferBody)
        XCTAssertEqual(transfer.jobID, 9)
        XCTAssertEqual(transfer.offset, 0)
        XCTAssertThrowsError(try GBOTATransferResponse.decode(Data([5, 37]) + did))

        XCTAssertEqual(GBOTARetCode.allCases.count, 29)
        XCTAssertEqual(GBOTARetCode.missingParam.rawValue, 11)
        XCTAssertEqual(GBOTARetCode.busy.rawValue, 38)
        XCTAssertEqual(GBOTAStatus(newVersion: String(repeating: "a", count: 70), progress: 150).normalized.progress, 100)
        XCTAssertEqual(GBOTAStatus(newVersion: String(repeating: "a", count: 70)).normalized.newVersion.utf8.count, 64)
    }
}
