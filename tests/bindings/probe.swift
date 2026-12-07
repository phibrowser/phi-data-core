import Foundation
import PhiCore

precondition(phi_core_abi_version() == 1)
let input: [UInt8] = [0x32, 0]
let expected = Data([0x32, 2, 0x12, 0])
for _ in 0..<1000 {
    var out = PhiBuffer(data: nil, len: 0)
    defer { phi_core_buffer_free_v1(&out) }
    let status = input.withUnsafeBufferPointer { bytes in
        phi_core_merge_v1(bytes.baseAddress, bytes.count, bytes.baseAddress, bytes.count, &out)
    }
    precondition(status == PHI_CORE_OK)
    precondition(Data(bytes: out.data!, count: out.len) == expected)
}
var out = PhiBuffer(data: nil, len: 0)
precondition(phi_core_merge_v1(nil, 1, nil, 0, &out) == PHI_CORE_INVALID_ARGUMENT)
precondition(phi_core_merge_v1(nil, 0, nil, 0, &out) == PHI_CORE_INCOMPATIBLE_ENTITY)
precondition(out.data == nil && out.len == 0)
phi_core_buffer_free_v1(&out)

let operation: [UInt8] = [0x5b, 0x0c, 0x5f, 0x2e, 0x7e, 0x0f, 0x4c, 0x4f,
                          0x9d, 0x43, 0x3f, 0x0d, 0x3c, 0x1a, 0x2b, 0x7e]
let device = Array("first-device".utf8)
var path = PhiBuffer(data: nil, len: 0)
precondition(phi_core_reset_operation_path_v1(operation, &path) == PHI_CORE_OK)
precondition(String(decoding: Data(bytes: path.data!, count: path.len), as: UTF8.self)
    == "/keys/v1/reset-operations/5b0c5f2e-7e0f-4c4f-9d43-3f0d3c1a2b7e")
phi_core_buffer_free_v1(&path)
var request = PhiBuffer(data: nil, len: 0)
precondition(phi_core_reset_operation_body_v1(device, device.count, &request) == PHI_CORE_OK)
precondition(String(decoding: Data(bytes: request.data!, count: request.len), as: UTF8.self)
    == "{\"device_key_id\":\"first-device\"}")
phi_core_buffer_free_v1(&request)
func classify(_ status: UInt32, _ body: String) -> UInt32 {
    let bytes = Array(body.utf8)
    var outcome: UInt32 = 0
    let code = bytes.withUnsafeBufferPointer { b in
        phi_core_reset_operation_classify_v1(status, b.baseAddress, b.count, operation,
                                             device, device.count, &outcome)
    }
    precondition(code == PHI_CORE_OK)
    return outcome
}
precondition(classify(200, "{\"operation_id\":\"5b0c5f2e-7e0f-4c4f-9d43-3f0d3c1a2b7e\",\"device_key_id\":\"first-device\",\"outcome\":\"reset\"}") == PHI_CORE_RESET_OUTCOME_RESET)
precondition(classify(409, "{\"code\":\"not_last_device\"}") == PHI_CORE_RESET_OUTCOME_NOT_LAST_DEVICE)
precondition(classify(404, "{\"code\":\"device_not_found\"}") == PHI_CORE_RESET_OUTCOME_DEVICE_NOT_FOUND)
precondition(classify(409, "{\"code\":\"last_device\"}") == PHI_CORE_RESET_OUTCOME_UNKNOWN)
precondition(classify(0, "") == PHI_CORE_RESET_OUTCOME_UNKNOWN)
print("Swift ABI: merge, reset classification, errors, copied result and 1000 allocation/free calls passed")
