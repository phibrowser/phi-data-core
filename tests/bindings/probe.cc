#include "phi_core.h"

#include <array>
#include <cassert>
#include <cstddef>
#include <iostream>
#include <string>
#include <thread>
#include <vector>

static_assert(offsetof(PhiBuffer, data) == 0);
static_assert(offsetof(PhiBuffer, len) == sizeof(void*));
static_assert(sizeof(PhiBuffer) == sizeof(void*) + sizeof(size_t));

void Probe() {
  const std::array<uint8_t, 2> input = {0x32, 0};
  const std::vector<uint8_t> expected = {0x32, 2, 0x12, 0};
  PhiBuffer out = {};
  assert(phi_core_merge_v1(input.data(), input.size(), input.data(), input.size(), &out) == PHI_CORE_OK);
  assert(std::vector<uint8_t>(out.data, out.data + out.len) == expected);
  // Reusing an owned descriptor refuses without destroying the first allocation.
  auto* pointer = out.data;
  assert(phi_core_merge_v1(input.data(), input.size(), input.data(), input.size(), &out) == PHI_CORE_INVALID_ARGUMENT);
  assert(out.data == pointer && out.len == expected.size());
  phi_core_buffer_free_v1(&out);
  assert(!out.data && out.len == 0);
  phi_core_buffer_free_v1(&out);
  phi_core_buffer_free_v1(nullptr);
  assert(phi_core_merge_v1(nullptr, 1, nullptr, 0, &out) == PHI_CORE_INVALID_ARGUMENT);
  assert(phi_core_merge_v1(nullptr, 0, nullptr, 0, nullptr) == PHI_CORE_INVALID_ARGUMENT);
  assert(phi_core_merge_v1(nullptr, 0, nullptr, 0, &out) == PHI_CORE_INCOMPATIBLE_ENTITY);
  const uint8_t malformed[] = {0x32, 0xff};
  assert(phi_core_merge_v1(malformed, sizeof(malformed), input.data(), input.size(), &out) == PHI_CORE_INVALID_PAYLOAD);
  assert(!out.data && out.len == 0);
}

void ResetProbe() {
  const std::array<uint8_t, 16> op = {0x5b, 0x0c, 0x5f, 0x2e, 0x7e, 0x0f, 0x4c, 0x4f,
                                      0x9d, 0x43, 0x3f, 0x0d, 0x3c, 0x1a, 0x2b, 0x7e};
  const std::string device = "first-device";
  PhiBuffer out = {};
  assert(phi_core_reset_operation_path_v1(op.data(), &out) == PHI_CORE_OK);
  assert(std::string(reinterpret_cast<char*>(out.data), out.len) ==
         "/keys/v1/reset-operations/5b0c5f2e-7e0f-4c4f-9d43-3f0d3c1a2b7e");
  phi_core_buffer_free_v1(&out);
  assert(phi_core_reset_operation_body_v1(reinterpret_cast<const uint8_t*>(device.data()),
                                          device.size(), &out) == PHI_CORE_OK);
  assert(std::string(reinterpret_cast<char*>(out.data), out.len) ==
         "{\"device_key_id\":\"first-device\"}");
  phi_core_buffer_free_v1(&out);
  const std::string bad = "bad id";
  assert(phi_core_reset_operation_body_v1(reinterpret_cast<const uint8_t*>(bad.data()), bad.size(),
                                          &out) == PHI_CORE_INVALID_ARGUMENT);
  assert(!out.data && out.len == 0);
  auto classify = [&](uint32_t status, const std::string& body) {
    uint32_t outcome = 0;
    assert(phi_core_reset_operation_classify_v1(
               status, reinterpret_cast<const uint8_t*>(body.data()), body.size(), op.data(),
               reinterpret_cast<const uint8_t*>(device.data()), device.size(),
               &outcome) == PHI_CORE_OK);
    return outcome;
  };
  assert(classify(200, "{\"operation_id\":\"5b0c5f2e-7e0f-4c4f-9d43-3f0d3c1a2b7e\","
                       "\"device_key_id\":\"first-device\",\"outcome\":\"reset\"}") ==
         PHI_CORE_RESET_OUTCOME_RESET);
  assert(classify(409, "{\"code\":\"not_last_device\"}") == PHI_CORE_RESET_OUTCOME_NOT_LAST_DEVICE);
  assert(classify(404, "{\"code\":\"device_not_found\"}") == PHI_CORE_RESET_OUTCOME_DEVICE_NOT_FOUND);
  assert(classify(409, "{\"code\":\"last_device\"}") == PHI_CORE_RESET_OUTCOME_UNKNOWN);
  assert(classify(401, "") == PHI_CORE_RESET_OUTCOME_UNAUTHORIZED);
  assert(classify(0, "") == PHI_CORE_RESET_OUTCOME_UNKNOWN);
  uint32_t untouched = 9;
  assert(phi_core_reset_operation_classify_v1(200, nullptr, 1, op.data(), nullptr, 0, &untouched) ==
         PHI_CORE_INVALID_ARGUMENT);
  assert(untouched == 9);
}

int main() {
  assert(phi_core_abi_version() == 1);
  std::vector<std::thread> threads;
  for (int i = 0; i < 8; ++i)
    threads.emplace_back([] {
      for (int j = 0; j < 1000; ++j) {
        Probe();
        ResetProbe();
      }
    });
  for (auto& thread : threads) thread.join();
  std::cout << "C++ ABI: layout, merge, reset classification, errors, ownership and 8000 "
               "concurrent iterations passed\n";
}
