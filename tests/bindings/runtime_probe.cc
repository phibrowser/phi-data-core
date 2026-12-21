// ABI probe of the account runtime calls from C++: linkage, buffer ownership,
// statuses, handle lifetime and concurrent mounts. It builds its two input
// messages by hand and compares events with their exact bytes; it does not use
// generated C++ message types.
#include "phi_core.h"

#include <cassert>
#include <cstdlib>
#include <filesystem>
#include <iostream>
#include <string>
#include <thread>
#include <unistd.h>
#include <vector>

namespace {

using Bytes = std::vector<uint8_t>;

// Tags of the Event oneof members, phi_host.proto version 1.
constexpr uint8_t kMountReady = 0x0a;
constexpr uint8_t kVerification = 0x22;
constexpr uint8_t kClosing = 0x32;
constexpr uint8_t kEffect = 0x4a;
constexpr uint32_t kWaitMs = 120000;

void Varint(Bytes& out, uint64_t value) {
  while (value >= 0x80) {
    out.push_back(static_cast<uint8_t>(value) | 0x80);
    value >>= 7;
  }
  out.push_back(static_cast<uint8_t>(value));
}

void Delimited(Bytes& out, uint32_t field, const uint8_t* data, size_t len) {
  Varint(out, (static_cast<uint64_t>(field) << 3) | 2);
  Varint(out, len);
  out.insert(out.end(), data, data + len);
}

void Text(Bytes& out, uint32_t field, const std::string& value) {
  Delimited(out, field, reinterpret_cast<const uint8_t*>(value.data()), value.size());
}

Bytes OpenRequest(const std::string& directory, bool no_legacy_source) {
  Bytes out;
  Text(out, 1, "backend");
  Text(out, 2, "account");
  Text(out, 3, directory);
  Text(out, 4, "data.sqlite");
  if (no_legacy_source) {
    out.push_back(0x28);
    out.push_back(1);
  }
  return out;
}

// Submission { receipt { operation } }.
Bytes ReceiptQuery(uint8_t byte) {
  const Bytes operation(16, byte);
  Bytes query, out;
  Delimited(query, 1, operation.data(), operation.size());
  Delimited(out, 2, query.data(), query.size());
  return out;
}

// Copy a returned buffer and free it through the library.
Bytes Take(PhiBuffer& buffer) {
  Bytes bytes;
  if (buffer.data) bytes.assign(buffer.data, buffer.data + buffer.len);
  phi_core_buffer_free_v1(&buffer);
  assert(!buffer.data && buffer.len == 0);
  return bytes;
}

// The next event that is not replaceable progress.
Bytes Next(uint64_t handle) {
  for (;;) {
    PhiBuffer out = {};
    assert(phi_core_poll_v1(handle, kWaitMs, &out) == PHI_CORE_OK);
    Bytes event = Take(out);
    assert(!event.empty());
    if (event[0] != kVerification && event[0] != kClosing) return event;
  }
}

// The account lock refuses symbolic-link components, so resolve the base.
std::string TemporaryAccount() {
  std::string path =
      (std::filesystem::canonical(std::filesystem::temp_directory_path()) / "phi-runtime-probe-XXXXXX")
          .string();
  assert(mkdtemp(path.data()) != nullptr);
  return path;
}

uint64_t Open(const std::string& directory, bool no_legacy_source) {
  const Bytes request = OpenRequest(directory, no_legacy_source);
  uint64_t handle = 0;
  assert(phi_core_open_v1(request.data(), request.size(), &handle) == PHI_CORE_OK);
  assert(handle != 0);
  return handle;
}

void MountProbe() {
  const std::string directory = TemporaryAccount();
  const uint64_t handle = Open(directory, true);
  // MountReady { store: 16 bytes }; revision 0 is omitted.
  const Bytes ready = Next(handle);
  assert(ready.size() == 20 && ready[0] == kMountReady && ready[1] == 18 && ready[2] == 0x0a &&
         ready[3] == 16);
  // Since ABI 1.34 the first effect of every mount asks for the native
  // Profile list: Effect { token { mount, serial: 1 }, observe_profiles {} }.
  // This probe leaves it unanswered, as a host whose list is not loaded yet.
  const Bytes list = Next(handle);
  const size_t n = list.size();
  assert(n > 6 && list[0] == kEffect && list[n - 4] == 0x10 && list[n - 3] == 1 &&
         list[n - 2] == 0x32 && list[n - 1] == 0x00);

  const Bytes query = ReceiptQuery(1);
  uint64_t ticket = 0;
  assert(phi_core_submit_v1(handle, query.data(), query.size(), &ticket) == PHI_CORE_OK);
  assert(ticket == 1);
  // Completed { ticket: 1, receipt {} }: the operation has no receipt.
  assert(Next(handle) == Bytes({0x2a, 0x04, 0x08, 0x01, 0x1a, 0x00}));

  uint32_t cancelled = 7;
  assert(phi_core_cancel_v1(handle, 99, &cancelled) == PHI_CORE_OK && cancelled == 0);
  PhiBuffer idle = {};
  assert(phi_core_poll_v1(handle, 0, &idle) == PHI_CORE_OK && !idle.data && idle.len == 0);

  assert(phi_core_begin_close_v1(handle, 0) == PHI_CORE_OK);
  assert(phi_core_submit_v1(handle, query.data(), query.size(), &ticket) == PHI_CORE_RETIRED);
  PhiBuffer joined = {};
  assert(phi_core_join_close_v1(handle, kWaitMs, &joined) == PHI_CORE_OK);
  // JoinResult { report: CLEAN, undelivered { closed { report: CLEAN } } }.
  assert(Take(joined) == Bytes({0x08, 0x01, 0x12, 0x04, 0x3a, 0x02, 0x08, 0x01}));

  // The joined handle is dead for every call, and errors write nothing.
  PhiBuffer out = {};
  assert(phi_core_poll_v1(handle, 0, &out) == PHI_CORE_INVALID_HANDLE);
  assert(phi_core_join_close_v1(handle, 0, &out) == PHI_CORE_INVALID_HANDLE);
  assert(phi_core_submit_v1(handle, query.data(), query.size(), &ticket) == PHI_CORE_INVALID_HANDLE);
  assert(phi_core_cancel_v1(handle, 1, &cancelled) == PHI_CORE_INVALID_HANDLE);
  assert(phi_core_cancel_mount_v1(handle) == PHI_CORE_INVALID_HANDLE);
  assert(phi_core_begin_close_v1(handle, 0) == PHI_CORE_INVALID_HANDLE);
  assert(!out.data && out.len == 0 && ticket == 1 && cancelled == 0);
  std::filesystem::remove_all(directory);
}

void RefusedMountProbe() {
  const std::string directory = TemporaryAccount();
  // Without the host's attestation an account without control is not activated.
  const uint64_t handle = Open(directory, false);
  // MountUnavailable { failure: NOT_ACTIVATED }, then Closed { report: NOT_MOUNTED }.
  assert(Next(handle) == Bytes({0x1a, 0x02, 0x08, 0x04}));
  assert(Next(handle) == Bytes({0x3a, 0x02, 0x08, 0x03}));
  PhiBuffer joined = {};
  assert(phi_core_join_close_v1(handle, kWaitMs, &joined) == PHI_CORE_OK);
  assert(Take(joined) == Bytes({0x08, 0x03}));
  assert(!std::filesystem::exists(std::filesystem::path(directory) / "control.sqlite"));
  std::filesystem::remove_all(directory);
}

void ArgumentProbe() {
  const Bytes request = OpenRequest("/accounts/a", true);
  // Field 2047, which no message of the host schema has.
  const Bytes unknown_field = {0xF8, 0x7F, 0x01};
  uint64_t handle = 0, ticket = 0;
  uint32_t cancelled = 0;
  PhiBuffer out = {};
  assert(phi_core_info_v1(nullptr) == PHI_CORE_INVALID_ARGUMENT);
  assert(phi_core_open_v1(nullptr, 1, &handle) == PHI_CORE_INVALID_ARGUMENT);
  assert(phi_core_open_v1(request.data(), request.size(), nullptr) == PHI_CORE_INVALID_ARGUMENT);
  assert(phi_core_open_v1(request.data(), (16u << 20) + 1, &handle) == PHI_CORE_TOO_LARGE);
  assert(phi_core_open_v1(unknown_field.data(), unknown_field.size(), &handle) ==
         PHI_CORE_INVALID_PAYLOAD);
  // An empty message decodes but names no account.
  assert(phi_core_open_v1(nullptr, 0, &handle) == PHI_CORE_INVALID_ARGUMENT);
  assert(phi_core_submit_v1(0, unknown_field.data(), unknown_field.size(), &ticket) ==
         PHI_CORE_INVALID_PAYLOAD);
  assert(phi_core_submit_v1(0, nullptr, 0, &ticket) == PHI_CORE_INVALID_ARGUMENT);
  assert(phi_core_submit_v1(0, request.data(), request.size(), nullptr) == PHI_CORE_INVALID_ARGUMENT);
  // The planned IDs are a stateless call with the same argument rules. A
  // receipt query plans nothing.
  const Bytes query = ReceiptQuery(1);
  assert(phi_core_planned_ids_v1(query.data(), query.size(), nullptr) == PHI_CORE_INVALID_ARGUMENT);
  assert(phi_core_planned_ids_v1(nullptr, 1, &out) == PHI_CORE_INVALID_ARGUMENT);
  assert(phi_core_planned_ids_v1(unknown_field.data(), unknown_field.size(), &out) ==
         PHI_CORE_INVALID_PAYLOAD);
  assert(phi_core_planned_ids_v1(query.data(), query.size(), &out) == PHI_CORE_INVALID_ARGUMENT);
  // The public key of a device key (ABI 1.68): stateless, no mount. A key
  // is 32 bytes. RFC 7748, section 6.1: Alice's private and public keys.
  const Bytes alice = {0x77, 0x07, 0x6d, 0x0a, 0x73, 0x18, 0xa5, 0x7d, 0x3c, 0x16, 0xc1,
                       0x72, 0x51, 0xb2, 0x66, 0x45, 0xdf, 0x4c, 0x2f, 0x87, 0xeb, 0xc0,
                       0x99, 0x2a, 0xb1, 0x77, 0xfb, 0xa5, 0x1d, 0xb9, 0x2c, 0x2a};
  const Bytes alice_public = {0x85, 0x20, 0xf0, 0x09, 0x89, 0x30, 0xa7, 0x54, 0x74, 0x8b, 0x7d,
                              0xdc, 0xb4, 0x3e, 0xf7, 0x5a, 0x0d, 0xbf, 0x3a, 0x0d, 0x26, 0x38,
                              0x1a, 0xf4, 0xeb, 0xa4, 0xa9, 0x8e, 0xaa, 0x9b, 0x4e, 0x6a};
  assert(phi_core_device_public_key_v1(nullptr, 32, &out) == PHI_CORE_INVALID_ARGUMENT);
  assert(phi_core_device_public_key_v1(alice.data(), 0, &out) == PHI_CORE_INVALID_ARGUMENT);
  assert(phi_core_device_public_key_v1(alice.data(), 31, &out) == PHI_CORE_INVALID_ARGUMENT);
  assert(phi_core_device_public_key_v1(alice.data(), alice.size(), nullptr) ==
         PHI_CORE_INVALID_ARGUMENT);
  assert(out.data == nullptr && out.len == 0);
  assert(phi_core_device_public_key_v1(alice.data(), alice.size(), &out) == PHI_CORE_OK);
  assert(Take(out) == alice_public);
  // An effect answer: EffectCompletion { token { mount 1, serial 1 },
  // space_hidden { outcome HIDDEN } }. The message is checked before the handle.
  const Bytes answer = {0x0a, 0x04, 0x08, 0x01, 0x10, 0x01, 0x1a, 0x02, 0x08, 0x01};
  assert(phi_core_complete_effect_v1(0, nullptr, 1) == PHI_CORE_INVALID_ARGUMENT);
  assert(phi_core_complete_effect_v1(0, unknown_field.data(), unknown_field.size()) ==
         PHI_CORE_INVALID_PAYLOAD);
  assert(phi_core_complete_effect_v1(0, nullptr, 0) == PHI_CORE_INVALID_ARGUMENT);
  assert(phi_core_complete_effect_v1(0, answer.data(), answer.size()) == PHI_CORE_INVALID_HANDLE);
  // The secret answer of the device key effect: a key is 32 bytes and a token
  // has a mount and a serial. Both are checked before the handle.
  const Bytes key(32, 7);
  assert(phi_core_complete_effect_secret_v1(0, 1, 1, nullptr, 32) == PHI_CORE_INVALID_ARGUMENT);
  assert(phi_core_complete_effect_secret_v1(0, 1, 1, key.data(), 31) == PHI_CORE_INVALID_ARGUMENT);
  assert(phi_core_complete_effect_secret_v1(0, 0, 1, key.data(), key.size()) ==
         PHI_CORE_INVALID_ARGUMENT);
  assert(phi_core_complete_effect_secret_v1(0, 1, 0, key.data(), key.size()) ==
         PHI_CORE_INVALID_ARGUMENT);
  assert(phi_core_complete_effect_secret_v1(0, 1, 1, key.data(), key.size()) ==
         PHI_CORE_INVALID_HANDLE);
  // A submission with a secret beside it: Submission { confirm_recovery {
  // store: 16 bytes } } and the code that a user typed. Only this kind takes
  // a secret, and the arguments are checked before the handle.
  Bytes confirm = {0x42, 0x12, 0x0a, 0x10};
  confirm.insert(confirm.end(), 16, 2);
  const Bytes code = {'c', 'o', 'd', 'e'};
  assert(phi_core_submit_v1(0, confirm.data(), confirm.size(), &ticket) ==
         PHI_CORE_INVALID_ARGUMENT);
  assert(phi_core_submit_secret_v1(0, confirm.data(), confirm.size(), code.data(), code.size(),
                                   nullptr) == PHI_CORE_INVALID_ARGUMENT);
  assert(phi_core_submit_secret_v1(0, confirm.data(), confirm.size(), nullptr, 1, &ticket) ==
         PHI_CORE_INVALID_ARGUMENT);
  assert(phi_core_submit_secret_v1(0, confirm.data(), confirm.size(), code.data(),
                                   (16u << 20) + 1, &ticket) == PHI_CORE_TOO_LARGE);
  assert(phi_core_submit_secret_v1(0, query.data(), query.size(), code.data(), code.size(),
                                   &ticket) == PHI_CORE_INVALID_ARGUMENT);
  assert(phi_core_submit_secret_v1(0, unknown_field.data(), unknown_field.size(), code.data(),
                                   code.size(), &ticket) == PHI_CORE_INVALID_PAYLOAD);
  assert(phi_core_submit_secret_v1(0, confirm.data(), confirm.size(), code.data(), code.size(),
                                   &ticket) == PHI_CORE_INVALID_HANDLE);
  // A secret leaves in a buffer of its own type. One that is not zero is
  // refused and left intact; freeing zero or null does nothing.
  PhiSecretBuffer secret = {};
  assert(phi_core_take_secret_v1(0, 1, nullptr) == PHI_CORE_INVALID_ARGUMENT);
  uint8_t held[4] = {1, 1, 1, 1};
  PhiSecretBuffer used = {held, sizeof held};
  assert(phi_core_take_secret_v1(0, 1, &used) == PHI_CORE_INVALID_ARGUMENT);
  assert(used.data == held && used.len == sizeof held);
  assert(phi_core_take_secret_v1(0, 1, &secret) == PHI_CORE_INVALID_HANDLE);
  assert(!secret.data && secret.len == 0);
  phi_core_secret_buffer_free_v1(&secret);
  phi_core_secret_buffer_free_v1(nullptr);
  assert(phi_core_poll_v1(0, 0, nullptr) == PHI_CORE_INVALID_ARGUMENT);
  assert(phi_core_join_close_v1(0, 0, nullptr) == PHI_CORE_INVALID_ARGUMENT);
  assert(phi_core_cancel_v1(0, 1, nullptr) == PHI_CORE_INVALID_ARGUMENT);
  // Zero is never a handle.
  assert(phi_core_poll_v1(0, 0, &out) == PHI_CORE_INVALID_HANDLE);
  assert(phi_core_cancel_v1(0, 1, &cancelled) == PHI_CORE_INVALID_HANDLE);
  assert(handle == 0 && ticket == 0 && cancelled == 0 && !out.data && out.len == 0);

  PhiBuffer info = {};
  assert(phi_core_info_v1(&info) == PHI_CORE_OK);
  // A descriptor that still owns a buffer is refused and left intact.
  auto* owned = info.data;
  assert(phi_core_info_v1(&info) == PHI_CORE_INVALID_ARGUMENT && info.data == owned);
  // CoreInfo starts with abi_major = 1 and the current abi_minor.
  const Bytes bytes = Take(info);
  assert(bytes.size() > 4 && bytes[0] == 0x08 && bytes[1] == 1 && bytes[2] == 0x10 && bytes[3] == 70);
}

}  // namespace

int main() {
  ArgumentProbe();
  RefusedMountProbe();
  std::vector<std::thread> threads;
  for (int i = 0; i < 4; ++i)
    threads.emplace_back([] {
      for (int j = 0; j < 3; ++j) MountProbe();
    });
  for (auto& thread : threads) thread.join();
  std::cout << "C++ runtime ABI: arguments, a refused mount, and 12 mounts on 4 threads with "
               "ordered events, clean close and dead handles passed\n";
}
