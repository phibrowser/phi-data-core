// Copyright 2026 Phinomenon Inc. Licensed under Apache-2.0.
#ifndef PHI_WINDOWS_IMPORT_V1_H
#define PHI_WINDOWS_IMPORT_V1_H
#include <stddef.h>
#include <stdint.h>
#ifdef __cplusplus
extern "C" {
#endif
// Separately negotiated extension. The main wire ABI is 1.73.
// Not enabled by CoreInfo or by a host journal. Link only the exact pinned core.
typedef struct PhiWindowsTextV1 { const uint8_t* data; size_t len; } PhiWindowsTextV1;
typedef struct PhiWindowsImportRequestV1 {
  uint32_t action; // 1 prepare; 2 activate; 3 inspect bound attempt without migration writes.
  PhiWindowsTextV1 backend, account, backup_payload, control_directory;
  uint8_t attempt[16], target[16], verification[32];
  int64_t wall_ms;
} PhiWindowsImportRequestV1;
typedef struct PhiWindowsImportResultV1 {
  uint32_t authority; // 1 legacy, 2 core.
  uint32_t stage; // 4 verified, 6 core-active, 7 retained.
  uint8_t target[16], verification[32];
} PhiWindowsImportResultV1;
uint32_t phi_windows_import_abi_version_v1(void);
// Additional extension statuses. Retry IO_ERROR after restoring access or space.
// RECOVERY_REQUIRED means stop and inspect the existing attempt and backup.
// INVALID_ARGUMENT indicates a bad request/path, INVALID_PAYLOAD an unreadable
// backup or a refused attempt, INCOMPATIBLE_ENTITY an unsupported store layout
// or a Space table format newer than 2. Preserve the backup for a newer core.
// TOO_LARGE indicates oversized text. BUSY means retry after releasing the lock.
// Activation can take effect before INTERNAL_ERROR during first open/close.
// Repeating action 2 with the same inputs is safe.
static const uint32_t PHI_WINDOWS_IO_ERROR = 100;
static const uint32_t PHI_WINDOWS_RECOVERY_REQUIRED = 101;
// Blocking worker-only call. Host must hold the full-user-data writer fence,
// join all legacy writers, and verify the immutable rollback backup first.
// Paths are absolute local drive paths in UTF-8, each input is nonempty and at most 32768 bytes.
// Control directory must already exist. Data filename is always data.sqlite.
// Input/output must be aligned, initialized, nonoverlapping and valid until
// return. Output must be zeroed. Uses the status codes above and PHI_CORE_*; errors leave out
// unchanged but may leave durable progress. Resume with the same identity,
// backup and attempt; never fall back to legacy. The kernel owns its account
// lock for the entire call. No mounted runtime, network or secret calls here.
// V1 neither exposes nor enforces replayedKinds coverage. Successful import
// does not authorize sync writers. Coverage requires a separate host contract.
uint32_t phi_windows_import_v1(const PhiWindowsImportRequestV1*, PhiWindowsImportResultV1*);
// Optional synchronous report. Arguments after context are category, x, y, z,
// count. Codes follow the migration enums in phi_host.proto.
// 1 disposition (reason, record kind, action), 2 refusal (reason, record kind, 0),
// 3 shown differences (surface, kind, 0), 4 refusal class (class, 0, 0).
// A category 3 row with zero coordinates gives the total when compared.
// Only class counts persist. Capture the other rows on the initial build, even
// on refusal. The visitor must not throw, unwind, reenter or alias the output.
typedef void (*PhiWindowsImportVisitorV1)(void*, uint32_t, uint32_t, uint32_t, uint32_t, uint64_t);
uint32_t phi_windows_import_report_v1(const PhiWindowsImportRequestV1*, PhiWindowsImportResultV1*,
                                      PhiWindowsImportVisitorV1, void* context);
#ifdef __cplusplus
}
#endif
#endif
