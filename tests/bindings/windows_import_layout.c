// Compile as C11 on the x64 host and with the package's target C compiler.
#include "phi_core.h"
#include "phi_windows_import.h"

#define FIELD(type, member, value) _Static_assert(offsetof(type, member) == value, #member)
_Static_assert(sizeof(PhiWindowsTextV1) == 16, "text");
FIELD(PhiWindowsTextV1, data, 0);
FIELD(PhiWindowsTextV1, len, 8);
_Static_assert(sizeof(PhiWindowsImportRequestV1) == 144, "request");
FIELD(PhiWindowsImportRequestV1, action, 0);
FIELD(PhiWindowsImportRequestV1, backend, 8);
FIELD(PhiWindowsImportRequestV1, account, 24);
FIELD(PhiWindowsImportRequestV1, backup_payload, 40);
FIELD(PhiWindowsImportRequestV1, control_directory, 56);
FIELD(PhiWindowsImportRequestV1, attempt, 72);
FIELD(PhiWindowsImportRequestV1, target, 88);
FIELD(PhiWindowsImportRequestV1, verification, 104);
FIELD(PhiWindowsImportRequestV1, wall_ms, 136);
_Static_assert(sizeof(PhiWindowsImportResultV1) == 56, "result");
FIELD(PhiWindowsImportResultV1, authority, 0);
FIELD(PhiWindowsImportResultV1, stage, 4);
FIELD(PhiWindowsImportResultV1, target, 8);
FIELD(PhiWindowsImportResultV1, verification, 24);
