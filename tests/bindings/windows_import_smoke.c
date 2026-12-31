// Offline smoke test for a synthetic signed-in Windows backup. Pass its
// absolute path, raw test account and a fresh, private control directory.
// Never use live data. The input must be immutable for the entire run.
#include "phi_core.h"
#include "phi_windows_import.h"
#include <stdio.h>
#include <string.h>

static PhiWindowsTextV1 text(const char* s) {
  PhiWindowsTextV1 value = {(const uint8_t*)s, strlen(s)};
  return value;
}
static void report(void* context, uint32_t category, uint32_t x, uint32_t y,
                   uint32_t z, uint64_t count) {
  (void)context;
  printf("report %u %u %u %u %llu\n", category, x, y, z, (unsigned long long)count);
}
int main(int argc, char** argv) {
  int unsupported = argc == 5 && !strcmp(argv[4], "--expect-unsupported");
  if ((argc != 4 && !unsupported) || phi_windows_import_abi_version_v1() != 1) return 1;
  PhiWindowsImportRequestV1 r = {0};
  r.backend = text("offline-test");
  r.account = text(argv[2]);
  r.backup_payload = text(argv[1]);
  r.control_directory = text(argv[3]);
  r.attempt[0] = 1;
  r.target[0] = 2;
  r.wall_ms = 1800000000000LL;
  PhiWindowsImportResultV1 prepared = {0};
  r.action = 1;
  uint32_t code = phi_windows_import_report_v1(&r, &prepared, report, NULL);
  if (unsupported) {
    PhiWindowsImportResultV1 empty = {0};
    return code == PHI_CORE_INCOMPATIBLE_ENTITY &&
           !memcmp(&prepared, &empty, sizeof(empty)) ? 0 : 5;
  }
  if (code != PHI_CORE_OK || prepared.stage != 4 || prepared.authority != 1) {
    fprintf(stderr, "prepare failed (%u)\n", code);
    return 2;
  }
  r.action = 3;
  PhiWindowsImportResultV1 inspected = {0};
  if (phi_windows_import_v1(&r, &inspected) != PHI_CORE_OK ||
      memcmp(&inspected, &prepared, sizeof(prepared))) return 3;
  r.action = 2;
  memcpy(r.verification, prepared.verification, sizeof(r.verification));
  PhiWindowsImportResultV1 active = {0};
  if (phi_windows_import_v1(&r, &active) != PHI_CORE_OK ||
      active.stage != 7 || active.authority != 2 ||
      memcmp(active.target, r.target, sizeof(r.target))) return 4;
  return 0;
}
