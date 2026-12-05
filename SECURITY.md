# Security policy

## Supported versions

| Version | Security updates |
| --- | --- |
| 1.5.x | Supported release line |
| 1.4.x and earlier | Upgrade to the supported line when available |

## Private reporting

Report a suspected vulnerability through
[GitHub private vulnerability reporting](https://github.com/RastyASWoz/Mlib7z/security/advisories/new).
Include the affected version, platform, build options, minimal reproducer,
expected behavior and observed impact. Attach a small archive when needed and
describe how it was generated. Keep vulnerability details out of public issues
until maintainers have assessed the report and coordinated disclosure.

## Archive safety boundaries

- Extraction checks archive paths for traversal outside the destination and
  rejects unsafe absolute/parent paths. Link handling is also checked against
  the extraction root. These checks are covered by extraction regression tests.
- Memory extraction enforces output size limits: the C++ facade defaults to a
  1 GiB ceiling per item and accepts a lower `maxBytes`; the C ABI exposes
  `mlib7z_extract_item_to_memory_limited`. Limits are enforced while writing
  decoded bytes, including when archive size metadata is incorrect. For disk
  extraction, applications should enforce their own disk, CPU and time budgets;
  the per-item memory limit is not a total disk extraction quota.
- Linux Clang CI runs ASan and UBSan, with strict LSan checks for native common
  tests and `FfiC`. Python-hosted checks use the matching ASan runtime with host
  leak reporting disabled. Fuzz seeds run as deterministic regressions in the
  `common` suite; the fuzz harness is also available in `tests/fuzzing/`.

When embedding the library to process untrusted archives, use an isolated
destination, an unprivileged process, appropriate resource budgets and the
current supported release. License build switches select included components;
record them in vulnerability reports so maintainers can reproduce the same path.
