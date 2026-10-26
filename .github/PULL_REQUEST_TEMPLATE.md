### Summary of Changes
Provide a concise overview of the problem addressed, rationale, and specific modifications.

### Type of Change
- [ ] Bug fix (non-breaking fix for an issue)
- [ ] New feature (non-breaking functional enhancement)
- [ ] Refactoring (internal cleanup with zero behavioral regression)
- [ ] Documentation update
- [ ] Build system / CI improvement

### Verification
- [ ] Code passes `clang-format` according to the repository `.clang-format` specification
- [ ] CMake builds cleanly with zero new warnings
- [ ] CTest test suite passes (`ctest -L common --output-on-failure`)
- [ ] Unit or regression test case added for the modified functionality

### ABI / API Impact
- [ ] Public C++ facade (`include/mlib7z/`) remains backward-compatible
- [ ] Public C-ABI (`include/mlib7z_c_api.h`) layout and symbol exports remain unchanged
