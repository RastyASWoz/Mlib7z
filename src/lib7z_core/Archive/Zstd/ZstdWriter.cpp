// Zstandard is decode-only in the bundled 7-Zip backend.
// No writer is registered: the former magic+raw-data fallback was not a valid
// Zstandard frame. A real encoder requires separate implementation and tests.
