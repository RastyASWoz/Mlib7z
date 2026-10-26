// FileStream.cpp — Out-of-line destructors for PIMPL-bound stream adapters
// These must be defined here (not in header) because FileReader/FileWriter
// use PIMPL with incomplete types in the header.
#include "lib7z/io/FileStream.h"

namespace lib7z::io {

FileInStream::FileInStream() = default;
FileInStream::FileInStream(FileReader&& file) : _file(std::move(file)) {}
FileInStream::~FileInStream() = default;

FileOutStream::FileOutStream() = default;
FileOutStream::FileOutStream(FileWriter&& file) : _file(std::move(file)) {}
FileOutStream::~FileOutStream() = default;

} // namespace lib7z::io
