#ifndef LIB7Z_ARCHIVE_CONCURRENT_EXTRACT_H
#define LIB7Z_ARCHIVE_CONCURRENT_EXTRACT_H

#include "lib7z/archive/Archive.h"

namespace lib7z::archive {
// Optional capability registered for the lifetime of its callback. Existing callback vtables
// and the C ABI are unchanged. Calls may originate from different workers;
// the implementation serializes user callbacks and owns per-index state.
class IArchiveConcurrentExtractCallback {
    IArchiveExtractCallback* _callback;

  protected:
    explicit IArchiveConcurrentExtractCallback(IArchiveExtractCallback* callback);

  public:
    virtual ~IArchiveConcurrentExtractCallback();
    IArchiveConcurrentExtractCallback(const IArchiveConcurrentExtractCallback&) = delete;
    auto operator=(const IArchiveConcurrentExtractCallback&) -> IArchiveConcurrentExtractCallback& = delete;
    static auto find(IArchiveExtractCallback* callback) -> IArchiveConcurrentExtractCallback*;
    virtual bool supportsConcurrentExtract(const UInt32*, UInt32) const { return false; }
    virtual auto getConcurrentStream(UInt32, std::unique_ptr<io::SequentialWriter>*) -> VoidResult {
        return ErrorCode::NotImplemented;
    }
    virtual bool onConcurrentProgress(UInt32) { return true; }
    virtual auto finishConcurrentItem(UInt32, ErrorCode) -> VoidResult { return ErrorCode::NotImplemented; }
};
} // namespace lib7z::archive
#endif
