#include "../UnixArchive.h"
namespace lib7z::archive {
namespace {
class CpioWriter : public ArchiveWriter {
  public:
    auto updateItems(std::unique_ptr<io::SequentialWriter> output, UInt32 count, IArchiveUpdateCallback* callback)
        -> VoidResult override {
        if (!output)
            return ErrorCode::InvalidArg;
        auto inputs = unixarc::collect(count, callback, true);
        if (!inputs)
            return inputs.error();
        return unixarc::newc(*output, inputs.value());
    }
};
struct Register {
    Register() {
        core::ArchiveRegistry::instance().add({ArchiveFormatInfo{"Cpio", {"cpio"}, "cpio", {}, 0, true, 0, "CPIO newc"},
                                               nullptr, [] { return std::make_unique<CpioWriter>(); }, nullptr});
    }
} registration;
} // namespace
} // namespace lib7z::archive
void __cpio_writer_anchor() {}
