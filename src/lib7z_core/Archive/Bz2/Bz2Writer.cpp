// Bz2Writer.cpp — BZip2 archive writer
#include "lib7z/core/ArchiveRegistry.h"
#include "lib7z/core/CodecRegistry.h"
#include "lib7z/io/MemoryStream.h"

#include "../HandlerUtil.h"

#include <cstring>
#include <vector>

namespace lib7z::archive {
namespace {

class Bz2Writer : public ArchiveWriter {
  public:
    auto updateItems(std::unique_ptr<io::SequentialWriter> out, UInt32 n, IArchiveUpdateCallback* cb)
        -> VoidResult override {
        if (n != 1 || !cb)
            return ErrorCode::InvalidArg;
        for (UInt32 i = 0; i < n; i++) {
            Int32 nd = 1, np = 1;
            UInt32 ia = 0;
            Z7_TRY(cb->getUpdateItemInfo(i, &nd, &np, &ia));
            std::unique_ptr<io::SequentialReader> in;
            Z7_TRY(cb->getStream(i, &in));
            if (!in)
                continue;
            std::vector<Byte> data;
            Byte b[65536];
            for (;;) {
                auto r = in->read(b, sizeof(b));
                if (!r)
                    return r.error();
                SizeT sz = r.value();
                if (!sz)
                    break;
                data.insert(data.end(), b, b + sz);
            }

            // BZip2 encoder produces the complete stream (header + data + EOS footer)
            auto enc = core::CodecRegistry::instance().createEncoder(0x40202);
            if (enc) {
                lib7z::io::MemoryReader mr(data.data(), data.size());
                lib7z::io::MemoryWriter mw;
                auto res = enc->code(mr, mw, data.size(), {}, cb);
                if (res) {
                    Z7_TRY(out->writeExact(mw.buffer().data(), mw.buffer().size()));
                } else {
                    return res.error();
                }
            } else {
                return ErrorCode::Unsupported;
            }
        }
        if (cb)
            Z7_TRY(cb->setOperationResult(0));
        return {};
    }
};

static struct Bz2WReg {
    Bz2WReg() {
        core::ArchiveRegistry::instance().add(core::ArchiveHandlerEntry{
            ArchiveFormatInfo{"BZip2", {"bz2", "bzip2"}, "bz2", {'B', 'Z', 'h'}, 0, true, 0, "BZip2"}, nullptr,
            []() -> std::unique_ptr<ArchiveWriter> { return std::make_unique<Bz2Writer>(); }, nullptr});
    }
} _bz2w;

} // namespace
} // namespace lib7z::archive
void __bz2_writer_anchor() {}
