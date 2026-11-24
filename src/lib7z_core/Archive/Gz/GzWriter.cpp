// GzWriter.cpp — Gzip archive writer (header + Deflate + CRC32 trailer)
#include "lib7z/core/ArchiveRegistry.h"
#include "lib7z/core/CodecRegistry.h"
#include "lib7z/io/MemoryStream.h"

#include "C/CpuArch.h"

#include "../HandlerUtil.h"
#include "7zCrc.h"

#include <cstring>
#include <ctime>
#include <vector>

namespace lib7z::archive {
namespace {

class GzWriter : public ArchiveWriter {
    static void writeStoredBlocks(io::SequentialWriter& out, const std::vector<Byte>& input) {
        const SizeT kChunk = 65535;
        SizeT offset = 0;
        while (offset < input.size()) {
            SizeT chunk = input.size() - offset;
            if (chunk > kChunk)
                chunk = kChunk;
            bool isLast = (offset + chunk >= input.size());
            Byte blockHdr = isLast ? 0x01 : 0x00;
            out.writeExact(&blockHdr, 1);
            UInt16 len16 = (UInt16)chunk;
            UInt16 nlen16 = (UInt16)(~len16);
            Byte lenBuf[4];
            lenBuf[0] = (Byte)len16;
            lenBuf[1] = (Byte)(len16 >> 8);
            lenBuf[2] = (Byte)nlen16;
            lenBuf[3] = (Byte)(nlen16 >> 8);
            out.writeExact(lenBuf, 4);
            out.writeExact(input.data() + offset, chunk);
            offset += chunk;
        }
    }

  public:
    auto updateItems(std::unique_ptr<io::SequentialWriter> outStream, UInt32 numItems, IArchiveUpdateCallback* callback)
        -> VoidResult override {
        CrcGenerateTable();
        if (numItems != 1 || !callback)
            return ErrorCode::InvalidArg;

        // Gzip only supports single file
        Int32 newData = 1, newProps = 1;
        UInt32 idx = 0;
        Z7_TRY(callback->getUpdateItemInfo(0, &newData, &newProps, &idx));

        std::unique_ptr<io::SequentialReader> inStream;
        Z7_TRY(callback->getStream(0, &inStream));
        if (!inStream)
            return ErrorCode::InvalidArg;

        // Write gzip header
        Byte hdr[10] = {0x1F, 0x8B, 8, 0, 0, 0, 0, 0, 0, 3}; // Deflate, no flags, Unix OS
        Z7_TRY(outStream->writeExact(hdr, 10));

        // Read all input, compute CRC32
        std::vector<Byte> input;
        Byte buf[65536];
        UInt32 crc = CRC_INIT_VAL;
        for (;;) {
            auto r = inStream->read(buf, sizeof(buf));
            if (!r)
                return r.error();
            SizeT n = r.value();
            if (n == 0)
                break;
            crc = CrcUpdate(crc, buf, n);
            input.insert(input.end(), buf, buf + n);
        }
        UInt32 crcFinal = CRC_GET_DIGEST(crc);
        (void)numItems;

        // Use Deflate encoder for RFC 1951 block output
        auto encoder = core::CodecRegistry::instance().createEncoder(0x40108);
        if (encoder) {
            lib7z::io::MemoryReader mr(input.data(), input.size());
            lib7z::io::MemoryWriter mw;
            auto compRes = encoder->code(mr, mw, input.size(), {}, callback);
            if (!compRes && compRes.error() == ErrorCode::ProgressAbort)
                return compRes.error();
            if (compRes.has_value()) {
                Z7_TRY(outStream->writeExact(mw.data(), mw.size()));
            } else {
                writeStoredBlocks(*outStream, input);
            }
        } else if (!input.empty()) {
            writeStoredBlocks(*outStream, input);
        }

        if (input.empty() && !encoder) {
            const Byte empty[] = {3, 0};
            Z7_TRY(outStream->writeExact(empty, 2));
        }

        // Write trailer: CRC32 + ISIZE
        Byte trailer[8];
        SetUi32(trailer, crcFinal);
        SetUi32(trailer + 4, (UInt32)input.size());
        Z7_TRY(outStream->writeExact(trailer, 8));

        if (callback)
            Z7_TRY(callback->setOperationResult(0));
        return {};
    }
};

static struct GzWReg {
    GzWReg() {
        core::ArchiveRegistry::instance().add(core::ArchiveHandlerEntry{
            ArchiveFormatInfo{"GZip", {"gz", "gzip", "tgz", "tpz"}, "gz", {0x1F, 0x8B}, 0, true, 0, "Gzip"},
            nullptr, // Reader registered by GzHandler.cpp
            []() -> std::unique_ptr<ArchiveWriter> { return std::make_unique<GzWriter>(); }, nullptr});
    }
} g_gzWReg;

} // anonymous namespace
} // namespace lib7z::archive
