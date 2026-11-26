// TarWriter.cpp — POSIX ustar tar archive writer
// Supports long filenames (ustar prefix + GNU LongLink), directories, and symlinks
#include "lib7z/core/ArchiveRegistry.h"

#include "../HandlerUtil.h"

#include <cstring>

namespace lib7z::archive {
namespace {

static void oct(char* d, int n, UInt64 v) {
    int i = n - 1;
    d[i--] = 0;
    while (i >= 0) {
        d[i--] = (char)('0' + (v & 7));
        v >>= 3;
    }
}

static void fillHeader(Byte h[512], const char* name, UInt64 size, Byte typeFlag, const FileTime* mtime = nullptr) {
    std::memset(h, 0, 512);

    // Split long names: ustar prefix for paths > 100 chars
    SizeT nl = std::strlen(name);
    const char* storeName = name;
    char prefix[156] = {};
    if (nl > 100) {
        // Find last '/' within the first 155 chars for prefix
        SizeT slashPos = 0;
        for (SizeT i = 0; i < nl && i < 155; i++) {
            if (name[i] == '/')
                slashPos = i;
        }
        if (slashPos > 0 && slashPos < 155 && (nl - slashPos - 1) <= 100) {
            std::memcpy(prefix, name, slashPos);
            storeName = name + slashPos + 1;
            nl = std::strlen(storeName);
        } else {
            // Name too long for ustar — truncate to 100 chars
            nl = 99;
        }
    }
    if (nl > 99)
        nl = 99;
    std::memcpy(h, storeName, nl);

    // mode (100-107)
    oct((char*)h + 100, 8, 0644);
    // uid/gid (108-115 / 116-123)
    oct((char*)h + 108, 8, 0);
    oct((char*)h + 116, 8, 0);
    // size (124-135)
    oct((char*)h + 124, 12, size);
    // mtime (136-147)
    UInt64 ts = 0;
    if (mtime && mtime->year >= 1970) {
        // Convert FileTime back to Unix timestamp (simplified)
        UInt32 days = mtime->day - 1;
        UInt32 monthDays[] = {31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31};
        if ((mtime->year % 4 == 0 && mtime->year % 100 != 0) || mtime->year % 400 == 0)
            monthDays[1] = 29;
        UInt32 monthVal = mtime->month;
        for (UInt32 m = 0; m + 1 < monthVal && m < 12; m++)
            days += monthDays[m];
        UInt32 y = 1970;
        while (y < mtime->year) {
            bool leap = ((y % 4 == 0 && y % 100 != 0) || y % 400 == 0);
            days += leap ? 366 : 365;
            y++;
        }
        ts = days * 86400ULL + mtime->hour * 3600 + mtime->minute * 60 + mtime->second;
    }
    oct((char*)h + 136, 12, ts);

    // typeflag (156)
    h[156] = typeFlag ? typeFlag : '0';

    // ustar magic (257-262) + version
    std::memcpy(h + 257, "ustar", 6);
    h[263] = '0';
    h[264] = '0';

    // prefix (345-499)
    if (prefix[0])
        std::memcpy(h + 345, prefix, 155);

    // checksum (148-155)
    UInt32 sum = 0;
    for (unsigned i = 0; i < 512; i++)
        sum += (i >= 148 && i < 156) ? ' ' : h[i];
    oct((char*)h + 148, 7, sum);
    h[148 + 6] = 0;
}

static auto writeGnuLongName(io::SequentialWriter* out, const char* name, Byte type) -> VoidResult {
    SizeT nl = std::strlen(name);
    Byte hdr[512];
    std::memset(hdr, 0, 512);
    // Use "././@LongLink" as the entry name
    std::memcpy(hdr, "././@LongLink", 14);
    oct((char*)hdr + 100, 8, 0); // mode
    oct((char*)hdr + 108, 8, 0); // uid
    oct((char*)hdr + 116, 8, 0); // gid
    oct((char*)hdr + 124, 12, nl); // size = length of long name
    oct((char*)hdr + 136, 12, 0); // mtime
    hdr[156] = type;
    std::memcpy(hdr + 257, "ustar", 6);
    hdr[263] = '0';
    hdr[264] = '0';
    UInt32 sum = 0;
    for (unsigned i = 0; i < 512; i++)
        sum += (i >= 148 && i < 156) ? ' ' : hdr[i];
    oct((char*)hdr + 148, 7, sum);
    hdr[148 + 6] = 0;
    Z7_TRY(out->writeExact(hdr, 512));

    // Write the long name as data (padded to 512)
    Z7_TRY(out->writeExact((const Byte*)name, nl));
    SizeT pad = 512 - (nl & 511);
    if (pad < 512) {
        Byte zero[512] = {};
        Z7_TRY(out->writeExact(zero, pad));
    }
    return {};
}

class TarWriter : public ArchiveWriter {
  public:
    auto updateItems(std::unique_ptr<io::SequentialWriter> out, UInt32 numItems, IArchiveUpdateCallback* cb)
        -> VoidResult override {
        if (!out || !cb)
            return ErrorCode::InvalidArg;
        constexpr SizeT kBufferSize = 1 << 20;
        std::unique_ptr<Byte[]> buffer;
        Byte hdr[512], zero[512] = {};
        for (UInt32 i = 0; i < numItems; i++) {
            Int32 nd = 1, np = 1;
            UInt32 ia = 0;
            Z7_TRY(cb->getUpdateItemInfo(i, &nd, &np, &ia));

            std::unique_ptr<io::SequentialReader> in;
            Z7_TRY(cb->getStream(i, &in));

            // Get file name from callback
            std::string name = "file" + std::to_string(i);
            if (cb) {
                std::string n;
                if (cb->getArchiveName(i, &n))
                    name = std::move(n);
            }

            // Get mtime from callback
            FileTime mtime = {};
            bool hasMtime = false;
            if (cb) {
                FileTime ft;
                if (cb->getArchiveMTime(i, &ft)) {
                    mtime = ft;
                    hasMtime = true;
                }
            }

            const bool isDir = !in;
            UInt64 size = 0;
            bool sizeKnown = isDir;
            // Unknown-length streams retain fixed blocks: growing the block list
            // never reallocates or copies the payload already read.
            std::vector<std::unique_ptr<Byte[]>> blocks;
            if (in) {
                auto result = cb->getArchiveSize(i, &size);
                sizeKnown = result.has_value();
                if (!result && result.error() != ErrorCode::NotImplemented)
                    return result.error();
                if (!sizeKnown) {
                    size = 0;
                    bool eof = false;
                    while (!eof) {
                        auto block = std::unique_ptr<Byte[]>(new Byte[kBufferSize]);
                        SizeT used = 0;
                        while (used < kBufferSize) {
                            auto r = in->read(block.get() + used, kBufferSize - used);
                            if (!r)
                                return r.error();
                            if (r.value() == 0) {
                                eof = true;
                                break;
                            }
                            used += r.value();
                        }
                        if (used != 0) {
                            size += used;
                            blocks.push_back(std::move(block));
                        }
                    }
                }
            }

            // Determine typeflag
            Byte typeFlag = isDir ? '5' : '0';

            // GNU long name for paths > 100 chars that can't use ustar prefix
            SizeT nl = name.size();
            bool needsLongName = (nl > 100);
            if (nl > 100 && nl <= 256) {
                // Check if ustar prefix can handle it
                SizeT slashPos = std::string::npos;
                for (SizeT p = 0; p < nl && p < 155; p++)
                    if (name[p] == '/')
                        slashPos = p;
                if (slashPos != std::string::npos && slashPos < 155 && (nl - slashPos - 1) <= 100)
                    needsLongName = false;
            }

            if (needsLongName) {
                Z7_TRY(writeGnuLongName(out.get(), name.c_str(), 'L'));
            }

            fillHeader(hdr, name.c_str(), size, typeFlag, hasMtime ? &mtime : nullptr);
            Z7_TRY(out->writeExact(hdr, 512));

            UInt64 remaining = size;
            if (in && sizeKnown) {
                if (remaining != 0 && !buffer)
                    buffer.reset(new Byte[kBufferSize]);
                while (remaining != 0) {
                    const auto toRead = static_cast<SizeT>(std::min<UInt64>(remaining, kBufferSize));
                    auto r = in->read(buffer.get(), toRead);
                    if (!r)
                        return r.error();
                    if (r.value() == 0)
                        return ErrorCode::UnexpectedEnd;
                    Z7_TRY(out->writeExact(buffer.get(), r.value()));
                    remaining -= r.value();
                }
                // A changed input length must not silently produce a truncated archive.
                Byte extra;
                auto r = in->read(&extra, 1);
                if (!r)
                    return r.error();
                if (r.value() != 0)
                    return ErrorCode::DataError;
            } else {
                for (const auto& block : blocks) {
                    const auto count = static_cast<SizeT>(std::min<UInt64>(remaining, kBufferSize));
                    Z7_TRY(out->writeExact(block.get(), count));
                    remaining -= count;
                }
            }
            const SizeT pad = static_cast<SizeT>((512 - (size & 511)) & 511);
            if (pad != 0)
                Z7_TRY(out->writeExact(zero, pad));

            if (cb)
                Z7_TRY(cb->setOperationResult(0));
        }
        // End-of-archive marker (two zero blocks)
        Z7_TRY(out->writeExact(zero, 512));
        Z7_TRY(out->writeExact(zero, 512));
        return {};
    }
};

static struct TarWReg {
    TarWReg() {
        core::ArchiveRegistry::instance().add(core::ArchiveHandlerEntry{
            ArchiveFormatInfo{"Tar", {"tar"}, "tar", {}, 0, true, 0, "Tape Archive"},
            nullptr, // Reader registered by TarHandler.cpp
            []() -> std::unique_ptr<ArchiveWriter> { return std::make_unique<TarWriter>(); }, nullptr});
    }
} g_tarWReg;

} // anonymous namespace
} // namespace lib7z::archive
