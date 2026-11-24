// TarHandler.cpp — Tar archive reader implementation
// Supports POSIX ustar, GNU tar (long names, sparse), and PAX extended headers

#include "TarHandler.h"

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <map>

namespace lib7z::archive {

static constexpr SizeT TAR_BLOCK_SIZE = 512;

// ================================================================
// Helpers
// ================================================================

static bool parseOctalStrict(const char* p, SizeT len, UInt64& val) {
    val = 0;
    SizeT i = 0;
    while (i < len && p[i] == ' ')
        ++i;
    bool hasDigits = false;
    while (i < len && p[i] >= '0' && p[i] <= '7') {
        hasDigits = true;
        if (val > (UINT64_MAX >> 3))
            return false;
        val = (val << 3) | static_cast<UInt64>(p[i] - '0');
        ++i;
    }
    if (!hasDigits)
        return false;
    while (i < len) {
        if (p[i] != ' ' && p[i] != '\0')
            return false;
        ++i;
    }
    return true;
}

static bool parseTarSize(const Byte* p, SizeT len, UInt64& val) {
    if (len == 12 && (p[0] & 0x80) != 0) {
        if (p[0] != 0x80)
            return false;
        if ((p[1] | p[2] | p[3]) != 0)
            return false;
        val = 0;
        for (SizeT i = 4; i < 12; ++i)
            val = (val << 8) | p[i];
        return true;
    }
    return parseOctalStrict(reinterpret_cast<const char*>(p), len, val);
}

static UInt64 parseOctal(const char* p, SizeT len) {
    UInt64 val = 0;
    while (len > 0 && (*p == ' ' || *p == '0')) {
        p++;
        len--;
    }
    while (len > 0 && *p >= '0' && *p <= '7') {
        val = (val << 3) | (UInt64)(*p - '0');
        p++;
        len--;
    }
    return val;
}

static bool blockIsAllZero(const Byte* p, SizeT len) {
    for (SizeT i = 0; i < len; i++)
        if (p[i] != 0)
            return false;
    return true;
}

static void unixTimeToFileTime(UInt64 mtime, FileTime& ft) {
    ft.year = 1970;
    ft.month = 1;
    ft.day = 1;
    ft.hour = 0;
    ft.minute = 0;
    ft.second = 0;
    ft.nanosecond100 = 0;
    if (mtime == 0)
        return;

    ft.second = (Byte)(mtime % 60);
    mtime /= 60;
    ft.minute = (Byte)(mtime % 60);
    mtime /= 60;
    ft.hour = (Byte)(mtime % 24);
    mtime /= 24;
    UInt64 days = mtime;
    UInt32 y = 1970;
    while (true) {
        UInt32 daysInYear = ((y % 4 == 0 && y % 100 != 0) || y % 400 == 0) ? 366 : 365;
        if (days < daysInYear)
            break;
        days -= daysInYear;
        y++;
    }
    ft.year = y;
    UInt32 monthDays[] = {31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31};
    if ((y % 4 == 0 && y % 100 != 0) || y % 400 == 0)
        monthDays[1] = 29;
    UInt32 m = 0;
    while (m < 12 && days >= monthDays[m]) {
        days -= monthDays[m];
        m++;
    }
    ft.month = (Byte)(m + 1);
    ft.day = (Byte)(days + 1);
}

// Parse a PAX extended header value (length + key=value\n records)
static void parsePaxData(const Byte* data, SizeT size, std::string& longName, std::string& longLink,
                         std::string& paxUser, std::string& paxGroup, UInt64& paxSize, UInt64& paxAtime,
                         UInt64& paxCtime) {
    SizeT pos = 0;
    while (pos < size) {
        // Read decimal length
        UInt64 recLen = 0;
        while (pos < size && data[pos] >= '0' && data[pos] <= '9') {
            recLen = recLen * 10 + (data[pos] - '0');
            pos++;
        }
        if (pos >= size || data[pos] != ' ')
            break;
        pos++; // skip space

        SizeT recStart = pos;
        SizeT recEnd = (recLen > 1) ? std::min(recStart + recLen - 1, (UInt64)size) : size;
        if (recEnd <= recStart)
            break;

        // Find the '=' separator
        SizeT eqPos = recStart;
        while (eqPos < recEnd && data[eqPos] != '=')
            eqPos++;
        if (eqPos >= recEnd) {
            pos = recEnd;
            continue;
        }

        std::string key((const char*)data + recStart, eqPos - recStart);
        std::string value((const char*)data + eqPos + 1, recEnd - eqPos - 1);
        // Trim trailing newline
        if (!value.empty() && value.back() == '\n')
            value.pop_back();

        if (key == "path")
            longName = std::move(value);
        else if (key == "linkpath")
            longLink = std::move(value);
        else if (key == "uname")
            paxUser = std::move(value);
        else if (key == "gname")
            paxGroup = std::move(value);
        else if (key == "size")
            paxSize = (UInt64)strtoull(value.c_str(), nullptr, 10);
        else if (key == "atime")
            paxAtime = (UInt64)strtoull(value.c_str(), nullptr, 10);
        else if (key == "ctime")
            paxCtime = (UInt64)strtoull(value.c_str(), nullptr, 10);

        pos = recEnd;
    }
}

// ================================================================
// Header parsing
// ================================================================

auto TarReader::parseHeader(UInt64 offset, Item& item) -> bool {
    Byte header[TAR_BLOCK_SIZE];
    auto result = _stream->readAt(offset, header, TAR_BLOCK_SIZE);
    if (!result || result.value() != TAR_BLOCK_SIZE)
        return false;

    if (blockIsAllZero(header, TAR_BLOCK_SIZE))
        return false;

    // Validate 512-byte TAR header checksum (unsigned sum or legacy signed sum)
    UInt64 headerChecksum = 0;
    if (!parseOctalStrict(reinterpret_cast<const char*>(header + 148), 8, headerChecksum))
        return false;
    UInt32 unsignedSum = 0;
    Int32 signedSum = 0;
    for (SizeT i = 0; i < TAR_BLOCK_SIZE; ++i) {
        const Byte b = (i >= 148 && i < 156) ? static_cast<Byte>(' ') : header[i];
        unsignedSum += b;
        signedSum += static_cast<signed char>(b);
    }
    if (headerChecksum != unsignedSum && static_cast<UInt32>(headerChecksum) != static_cast<UInt32>(signedSum))
        return false;

    // name (0-99)
    char nameBuf[101] = {};
    std::memcpy(nameBuf, header, 100);
    item.name = nameBuf;

    // mode (100-107)
    item.mode = (UInt32)parseOctal((const char*)header + 100, 8);

    // size (124-135)
    if (!parseTarSize(header + 124, 12, item.size))
        return false;

    // mtime (136-147)
    UInt64 mtimeRaw = parseOctal((const char*)header + 136, 12);
    unixTimeToFileTime(mtimeRaw, item.mTime);

    // typeflag (156)
    item.typeFlag = header[156];

    if (item.typeFlag == '5') {
        item.isDir = true;
        item.size = 0;
    } else if (item.typeFlag == 0 || item.typeFlag == '0' || item.typeFlag == '7') {
        item.isDir = false;
    } else {
        item.isDir = false;
    }

    // linkname (157-256)
    if (item.typeFlag == '2') {
        char linkBuf[101] = {};
        std::memcpy(linkBuf, header + 157, 100);
        item.symLink = linkBuf;
    } else if (item.typeFlag == '1') {
        char linkBuf[101] = {};
        std::memcpy(linkBuf, header + 157, 100);
        item.hardLink = linkBuf;
    }

    // uname (265-296)
    char unameBuf[33] = {};
    std::memcpy(unameBuf, header + 265, 32);
    item.user = unameBuf;

    // gname (297-328)
    char gnameBuf[33] = {};
    std::memcpy(gnameBuf, header + 297, 32);
    item.group = gnameBuf;

    // ustar prefix (345-499) for names > 100 chars (ustar format)
    if (std::memcmp(header + 257, "ustar", 5) == 0) {
        char prefixBuf[156] = {};
        std::memcpy(prefixBuf, header + 345, 155);
        if (prefixBuf[0]) {
            item.name = std::string(prefixBuf) + "/" + item.name;
        }
    }

    item.headerOffset = offset;
    item.dataOffset = offset + TAR_BLOCK_SIZE;

    // default atime/ctime same as mtime
    item.aTime = item.mTime;
    item.cTime = item.mTime;

    return true;
}

static UInt64 dataBlocks(UInt64 size) {
    return (size + TAR_BLOCK_SIZE - 1) / TAR_BLOCK_SIZE;
}

// ================================================================
// ArchiveReader implementation
// ================================================================

auto TarReader::open(std::unique_ptr<io::RandomAccessReader> stream, const UInt64* maxCheckStartPosition,
                     IArchiveOpenCallback* callback) -> VoidResult {
    (void)maxCheckStartPosition;
    _stream = std::move(stream);
    _items.clear();

    auto sz = _stream->size();
    if (!sz)
        return sz.error();
    UInt64 fileSize = sz.value();
    if (fileSize < TAR_BLOCK_SIZE)
        return ErrorCode::NoArchive;

    UInt64 offset = 0;

    // State for GNU/PAX long names carried across entries
    std::string gnuLongName;
    std::string gnuLongLink;
    std::string paxPath, paxLinkPath, paxUser, paxGroup;
    UInt64 paxSize = 0;
    UInt64 paxAtime = 0, paxCtime = 0;
    bool hasPaxSize = false;
    bool hasPaxAtime = false, hasPaxCtime = false;

    while (offset + TAR_BLOCK_SIZE <= fileSize) {
        Item item;
        if (!parseHeader(offset, item)) {
            Byte block[TAR_BLOCK_SIZE];
            auto r = _stream->readAt(offset, block, TAR_BLOCK_SIZE);
            if (!r)
                return r.error();
            if (r.value() < TAR_BLOCK_SIZE)
                return ErrorCode::UnexpectedEnd;
            if (blockIsAllZero(block, TAR_BLOCK_SIZE))
                break;
            return offset == 0 ? ErrorCode::NoArchive : ErrorCode::DataError;
        }

        if (item.size > UINT64_MAX - TAR_BLOCK_SIZE * 2)
            return ErrorCode::DataError;

        Byte tf = item.typeFlag;

        // --- GNU long name (type 'L') ---
        if (tf == 'L') {
            gnuLongName.clear();
            if (item.size > 0 && item.size < 65536) {
                gnuLongName.resize((size_t)item.size);
                auto r = _stream->readAt(item.dataOffset, (Byte*)gnuLongName.data(), (SizeT)item.size);
                if (!r || r.value() < item.size)
                    return ErrorCode::UnexpectedEnd;
                if (!gnuLongName.empty() && gnuLongName.back() == 0)
                    gnuLongName.pop_back(); // null terminator
            }
            const UInt64 advance = TAR_BLOCK_SIZE + dataBlocks(item.size) * TAR_BLOCK_SIZE;
            if (advance > UINT64_MAX - offset)
                return ErrorCode::DataError;
            offset += advance;
            if (callback)
                callback->setCompleted(nullptr, &offset);
            continue;
        }

        // --- GNU long link name (type 'K') ---
        if (tf == 'K') {
            gnuLongLink.clear();
            if (item.size > 0 && item.size < 65536) {
                gnuLongLink.resize((size_t)item.size);
                auto r = _stream->readAt(item.dataOffset, (Byte*)gnuLongLink.data(), (SizeT)item.size);
                if (!r || r.value() < item.size)
                    return ErrorCode::UnexpectedEnd;
                if (!gnuLongLink.empty() && gnuLongLink.back() == 0)
                    gnuLongLink.pop_back();
            }
            const UInt64 advance = TAR_BLOCK_SIZE + dataBlocks(item.size) * TAR_BLOCK_SIZE;
            if (advance > UINT64_MAX - offset)
                return ErrorCode::DataError;
            offset += advance;
            if (callback)
                callback->setCompleted(nullptr, &offset);
            continue;
        }

        // --- PAX extended header (type 'x' or 'g') ---
        if (tf == 'x' || tf == 'g') {
            if (item.size > 0 && item.size < 1048576) {
                std::vector<Byte> paxData((size_t)item.size);
                auto r = _stream->readAt(item.dataOffset, paxData.data(), (SizeT)item.size);
                if (r && r.value() >= item.size) {
                    parsePaxData(paxData.data(), (SizeT)item.size, paxPath, paxLinkPath, paxUser, paxGroup, paxSize,
                                 paxAtime, paxCtime);
                    hasPaxSize = (paxSize != 0);
                    hasPaxAtime = (paxAtime != 0);
                    hasPaxCtime = (paxCtime != 0);
                }
            }
            offset += TAR_BLOCK_SIZE + dataBlocks(item.size) * TAR_BLOCK_SIZE;
            if (callback)
                callback->setCompleted(nullptr, &offset);
            continue;
        }

        // --- GNU sparse file type 'S' (treat like regular file) ---
        if (tf == 'S') {
            item.typeFlag = '0';
        }

        // --- Apply GNU long name ---
        if (!gnuLongName.empty()) {
            item.name = std::move(gnuLongName);
            gnuLongName.clear();
        }
        if (!gnuLongLink.empty()) {
            if (item.typeFlag == '2')
                item.symLink = std::move(gnuLongLink);
            else if (item.typeFlag == '1')
                item.hardLink = std::move(gnuLongLink);
            gnuLongLink.clear();
        }

        // --- Apply PAX attributes ---
        if (!paxPath.empty()) {
            item.name = std::move(paxPath);
            item.nameIsUnicode = true;
            paxPath.clear();
        }
        if (!paxLinkPath.empty()) {
            if (item.typeFlag == '2')
                item.symLink = std::move(paxLinkPath);
            else if (item.typeFlag == '1')
                item.hardLink = std::move(paxLinkPath);
            paxLinkPath.clear();
        }
        if (!paxUser.empty()) {
            item.user = std::move(paxUser);
            paxUser.clear();
        }
        if (!paxGroup.empty()) {
            item.group = std::move(paxGroup);
            paxGroup.clear();
        }
        if (hasPaxSize) {
            item.size = paxSize;
            paxSize = 0;
            hasPaxSize = false;
        }
        if (hasPaxAtime) {
            unixTimeToFileTime(paxAtime, item.aTime);
            paxAtime = 0;
            hasPaxAtime = false;
        }
        if (hasPaxCtime) {
            unixTimeToFileTime(paxCtime, item.cTime);
            paxCtime = 0;
            hasPaxCtime = false;
        }

        _items.push_back(std::move(item));

        offset += TAR_BLOCK_SIZE + dataBlocks(item.size) * TAR_BLOCK_SIZE;

        if (callback)
            callback->setCompleted(nullptr, &offset);
    }

    _isOpen = true;
    return {};
}

auto TarReader::close() -> void {
    _stream.reset();
    _items.clear();
    _isOpen = false;
}

auto TarReader::numItems() const -> UInt32 {
    return static_cast<UInt32>(_items.size());
}

auto TarReader::item(UInt32 index) -> Result<ArchiveItem> {
    if (index >= _items.size())
        return ErrorCode::InvalidArg;

    ArchiveItem ai;
    auto& ti = _items[index];
    ai.name = ti.name;
    ai.rawName = ti.name;
    ai.nameIsUnicode = ti.nameIsUnicode;
    ai.size = ti.size;
    ai.packedSize = ti.size;
    ai.isDir = ti.isDir;
    ai.mTime = ti.mTime;
    ai.aTime = ti.aTime;
    ai.cTime = ti.cTime;
    ai.posixAttrib = ti.mode;
    ai.user = ti.user;
    ai.group = ti.group;
    ai.symLink = ti.symLink;
    ai.hardLink = ti.hardLink;
    return ai;
}

auto TarReader::extract(const UInt32* indices, UInt32 numItems_, Int32 testMode, IArchiveExtractCallback* callback)
    -> VoidResult {
    bool extractAll = false;
    if (numItems_ == 0xFFFFFFFF) {
        extractAll = true;
        numItems_ = static_cast<UInt32>(_items.size());
    }

    for (UInt32 i = 0; i < numItems_; i++) {
        UInt32 idx = extractAll ? i : indices[i];
        if (idx >= _items.size())
            return ErrorCode::InvalidArg;

        auto& ti = _items[idx];

        std::unique_ptr<io::SequentialWriter> outStream;
        if (testMode == 0) {
            Z7_TRY(callback->getStream(idx, &outStream, 0));
        }

        // Symlinks and hardlinks have no data — the framework creates the link
        // from ArchiveItem.symLink / hardLink fields.
        if (!ti.isDir && outStream && ti.size > 0 && ti.typeFlag != '2' && ti.typeFlag != '1') {
            UInt64 remaining = ti.size;
            UInt64 dataOffset = ti.dataOffset;
            Byte buf[65536];

            while (remaining > 0) {
                SizeT toRead = static_cast<SizeT>(std::min(remaining, UInt64(sizeof(buf))));
                auto r = _stream->readAt(dataOffset, buf, toRead);
                if (!r)
                    return r.error();
                SizeT n = r.value();
                if (n == 0)
                    return ErrorCode::UnexpectedEnd;

                Z7_TRY(outStream->writeExact(buf, n));
                remaining -= n;
                dataOffset += n;
            }
        }

        if (callback)
            Z7_TRY(callback->setOperationResult(0));
    }

    return {};
}

// ================================================================
// Static registration
// ================================================================
static struct TarReg {
    TarReg() {
        core::ArchiveRegistry::instance().add(core::ArchiveHandlerEntry{
            ArchiveFormatInfo{"Tar", {"tar"}, "", {}, 0, false, 0, "Tape Archive (tar)"},
            []() -> std::unique_ptr<ArchiveReader> { return std::make_unique<TarReader>(); }, nullptr, nullptr});
    }
} g_tarReg;

} // namespace lib7z::archive

// Anchor for static library linking
void __tar_handler_anchor() {}
