#pragma once

// Private transaction machinery. Payloads never enter a decoder or a filesystem tree.
#include "lib7z/io/FileStream.h"
#include "lib7z/mlib7z.hpp"

#include "Archive/Zip/ZipDirectory.h"

#include <cstring>
#include <numeric>

namespace mlib7z::rawupdate {
using namespace lib7z;
using namespace lib7z::archive::detail;

inline void put16(Byte* p, UInt64 v) {
    SetUi16(p, static_cast<UInt16>(v));
}
inline void put32(Byte* p, UInt64 v) {
    SetUi32(p, static_cast<UInt32>(v));
}

struct Record {
    UInt64 offset = 0, length = 0, packed = 0, unpacked = 0;
    std::vector<Byte> central;
};
struct Source {
    io::FileInStream stream;
    std::vector<Record> records;
    UInt64 prefix = 0;
    std::vector<Byte> comment;
    ProgressCallback onProgress;
    bool cancelled = false;
    auto metadataProgress(UInt64 at, UInt64 total) -> bool {
        if (!onProgress)
            return true;
        ProgressInfo info;
        info.phase = ProgressPhase::Reading;
        info.phaseBytesWritten = at;
        info.phaseBytesExpected = total;
        if (onProgress(info))
            return true;
        cancelled = true;
        return false;
    }

    auto load(const std::filesystem::path& path, bool zip, const ProgressCallback& progress = {}) -> bool {
        onProgress = progress;
        if (!stream.open(path.u8string().c_str()))
            return false;
        auto size = stream.size();
        if (!size)
            return false;
        if (zip)
            return loadZip(*size);
        return loadTar(*size);
    }
    auto loadZip(UInt64 size) -> bool {
        auto directory = findZipDirectory(stream, size);
        if (!directory)
            return false;
        // Appended signatures, split archives and unknown trailers require the safe rebuild.
        UInt64 end = directory->end;
        Byte header[56]{};
        if (!zipReadAt(stream, end, header, 4))
            return false;
        if (GetUi32(header) == kZip64EocdSig) {
            if (!zipReadAt(stream, end, header, 56) || GetUi64(header + 4) != 44 || GetUi32(header + 16) ||
                GetUi32(header + 20))
                return false;
            end += 76;
        }
        Byte eocd[22];
        if (!zipReadAt(stream, end, eocd, 22) || GetUi32(eocd) != kZipEocdSig || GetUi16(eocd + 4) ||
            GetUi16(eocd + 6) || end + 22 + GetUi16(eocd + 20) != size)
            return false;
        comment.resize(GetUi16(eocd + 20));
        if (!zipReadAt(stream, end + 22, comment.data(), comment.size()))
            return false;
        UInt64 at = directory->offset;
        for (UInt64 i = 0; i < directory->count; ++i) {
            if (!metadataProgress(at, size))
                return false;
            Byte h[46];
            if (!zipReadAt(stream, at, h, 46))
                return false;
            Record r;
            r.central.resize(46 + GetUi16(h + 28) + GetUi16(h + 30) + GetUi16(h + 32));
            if (!zipReadAt(stream, at, r.central.data(), r.central.size()) || GetUi16(h + 34))
                return false;
            // Masked headers / central-directory encryption cannot be copied safely.
            if (GetUi16(h + 8) & (0x2000 | 0x40))
                return false;
            r.offset = GetUi32(h + 42);
            r.packed = GetUi32(h + 20);
            r.unpacked = GetUi32(h + 24);
            for (size_t p = 46 + GetUi16(h + 28), stop = p + GetUi16(h + 30); p < stop;) {
                const auto n = GetUi16(r.central.data() + p + 2);
                if (GetUi16(r.central.data() + p) == 1) {
                    size_t q = p + 4;
                    for (auto* value : {&r.unpacked, &r.packed, &r.offset}) {
                        if (*value == UINT32_MAX) {
                            if (q + 8 > p + 4 + n)
                                return false;
                            *value = GetUi64(r.central.data() + q);
                            q += 8;
                        }
                    }
                }
                p += 4 + n;
            }
            if (r.offset > UINT64_MAX - directory->baseOffset)
                return false;
            r.offset += directory->baseOffset;
            records.push_back(std::move(r));
            at += records.back().central.size();
        }
        std::vector<size_t> order(records.size());
        std::iota(order.begin(), order.end(), 0);
        std::sort(order.begin(), order.end(),
                  [&](size_t a, size_t b) { return records[a].offset < records[b].offset; });
        prefix = order.empty() ? directory->offset : records[order.front()].offset;
        for (size_t i = 0; i < order.size(); ++i) {
            auto& r = records[order[i]];
            const auto next = i + 1 == order.size() ? directory->offset : records[order[i + 1]].offset;
            Byte local[30];
            if (next <= r.offset || !zipReadAt(stream, r.offset, local, 30))
                return false;
            const UInt64 head = 30 + GetUi16(local + 26) + GetUi16(local + 28);
            if (head > next - r.offset || r.packed > next - r.offset - head)
                return false;
            r.length = head + r.packed;
            if (GetUi16(local + 6) & 8) {
                Byte descriptor[24]{};
                const auto available = next - r.offset - r.length;
                if (available < 12 || !zipReadAt(stream, r.offset + r.length, descriptor,
                                                 static_cast<size_t>(std::min<UInt64>(24, available))))
                    return false;
                // Try both descriptor variants: a CRC can itself equal the optional signature.
                bool found = false;
                for (size_t sig : {size_t{0}, size_t{4}}) {
                    if (sig && GetUi32(descriptor) != 0x08074b50)
                        continue;
                    for (bool wide : {false, true}) {
                        const size_t n = sig + (wide ? 20 : 12);
                        if (available != n || GetUi32(descriptor + sig) != GetUi32(r.central.data() + 16))
                            continue;
                        const auto a = wide ? GetUi64(descriptor + sig + 4) : GetUi32(descriptor + sig + 4);
                        const auto b = wide ? GetUi64(descriptor + sig + 12) : GetUi32(descriptor + sig + 8);
                        if (a == r.packed && b == r.unpacked) {
                            r.length += n;
                            found = true;
                            break;
                        }
                    }
                    if (found)
                        break;
                }
                if (!found)
                    return false;
            }
            // Do not silently discard unrecognized per-entry extensions.
            if (r.length != next - r.offset)
                return false;
        }
        return true;
    }
    auto loadTar(UInt64 size) -> bool {
        UInt64 at = 0, group = 0;
        std::optional<UInt64> paxSize;
        while (size - at >= 512) {
            if (!metadataProgress(at, size))
                return false;
            Byte h[512];
            if (!zipReadAt(stream, at, h, 512))
                return false;
            if (std::all_of(h, h + 512, [](Byte b) { return b == 0; }))
                return group == at;
            // GNU long names/links and per-entry PAX records travel with their entry.
            // Global overrides and sparse extensions require the metadata-aware rebuild.
            if (h[156] == 'g' || h[156] == 'S')
                return false;
            UInt64 bytes = 0;
            if (h[124] & 0x80) {
                for (unsigned i = 124; i < 128; ++i)
                    if (h[i] != (i == 124 ? 0x80 : 0))
                        return false;
                for (unsigned i = 128; i < 136; ++i)
                    bytes = (bytes << 8) | h[i];
            } else {
                for (unsigned i = 124; i < 136; ++i) {
                    if (h[i] == 0 || h[i] == ' ')
                        continue;
                    if (h[i] < '0' || h[i] > '7')
                        return false;
                    bytes = (bytes << 3) | (h[i] - '0');
                }
            }
            const bool extension = h[156] == 'L' || h[156] == 'K' || h[156] == 'x';
            if (!extension && paxSize) {
                bytes = *paxSize;
                paxSize.reset();
            }
            if (bytes > size - at - 512 || bytes > UINT64_MAX - 511)
                return false;
            if (h[156] == 'x') {
                if (bytes > (1 << 20))
                    return false;
                std::vector<Byte> data(static_cast<size_t>(bytes));
                if (!zipReadAt(stream, at + 512, data.data(), data.size()))
                    return false;
                for (size_t p = 0; p < data.size();) {
                    size_t q = p, length = 0;
                    while (q < data.size() && data[q] >= '0' && data[q] <= '9') {
                        if (length > data.size())
                            return false;
                        length = length * 10 + data[q++] - '0';
                    }
                    if (!length || length > data.size() - p || q >= p + length || data[q++] != ' ' ||
                        data[p + length - 1] != '\n')
                        return false;
                    const std::string record(reinterpret_cast<const char*>(data.data() + q), p + length - q - 1);
                    if (record.rfind("GNU.sparse", 0) == 0 || record.rfind("SCHILY.realsize=", 0) == 0)
                        return false;
                    if (record.rfind("size=", 0) == 0) {
                        UInt64 value = 0;
                        if (record.size() == 5)
                            return false;
                        for (size_t n = 5; n < record.size(); ++n) {
                            const auto digit = static_cast<unsigned char>(record[n]);
                            if (digit < '0' || digit > '9' || value > (UINT64_MAX - (digit - '0')) / 10)
                                return false;
                            value = value * 10 + digit - '0';
                        }
                        paxSize = value;
                    }
                    p += length;
                }
            }
            const UInt64 advance = 512 + ((bytes + 511) & ~UInt64{511});
            if (advance > size - at)
                return false;
            at += advance;
            if (!extension) {
                records.push_back({group, at - group, bytes, bytes, {}});
                group = at;
            }
        }
        return false;
    }
};

inline auto extras(const Byte* data, size_t size, bool rename, bool strip64, std::vector<Byte>& out) -> bool {
    for (size_t at = 0; at < size;) {
        if (size - at < 4)
            return false;
        const size_t n = 4 + GetUi16(data + at + 2);
        if (n > size - at)
            return false;
        const auto id = GetUi16(data + at);
        if (!(strip64 && id == 1) && !(rename && id == 0x7075))
            out.insert(out.end(), data + at, data + at + n);
        at += n;
    }
    return true;
}

struct Output {
    io::FileOutStream stream;
    UInt64 position = 0;
    std::vector<std::vector<Byte>> central;
    ProgressInfo info;
    std::vector<Byte> buffer = std::vector<Byte>(1 << 20);
    const ProgressCallback& progress;
    explicit Output(const ProgressCallback& cb) : progress(cb) { info.phase = ProgressPhase::Writing; }
    auto poll() -> VoidResult {
        return !progress || progress(info) ? VoidResult{} : VoidResult{ErrorCode::ProgressAbort};
    }
    auto write(const Byte* data, size_t n) -> VoidResult {
        Z7_TRY(stream.writeExact(data, n));
        position += n;
        info.totalBytesWritten = position;
        return {};
    }
    auto copy(Source& source, UInt64 at, UInt64 length) -> VoidResult {
        while (length) {
            Z7_TRY(poll());
            const size_t n = static_cast<size_t>(std::min<UInt64>(buffer.size(), length));
            if (!zipReadAt(source.stream, at, buffer.data(), n))
                return ErrorCode::ReadError;
            Z7_TRY(write(buffer.data(), n));
            at += n;
            length -= n;
            info.totalBytesProcessed += n;
            info.totalBytesRead += n;
            info.currentItemBytes += n;
            info.phaseBytesWritten = info.totalBytesProcessed;
        }
        return poll();
    }
    auto item(Source& source, size_t index, const std::string& name, bool renamed, bool dir, bool zip) -> VoidResult {
        const auto& r = source.records[index];
        info.currentItem = name;
        info.currentItemBytes = 0;
        info.currentItemTotalBytes = r.length;
        Z7_TRY(poll());
        const auto offset = position;
        if (!zip) {
            Z7_TRY(copy(source, r.offset, r.length));
        } else {
            std::string encoded = name + (dir ? "/" : "");
            if (encoded.size() > UINT16_MAX)
                return ErrorCode::InvalidArg;
            if (renamed) {
                Byte h[30];
                if (!zipReadAt(source.stream, r.offset, h, 30))
                    return ErrorCode::ReadError;
                const size_t oldHead = 30 + GetUi16(h + 26) + GetUi16(h + 28);
                std::vector<Byte> oldExtra(GetUi16(h + 28)), extra;
                if (!zipReadAt(source.stream, r.offset + 30 + GetUi16(h + 26), oldExtra.data(), oldExtra.size()) ||
                    !extras(oldExtra.data(), oldExtra.size(), true, false, extra))
                    return ErrorCode::DataError;
                put16(h + 6, GetUi16(h + 6) | 0x800);
                put16(h + 26, encoded.size());
                put16(h + 28, extra.size());
                Z7_TRY(write(h, 30));
                Z7_TRY(write(reinterpret_cast<const Byte*>(encoded.data()), encoded.size()));
                Z7_TRY(write(extra.data(), extra.size()));
                Z7_TRY(copy(source, r.offset + oldHead, r.length - oldHead));
            } else {
                Z7_TRY(copy(source, r.offset, r.length));
            }
            const auto* h = r.central.data();
            std::vector<Byte> c(h, h + 46), extra;
            const size_t oldName = GetUi16(h + 28), oldExtra = GetUi16(h + 30);
            if (!extras(h + 46 + oldName, oldExtra, renamed, true, extra))
                return ErrorCode::DataError;
            // Rebuild only Zip64's positional fields; keep all unrelated fields verbatim.
            std::vector<Byte> z64(4);
            for (unsigned field = 0; field < 3; ++field) {
                const auto value = field == 0 ? r.unpacked : field == 1 ? r.packed : offset;
                const auto pos = field == 0 ? 24 : field == 1 ? 20 : 42;
                if (value >= UINT32_MAX || (field != 2 && GetUi32(h + pos) == UINT32_MAX)) {
                    put32(c.data() + pos, UINT32_MAX);
                    const auto p = z64.size();
                    z64.resize(p + 8);
                    SetUi64(z64.data() + p, value);
                } else
                    put32(c.data() + pos, static_cast<UInt32>(value));
            }
            if (z64.size() > 4) {
                put16(z64.data(), 1);
                put16(z64.data() + 2, z64.size() - 4);
                extra.insert(extra.end(), z64.begin(), z64.end());
                put16(c.data() + 6, std::max<UInt16>(45, GetUi16(c.data() + 6)));
            }
            if (extra.size() > UINT16_MAX)
                return ErrorCode::Unsupported;
            if (renamed) {
                put16(c.data() + 8, GetUi16(c.data() + 8) | 0x800);
                put16(c.data() + 28, encoded.size());
                c.insert(c.end(), encoded.begin(), encoded.end());
            } else
                c.insert(c.end(), h + 46, h + 46 + oldName);
            put16(c.data() + 30, extra.size());
            c.insert(c.end(), extra.begin(), extra.end());
            c.insert(c.end(), h + 46 + oldName + oldExtra, h + r.central.size());
            central.push_back(std::move(c));
        }
        ++info.completedItems;
        return poll();
    }
    auto finish(bool zip, const std::vector<Byte>& comment) -> VoidResult {
        if (!zip) {
            Byte zero[1024]{};
            Z7_TRY(write(zero, sizeof(zero)));
        } else {
            const auto physicalStart = position;
            const auto start = central.empty() ? UInt64{0} : position;
            for (const auto& c : central) {
                Z7_TRY(poll());
                Z7_TRY(write(c.data(), c.size()));
            }
            const auto size = position - physicalStart;
            const bool wide = central.size() >= UINT16_MAX || start >= UINT32_MAX || size >= UINT32_MAX;
            if (wide) {
                Byte end[76]{};
                put32(end, kZip64EocdSig);
                SetUi64(end + 4, 44);
                put16(end + 12, 45);
                put16(end + 14, 45);
                SetUi64(end + 24, central.size());
                SetUi64(end + 32, central.size());
                SetUi64(end + 40, size);
                SetUi64(end + 48, start);
                put32(end + 56, kZip64LocatorSig);
                SetUi64(end + 64, position);
                put32(end + 72, 1);
                Z7_TRY(write(end, 76));
            }
            Byte end[22]{};
            put32(end, kZipEocdSig);
            put16(end + 8, wide ? UINT16_MAX : central.size());
            put16(end + 10, wide ? UINT16_MAX : central.size());
            put32(end + 12, wide ? UINT32_MAX : size);
            put32(end + 16, wide ? UINT32_MAX : start);
            put16(end + 20, comment.size());
            Z7_TRY(write(end, 22));
            Z7_TRY(write(comment.data(), comment.size()));
        }
        Z7_TRY(stream.flush());
        return poll();
    }
};
} // namespace mlib7z::rawupdate
