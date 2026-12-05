#include "lib7z/archive/VolumeResolver.h"

#include "7zCrc.h"
#include "CpuArch.h"
#include "lib7z/core/FormatDetector.h"
#include "lib7z/io/FileStream.h"
#ifdef MLIB7Z_ENABLE_UNRAR
#include "Rar/RarCrypto.h"
#endif

#include <algorithm>
#include <array>
#include <cctype>
#include <charconv>
#include <cstring>
#include <fstream>
#include <limits>
#include <map>
#include <regex>
#include <system_error>

namespace lib7z::archive {
namespace {

enum class Naming { None, Raw, RarPart, RarOld, ZipSplit };
struct Name {
    Naming kind = Naming::None;
    std::string stem;
    size_t index = 0;
    std::string rawStem = {};
};
struct Header {
    unsigned rarVersion = 0;
    bool multi = false;
    size_t index = 0;
    bool rawSignature = false;
    UInt64 sfxOffset = 0;
};
struct Candidate {
    std::filesystem::path path;
    Name name;
    Header header;
};

auto number(const std::string& digits) -> size_t {
    size_t value = 0;
    const auto parsed = std::from_chars(digits.data(), digits.data() + digits.size(), value);
    return parsed.ec == std::errc{} ? value : 0;
}

auto parseName(const std::filesystem::path& path) -> Name {
    auto name = path.filename().u8string();
    std::transform(name.begin(), name.end(), name.begin(),
                   [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    static const std::regex noise(R"(\s*\([0-9]+\))");
    static const std::regex part(R"((.+)\.part([0-9]+)\.rar)");
    static const std::regex raw(R"((.+)\.([0-9]{3,}))");
    static const std::regex old(R"((.+)\.([r-z])([0-9]{2}))");
    static const std::regex zip(R"((.+)\.z([0-9]{2,}))");
    const auto rawStem = name.substr(0, name.rfind('.'));
    name = std::regex_replace(name, noise, "");
    std::smatch match;
    if (std::regex_match(name, match, zip) && number(match[2].str()) > 0)
        return {Naming::ZipSplit, match[1].str(), number(match[2].str())};
    if (name.size() > 4 && name.substr(name.size() - 4) == ".zip")
        return {Naming::ZipSplit, name.substr(0, name.size() - 4), 0};
    if (std::regex_match(name, match, part))
        return {Naming::RarPart, match[1].str(), number(match[2].str())};
    if (std::regex_match(name, match, raw))
        return {Naming::Raw, match[1].str(), number(match[2].str()), rawStem};
    if (std::regex_match(name, match, old))
        return {Naming::RarOld, match[1].str(),
                2 + static_cast<size_t>(match[2].str()[0] - 'r') * 100 + number(match[3].str())};
    if (name.size() > 4 && name.substr(name.size() - 4) == ".rar")
        return {Naming::RarOld, name.substr(0, name.size() - 4), 1};
    return {};
}

#ifdef MLIB7Z_ENABLE_UNRAR
auto readVar(const Byte*& cursor, const Byte* end, UInt64& value) -> bool {
    value = 0;
    for (unsigned shift = 0; shift < 64 && cursor != end; shift += 7) {
        const auto byte = *cursor++;
        if (shift == 63 && byte > 1)
            return false;
        value |= static_cast<UInt64>(byte & 0x7f) << shift;
        if (!(byte & 0x80))
            return true;
    }
    return false;
}

auto sniffHeader(const Byte* data, size_t size, const std::string& password) -> Header;

auto sniffEncryptedHeader(const Byte* cursor, const Byte* end, const Byte* probeEnd, const std::string& password)
    -> Header {
    Header unknown;
    unknown.rarVersion = 5;
    if (password.empty())
        return unknown;
    UInt64 version = 0, flags = 0;
    if (!readVar(cursor, end, version) || version != 0 || !readVar(cursor, end, flags) || (flags & ~UInt64(3)) ||
        end - cursor < 17)
        return unknown;
    const auto iterations = *cursor++;
    const auto* salt = cursor;
    cursor += 16;
    if (end - cursor != ((flags & 1) ? 12 : 0) || probeEnd - end < 32)
        return unknown;
    try {
        const auto key = rarCrypto::key5(password, salt, iterations);
        if ((flags & 1) && !std::equal(key.check.begin(), key.check.end(), cursor))
            return unknown;
        const auto* encrypted = end + 16; // Each encrypted header has its own IV.
        const auto available = static_cast<size_t>(probeEnd - encrypted) & ~size_t(15);
        auto clear = rarCrypto::decrypt(encrypted, available, key, end);
        const auto* fields = clear.data() + 4;
        const auto* clearEnd = clear.data() + clear.size();
        UInt64 headerSize = 0;
        if (!readVar(fields, clearEnd, headerSize) || headerSize > static_cast<UInt64>(clearEnd - fields))
            return unknown;
        const auto crcSize = static_cast<size_t>(fields - clear.data() - 4) + static_cast<size_t>(headerSize);
        static const bool initialized = [] {
            CrcGenerateTable();
            return true;
        }();
        (void)initialized;
        if (CrcCalc(clear.data() + 4, crcSize) != GetUi32(clear.data()))
            return unknown;
        std::vector<Byte> probe{'R', 'a', 'r', '!', 0x1a, 7, 1, 0};
        probe.insert(probe.end(), clear.begin(), clear.end());
        return sniffHeader(probe.data(), probe.size(), {});
    } catch (const rarCrypto::Invalid&) {
        // Leave password and unsupported-encryption errors to the archive reader.
        return unknown;
    }
}

#endif

auto sniffHeader(const Byte* data, size_t size, const std::string& password) -> Header {
    Header result;
    result.rawSignature = (size >= 6 && std::memcmp(data, "\x37\x7a\xbc\xaf\x27\x1c", 6) == 0) ||
                          (size >= 4 && std::memcmp(data, "PK\x03\x04", 4) == 0) ||
                          (size >= 4 && std::memcmp(data, "PK\x05\x06", 4) == 0) ||
                          (size >= 2 && data[0] == 0x1f && data[1] == 0x8b) ||
                          (size >= 3 && std::memcmp(data, "BZh", 3) == 0) ||
                          (size >= 6 && std::memcmp(data,
                                                    "\xfd"
                                                    "7zXZ\0",
                                                    6) == 0) ||
                          (size >= 262 && std::memcmp(data + 257, "ustar", 5) == 0);
#ifdef MLIB7Z_ENABLE_UNRAR
    if (size < 7 || std::memcmp(data, "Rar!\x1a\x07", 6) != 0)
        return result;
    if (data[6] == 0 && size >= 14 && data[9] == 0x73) {
        result.rarVersion = 4;
        const unsigned flags = data[10] | (static_cast<unsigned>(data[11]) << 8);
        result.multi = (flags & 1) != 0;
        if (flags & 0x100)
            result.index = 1;
    } else if (data[6] == 1 && size >= 13 && data[7] == 0) {
        result.rarVersion = 5;
        const Byte* cursor = data + 12; // Signature and header CRC32.
        const Byte* end = data + size;
        UInt64 headerSize = 0, type = 0, flags = 0, ignored = 0, arcFlags = 0, volume = 0;
        if (!readVar(cursor, end, headerSize) || headerSize > static_cast<UInt64>(end - cursor))
            return result;
        end = cursor + static_cast<size_t>(headerSize);
        if (!readVar(cursor, end, type) || !readVar(cursor, end, flags))
            return result;
        if ((flags & 1) && !readVar(cursor, end, ignored))
            return result;
        if ((flags & 2) && !readVar(cursor, end, ignored))
            return result;
        if (type == 4)
            return sniffEncryptedHeader(cursor, end, data + size, password);
        if (type != 1)
            return result;
        if (!readVar(cursor, end, arcFlags))
            return result;
        if ((arcFlags & 2) && !readVar(cursor, end, volume))
            return result;
        if (volume >= std::numeric_limits<size_t>::max())
            return result;
        result.multi = (arcFlags & 1) != 0;
        result.index = static_cast<size_t>(volume) + 1;
    }
#else
    (void)password;
#endif
    return result;
}

auto sniff(const std::filesystem::path& path, const std::string& password) -> Header {
    std::ifstream file(path, std::ios::binary);
    std::array<Byte, 4096> bytes{};
    file.read(reinterpret_cast<char*>(bytes.data()), static_cast<std::streamsize>(bytes.size()));
    auto header = sniffHeader(bytes.data(), static_cast<size_t>(file.gcount()), password);
#ifdef MLIB7Z_ENABLE_UNRAR
    if (!header.rarVersion && !header.rawSignature) {
        io::FileInStream reader;
        if (reader.open(path.u8string().c_str())) {
            if (auto offset = core::findEmbeddedRarOffset(reader)) {
                file.clear();
                file.seekg(static_cast<std::streamoff>(*offset));
                file.read(reinterpret_cast<char*>(bytes.data()), static_cast<std::streamsize>(bytes.size()));
                header = sniffHeader(bytes.data(), static_cast<size_t>(file.gcount()), password);
                header.sfxOffset = *offset;
            }
        }
    }
#endif
    return header;
}

auto sniffVolumes(const std::vector<std::filesystem::path>& paths) -> Header {
    std::array<Byte, 4096> bytes{};
    size_t size = 0;
    for (const auto& path : paths) {
        std::ifstream file(path, std::ios::binary);
        file.read(reinterpret_cast<char*>(bytes.data() + size), static_cast<std::streamsize>(bytes.size() - size));
        size += static_cast<size_t>(file.gcount());
        if (size == bytes.size())
            break;
    }
    return sniffHeader(bytes.data(), size, {});
}

auto readExactAt(std::ifstream& file, UInt64 offset, Byte* dst, size_t size) -> bool {
    if (offset > static_cast<UInt64>(std::numeric_limits<std::streamoff>::max()))
        return false;
    file.clear();
    file.seekg(static_cast<std::streamoff>(offset), std::ios::beg);
    if (!file)
        return false;
    file.read(reinterpret_cast<char*>(dst), static_cast<std::streamsize>(size));
    return static_cast<size_t>(file.gcount()) == size;
}

#ifdef MLIB7Z_ENABLE_UNRAR
auto rar5VolumeHasNext(const std::filesystem::path& path, const std::string& password) -> std::optional<bool> {
    std::ifstream file(path, std::ios::binary | std::ios::ate);
    if (!file)
        return {};
    const auto endPos = file.tellg();
    if (endPos < 8)
        return {};
    const UInt64 fileSize = static_cast<UInt64>(endPos);

    Byte sig[8]{};
    if (!readExactAt(file, sniff(path, password).sfxOffset, sig, sizeof(sig)))
        return {};
    if (std::memcmp(sig, "Rar!\x1a\x07\x01\x00", 8) != 0)
        return {};

    static const bool crcInitialized = [] {
        CrcGenerateTable();
        return true;
    }();
    (void)crcInitialized;

    UInt64 pos = sniff(path, password).sfxOffset + 8;
    std::optional<rarCrypto::Key> headerKey;
    constexpr UInt64 kMaxHeaderBytes = 1024 * 1024;

    while (pos < fileSize) {
        std::vector<Byte> clear;
        UInt64 physicalEnd = 0;
        size_t total = 0;
        if (headerKey) {
            if (fileSize - pos < 32)
                return {};
            Byte ivAndFirst[32]{};
            if (!readExactAt(file, pos, ivAndFirst, sizeof(ivAndFirst)))
                return {};
            try {
                auto first = rarCrypto::decrypt(ivAndFirst + 16, 16, *headerKey, ivAndFirst);
                const Byte* cur = first.data() + 4;
                const Byte* curEnd = first.data() + first.size();
                UInt64 bodySize = 0;
                if (!readVar(cur, curEnd, bodySize))
                    return {};
                const UInt64 total64 = 4 + static_cast<UInt64>(cur - (first.data() + 4)) + bodySize;
                if (total64 < 7 || total64 > kMaxHeaderBytes || total64 > fileSize - (pos + 16))
                    return {};
                total = static_cast<size_t>(total64);
                const size_t padded = (total + 15) & ~size_t(15);
                if (padded > fileSize - (pos + 16))
                    return {};
                if (padded == 16) {
                    clear = std::move(first);
                } else {
                    std::vector<Byte> enc(padded);
                    if (!readExactAt(file, pos + 16, enc.data(), padded))
                        return {};
                    clear = rarCrypto::decrypt(enc.data(), padded, *headerKey, ivAndFirst);
                }
                physicalEnd = pos + 16 + padded;
            } catch (const rarCrypto::Invalid&) {
                return {};
            }
        } else {
            if (fileSize - pos < 7)
                return {};
            const size_t probeLen = static_cast<size_t>(std::min<UInt64>(fileSize - pos, 16));
            Byte probe[16]{};
            if (!readExactAt(file, pos, probe, probeLen))
                return {};
            const Byte* cur = probe + 4;
            const Byte* curEnd = probe + probeLen;
            UInt64 bodySize = 0;
            if (!readVar(cur, curEnd, bodySize))
                return {};
            const UInt64 hdrPrefix = static_cast<UInt64>(cur - probe);
            const UInt64 total64 = hdrPrefix + bodySize;
            if (bodySize == 0 || total64 > kMaxHeaderBytes || total64 > fileSize - pos)
                return {};
            total = static_cast<size_t>(total64);
            clear.resize(total);
            if (total <= probeLen) {
                std::memcpy(clear.data(), probe, total);
            } else if (!readExactAt(file, pos, clear.data(), total)) {
                return {};
            }
            physicalEnd = pos + total;
        }

        if (CrcCalc(clear.data() + 4, total - 4) != GetUi32(clear.data()))
            return {};
        const Byte* cursor = clear.data() + 4;
        const Byte* end = clear.data() + total;
        UInt64 ignoredSize = 0;
        if (!readVar(cursor, end, ignoredSize))
            return {};
        UInt64 type = 0, flags = 0, extra = 0, packed = 0;
        if (!readVar(cursor, end, type) || !readVar(cursor, end, flags))
            return {};
        if ((flags & 1) && !readVar(cursor, end, extra))
            return {};
        if ((flags & 2) && !readVar(cursor, end, packed))
            return {};
        if (extra > static_cast<UInt64>(end - cursor) || packed > fileSize - physicalEnd)
            return {};

        if (type == 4) {
            if (password.empty())
                return {};
            UInt64 version = 0, encFlags = 0;
            if (!readVar(cursor, end, version) || version != 0 || !readVar(cursor, end, encFlags) ||
                (encFlags & ~UInt64(3)) || end - cursor < 17)
                return {};
            const auto iterations = *cursor++;
            const auto* salt = cursor;
            cursor += 16;
            if (end - cursor != ((encFlags & 1) ? 12 : 0))
                return {};
            try {
                auto key = rarCrypto::key5(password, salt, iterations);
                if ((encFlags & 1) && !std::equal(key.check.begin(), key.check.end(), cursor))
                    return {};
                headerKey = key;
            } catch (const rarCrypto::Invalid&) {
                return {};
            }
        } else if (type == 5) {
            UInt64 endFlags = 0;
            if (!readVar(cursor, end, endFlags))
                return {};
            return (endFlags & 1) != 0;
        }
        pos = physicalEnd + packed;
    }
    return {};
}

auto rar4VolumeHasNext(const std::filesystem::path& path) -> bool {
    std::ifstream file(path, std::ios::binary | std::ios::ate);
    if (!file)
        return false;
    const auto endPos = file.tellg();
    if (endPos < 7)
        return false;
    const UInt64 fileSize = static_cast<UInt64>(endPos);

    Byte sig[7]{};
    if (!readExactAt(file, sniff(path, {}).sfxOffset, sig, sizeof(sig)))
        return false;
    if (std::memcmp(sig, "Rar!\x1a\x07\x00", 7) != 0)
        return false;

    static const bool crcInitialized = [] {
        CrcGenerateTable();
        return true;
    }();
    (void)crcInitialized;

    UInt64 pos = sniff(path, {}).sfxOffset + 7;
    while (pos + 7 <= fileSize) {
        Byte base[7]{};
        if (!readExactAt(file, pos, base, sizeof(base)))
            return false;
        const Byte type = base[2];
        const UInt16 flags = static_cast<UInt16>(base[3]) | (static_cast<UInt16>(base[4]) << 8);
        const UInt16 size = static_cast<UInt16>(base[5]) | (static_cast<UInt16>(base[6]) << 8);
        if (size < 7 || size > fileSize - pos)
            return false;
        std::vector<Byte> hdr(size);
        if (!readExactAt(file, pos, hdr.data(), size))
            return false;
        if (static_cast<UInt16>(CrcCalc(hdr.data() + 2, size - 2)) != GetUi16(hdr.data()))
            return false;
        if (type == 0x73 && (flags & 0x80))
            return false;
        if (type == 0x7B)
            return (flags & 1) != 0;

        UInt64 packed = 0;
        if (type == 0x74) {
            if (size < 32)
                return false;
            packed = GetUi32(hdr.data() + 7);
            if (flags & 0x100) {
                if (size < 40)
                    return false;
                packed |= static_cast<UInt64>(GetUi32(hdr.data() + 32)) << 32;
            }
        } else if (flags & 0x8000) {
            if (size < 11)
                return false;
            packed = GetUi32(hdr.data() + 7);
        }
        if (packed > fileSize - (pos + size))
            return false;
        pos += size + packed;
    }
    return false;
}

#endif

auto failure(ErrorCode error) -> VolumeResolveResult {
    VolumeResolveResult result;
    result.status = error;
    return result;
}

auto resolveFiles(const std::filesystem::path& inputPath, const std::string& password) -> VolumeResolveResult {
    std::error_code error;
    if (!std::filesystem::is_regular_file(inputPath, error))
        return failure(ErrorCode::FileNotFound);
    Candidate input{inputPath, parseName(inputPath), sniff(inputPath, password)};
    if (input.header.multi && input.header.rarVersion && input.name.kind == Naming::ZipSplit)
        input.name.kind = Naming::None;
    auto kind = input.name.kind;
    if (!input.header.multi && (kind == Naming::None || (kind == Naming::RarOld && input.name.index == 1))) {
        VolumeResolveResult result;
        result.volumes.push_back(inputPath);
        return result;
    }

    std::vector<Candidate> candidates;
    const auto parent = inputPath.has_parent_path() ? inputPath.parent_path() : std::filesystem::path(".");
    std::filesystem::directory_iterator iterator(parent, error);
    if (error)
        return failure(ErrorCode::ReadError);
    const std::filesystem::directory_iterator end;
    for (; iterator != end; iterator.increment(error)) {
        if (error)
            return failure(ErrorCode::ReadError);
        if (!iterator->is_regular_file(error)) {
            if (error)
                return failure(ErrorCode::ReadError);
            continue;
        }
        auto path = iterator->path();
        candidates.push_back({path, parseName(path), kind == Naming::ZipSplit ? Header{} : sniff(path, password)});
    }
    if (error)
        return failure(ErrorCode::ReadError);

    if (kind == Naming::ZipSplit) {
        size_t maxIndex = 0;
        bool first = false;
        for (const auto& candidate : candidates) {
            if (candidate.name.kind != kind || candidate.name.stem != input.name.stem) continue;
            maxIndex = std::max(maxIndex, candidate.name.index);
            first = first || candidate.name.index == 1;
            if (!candidate.name.index) {
                std::ifstream file(candidate.path, std::ios::binary | std::ios::ate);
                const auto size = file.tellg();
                if (size >= 22) {
                    const auto length = static_cast<size_t>(std::min<std::streamoff>(size, 65557));
                    std::vector<Byte> tail(length);
                    if (readExactAt(file, static_cast<UInt64>(size) - length, tail.data(), length)) {
                        for (size_t at = length - 22;; --at) {
                            if (GetUi32(tail.data() + at) == 0x06054b50 &&
                                GetUi16(tail.data() + at + 20) == length - at - 22) {
                                const auto disk = GetUi16(tail.data() + at + 4);
                                if (disk != UINT16_MAX) maxIndex = std::max(maxIndex, static_cast<size_t>(disk));
                                break;
                            }
                            if (!at) break;
                        }
                    }
                }
            }
        }
        if (!first && !input.name.index) {
            VolumeResolveResult result;
            result.volumes.push_back(inputPath);
            return result;
        }
        std::map<size_t, std::filesystem::path> zip;
        for (const auto& candidate : candidates) {
            if (candidate.name.kind != kind || candidate.name.stem != input.name.stem) continue;
            const auto index = candidate.name.index ? candidate.name.index : maxIndex + 1;
            if (!zip.emplace(index, candidate.path).second) return failure(ErrorCode::InvalidArg);
        }
        VolumeResolveResult result;
        result.isMultiVolume = true;
        for (size_t i = 1; i <= maxIndex + 1; ++i) {
            if (!zip.count(i)) {
                result.status = ErrorCode::VolumeMissing;
                result.missingVolumeIndex = i;
                result.missingVolumeName = input.name.stem + (i > maxIndex ? ".zip" : ".z" + (i < 10 ? std::string("0") : "") + std::to_string(i));
                return result;
            }
            result.volumes.push_back(zip[i]);
        }
        std::ifstream file(result.volumes.front(), std::ios::binary);
        char sig[4]{};
        file.read(sig, 4);
        if (file.gcount() != 4 || (std::memcmp(sig, "PK\x07\x08", 4) && std::memcmp(sig, "PK\x03\x04", 4)))
            result.status = ErrorCode::NoArchive;
        return result;
    }

    if (input.header.sfxOffset && input.header.multi && kind == Naming::None) {
        auto stem = inputPath.stem().u8string();
        static const std::regex partAlias(R"((.+)\.part1)", std::regex::icase);
        stem = std::regex_replace(stem, partAlias, "$1");
        std::transform(stem.begin(), stem.end(), stem.begin(), [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
        for (const auto& candidate : candidates) {
            if (candidate.name.stem == stem && (candidate.name.kind == Naming::RarPart || candidate.name.kind == Naming::RarOld)) {
                kind = candidate.name.kind;
                input.name = {kind, stem, 1};
                break;
            }
        }
    }
    if (kind == Naming::RarPart || kind == Naming::RarOld) {
        for (auto& candidate : candidates) {
            if (!candidate.header.sfxOffset || !candidate.header.multi) continue;
            auto stem = candidate.path.stem().u8string();
            static const std::regex alias(R"((.+)\.part1)", std::regex::icase);
            stem = std::regex_replace(stem, alias, "$1");
            std::transform(stem.begin(), stem.end(), stem.begin(), [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
            if (stem == input.name.stem) candidate.name = {kind, stem, 1};
        }
    }
    std::map<size_t, std::filesystem::path> ordered;
    if (input.header.sfxOffset && input.name.index == 1)
        ordered.emplace(1, inputPath);
    const bool multipleRawFamilies = kind == Naming::Raw &&
        std::count_if(candidates.begin(), candidates.end(), [&](const Candidate& candidate) {
            return candidate.name.kind == Naming::Raw && candidate.name.stem == input.name.stem &&
                   candidate.name.index == 1;
        }) > 1;
    // Prefer the normalized family. RAR5 metadata supplies the authoritative ordinal.
    for (const auto& candidate : candidates) {
        if (kind == Naming::None || candidate.name.kind != kind || candidate.name.stem != input.name.stem)
            continue;
        if (multipleRawFamilies && candidate.name.rawStem != input.name.rawStem)
            continue;
        auto index = candidate.name.index;
        if (input.header.rarVersion == 5 && candidate.header.multi && candidate.header.rarVersion == 5)
            index = candidate.header.index;
        if (!index)
            continue;
        if (ordered.count(index) && ordered[index] == candidate.path) continue;
        if (!ordered.emplace(index, candidate.path).second)
            return failure(ErrorCode::InvalidArg);
    }

    if (input.header.multi && input.header.rarVersion == 5) {
        // An unrecognizable name can be recovered only when its ordinal has a
        // unique candidate. The main header contains no archive-family ID.
        std::map<size_t, std::vector<const Candidate*>> unnamed;
        std::map<std::pair<Naming, std::string>, size_t> families;
        for (const auto& candidate : candidates) {
            if (candidate.header.rarVersion == 5 && candidate.header.multi && candidate.name.kind != Naming::None)
                ++families[{candidate.name.kind, candidate.name.stem}];
        }
        for (const auto& candidate : candidates) {
            if (candidate.header.rarVersion != 5 || !candidate.header.multi)
                continue;
            const bool sameFamily = candidate.name.kind == kind && candidate.name.stem == input.name.stem;
            if (!sameFamily && candidate.name.kind != Naming::None &&
                families[{candidate.name.kind, candidate.name.stem}] > 1)
                continue;
            unnamed[candidate.header.index].push_back(&candidate);
        }
        for (const auto& entry : unnamed) {
            if (ordered.count(entry.first))
                continue;
            if (entry.second.size() != 1)
                return failure(ErrorCode::InvalidArg);
            ordered.emplace(entry.first, entry.second.front()->path);
        }
    }

    VolumeResolveResult result;
    result.isMultiVolume = true;
    auto missingName = [&](size_t index) {
        if (kind == Naming::RarPart)
            result.missingVolumeName = input.name.stem + ".part" + std::to_string(index) + ".rar";
        else if (kind == Naming::RarOld)
            result.missingVolumeName = input.name.stem + (index == 1 ? ".rar" : std::string(".") +
                char('r' + (index - 2) / 100) + ((index - 2) % 100 < 10 ? "0" : "") + std::to_string((index - 2) % 100));
    };
    size_t expected = 1;
    for (const auto& entry : ordered) {
        if (entry.first != expected)
            break;
        result.volumes.push_back(entry.second);
        ++expected;
    }
    if (ordered.empty() || result.volumes.size() != ordered.size()) {
        result.status = ErrorCode::VolumeMissing;
        result.missingVolumeIndex = expected;
        missingName(expected);
        return result;
    }
#ifdef MLIB7Z_ENABLE_UNRAR
    if (!result.volumes.empty() && input.header.multi) {
        const auto& lastVolume = result.volumes.back();
        const auto next5 = input.header.rarVersion == 5 ? rar5VolumeHasNext(lastVolume, password) : std::optional<bool>{false};
        if (kind == Naming::None && !next5) return failure(ErrorCode::InvalidArg);
        const bool hasMore = next5.value_or(false) ||
                             (input.header.rarVersion == 4 && rar4VolumeHasNext(lastVolume));
        if (hasMore) {
            result.status = ErrorCode::VolumeMissing;
            result.missingVolumeIndex = expected;
            missingName(expected);
            return result;
        }
    }
#endif
    if (!result.volumes.empty())
        result.firstVolumeOffset = sniff(result.volumes.front(), password).sfxOffset;
    if (kind == Naming::Raw && !sniffVolumes(result.volumes).rawSignature)
        result.status = ErrorCode::NoArchive;
    return result;
}

} // namespace

auto SmartVolumeResolver::resolve(const std::filesystem::path& inputPath) -> VolumeResolveResult {
    return resolve(inputPath, {});
}

auto SmartVolumeResolver::resolve(const std::filesystem::path& inputPath, const std::string& password)
    -> VolumeResolveResult {
    try {
        auto result = resolveFiles(inputPath, password);
        if (result.status == ErrorCode::VolumeMissing && result.missingVolumeName.empty()) {
            auto name = parseName(inputPath);
            const auto index = result.missingVolumeIndex;
            if (name.kind == Naming::Raw) {
                auto digits = inputPath.extension().u8string().size() - 1;
                auto number = std::to_string(index);
                result.missingVolumeName = name.stem + "." + std::string(digits > number.size() ? digits - number.size() : 0, '0') + number;
            } else if (name.kind == Naming::RarPart) {
                result.missingVolumeName = name.stem + ".part" + std::to_string(index) + ".rar";
            } else if (name.kind == Naming::RarOld) {
                result.missingVolumeName = name.stem + (index == 1 ? ".rar" : std::string(".") + char('r' + (index - 2) / 100) + ((index - 2) % 100 < 10 ? "0" : "") + std::to_string((index - 2) % 100));
            }
        }
        return result;
    } catch (const std::bad_alloc&) {
        return failure(ErrorCode::OutOfMemory);
    } catch (const std::filesystem::filesystem_error&) { return failure(ErrorCode::ReadError); }
}

} // namespace lib7z::archive
