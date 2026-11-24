// Modern RAR archive reader: bounded headers, explicit codecs and integrity.
#include "lib7z/core/CodecRegistry.h"
#include "lib7z/io/MemoryStream.h"
#include "lib7z/text/Utf.h"
#include "lib7z/time/FileTime.h"

#include "../../Compress/RarBits.h"
#include "../HandlerUtil.h"
#include "Blake2.h"
#include "CpuArch.h"
#include "RarCrypto.h"

#include <algorithm>
#include <map>

namespace lib7z::archive {
namespace {
using codec::rar::Invalid;
struct Cursor {
    const Byte* position;
    const Byte* end;
    UInt64 var() {
        UInt64 value = 0;
        for (unsigned shift = 0; shift < 64; shift += 7) {
            if (position == end)
                throw Invalid{};
            Byte byte = *position++;
            if (shift == 63 && (byte & 0xFE))
                throw Invalid{};
            value |= UInt64(byte & 127) << shift;
            if (!(byte & 128))
                return value;
        }
        throw Invalid{};
    }
    const Byte* take(SizeT size) {
        if (size > (SizeT)(end - position))
            throw Invalid{};
        const Byte* data = position;
        position += size;
        return data;
    }
};
struct RarFile {
    ArchiveItem item;
    UInt64 offset = 0, packed = 0;
    UInt32 method = 0, crc = 0;
    bool crcDefined = false, solid = false;
    unsigned dictionary = 22, version = 29;
    std::optional<rarCrypto::Key> key;
    bool mac = false;
    std::optional<std::array<Byte, 32>> blake;
    std::vector<std::pair<UInt64, UInt64>> parts;
    bool more = false;
};
class RarReader : public ArchiveReader {
    std::vector<Byte> _raw;
    std::vector<RarFile> _files;
    std::vector<std::vector<Byte>> _decoded;
    std::string _password;
    bool _rar5 = false, _ready = false, _opened = false;
    std::map<std::string, rarCrypto::Key> _keys;
    auto key3(const Byte* salt) -> rarCrypto::Key {
        if (_password.empty())
            throw Invalid{ErrorCode::WrongPassword};
        std::string identity = "3";
        if (salt)
            identity.append(reinterpret_cast<const char*>(salt), 8);
        auto found = _keys.find(identity);
        if (found != _keys.end())
            return found->second;
        auto key = rarCrypto::key3(_password, salt);
        _keys.emplace(identity, key);
        return key;
    }
    auto key5(Cursor& fields, bool includeIV, bool& mac) -> rarCrypto::Key {
        if (_password.empty())
            throw Invalid{ErrorCode::WrongPassword};
        if (fields.var() != 0)
            throw Invalid{ErrorCode::Unsupported};
        UInt64 flags = fields.var();
        if (flags & ~UInt64(3))
            throw Invalid{ErrorCode::Unsupported};
        mac = (flags & 2) != 0;
        Byte iterations = *fields.take(1);
        const Byte* salt = fields.take(16);
        std::string identity = "5";
        identity.push_back((char)iterations);
        identity.append(reinterpret_cast<const char*>(salt), 16);
        auto found = _keys.find(identity);
        rarCrypto::Key key;
        if (found == _keys.end()) {
            key = rarCrypto::key5(_password, salt, iterations);
            _keys.emplace(identity, key);
        } else
            key = found->second;
        if (includeIV)
            std::copy_n(fields.take(16), 16, key.iv.begin());
        if (flags & 1) {
            const Byte* check = fields.take(8);
            const Byte* checksum = fields.take(4);
            CSha256 sha;
            Byte digest[32];
            Sha256_Init(&sha);
            Sha256_Update(&sha, check, 8);
            Sha256_Final(&sha, digest);
            if (!std::equal(digest, digest + 4, checksum))
                throw Invalid{};
            if (!std::equal(key.check.begin(), key.check.end(), check))
                throw Invalid{ErrorCode::WrongPassword};
        }
        if (fields.position != fields.end)
            throw Invalid{};
        return key;
    }
    void append(RarFile file, bool before, bool after) {
        file.more = after;
        file.parts.emplace_back(file.offset, file.packed);
        if (before) {
            if (_files.empty() || !_files.back().more)
                throw Invalid{};
            auto& previous = _files.back();
            if (previous.item.name != file.item.name || previous.item.size != file.item.size ||
                previous.method != file.method || previous.item.isDir || file.item.isDir)
                throw Invalid{};
            if (previous.item.encrypted != file.item.encrypted)
                throw Invalid{};
            if (previous.key && file.key && (previous.key->aes != file.key->aes || previous.key->iv != file.key->iv))
                throw Invalid{ErrorCode::Unsupported};
            if (file.packed > UINT64_MAX - previous.packed)
                throw Invalid{};
            previous.parts.insert(previous.parts.end(), file.parts.begin(), file.parts.end());
            previous.packed += file.packed;
            previous.item.packedSize = previous.packed;
            previous.crc = file.crc;
            previous.crcDefined = file.crcDefined;
            previous.item.crc = file.item.crc;
            previous.blake = file.blake;
            previous.mac = file.mac;
            previous.more = after;
        } else {
            if (!_files.empty() && _files.back().more)
                throw Invalid{};
            _files.push_back(std::move(file));
        }
    }
    SizeT nextVolume(SizeT position, bool version5) const {
        while (position < _raw.size() && !_raw[position])
            ++position;
        if (position == _raw.size())
            throw Invalid{ErrorCode::VolumeMissing};
        const Byte marker[] = {'R', 'a', 'r', '!', 0x1A, 7};
        SizeT size = version5 ? 8 : 7;
        if (size > _raw.size() - position || std::memcmp(_raw.data() + position, marker, 6) ||
            _raw[position + 6] != (version5 ? 1 : 0) || (version5 && _raw[position + 7]))
            throw Invalid{ErrorCode::UnexpectedEnd};
        return position + size;
    }
    static auto unixTime(UInt64 value) -> std::optional<FileTime> {
        if (value > UInt64(INT64_MAX) / time::kTicksPerSecond - time::kUnixEpochSeconds)
            return {};
        return time::fromNtfs((value + time::kUnixEpochSeconds) * time::kTicksPerSecond);
    }
    static std::string unicodeName(const Byte* name, SizeT size, bool encoded) {
        if (!encoded)
            return text::cp437ToUtf8(std::string(reinterpret_cast<const char*>(name), size));
        SizeT plain = 0;
        while (plain < size && name[plain])
            ++plain;
        if (plain == size)
            return std::string(reinterpret_cast<const char*>(name), size);
        SizeT position = plain + 1;
        if (position == size)
            throw Invalid{};
        UInt16 high = UInt16(name[position++]) << 8;
        unsigned flags = 0, flagBits = 0;
        std::vector<UInt16> output;
        while (position < size) {
            if (!flagBits) {
                flags = name[position++];
                flagBits = 8;
                if (position == size)
                    throw Invalid{};
            }
            flagBits -= 2;
            unsigned mode = (flags >> flagBits) & 3;
            UInt16 value = name[position++];
            if (mode < 3) {
                if (mode == 1)
                    value |= high;
                else if (mode == 2) {
                    if (position == size)
                        throw Invalid{};
                    value |= UInt16(name[position++]) << 8;
                }
                output.push_back(value);
            } else {
                unsigned count = value + 2;
                Byte correction = 0;
                if (value & 128) {
                    count = (value & 127) + 2;
                    if (position == size)
                        throw Invalid{};
                    correction = name[position++];
                }
                if (output.size() > plain || count > plain - output.size())
                    throw Invalid{};
                while (count--) {
                    UInt16 ch = name[output.size()];
                    if (value & 128)
                        ch = ((ch + correction) & 255) | high;
                    output.push_back(ch);
                }
            }
        }
        return text::utf16ToUtf8(output.data(), output.size());
    }
    void parse3() {
        SizeT position = 7;
        bool ended = false, main = false, encryptedHeaders = false;
        unsigned volume = 0;
        while (position < _raw.size()) {
            if (_raw.size() - position < 7)
                throw Invalid{};
            std::vector<Byte> clear;
            const Byte* p = _raw.data() + position;
            SizeT physicalEnd = position;
            if (encryptedHeaders) {
                if (_raw.size() - position < 24)
                    throw Invalid{};
                auto key = key3(p);
                position += 8;
                clear = rarCrypto::decrypt(_raw.data() + position, 16, key, key.iv.data());
                UInt16 headerSize = GetUi16(clear.data() + 5);
                SizeT padded = (SizeT(headerSize) + 15) & ~SizeT(15);
                if (headerSize < 7 || padded > _raw.size() - position)
                    throw Invalid{};
                clear = rarCrypto::decrypt(_raw.data() + position, padded, key, key.iv.data());
                p = clear.data();
                physicalEnd = position + padded;
            }
            UInt16 flags = GetUi16(p + 3), size = GetUi16(p + 5);
            Byte type = p[2];
            if (!encryptedHeaders)
                physicalEnd = position + size;
            if (size < 7 || size > (encryptedHeaders ? clear.size() : _raw.size() - position) ||
                (UInt16)CrcCalc(p + 2, size - 2) != GetUi16(p))
                throw Invalid{};
            UInt64 packed = 0;
            if (flags & 0x8000) {
                if (size < 11)
                    throw Invalid{};
                packed = GetUi32(p + 7);
            }
            if (type == 0x73) {
                if (main || size < 13)
                    throw Invalid{};
                main = true;
                if ((flags & 1) && !volume && !(flags & 0x100))
                    throw Invalid{};
                encryptedHeaders = (flags & 0x80) != 0;
            } else if (type == 0x74) {
                if (!main || size < 32)
                    throw Invalid{};
                RarFile file;
                file.offset = physicalEnd;
                file.packed = GetUi32(p + 7);
                file.item.size = GetUi32(p + 11);
                file.item.hostOS = p[15];
                file.crc = GetUi32(p + 16);
                file.crcDefined = true;
                UInt32 dos = GetUi32(p + 20);
                file.item.mTime = time::fromDos((UInt16)(dos >> 16), (UInt16)dos);
                file.version = p[24];
                file.method = p[25];
                UInt16 nameSize = GetUi16(p + 26);
                file.item.attrib = GetUi32(p + 28);
                SizeT nameOffset = 32;
                if (flags & 0x100) {
                    if (size < 40)
                        throw Invalid{};
                    file.packed |= UInt64(GetUi32(p + 32)) << 32;
                    file.item.size |= UInt64(GetUi32(p + 36)) << 32;
                    nameOffset = 40;
                }
                if (nameSize > size - nameOffset || !nameSize)
                    throw Invalid{};
                file.item.name = unicodeName(p + nameOffset, nameSize, (flags & 0x200) != 0);
                file.item.isDir = ((flags >> 5) & 7) == 7;
                file.solid = (flags & 16) != 0;
                file.item.encrypted = (flags & 4) != 0;
                file.dictionary = 16 + ((flags >> 5) & 7);

                if (file.item.encrypted) {
                    if (file.version < 29)
                        throw Invalid{ErrorCode::Unsupported};
                    const Byte* salt = nullptr;
                    if (flags & 0x400) {
                        if (size - nameOffset - nameSize < 8)
                            throw Invalid{};
                        salt = p + nameOffset + nameSize;
                    }
                    file.key = key3(salt);
                }
                if (file.method < 0x30 || file.method > 0x35 || file.version > 29)
                    throw Invalid{ErrorCode::Unsupported};
                file.method -= 0x30;
                file.item.packedSize = file.packed;
                packed = file.packed;
                std::replace(file.item.name.begin(), file.item.name.end(), static_cast<char>(92), '/');
                if (file.offset > _raw.size() || file.packed > _raw.size() - file.offset)
                    throw Invalid{ErrorCode::UnexpectedEnd};
                if ((flags & 2) && CrcCalc(_raw.data() + (SizeT)file.offset, (SizeT)file.packed) != file.crc)
                    throw Invalid{};
                append(std::move(file), (flags & 1) != 0, (flags & 2) != 0);
            } else if (type == 0x7B) {
                SizeT index = 7;
                if (flags & 2)
                    index += 4;
                if (flags & 8) {
                    if (size - index < 2 || GetUi16(p + index) != volume)
                        throw Invalid{};
                }
                if (flags & 1) {
                    position = nextVolume(physicalEnd, false);
                    ++volume;
                    main = false;
                    encryptedHeaders = false;
                    continue;
                }
                if (!_files.empty() && _files.back().more)
                    throw Invalid{};
                ended = true;
                position = physicalEnd;
                break;
            }
            if (physicalEnd > _raw.size() || packed > _raw.size() - physicalEnd)
                throw Invalid{};
            position = physicalEnd + (SizeT)packed;
        }
        if (!main || !ended)
            throw Invalid{};
    }
    void parse5() {
        SizeT position = 8;
        bool main = false, ended = false;
        unsigned volume = 0;
        std::optional<rarCrypto::Key> headerKey;
        while (position < _raw.size()) {
            if (_raw.size() - position < 5)
                throw Invalid{};
            const Byte* p = _raw.data() + position;
            std::vector<Byte> clear;
            SizeT physicalEnd;
            if (headerKey) {
                if (_raw.size() - position < 32)
                    throw Invalid{};
                const Byte* iv = p;
                position += 16;
                clear = rarCrypto::decrypt(_raw.data() + position, 16, *headerKey, iv);
                Cursor first{clear.data() + 4, clear.data() + clear.size()};
                UInt64 bodySize = first.var();
                UInt64 total = 4 + (first.position - clear.data() - 4) + bodySize;
                if (total < 7 || total > _raw.size() - position || total > SIZE_MAX - 15)
                    throw Invalid{};
                SizeT padded = ((SizeT)total + 15) & ~SizeT(15);
                if (padded > _raw.size() - position)
                    throw Invalid{};
                clear = rarCrypto::decrypt(_raw.data() + position, padded, *headerKey, iv);
                p = clear.data();
                physicalEnd = position + padded;
            } else
                physicalEnd = 0;
            Cursor sizeField{p + 4, headerKey ? p + clear.size() : _raw.data() + _raw.size()};
            UInt64 size = sizeField.var();
            if (size > (UInt64)(sizeField.end - sizeField.position))
                throw Invalid{};
            const Byte* end = sizeField.position + (SizeT)size;
            if (!headerKey)
                physicalEnd = (SizeT)(end - _raw.data());
            if (CrcCalc(p + 4, (SizeT)(end - p - 4)) != GetUi32(p))
                throw Invalid{};
            Cursor header{sizeField.position, end};
            UInt64 type = header.var(), flags = header.var(), extra = 0, packed = 0;
            if (flags & 1)
                extra = header.var();
            if (flags & 2)
                packed = header.var();
            if (extra > (UInt64)(end - header.position) || packed > _raw.size() - physicalEnd)
                throw Invalid{};
            if (type == 1) {
                if (main)
                    throw Invalid{};
                main = true;
                UInt64 arcFlags = header.var();
                UInt64 number = (arcFlags & 2) ? header.var() : 0;
                if (number != volume)
                    throw Invalid{};
            } else if (type == 2) {
                if (!main)
                    throw Invalid{};
                const Byte* extraStart = end - (SizeT)extra;
                header.end = extraStart;
                RarFile file;
                file.offset = physicalEnd;
                file.packed = packed;
                file.item.packedSize = packed;
                UInt64 fileFlags = header.var();
                file.item.isDir = (fileFlags & 1) != 0;
                file.item.size = header.var();
                file.item.attrib = (UInt32)header.var();
                if (fileFlags & 2)
                    file.item.mTime = unixTime(GetUi32(header.take(4)));
                if (fileFlags & 4) {
                    file.crc = GetUi32(header.take(4));
                    file.crcDefined = true;
                    file.item.crc = file.crc;
                }
                if (fileFlags & 8)
                    throw Invalid{ErrorCode::Unsupported};
                UInt64 compression = header.var();
                file.version = (unsigned)(compression & 63);
                file.method = (UInt32)((compression >> 7) & 7);
                file.solid = (compression & 64) != 0;
                file.dictionary = 17 + (unsigned)((compression >> 10) & 15);
                file.item.hostOS = (UInt32)header.var();
                UInt64 nameSize = header.var();
                if (!nameSize || nameSize > (UInt64)(header.end - header.position))
                    throw Invalid{};
                file.item.name.assign(reinterpret_cast<const char*>(header.take((SizeT)nameSize)), (SizeT)nameSize);
                if (header.position != header.end)
                    throw Invalid{};
                Cursor records{extraStart, end};
                while (records.position < records.end) {
                    UInt64 recordSize = records.var();
                    if (recordSize > (UInt64)(records.end - records.position))
                        throw Invalid{};
                    Cursor record{records.position, records.position + (SizeT)recordSize};
                    records.position = record.end;
                    UInt64 id = record.var();
                    if (id == 1) {
                        file.item.encrypted = true;
                        file.key = key5(record, true, file.mac);
                    }
                    if (id == 2) {
                        if (record.var() != 0)
                            throw Invalid{ErrorCode::Unsupported};
                        std::array<Byte, 32> digest;
                        std::copy_n(record.take(32), 32, digest.begin());
                        file.blake = digest;
                        if (record.position != record.end)
                            throw Invalid{};
                    }
                    if (id == 5)
                        throw Invalid{ErrorCode::Unsupported};
                    if (id == 3) {
                        UInt64 timeFlags = record.var();
                        for (unsigned index = 0; index < 3; ++index)
                            if (timeFlags & (2u << index)) {
                                auto value = (timeFlags & 1) ? unixTime(GetUi32(record.take(4)))
                                                             : time::fromNtfs(GetUi64(record.take(8)));
                                if (index == 0)
                                    file.item.mTime = value;
                                else if (index == 1)
                                    file.item.cTime = value;
                                else
                                    file.item.aTime = value;
                            }
                        if (timeFlags & 16)
                            for (unsigned index = 0; index < 3; ++index)
                                if (timeFlags & (2u << index)) {
                                    UInt32 nanos = GetUi32(record.take(4));
                                    if (nanos >= 1000000000)
                                        throw Invalid{};
                                    auto* value = index == 0   ? &file.item.mTime
                                                  : index == 1 ? &file.item.cTime
                                                               : &file.item.aTime;
                                    if (*value)
                                        (*value)->nanosecond100 = nanos / 100;
                                }
                    }
                }
                if (file.version || file.method > 5 || file.dictionary > 30)
                    throw Invalid{ErrorCode::Unsupported};
                std::replace(file.item.name.begin(), file.item.name.end(), static_cast<char>(92), '/');
                append(std::move(file), (flags & 8) != 0, (flags & 16) != 0);
            } else if (type == 4) {
                bool mac = false;
                headerKey = key5(header, false, mac);
            } else if (type == 5) {
                if (header.var() & 1) {
                    position = nextVolume(physicalEnd, true);
                    ++volume;
                    main = false;
                    headerKey.reset();
                    continue;
                }
                if (!_files.empty() && _files.back().more)
                    throw Invalid{};
                ended = true;
                break;
            }
            position = physicalEnd + (SizeT)packed;
        }
        if (!main || !ended)
            throw Invalid{};
    }
    auto decodeAll() -> VoidResult {
        if (_ready)
            return {};
        _decoded.clear();
        _decoded.resize(_files.size());
        std::unique_ptr<codec::ICoder> decoder;
        for (SizeT index = 0; index < _files.size(); ++index) {
            const auto& file = _files[index];
            if (file.item.isDir)
                continue;
            if (file.offset > _raw.size() || file.packed > _raw.size() - file.offset || file.item.size > SIZE_MAX)
                return ErrorCode::DataError;
            const Byte* bytes = _raw.data() + (SizeT)file.offset;
            auto& data = _decoded[index];
            std::vector<Byte> decrypted, assembled;
            if (file.parts.size() > 1) {
                for (const auto& part : file.parts) {
                    if (part.first > _raw.size() || part.second > _raw.size() - part.first)
                        return ErrorCode::DataError;
                    assembled.insert(assembled.end(), _raw.begin() + (SizeT)part.first,
                                     _raw.begin() + (SizeT)(part.first + part.second));
                }
                bytes = assembled.data();
            }
            if (file.key) {
                try {
                    decrypted = rarCrypto::decrypt(bytes, (SizeT)file.packed, *file.key, file.key->iv.data());
                } catch (const Invalid& error) { return error.error; }
                bytes = decrypted.data();
            }
            if (!file.item.size && !file.packed) {
            } else if (!file.method) {
                if (file.packed < file.item.size || file.packed - file.item.size > (file.key ? 15u : 0u))
                    return ErrorCode::DataError;
                data.assign(bytes, bytes + (SizeT)file.item.size);
            } else {
                if (!file.solid || !decoder)
                    decoder = core::CodecRegistry::instance().createDecoder(_rar5 ? 0x40302 : 0x40301);
                if (!decoder)
                    return ErrorCode::Unsupported;
                Byte bits = (Byte)file.dictionary;
                Z7_TRY(decoder->setDecoderProperties(&bits, 1));
                codec::CoderProperty property{codec::CoderPropID::KeepHistory, file.solid};
                Z7_TRY(decoder->setProperties(&property, 1));
                Z7_TRY(decoder->setFinishMode(file.key ? 0 : 1));
                io::MemoryReader input(bytes, (SizeT)file.packed);
                io::MemoryWriter output;
                Z7_TRY(decoder->code(input, output, file.packed, file.item.size, nullptr));
                data = output.takeBuffer();
            }
            if (data.size() != file.item.size)
                return ErrorCode::DataError;
            if (file.crcDefined) {
                UInt32 crc = CrcCalc(data.data(), data.size());
                if (file.mac && file.key)
                    crc = rarCrypto::crcMac(crc, *file.key);
                if (crc != file.crc)
                    return ErrorCode::CRCError;
            }
            if (file.blake) {
                alignas(64) CBlake2sp state;
                std::array<Byte, 32> digest;
                Blake2sp_Init(&state);
                Blake2sp_Update(&state, data.data(), data.size());
                Blake2sp_Final(&state, digest.data());
                if (file.mac && file.key) {
                    rarCrypto::Hmac hmac(file.key->hash.data(), 32);
                    digest = hmac.digest(digest.data(), 32);
                }
                if (digest != *file.blake)
                    return ErrorCode::CRCError;
            }
        }
        _ready = true;
        return {};
    }

  public:
    auto setProperties(const std::string* names, const PropertyValue* values, UInt32 count) -> VoidResult override {
        for (UInt32 i = 0; i < count; ++i)
            if (names && names[i] == "password") {
                auto value = std::get_if<std::string>(&values[i]);
                if (!value)
                    return ErrorCode::InvalidArg;
                _password = *value;
                _keys.clear();
                _ready = false;
                _decoded.clear();
                if (!_raw.empty()) {
                    _opened = false;
                    _files.clear();
                    try {
                        if (_rar5)
                            parse5();
                        else
                            parse3();
                        _opened = true;
                    } catch (const Invalid& error) { return error.error; }
                }
            }
        return {};
    }
    auto open(std::unique_ptr<io::RandomAccessReader> stream, const UInt64* maximum, IArchiveOpenCallback*)
        -> VoidResult override {
        close();
        static const bool init = [] {
            CrcGenerateTable();
            return true;
        }();
        (void)init;
        auto size = stream->size();
        if (!size)
            return size.error();
        if (size.value() < 8)
            return ErrorCode::NoArchive;
        if (size.value() > SIZE_MAX)
            return ErrorCode::OutOfMemory;
        _raw.resize((SizeT)size.value());
        auto result = stream->readAt(0, _raw.data(), _raw.size());
        if (!result || result.value() != _raw.size())
            return ErrorCode::UnexpectedEnd;
        const Byte signature[] = {'R', 'a', 'r', '!', 0x1A, 7};
        if (std::memcmp(_raw.data(), signature, 6)) {
            SizeT limit = (SizeT)std::min<UInt64>(_raw.size() - 8, maximum ? *maximum : (1u << 20));
            SizeT found = 0;
            for (SizeT position = 1; position <= limit; ++position)
                if (!std::memcmp(_raw.data() + position, signature, 6) &&
                    (_raw[position + 6] == 0 || (_raw[position + 6] == 1 && _raw[position + 7] == 0))) {
                    found = position;
                    break;
                }
            if (!found)
                return ErrorCode::NoArchive;
            _raw.erase(_raw.begin(), _raw.begin() + found);
        }
        _rar5 = _raw[6] == 1 && _raw[7] == 0;
        if (!_rar5 && _raw[6] != 0)
            return ErrorCode::NoArchive;
        try {
            if (_rar5)
                parse5();
            else
                parse3();
        } catch (const Invalid& error) { return error.error; }
        _opened = true;
        return {};
    }
    auto close() -> void override {
        _raw.clear();
        _files.clear();
        _decoded.clear();
        _ready = false;
        _rar5 = false;
        _opened = false;
        _keys.clear();
    }
    auto numItems() const -> UInt32 override { return _opened ? (UInt32)_files.size() : 0; }
    auto item(UInt32 index) -> Result<ArchiveItem> override {
        if (!_opened || index >= _files.size())
            return ErrorCode::InvalidArg;
        return _files[index].item;
    }
    auto extract(const UInt32* indices, UInt32 count, Int32 testMode, IArchiveExtractCallback* callback)
        -> VoidResult override {
        if (!_opened)
            return ErrorCode::InvalidArg;
        Z7_TRY(decodeAll());
        bool all = count == UINT32_MAX;
        if (all)
            count = (UInt32)_files.size();
        if (!all && count && !indices)
            return ErrorCode::InvalidArg;
        for (UInt32 i = 0; i < count; ++i) {
            UInt32 index = all ? i : indices[i];
            if (index >= _files.size())
                return ErrorCode::InvalidArg;
            std::unique_ptr<io::SequentialWriter> output;
            if (!testMode) {
                if (!callback)
                    return ErrorCode::InvalidArg;
                Z7_TRY(callback->getStream(index, &output, 0));
            }
            const auto& bytes = _decoded[index];
            if (output && !bytes.empty())
                Z7_TRY(output->writeExact(bytes.data(), bytes.size()));
            if (callback)
                Z7_TRY(callback->setOperationResult(0));
        }
        return {};
    }
};
struct Registration {
    Registration() {
        RegisterReadOnlyHandler("Rar", {"rar", "r00"}, {'R', 'a', 'r', '!', 0x1A, 7}, 0, 0,
                                [] { return std::make_unique<RarReader>(); });
        RegisterReadOnlyHandler("Rar5", {"rar", "r00"}, {'R', 'a', 'r', '!', 0x1A, 7, 1, 0}, 0, 0,
                                [] { return std::make_unique<RarReader>(); });
    }
} registration;
} // namespace
} // namespace lib7z::archive
