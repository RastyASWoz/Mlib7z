// Modern RAR archive reader: bounded headers, explicit codecs and integrity.
#include "lib7z/core/CodecRegistry.h"
#include "lib7z/io/MemoryStream.h"
#include "lib7z/io/SubStream.h"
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
constexpr Byte kRarMarker[] = {'R', 'a', 'r', '!', 0x1A, 7};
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
struct RarPart {
    UInt64 offset, size;
    std::optional<UInt32> packedCrc;
};
struct RarFile {
    ArchiveItem item;
    UInt64 packed = 0;
    UInt32 method = 0, crc = 0;
    bool crcDefined = false, solid = false;
    unsigned dictionary = 22, version = 29;
    std::optional<rarCrypto::Key> key;
    bool mac = false;
    std::optional<std::array<Byte, 32>> blake;
    std::vector<RarPart> parts;
    bool more = false;
};
class RarReader : public ArchiveReader {
    std::unique_ptr<io::RandomAccessReader> _stream;
    UInt64 _size = 0, _start = 0;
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
    void append(RarFile file, RarPart part, bool before, bool after) {
        if (!before) {
            if (!_files.empty() && _files.back().more)
                throw Invalid{};
            file.more = after;
            file.parts.push_back(part);
            _files.push_back(std::move(file));
            return;
        }
        if (_files.empty() || !_files.back().more)
            throw Invalid{};
        auto& previous = _files.back();
        if (previous.item.name != file.item.name || previous.item.size != file.item.size ||
            previous.method != file.method || previous.item.isDir || file.item.isDir ||
            previous.item.encrypted != file.item.encrypted || file.packed > UINT64_MAX - previous.packed)
            throw Invalid{};
        if (previous.key && file.key && (previous.key->aes != file.key->aes || previous.key->iv != file.key->iv))
            throw Invalid{ErrorCode::Unsupported};
        previous.parts.push_back(part);
        previous.packed += file.packed;
        previous.item.packedSize = previous.packed;
        previous.crc = file.crc;
        previous.crcDefined = file.crcDefined;
        previous.item.crc = file.item.crc;
        previous.blake = file.blake;
        previous.mac = file.mac;
        previous.more = after;
    }
    void readAt(UInt64 position, Byte* bytes, SizeT size) const {
        if (size > _size - position)
            throw Invalid{ErrorCode::UnexpectedEnd};
        io::SubReader input(*_stream, position, size);
        auto result = input.readExact(bytes, size);
        if (!result)
            throw Invalid{result.error()};
    }
    void readHeaderTail(UInt64 position, const Byte* prefix, SizeT prefixSize, SizeT size,
                        std::vector<Byte>& header) const {
        if (size > _size - position)
            throw Invalid{ErrorCode::UnexpectedEnd};
        header.resize(size);
        std::copy_n(prefix, prefixSize, header.data());
        readAt(position + prefixSize, header.data() + prefixSize, size - prefixSize);
    }
    UInt64 nextVolume(UInt64 position, bool version5) const {
        Byte marker[8];
        while (position < _size) {
            readAt(position, marker, 1);
            if (marker[0])
                break;
            ++position;
        }
        if (position == _size)
            throw Invalid{ErrorCode::VolumeMissing};
        SizeT size = version5 ? 8 : 7;
        readAt(position + 1, marker + 1, size - 1);
        if (std::memcmp(marker, kRarMarker, sizeof(kRarMarker)) || marker[6] != (version5 ? 1 : 0) ||
            (version5 && marker[7]))
            throw Invalid{ErrorCode::UnexpectedEnd};
        return position + size;
    }
    void findMarker(const UInt64* maximum) {
        Byte buffer[4096];
        readAt(0, buffer, 8);
        if (!std::memcmp(buffer, kRarMarker, sizeof(kRarMarker))) {
            _rar5 = buffer[6] == 1 && buffer[7] == 0;
            if (!_rar5 && buffer[6] != 0)
                throw Invalid{ErrorCode::NoArchive};
            return;
        }
        UInt64 limit = std::min<UInt64>(_size - 8, maximum ? *maximum : 1u << 20);
        for (UInt64 position = 1; position <= limit;) {
            SizeT count = (SizeT)std::min<UInt64>(sizeof(buffer) - 7, limit - position + 1);
            readAt(position, buffer, count + 7);
            for (SizeT i = 0; i < count; ++i) {
                const Byte* p = buffer + i;
                if (!std::memcmp(p, kRarMarker, sizeof(kRarMarker)) && (p[6] == 0 || (p[6] == 1 && p[7] == 0))) {
                    _start = position + i;
                    _rar5 = p[6] == 1;
                    return;
                }
            }
            position += count;
        }
        throw Invalid{ErrorCode::NoArchive};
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
        UInt64 position = _start + 7;
        bool ended = false, main = false, encryptedHeaders = false;
        unsigned volume = 0;
        std::vector<Byte> header, encrypted;
        while (position < _size) {
            UInt64 physicalEnd;
            if (encryptedHeaders) {
                Byte prefix[24];
                readAt(position, prefix, sizeof(prefix));
                auto key = key3(prefix);
                position += 8;
                header = rarCrypto::decrypt(prefix + 8, 16, key, key.iv.data());
                UInt16 size = GetUi16(header.data() + 5);
                if (size < 7)
                    throw Invalid{};
                SizeT padded = (SizeT(size) + 15) & ~SizeT(15);
                if (padded > 16) {
                    readHeaderTail(position, prefix + 8, 16, padded, encrypted);
                    header = rarCrypto::decrypt(encrypted.data(), padded, key, key.iv.data());
                }
                physicalEnd = position + padded;
            } else {
                Byte prefix[7];
                readAt(position, prefix, sizeof(prefix));
                UInt16 size = GetUi16(prefix + 5);
                if (size < sizeof(prefix))
                    throw Invalid{};
                readHeaderTail(position, prefix, sizeof(prefix), size, header);
                physicalEnd = position + size;
            }
            const Byte* p = header.data();
            UInt16 flags = GetUi16(p + 3), size = GetUi16(p + 5);
            Byte type = p[2];
            if ((UInt16)CrcCalc(p + 2, size - 2) != GetUi16(p))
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
                if (file.packed > _size - physicalEnd)
                    throw Invalid{ErrorCode::UnexpectedEnd};
                auto packedCrc = (flags & 2) ? std::optional<UInt32>(file.crc) : std::nullopt;
                append(std::move(file), {physicalEnd, packed, packedCrc}, (flags & 1) != 0, (flags & 2) != 0);
            } else if (type == 0x7B) {
                SizeT index = 7;
                if (flags & 2)
                    index += 4;
                if (flags & 8) {
                    if (size < index + 2 || GetUi16(p + index) != volume)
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
            if (packed > _size - physicalEnd)
                throw Invalid{};
            position = physicalEnd + packed;
        }
        if (!main || !ended)
            throw Invalid{};
    }
    void parse5() {
        UInt64 position = _start + 8;
        bool main = false, ended = false;
        unsigned volume = 0;
        std::optional<rarCrypto::Key> headerKey;
        std::vector<Byte> clear, encrypted;
        auto headerSize = [](const Byte* prefix) {
            // RAR5 encodes the header size in at most three bytes.
            Cursor field{prefix + 4, prefix + 7};
            UInt64 body = field.var();
            if (body < 2)
                throw Invalid{};
            return (SizeT)(field.position - prefix) + (SizeT)body;
        };
        while (position < _size) {
            UInt64 physicalEnd;
            SizeT total;
            if (headerKey) {
                Byte prefix[32];
                readAt(position, prefix, sizeof(prefix));
                position += 16;
                clear = rarCrypto::decrypt(prefix + 16, 16, *headerKey, prefix);
                total = headerSize(clear.data());
                SizeT padded = (total + 15) & ~SizeT(15);
                if (padded > 16) {
                    readHeaderTail(position, prefix + 16, 16, padded, encrypted);
                    clear = rarCrypto::decrypt(encrypted.data(), padded, *headerKey, prefix);
                }
                physicalEnd = position + padded;
            } else {
                Byte prefix[7];
                readAt(position, prefix, sizeof(prefix));
                total = headerSize(prefix);
                readHeaderTail(position, prefix, sizeof(prefix), total, clear);
                physicalEnd = position + total;
            }
            const Byte* p = clear.data();
            const Byte* end = p + total;
            Cursor sizeField{p + 4, end};
            sizeField.var();
            if (CrcCalc(p + 4, total - 4) != GetUi32(p))
                throw Invalid{};
            Cursor header{sizeField.position, end};
            UInt64 type = header.var(), flags = header.var(), extra = 0, packed = 0;
            if (flags & 1)
                extra = header.var();
            if (flags & 2)
                packed = header.var();
            if (extra > (UInt64)(end - header.position) || packed > _size - physicalEnd)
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
                file.packed = file.item.packedSize = packed;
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
                std::replace(file.item.name.begin(), file.item.name.end(), '\\', '/');
                append(std::move(file), {physicalEnd, packed, std::nullopt}, (flags & 8) != 0, (flags & 16) != 0);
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
            position = physicalEnd + packed;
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
            if (file.packed > SIZE_MAX || file.item.size > SIZE_MAX)
                return ErrorCode::DataError;
            std::vector<Byte> packed((SizeT)file.packed);
            SizeT position = 0;
            for (const auto& part : file.parts) {
                SizeT size = (SizeT)part.size;
                Byte* bytes = size ? packed.data() + position : nullptr;
                if (size) {
                    io::SubReader input(*_stream, part.offset, part.size);
                    Z7_TRY(input.readExact(bytes, size));
                }
                if (part.packedCrc && CrcCalc(bytes, size) != *part.packedCrc)
                    return ErrorCode::CRCError;
                position += size;
            }
            if (file.key) {
                try {
                    packed = rarCrypto::decrypt(packed.data(), packed.size(), *file.key, file.key->iv.data());
                } catch (const Invalid& error) { return error.error; }
            }
            auto& data = _decoded[index];
            if (!file.method) {
                if (file.packed < file.item.size || file.packed - file.item.size > (file.key ? 15u : 0u))
                    return ErrorCode::DataError;
                packed.resize((SizeT)file.item.size);
                data = std::move(packed);
            } else if (file.item.size || file.packed) {
                if (!file.solid || !decoder)
                    decoder = core::CodecRegistry::instance().createDecoder(_rar5 ? 0x40302 : 0x40301);
                if (!decoder)
                    return ErrorCode::Unsupported;
                Byte bits = (Byte)file.dictionary;
                Z7_TRY(decoder->setDecoderProperties(&bits, 1));
                codec::CoderProperty property{codec::CoderPropID::KeepHistory, file.solid};
                Z7_TRY(decoder->setProperties(&property, 1));
                Z7_TRY(decoder->setFinishMode(file.key ? 0 : 1));
                io::MemoryReader input(packed.data(), packed.size());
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
                if (_stream) {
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
        _size = size.value();
        _stream = std::move(stream);
        try {
            findMarker(maximum);
        } catch (const Invalid& error) {
            close();
            return error.error;
        }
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
        _stream.reset();
        _start = _size = 0;
        _files.clear();
        _decoded.clear();
        _ready = _rar5 = _opened = false;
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
