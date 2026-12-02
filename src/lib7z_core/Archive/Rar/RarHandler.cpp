// Modern RAR archive reader: bounded headers, explicit codecs and integrity.
#include "lib7z/core/CodecRegistry.h"
#include "lib7z/io/SubStream.h"
#include "lib7z/text/Utf.h"
#include "lib7z/time/FileTime.h"

#include "../../Compress/RarBits.h"
#include "../HandlerUtil.h"
#include "../ParallelExtract.h"
#include "../../Compress/Rar5Memory.h"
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
struct Rar3Encryption {
    bool hasSalt = false;
    std::array<Byte, 8> salt{};
    bool operator==(const Rar3Encryption& other) const { return hasSalt == other.hasSalt && salt == other.salt; }
};
struct Rar5Encryption {
    Byte iterations = 0;
    std::array<Byte, 16> salt{}, iv{};
    bool hasCheck = false, mac = false;
    std::array<Byte, 8> check{};
    bool operator==(const Rar5Encryption& other) const {
        return iterations == other.iterations && salt == other.salt && iv == other.iv && hasCheck == other.hasCheck &&
               check == other.check && mac == other.mac;
    }
};
struct RarFile {
    ArchiveItem item;
    UInt64 packed = 0;
    UInt32 method = 0, crc = 0;
    bool crcDefined = false, solid = false;
    unsigned dictionary = 22, version = 29;
    std::optional<Rar3Encryption> encryption3;
    std::optional<Rar5Encryption> encryption5;
    std::optional<std::array<Byte, 32>> blake;
    std::vector<RarPart> parts;
    bool more = false;
};

class PackedReader : public io::SequentialReader {
    io::RandomAccessReader& _stream;
    const std::vector<RarPart>& _parts;
    SizeT _index = 0;
    UInt64 _offset = 0;
    UInt32 _crc = CRC_INIT_VAL;
    std::mutex* _mutex;

  public:
    PackedReader(io::RandomAccessReader& stream, const std::vector<RarPart>& parts, std::mutex* mutex)
        : _stream(stream), _parts(parts), _mutex(mutex) {}

    auto read(Byte* bytes, SizeT size) -> Result<SizeT> override {
        if (!size)
            return SizeT{0};
        while (_index < _parts.size()) {
            const auto& part = _parts[_index];
            SizeT count = (SizeT)std::min<UInt64>(size, part.size - _offset);
            if (count) {
                {
                    std::unique_lock<std::mutex> lock;
                    if (_mutex) lock = std::unique_lock<std::mutex>(*_mutex);
                    SizeT done = 0;
                    while (done < count) {
                        auto result = _stream.readAt(part.offset + _offset + done, bytes + done, count - done);
                        if (!result) return result.error();
                        if (!result.value()) return ErrorCode::UnexpectedEnd;
                        done += result.value();
                    }
                }
                if (part.packedCrc)
                    _crc = CrcUpdate(_crc, bytes, count);
                _offset += count;
            }
            if (_offset == part.size) {
                if (part.packedCrc && CRC_GET_DIGEST(_crc) != *part.packedCrc)
                    return ErrorCode::CRCError;
                ++_index;
                _offset = 0;
                _crc = CRC_INIT_VAL;
            }
            if (count)
                return count;
        }
        return SizeT{0};
    }
};

class EncryptedReader : public io::SequentialReader {
    io::SequentialReader& _input;
    rarCrypto::CbcDecoder& _decoder;
    Byte (&_buffer)[65536];
    UInt64 _remaining;
    SizeT _position = 0, _available = 0;

  public:
    EncryptedReader(io::SequentialReader& input, UInt64 size, rarCrypto::CbcDecoder& decoder, Byte (&buffer)[65536])
        : _input(input), _decoder(decoder), _buffer(buffer), _remaining(size) {}

    auto read(Byte* bytes, SizeT size) -> Result<SizeT> override {
        if (!size)
            return SizeT{0};
        if (_position == _available) {
            if (!_remaining)
                return SizeT{0};
            SizeT count = (SizeT)std::min<UInt64>(sizeof(_buffer), _remaining);
            Z7_TRY(_input.readExact(_buffer, count));
            _decoder.decode(_buffer, count);
            _remaining -= count;
            _position = 0;
            _available = count;
        }
        SizeT count = std::min(size, _available - _position);
        std::memcpy(bytes, _buffer + _position, count);
        _position += count;
        return count;
    }
};

class CheckedOutput : public io::SequentialWriter {
    IntegrityWriter _output;
    const RarFile& _file;
    const rarCrypto::Key* _key;
    CBlake2sp& _blake;

  public:
    CheckedOutput(io::SequentialWriter* output, const RarFile& file, const rarCrypto::Key* key, CBlake2sp& blake)
        : _output(output), _file(file), _key(key), _blake(blake) {
        if (_file.blake)
            Blake2sp_Init(&_blake);
    }

    auto write(const Byte* bytes, SizeT size) -> Result<SizeT> override {
        if (size > _file.item.size - _output.size())
            return ErrorCode::DataError;
        auto result = _output.write(bytes, size);
        if (!result)
            return result.error();
        if (_file.blake)
            Blake2sp_Update(&_blake, bytes, result.value());
        return result;
    }

    auto verify() -> VoidResult {
        if (_output.size() != _file.item.size)
            return ErrorCode::DataError;
        if (_file.crcDefined) {
            UInt32 crc = _output.crc();
            if (_file.encryption5 && _file.encryption5->mac && _key)
                crc = rarCrypto::crcMac(crc, *_key);
            if (crc != _file.crc)
                return ErrorCode::CRCError;
        }
        if (_file.blake) {
            rarCrypto::Digest digest;
            Blake2sp_Final(&_blake, digest.data());
            if (_file.encryption5 && _file.encryption5->mac && _key) {
                rarCrypto::Hmac hmac(_key->hash.data(), _key->hash.size());
                digest = hmac.digest(digest.data(), digest.size());
            }
            if (digest != *_file.blake)
                return ErrorCode::CRCError;
        }
        return {};
    }
};

class RarReader : public ArchiveReader {
    std::unique_ptr<io::RandomAccessReader> _stream;
    UInt64 _size = 0, _start = 0;
    std::vector<RarFile> _files;
    std::unique_ptr<codec::ICoder> _decoder;
    SizeT _nextSolidIndex = 0;
    std::string _password;
    bool _rar5 = false, _opened = false;
    bool _headerEncrypted = false;
    std::map<std::string, rarCrypto::Key> _keys;
    UInt32 _threads = 0;
    std::mutex _readMutex, _keyMutex;
    auto key3(const Byte* salt) -> rarCrypto::Key {
        if (_password.empty())
            throw Invalid{ErrorCode::PasswordRequired};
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
    static auto encryption5(Cursor& fields, bool includeIV) -> Rar5Encryption {
        Rar5Encryption encryption;
        if (fields.var() != 0)
            throw Invalid{ErrorCode::Unsupported};
        UInt64 flags = fields.var();
        if (flags & ~UInt64(3))
            throw Invalid{ErrorCode::Unsupported};
        encryption.mac = (flags & 2) != 0;
        encryption.iterations = *fields.take(1);
        if (encryption.iterations > 24)
            throw Invalid{ErrorCode::Unsupported};
        std::copy_n(fields.take(16), 16, encryption.salt.begin());
        if (includeIV)
            std::copy_n(fields.take(16), 16, encryption.iv.begin());
        encryption.hasCheck = (flags & 1) != 0;
        if (encryption.hasCheck) {
            std::copy_n(fields.take(8), 8, encryption.check.begin());
            const Byte* checksum = fields.take(4);
            CSha256 sha;
            Byte digest[32];
            prepareArchiveCrypto();
            Sha256_Init(&sha);
            Sha256_Update(&sha, encryption.check.data(), encryption.check.size());
            Sha256_Final(&sha, digest);
            if (!std::equal(digest, digest + 4, checksum))
                throw Invalid{};
        }
        if (fields.position != fields.end)
            throw Invalid{};
        return encryption;
    }
    auto key5(const Rar5Encryption& encryption) -> rarCrypto::Key {
        if (_password.empty())
            throw Invalid{ErrorCode::PasswordRequired};
        std::string identity = "5";
        identity.push_back((char)encryption.iterations);
        identity.append(reinterpret_cast<const char*>(encryption.salt.data()), encryption.salt.size());
        auto found = _keys.find(identity);
        rarCrypto::Key key;
        if (found == _keys.end()) {
            key = rarCrypto::key5(_password, encryption.salt.data(), encryption.iterations);
            _keys.emplace(identity, key);
        } else
            key = found->second;
        key.iv = encryption.iv;
        if (encryption.hasCheck && key.check != encryption.check)
            throw Invalid{ErrorCode::WrongPassword};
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
        auto encryption5 = previous.encryption5;
        // RAR5 intermediate parts carry packed CRCs without a MAC; the final part
        // supplies the unpacked checksum and its MAC flag. Key parameters must match.
        if (encryption5 && file.encryption5)
            encryption5->mac = file.encryption5->mac;
        if (!(previous.encryption3 == file.encryption3) || !(encryption5 == file.encryption5))
            throw Invalid{ErrorCode::Unsupported};
        previous.parts.push_back(part);
        previous.packed += file.packed;
        previous.item.packedSize = previous.packed;
        previous.crc = file.crc;
        previous.crcDefined = file.crcDefined;
        previous.item.crc = file.item.crc;
        previous.blake = file.blake;
        previous.encryption5 = encryption5;
        previous.more = after;
    }
    void readAt(UInt64 position, Byte* bytes, SizeT size) const {
        if (position > _size || size > _size - position)
            throw Invalid{ErrorCode::UnexpectedEnd};
        io::SubReader input(*_stream, position, size);
        auto result = input.readExact(bytes, size);
        if (!result)
            throw Invalid{result.error()};
    }
    void readHeaderTail(UInt64 position, const Byte* prefix, SizeT prefixSize, SizeT size,
                        std::vector<Byte>& header) const {
        if (position > _size || size > _size - position)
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
                if (encryptedHeaders) {
                    _headerEncrypted = true;
                    if (_password.empty())
                        throw Invalid{ErrorCode::PasswordRequired};
                }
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
                    Rar3Encryption encryption;
                    if (flags & 0x400) {
                        if (size - nameOffset - nameSize < 8)
                            throw Invalid{};
                        encryption.hasSalt = true;
                        std::copy_n(p + nameOffset + nameSize, 8, encryption.salt.begin());
                    }
                    file.encryption3 = encryption;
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
                        file.encryption5 = encryption5(record, true);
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
                _headerEncrypted = true;
                if (_password.empty())
                    throw Invalid{ErrorCode::PasswordRequired};
                headerKey = key5(encryption5(header, false));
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
    static bool usesDictionary(const RarFile& file) {
        return !file.item.isDir && file.method && (file.item.size || file.packed);
    }

    auto decodeFileData(SizeT index, io::SequentialWriter* destination, codec::IProgress* progress,
                        const rarCrypto::Key* key, bool independent) -> VoidResult {
        const auto& file = _files[index];
        if (file.item.isDir)
            return {};
        if (key && file.packed % 16)
            return ErrorCode::DataError;
        auto inputCopy = independent ? independentExtractReader(*_stream) : nullptr;
        PackedReader packed(inputCopy ? *inputCopy : *_stream, file.parts, inputCopy ? nullptr : &_readMutex);
        alignas(16) Byte encryptedBuffer[65536];
        std::optional<rarCrypto::CbcDecoder> cipher;
        std::optional<EncryptedReader> encrypted;
        if (key) {
            cipher.emplace(*key, key->iv.data());
            encrypted.emplace(packed, file.packed, *cipher, encryptedBuffer);
        }
        io::SequentialReader& input = encrypted ? *encrypted : static_cast<io::SequentialReader&>(packed);
        alignas(64) CBlake2sp blake;
        CheckedOutput output(destination, file, key, blake);
        std::unique_ptr<codec::ICoder> decoder;
        Byte buffer[65536];
        if (!file.method) {
            if (file.packed < file.item.size || file.packed - file.item.size > (key ? 15u : 0u))
                return ErrorCode::DataError;
            UInt64 done = 0;
            while (done < file.item.size) {
                if (progress && !progress->onProgress(&done, &done))
                    return ErrorCode::ProgressAbort;
                SizeT count = (SizeT)std::min<UInt64>(sizeof(buffer), file.item.size - done);
                Z7_TRY(input.readExact(buffer, count));
                Z7_TRY(output.writeExact(buffer, count));
                done += count;
            }
            if (progress && !progress->onProgress(&done, &done))
                return ErrorCode::ProgressAbort;
        } else if (usesDictionary(file)) {
            if (!independent)
                decoder = std::move(_decoder);
            if (!decoder)
                decoder = core::CodecRegistry::instance().createDecoder(_rar5 ? 0x40302 : 0x40301);
            if (!decoder)
                return ErrorCode::Unsupported;
            Byte bits = (Byte)file.dictionary;
            Z7_TRY(decoder->setDecoderProperties(&bits, 1));
            codec::CoderProperty property{codec::CoderPropID::KeepHistory, file.solid};
            Z7_TRY(decoder->setProperties(&property, 1));
            Z7_TRY(decoder->setFinishMode(key ? 0 : 1));
            Z7_TRY(decoder->code(input, output, file.packed, file.item.size, progress));
        }
        // RAR4 can finish before consuming the packed stream's padding.
        for (;;) {
            auto result = packed.read(buffer, sizeof(buffer));
            if (!result)
                return result.error();
            if (!result.value())
                break;
            if (progress && !progress->onProgress(nullptr, nullptr))
                return ErrorCode::ProgressAbort;
        }
        Z7_TRY(output.verify());
        if (decoder && !independent) {
            _decoder = std::move(decoder);
            _nextSolidIndex = index + 1;
        }
        return {};
    }

    auto decodeFile(SizeT index, io::SequentialWriter* destination, codec::IProgress* progress,
                    bool independent = false) -> VoidResult {
        const auto& file = _files[index];
        std::optional<rarCrypto::Key> key;
        try {
            if (file.item.encrypted && !file.item.isDir) {
                std::lock_guard<std::mutex> lock(_keyMutex);
                if (_password.empty())
                    return ErrorCode::PasswordRequired;
                if (file.encryption5)
                    key = key5(*file.encryption5);
                else if (file.encryption3)
                    key = key3(file.encryption3->hasSalt ? file.encryption3->salt.data() : nullptr);
            }
        } catch (const Invalid& error) { return error.error; }
        auto result = decodeFileData(index, destination, progress, key ? &*key : nullptr, independent);
        // Without a password check, corrupt plaintext is also the only indication of a wrong password.
        if (!result && key && (!file.encryption5 || !file.encryption5->hasCheck) &&
            (result.error() == ErrorCode::DataError || result.error() == ErrorCode::CRCError ||
             result.error() == ErrorCode::UnexpectedEnd))
            return ErrorCode::WrongPassword;
        return result;
    }

    auto openHeaders() -> VoidResult {
        _opened = false;
        _files.clear();
        _headerEncrypted = false;
        try {
            if (_rar5)
                parse5();
            else
                parse3();
        } catch (const Invalid& error) {
            _files.clear();
            if (_headerEncrypted && !_password.empty() &&
                (error.error == ErrorCode::DataError || error.error == ErrorCode::CRCError ||
                 error.error == ErrorCode::UnexpectedEnd))
                return ErrorCode::WrongPassword;
            return error.error;
        }
        _headerEncrypted = false;
        _opened = true;
        return {};
    }

    auto prepareSolid(SizeT index, codec::IProgress* progress) -> VoidResult {
        if (_decoder && _nextSolidIndex == index)
            return {};
        SizeT start = index;
        while (start) {
            const auto& predecessor = _files[--start];
            if (usesDictionary(predecessor) && !predecessor.solid)
                break;
        }
        if (_decoder && _nextSolidIndex >= start && _nextSolidIndex <= index)
            start = _nextSolidIndex;
        else
            _decoder.reset();
        for (; start < index; ++start) {
            if (usesDictionary(_files[start]))
                Z7_TRY(decodeFile(start, nullptr, progress));
        }
        return {};
    }

  public:
    auto setProperties(const std::string* names, const PropertyValue* values, UInt32 count) -> VoidResult override {
        for (UInt32 i = 0; i < count; ++i) {
            if (names && names[i] == "mt") {
                if (auto value = std::get_if<UInt32>(&values[i])) _threads = *value;
                else if (auto enabled = std::get_if<bool>(&values[i])) _threads = *enabled ? 0 : 1;
                else return ErrorCode::InvalidArg;
            }
            if (names && names[i] == "password") {
                auto value = std::get_if<std::string>(&values[i]);
                if (!value)
                    return ErrorCode::InvalidArg;
                _password = *value;
                _keys.clear();
                _decoder.reset();
                _nextSolidIndex = 0;
                if (_stream && _headerEncrypted)
                    Z7_TRY(openHeaders());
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
        return openHeaders();
    }
    auto isHeaderEncrypted() const -> bool override { return _headerEncrypted; }
    auto close() -> void override {
        _stream.reset();
        _start = _size = 0;
        _files.clear();
        _decoder.reset();
        _nextSolidIndex = 0;
        _rar5 = _opened = false;
        _headerEncrypted = false;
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
        bool all = count == UINT32_MAX;
        if (all)
            count = (UInt32)_files.size();
        if (count && ((!all && !indices) || (!testMode && !callback)))
            return ErrorCode::InvalidArg;
        const UInt32 threads = std::min(8u, _threads ? _threads : std::max(1u, std::thread::hardware_concurrency()));
        auto* concurrent = IArchiveConcurrentExtractCallback::find(callback);
        auto candidate = [&](UInt32 index) {
            if (index >= _files.size() || _files[index].solid || _files[index].item.isDir)
                return false;
            // Retain the dictionary for the head of a following solid chain.
            for (SizeT next = SizeT(index) + 1; next < _files.size(); ++next)
                if (usesDictionary(_files[next])) return !_files[next].solid;
            return true;
        };
        for (UInt32 i = 0; i < count;) {
            UInt32 index = all ? i : indices[i];
            if (index >= _files.size())
                return ErrorCode::InvalidArg;
            if (_rar5 && threads > 1 && (testMode || concurrent) && candidate(index)) {
                std::vector<UInt32> batch;
                UInt64 memory = 0;
                for (UInt32 scan = i; scan < count && batch.size() < threads; ++scan) {
                    UInt32 next = all ? scan : indices[scan];
                    if (!candidate(next)) break;
                    // Dictionary plus worst-case filter/scratch storage and input.
                    const UInt64 footprint = codec::rar::rar5DictionaryCapacity(SizeT{1} << _files[next].dictionary,
                        _files[next].item.size, false) + (UInt64{9} << 20);
                    if (footprint > (UInt64{256} << 20) - memory) break;
                    batch.push_back(next);
                    memory += footprint;
                }
                if (batch.size() > 1 && (testMode || concurrent->supportsConcurrentExtract(batch.data(), (UInt32)batch.size()))) {
                    _decoder.reset();
                    Z7_TRY(extractParallelBatch(batch, testMode, callback,
                        [&](UInt32 job, io::SequentialWriter* output, codec::IProgress* progress) {
                            return decodeFile(job, output, progress, true);
                        }));
                    i += (UInt32)batch.size();
                    continue;
                }
            }
            std::unique_ptr<io::SequentialWriter> output;
            if (!testMode)
                Z7_TRY(callback->getStream(index, &output, 0));
            const auto& file = _files[index];
            if (file.solid && usesDictionary(file))
                Z7_TRY(prepareSolid(index, callback));
            Z7_TRY(decodeFile(index, output.get(), callback));
            if (callback)
                Z7_TRY(callback->setOperationResult(0));
            ++i;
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
