#include "RpmFormat.h"
namespace lib7z::archive {
namespace {
class PayloadSource : public IArchiveUpdateCallback {
    const std::vector<Byte>& _bytes;

  public:
    explicit PayloadSource(const std::vector<Byte>& bytes) : _bytes(bytes) {}
    auto getUpdateItemInfo(UInt32, Int32* nd, Int32* np, UInt32* old) -> VoidResult override {
        *nd = *np = 1;
        *old = UINT32_MAX;
        return {};
    }
    auto getStream(UInt32, std::unique_ptr<io::SequentialReader>* input) -> VoidResult override {
        *input = std::make_unique<io::MemoryReader>(_bytes);
        return {};
    }
    auto getArchiveName(UInt32, std::string* name) -> VoidResult override {
        *name = "payload.cpio";
        return {};
    }
};
class RpmWriter : public ArchiveWriter {
    std::string _name = "mlib7z-package";

  public:
    auto setProperties(const std::string* names, const PropertyValue* values, UInt32 count) -> VoidResult override {
        if (count && (!names || !values))
            return ErrorCode::InvalidArg;
        for (UInt32 i = 0; i < count; ++i) {
            if (names[i] == "name") {
                auto value = std::get_if<std::string>(&values[i]);
                if (!value || value->empty() || value->size() > 50 ||
                    value->find_first_not_of("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._+-") !=
                        std::string::npos)
                    return ErrorCode::InvalidArg;
                _name = *value;
            } else if (names[i] == "codec" || names[i] == "compression") {
                auto value = std::get_if<UInt32>(&values[i]);
                if (!value || *value != 0x40108)
                    return ErrorCode::Unsupported;
            }
        }
        return {};
    }
    auto updateItems(std::unique_ptr<io::SequentialWriter> out, UInt32 count, IArchiveUpdateCallback* callback)
        -> VoidResult override {
        if (!out)
            return ErrorCode::InvalidArg;
        auto inputs = unixarc::collect(count, callback, true);
        if (!inputs)
            return inputs.error();
        std::vector<Byte> cpio;
        rpmfmt::Sink cpioOutput(cpio);
        Z7_TRY(unixarc::newc(cpioOutput, inputs.value()));
        std::vector<Byte> payload;
        auto encoder = core::ArchiveRegistry::instance().createWriter("GZip");
        if (!encoder)
            return ErrorCode::Unsupported;
        PayloadSource source(cpio);
        Z7_TRY(encoder->updateItems(std::make_unique<rpmfmt::Sink>(payload), 1, &source));
        rpmfmt::Builder header(63);
        header.strings(100, {"C"});
        header.string(1000, _name);
        header.string(1001, "1.0");
        header.string(1002, "1");
        header.string(1004, "Mlib7z archive package", 9);
        header.string(1005, "Archive contents written by Mlib7z.", 9);
        header.integer(1006, 0);
        header.string(1007, "mlib7z");
        header.string(1014, "Unspecified");
        header.string(1016, "Unspecified", 9);
        header.string(1021, "linux");
        header.string(1022, "noarch");
        std::vector<std::string> baseNames, directoryNames, digests, links, users, groups;
        std::vector<UInt32> sizes, modes, times, flags, directoryIndices, inodes, devices, rdevs, verifyFlags;
        std::map<std::string, UInt32> directories;
        UInt64 total = 0;
        for (const auto& item : inputs.value()) {
            SizeT slash = item.name.rfind('/');
            std::string parent = slash == std::string::npos ? "/" : "/" + item.name.substr(0, slash + 1),
                        base = slash == std::string::npos ? item.name : item.name.substr(slash + 1);
            auto directory = directories.find(parent);
            UInt32 index;
            if (directory == directories.end()) {
                index = (UInt32)directoryNames.size();
                directories[parent] = index;
                directoryNames.push_back(parent);
            } else
                index = directory->second;
            if (item.mtime > UINT32_MAX)
                return ErrorCode::Unsupported;
            directoryIndices.push_back(index);
            baseNames.push_back(base);
            sizes.push_back((UInt32)item.bytes.size());
            total += item.bytes.size();
            modes.push_back(item.dir ? 040755 : 0100644);
            times.push_back((UInt32)item.mtime);
            flags.push_back(0);
            inodes.push_back((UInt32)inodes.size() + 1);
            devices.push_back(1);
            rdevs.push_back(0);
            verifyFlags.push_back(UINT32_MAX);
            links.emplace_back();
            users.emplace_back("root");
            groups.emplace_back("root");
            if (item.dir)
                digests.emplace_back();
            else {
                auto value = rpmfmt::digest("SHA256", item.bytes.data(), item.bytes.size());
                if (!value)
                    return value.error();
                digests.push_back(rpmfmt::hex(value.value()));
            }
        }
        header.integer(1009, (UInt32)total);
        if (!inputs.value().empty()) {
            header.numbers(1028, sizes);
            header.numbers(1030, modes, true);
            header.numbers(1033, rdevs, true);
            header.numbers(1034, times);
            header.strings(1035, digests);
            header.strings(1036, links);
            header.numbers(1037, flags);
            header.strings(1039, users);
            header.strings(1040, groups);
            header.numbers(1045, verifyFlags);
            header.numbers(1095, devices);
            header.numbers(1096, inodes);
            header.numbers(1116, directoryIndices);
            header.strings(1117, baseNames);
            header.strings(1118, directoryNames);
        }
        header.strings(1047, {_name});
        header.numbers(1112, {8});
        header.strings(1113, {"1.0-1"});
        header.string(1124, "cpio");
        header.string(1125, "gzip");
        header.string(1126, "9");
        header.integer(5011, 8);
        header.integer(5093, 8);
        auto payloadHash = rpmfmt::digest("SHA256", payload.data(), payload.size()),
             cpioHash = rpmfmt::digest("SHA256", cpio.data(), cpio.size());
        if (!payloadHash || !cpioHash)
            return ErrorCode::Unsupported;
        header.strings(5092, {rpmfmt::hex(payloadHash.value())});
        header.strings(5097, {rpmfmt::hex(cpioHash.value())});
        auto metadata = header.build();
        auto sha1 = rpmfmt::digest("SHA1", metadata.data(), metadata.size()),
             sha256 = rpmfmt::digest("SHA256", metadata.data(), metadata.size()),
             md5 = rpmfmt::digest("MD5", metadata.data(), metadata.size(), payload.data(), payload.size());
        if (!sha1 || !sha256 || !md5)
            return ErrorCode::Unsupported;
        rpmfmt::Builder signature(62);
        signature.string(269, rpmfmt::hex(sha1.value()));
        signature.string(273, rpmfmt::hex(sha256.value()));
        signature.integer(1000, (UInt32)(metadata.size() + payload.size()));
        signature.binary(1004, std::move(md5.value()));
        signature.integer(1007, (UInt32)cpio.size());
        auto signatures = signature.build();
        Byte lead[96]{};
        SetBe32(lead, 0xEDABEEDB);
        lead[4] = 3;
        std::string leadName = _name + "-1.0-1";
        std::copy(leadName.begin(), leadName.end(), lead + 10);
        lead[77] = 1;
        lead[79] = 5;
        Z7_TRY(out->writeExact(lead, 96));
        Z7_TRY(out->writeExact(signatures.data(), signatures.size()));
        SizeT padding = (8 - signatures.size() % 8) % 8;
        Byte zero[8]{};
        if (padding)
            Z7_TRY(out->writeExact(zero, padding));
        Z7_TRY(out->writeExact(metadata.data(), metadata.size()));
        return out->writeExact(payload.data(), payload.size());
    }
};
struct Register {
    Register() {
        core::ArchiveRegistry::instance().add(
            {ArchiveFormatInfo{"Rpm", {"rpm"}, "rpm", {}, 0, true, 0, "Unsigned RPM package"}, nullptr,
             [] { return std::make_unique<RpmWriter>(); }, nullptr});
    }
} registration;
} // namespace
} // namespace lib7z::archive
