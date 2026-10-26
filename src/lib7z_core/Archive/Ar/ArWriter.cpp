#include "../UnixArchive.h"
namespace lib7z::archive {
namespace {
class ArWriter : public ArchiveWriter {
  public:
    auto updateItems(std::unique_ptr<io::SequentialWriter> out, UInt32 count, IArchiveUpdateCallback* callback)
        -> VoidResult override {
        if (!out)
            return ErrorCode::InvalidArg;
        auto collected = unixarc::collect(count, callback, false);
        if (!collected)
            return collected.error();
        Z7_TRY(out->writeExact(reinterpret_cast<const Byte*>("!<arch>\n"), 8));
        for (const auto& input : collected.value()) {
            bool extended = input.name.size() > 15 || input.name.find_first_of(" /\t") != std::string::npos;
            SizeT nameSize = extended ? (input.name.size() + 7) & ~SizeT(7) : 0;
            UInt64 size = nameSize + input.bytes.size();
            Byte header[60];
            std::memset(header, ' ', 60);
            auto field = [&](SizeT offset, SizeT width, const std::string& text) -> VoidResult {
                if (text.size() > width)
                    return ErrorCode::Unsupported;
                std::copy(text.begin(), text.end(), header + offset);
                return {};
            };
            Z7_TRY(field(0, 16, extended ? "#1/" + std::to_string(nameSize) : input.name + "/"));
            Z7_TRY(field(16, 12, std::to_string(input.mtime)));
            Z7_TRY(field(28, 6, "0"));
            Z7_TRY(field(34, 6, "0"));
            Z7_TRY(field(40, 8, "100644"));
            Z7_TRY(field(48, 10, std::to_string(size)));
            header[58] = '`';
            header[59] = '\n';
            Z7_TRY(out->writeExact(header, 60));
            if (extended) {
                std::vector<Byte> name(nameSize);
                std::copy(input.name.begin(), input.name.end(), name.begin());
                Z7_TRY(out->writeExact(name.data(), name.size()));
            }
            Z7_TRY(out->writeExact(input.bytes.data(), input.bytes.size()));
            if (size & 1) {
                Byte pad = '\n';
                Z7_TRY(out->writeExact(&pad, 1));
            }
        }
        return {};
    }
};
struct Register {
    Register() {
        core::ArchiveRegistry::instance().add(
            {ArchiveFormatInfo{"Ar", {"ar", "a", "deb", "lib"}, "ar", {}, 0, true, 0, "Unix ar"}, nullptr,
             [] { return std::make_unique<ArWriter>(); }, nullptr});
    }
} registration;
} // namespace
} // namespace lib7z::archive
void __ar_writer_anchor() {}
