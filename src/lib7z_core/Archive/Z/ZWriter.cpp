// Standard .Z writer: eight-code groups and explicit full-dictionary resets.
#include "../LegacyStream.h"

#include <unordered_map>
namespace lib7z::archive {
namespace {
class ZWriter : public ArchiveWriter {
    UInt32 _maxbits = 16;

  public:
    auto setProperties(const std::string* names, const PropertyValue* values, UInt32 count) -> VoidResult override {
        if (count && (!names || !values))
            return ErrorCode::InvalidArg;
        UInt32 bits = _maxbits;
        for (UInt32 i = 0; i < count; ++i) {
            auto value = std::get_if<UInt32>(&values[i]);
            if (!value)
                return ErrorCode::InvalidArg;
            if (names[i] == "bits") {
                if (*value < 9 || *value > 16)
                    return ErrorCode::InvalidArg;
                bits = *value;
            } else if (names[i] == "mx") {
                if (*value > 9)
                    return ErrorCode::InvalidArg;
                bits = 16;
            } else
                return ErrorCode::Unsupported;
        }
        _maxbits = bits;
        return {};
    }
    auto updateItems(std::unique_ptr<io::SequentialWriter> output, UInt32 count, IArchiveUpdateCallback* callback)
        -> VoidResult override {
        if (!output)
            return ErrorCode::InvalidArg;
        auto source = single::collect(count, callback);
        if (!source)
            return source.error();
        const auto& input = source.value().bytes;
        Byte header[] = {0x1F, 0x9D, Byte(0x80 | _maxbits)};
        Z7_TRY(output->writeExact(header, 3));
        if (input.empty()) {
            Z7_TRY(callback->setOperationResult(0));
            return {};
        }
        std::unordered_map<UInt32, UInt32> dictionary;
        dictionary.reserve(SizeT(1) << _maxbits);
        UInt32 next = 257, current = input[0];
        unsigned width = 9, codes = 0;
        Byte group[16]{};
        auto flush = [&](bool full) -> VoidResult {
            if (codes) {
                Z7_TRY(output->writeExact(group, full ? width : (codes * width + 7) / 8));
                std::memset(group, 0, sizeof(group));
                codes = 0;
            }
            return {};
        };
        auto emit = [&](UInt32 code) -> VoidResult {
            for (unsigned i = 0; i < width; ++i)
                if ((code >> i) & 1) {
                    unsigned bit = codes * width + i;
                    group[bit / 8] |= Byte(1u << (bit % 8));
                }
            if (++codes == 8)
                Z7_TRY(flush(true));
            return {};
        };
        for (SizeT i = 1; i < input.size(); ++i) {
            UInt32 key = (current << 8) | input[i];
            auto found = dictionary.find(key);
            if (found != dictionary.end())
                current = found->second;
            else {
                Z7_TRY(emit(current));
                // Historic compress decoders grow to ten bits at the nine-bit
                // limit. CLEAR one entry early so maxbits=9 remains interoperable.
                if (next == (1u << _maxbits) - (_maxbits == 9 ? 1u : 0u)) {
                    Z7_TRY(emit(256));
                    Z7_TRY(flush(true));
                    dictionary.clear();
                    next = 257;
                    width = 9;
                } else {
                    dictionary.emplace(key, next++);
                    if (next > (1u << width) && width < _maxbits) {
                        Z7_TRY(flush(true));
                        ++width;
                    }
                }
                current = input[i];
            }
            if ((i & 65535) == 0) {
                UInt64 used = i;
                if (!callback->onProgress(&used, nullptr))
                    return ErrorCode::ProgressAbort;
            }
        }
        Z7_TRY(emit(current));
        Z7_TRY(flush(false));
        Z7_TRY(callback->setOperationResult(0));
        return {};
    }
};
struct Register {
    Register() {
        core::ArchiveRegistry::instance().add(core::ArchiveHandlerEntry{
            ArchiveFormatInfo{"Z", {"z", "taz"}, "z", {0x1F, 0x9D}, 0, true, 0, "Unix compress"}, nullptr,
            []() -> std::unique_ptr<ArchiveWriter> { return std::make_unique<ZWriter>(); }, nullptr});
    }
} registration;
} // namespace
} // namespace lib7z::archive
void __z_writer_anchor() {}
