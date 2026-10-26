// DeltaFilter.cpp — Delta filter
// Replaces: CPP/7zip/Compress/DeltaFilter.cpp
// Method ID: 0x03

#include "lib7z/codec/Coder.h"
#include "lib7z/core/CodecRegistry.h"

#include "Delta.h"

namespace lib7z::codec {
namespace {

class DeltaCodec : public IFilter {
    Byte _state[DELTA_STATE_SIZE];
    UInt32 _delta;
    bool _encode;
    bool _initCalled;

  public:
    explicit DeltaCodec(bool encode) : _delta(1), _encode(encode), _initCalled(false) {}

    auto init() -> VoidResult override {
        Delta_Init(_state);
        _initCalled = true;
        return {};
    }

    auto filter(Byte* data, UInt32 size) -> Result<UInt32> override {
        if (!_initCalled) {
            Delta_Init(_state);
            _initCalled = true;
        }
        if (size == 0)
            return UInt32(0);
        if (_encode)
            Delta_Encode(_state, _delta, data, size);
        else
            Delta_Decode(_state, _delta, data, size);
        return size; // Delta processes all bytes in-place
    }
};

// Also provide an ICoder wrapper for Delta (since some formats use Delta as ICoder)
class DeltaCoderAdapter : public ICoder {
    Byte _state[DELTA_STATE_SIZE];
    UInt32 _delta;
    bool _encode;

  public:
    explicit DeltaCoderAdapter(bool encode) : _delta(1), _encode(encode) {}

    auto code(io::SequentialReader& inStream, io::SequentialWriter& outStream, std::optional<UInt64>,
              std::optional<UInt64>, IProgress* progress) -> VoidResult override {
        Delta_Init(_state);
        Byte buf[65536];
        for (;;) {
            auto r = inStream.read(buf, sizeof(buf));
            if (!r)
                return r.error();
            SizeT n = r.value();
            if (n == 0)
                break;

            if (_encode)
                Delta_Encode(_state, _delta, buf, n);
            else
                Delta_Decode(_state, _delta, buf, n);

            Z7_TRY(outStream.writeExact(buf, n));
            if (progress && !progress->onProgress(nullptr, nullptr))
                return ErrorCode::ProgressAbort;
        }
        return {};
    }
};

} // anonymous namespace

// Register as filter
static struct DeltaFilterReg {
    DeltaFilterReg() {
        core::CodecRegistry::instance().add(
            core::CodecInfo{0x03, "Delta", 1, 1, true, true, true}, nullptr, nullptr,
            []() -> std::unique_ptr<IFilter> { return std::make_unique<DeltaCodec>(false); });
    }
} g_deltaFilterReg;

// Register as ICoder too (for stream-based usage)
static struct DeltaCoderReg {
    DeltaCoderReg() {
        core::CodecRegistry::instance().add(
            core::CodecInfo{0x03, "Delta", 1, 1, false, true, true},
            []() -> std::unique_ptr<ICoder> { return std::make_unique<DeltaCoderAdapter>(false); },
            []() -> std::unique_ptr<ICoder> { return std::make_unique<DeltaCoderAdapter>(true); });
    }
} g_deltaCoderReg;

} // namespace lib7z::codec
