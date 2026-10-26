// lib7z/codec/Coder.h — Modern codec interfaces
// Replaces: CPP/7zip/ICoder.h (37 COM interfaces)
//   ICompressCoder → ICoder
//   ICompressCoder2 → ICoder (multi-stream via .code2())
//   ICompressFilter → IFilter
//   IHasher → IHasher
//   ICompressProgressInfo → IProgress
//   ICompressSetCoderProperties → setProperties()
//   ICompressSetDecoderProperties2 → setDecoderProperties()
//   ICompressWriteCoderProperties → writeCoderProperties()
//   ICompressSetCoderMt → setNumThreads()
//   ICompressSetFinishMode → setFinishMode()
//   ICompressSetMemLimit → setMemLimit()
//   ICryptoProperties → ICryptoProperties
//   ICryptoSetPassword → ISetPassword

#ifndef LIB7Z_CODEC_CODER_H
#define LIB7Z_CODEC_CODER_H

#include "lib7z/io/Stream.h"

#include <memory>
#include <vector>

namespace lib7z::codec {

// ====================================================================
// Coder Property (replaces PROPVARIANT + PROPID pairs)
// ====================================================================
enum class CoderPropID : UInt32 {
    DictionarySize = 1, // UInt32
    UsedMemorySize = 2, // UInt32
    Order = 3, // UInt32
    BlockSize = 4, // UInt32 or UInt64
    PosStateBits = 5, // UInt32
    LitContextBits = 6, // UInt32
    LitPosBits = 7, // UInt32
    NumFastBytes = 8, // UInt32
    MatchFinder = 9, // string
    MatchFinderCycles = 10, // UInt32
    NumPasses = 11, // UInt32
    Algorithm = 12, // UInt32
    NumThreads = 13, // UInt32
    EndMarker = 14, // bool
    Level = 15, // UInt32
    ReduceSize = 16, // UInt64
    ExpectedDataSize = 17, // UInt64
    BlockSize2 = 18, // UInt32 or UInt64
    CheckSize = 19, // UInt32
    Filter = 20, // string
    MemUse = 21, // UInt64
    Affinity = 22, // UInt64
    BranchOffset = 23, // UInt32
    HashBits = 24, // UInt32
    NumThreadGroups = 25, // UInt32
    ThreadGroup = 26, // UInt32
    AffinityInGroup = 27, // UInt64
    KeepHistory = 28, // bool: preserve dictionary between container blocks
    WimMode = 29, // bool: LZX WIM framing rather than Cabinet framing
    NsisMode = 30, // bool: NSIS BZip2 framing without per-block CRC
};

struct CoderProperty {
    CoderPropID id;
    std::variant<UInt32, UInt64, bool, std::string> value;
};

// ====================================================================
// IProgress — replaces ICompressProgressInfo
// ====================================================================
struct IProgress {
    virtual ~IProgress() = default;

    // Report progress. (inSize / outSize can be nullptr = unknown, -1 = unknown)
    // Return true to continue, false to abort.
    virtual auto onProgress(const UInt64* inSize, const UInt64* outSize) -> bool {
        (void)inSize;
        (void)outSize;
        return true;
    }
};

// ====================================================================
// ICoder — replaces ICompressCoder + ICompressCoder2 + Set* interfaces
// ====================================================================
class ICoder {
  public:
    virtual ~ICoder() = default;

    // --- Core code/decode ---

    // Encode or decode a single stream.
    // (inSize / outSize can be nullopt = unknown)
    virtual auto code(io::SequentialReader& inStream, io::SequentialWriter& outStream,
                      std::optional<UInt64> inSize = {}, std::optional<UInt64> outSize = {},
                      IProgress* progress = nullptr) -> VoidResult = 0;

    // Container parsers use the logical consumed size, excluding buffered lookahead.
    virtual auto processedInputSize() const -> Result<UInt64> { return ErrorCode::NotImplemented; }

    virtual auto setPresetDictionary(const Byte*, SizeT) -> VoidResult { return ErrorCode::Unsupported; }

    // Multi-stream codec interface — replaces ICompressCoder2
    // inStreams/outStreams are arrays indexed by stream number.
    // Unused entries may be nullptr.
    struct code2_streams {
        io::SequentialReader* inStreams[4];
        io::SequentialWriter* outStreams[4];
        UInt32 numInStreams;
        UInt32 numOutStreams;
    };

    // Encode or decode with multiple input/output streams.
    // Default: NotImplemented — single-stream codecs need not override.
    virtual auto code2(code2_streams& streams, const std::optional<UInt64>* inSizes,
                       const std::optional<UInt64>* outSizes, IProgress* progress) -> VoidResult {
        (void)streams;
        (void)inSizes;
        (void)outSizes;
        (void)progress;
        return ErrorCode::NotImplemented;
    }

    // --- Configuration (replaces SetCoderProperties / SetDecoderProperties2) ---

    // Set coder properties (called before code())
    virtual auto setProperties(const CoderProperty* props, SizeT count) -> VoidResult {
        (void)props;
        (void)count;
        return {};
    }

    // Set decoder properties from raw byte buffer (called before code())
    virtual auto setDecoderProperties(const Byte* data, SizeT size) -> VoidResult {
        (void)data;
        (void)size;
        return {};
    }

    // Write coder properties to stream (called before/after code())
    virtual auto writeCoderProperties(io::SequentialWriter& outStream) -> VoidResult {
        (void)outStream;
        return {};
    }

    // --- Multi-threading (replaces ICompressSetCoderMt) ---

    virtual auto setNumThreads(UInt32 numThreads) -> VoidResult {
        (void)numThreads;
        return {};
    }

    // --- Finish mode (replaces ICompressSetFinishMode) ---
    // 0 = partial decode, 1 = full decode

    virtual auto setFinishMode(UInt32 finishMode) -> VoidResult {
        (void)finishMode;
        return {};
    }

    // --- Memory limit (replaces ICompressSetMemLimit) ---

    virtual auto setMemLimit(UInt64 memLimit) -> VoidResult {
        (void)memLimit;
        return {};
    }

    // --- Buffer sizes (replaces ICompressSetBufSize) ---

    virtual auto setInBufSize(UInt32 size) -> VoidResult {
        (void)size;
        return {};
    }
    virtual auto setOutBufSize(UInt32 size) -> VoidResult {
        (void)size;
        return {};
    }

    // --- Stream mode (replaces ICompressSetInStream / SetOutStream) ---

    virtual auto setInStream(io::SequentialReader* inStream) -> VoidResult {
        (void)inStream;
        return {};
    }
    virtual auto releaseInStream() -> void {}
    virtual auto setOutStream(io::SequentialWriter* outStream) -> VoidResult {
        (void)outStream;
        return {};
    }
    virtual auto releaseOutStream() -> void {}

    // --- Pre-initialization (replaces ICompressInitEncoder) ---

    virtual auto initEncoder() -> VoidResult { return {}; }

    // --- Post-code queries ---

    // Bytes consumed from input stream after code() (replaces GetInStreamProcessedSize)
    virtual auto inStreamProcessedSize() -> Result<UInt64> { return ErrorCode::NotImplemented; }

    // Bytes written to output stream after code() (replaces GetOutStreamProcessedSize)
    virtual auto outStreamProcessedSize() -> Result<UInt64> { return ErrorCode::NotImplemented; }

    // Read unused data from internal input buffer (replaces ICompressReadUnusedFromInBuf)
    virtual auto readUnusedFromInputBuf(Byte* data, SizeT size) -> Result<SizeT> {
        (void)data;
        (void)size;
        return SizeT{0};
    }
};

// ====================================================================
// IFilter — replaces ICompressFilter
// ====================================================================
class IFilter {
  public:
    virtual ~IFilter() = default;

    // Initialize the filter
    virtual auto init() -> VoidResult { return {}; }

    // Filter data in-place. Returns number of bytes processed.
    // (outSize == 0) : nothing converted (stream finished)
    // (outSize <= size) : outSize bytes converted
    // (outSize > size) : need at least outSize bytes for one block
    virtual auto filter(Byte* data, UInt32 size) -> Result<UInt32> = 0;
};

// ====================================================================
// IHasher — replaces IHasher
// ====================================================================
class IHasher {
  public:
    virtual ~IHasher() = default;

    virtual auto init() -> void = 0;
    virtual auto update(const Byte* data, SizeT size) -> void = 0;
    virtual auto finalize(Byte* digest) -> void = 0;
    virtual auto digestSize() const -> SizeT = 0;
};

// ====================================================================
// ICryptoProperties — replaces ICryptoProperties
// ====================================================================
class ICryptoProperties {
  public:
    virtual ~ICryptoProperties() = default;

    virtual auto setKey(const Byte* data, SizeT size) -> VoidResult {
        (void)data;
        (void)size;
        return {};
    }
    virtual auto setInitVector(const Byte* data, SizeT size) -> VoidResult {
        (void)data;
        (void)size;
        return {};
    }
};

// ====================================================================
// ISetPassword — replaces ICryptoSetPassword
// ====================================================================
class ISetPassword {
  public:
    virtual ~ISetPassword() = default;

    virtual auto setPassword(const Byte* data, SizeT size) -> VoidResult {
        (void)data;
        (void)size;
        return {};
    }
};

} // namespace lib7z::codec

#endif // LIB7Z_CODEC_CODER_H
