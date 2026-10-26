// lib7z/core/CodecRegistry.h — Codec registration and creation
// Replaces: GUID-based CreateCoder / CreateDecoder / CreateEncoder dispatch
//   CPP/7zip/Common/CreateCoder.cpp
//   CPP/7zip/Compress/CodecExports.cpp
//   CPP/7zip/Common/RegisterCodec.h

#ifndef LIB7Z_CORE_CODECREGISTRY_H
#define LIB7Z_CORE_CODECREGISTRY_H

#include "lib7z/codec/Coder.h"

#include <functional>
#include <memory>
#include <string>
#include <vector>

namespace lib7z::core {

// ====================================================================
// Codec registration info
// ====================================================================
struct CodecInfo {
    UInt32 id; // Method ID (e.g. 0x30101 for LZMA)
    std::string name; // Human-readable name
    UInt32 numInStreams; // Number of input streams (1 = single)
    UInt32 numOutStreams; // Number of output streams (1 = single)
    bool isFilter; // true = filter (IFilter), false = codec (ICoder)
    bool encoderIsAssigned; // true if encoder is available
    bool decoderIsAssigned; // true if decoder is available
};

// ====================================================================
// Codec Registry
// ====================================================================
class CodecRegistry {
  public:
    using CoderCreatorFn = std::function<std::unique_ptr<codec::ICoder>()>;
    using FilterCreatorFn = std::function<std::unique_ptr<codec::IFilter>()>;

    static auto instance() -> CodecRegistry&;

    // Register a codec (called at startup or from codec modules)
    auto add(CodecInfo info, CoderCreatorFn createDecoder, CoderCreatorFn createEncoder,
             FilterCreatorFn createFilter = nullptr) -> void;

    // Query registered codecs
    auto codecCount() const -> SizeT;
    auto codecInfo(SizeT index) const -> const CodecInfo&;

    // Create codec instances by method ID
    auto createDecoder(UInt32 methodId) -> std::unique_ptr<codec::ICoder>;
    auto createEncoder(UInt32 methodId) -> std::unique_ptr<codec::ICoder>;
    auto createFilter(UInt32 methodId) -> std::unique_ptr<codec::IFilter>;

    // Lookup
    auto findByName(const std::string& name) const -> const CodecInfo*;
    auto findById(UInt32 id) const -> const CodecInfo*;

  private:
    struct Entry {
        CodecInfo info;
        CoderCreatorFn createDecoder;
        CoderCreatorFn createEncoder;
        FilterCreatorFn createFilter;
    };
    std::vector<Entry> _entries;
};

// ====================================================================
// Hash Registry (replaces IHashers)
// ====================================================================
struct HashInfo {
    UInt32 id;
    std::string name;
    SizeT digestSize;
};

class HashRegistry {
  public:
    using HasherCreator = std::function<std::unique_ptr<codec::IHasher>()>;

    static auto instance() -> HashRegistry&;

    auto add(HashInfo info, HasherCreator creator) -> void;
    auto createHasher(UInt32 id) -> std::unique_ptr<codec::IHasher>;
    auto createHasher(const std::string& name) -> std::unique_ptr<codec::IHasher>;
    auto hashCount() const -> SizeT;
    auto hashInfo(SizeT index) const -> const HashInfo&;

  private:
    struct Entry {
        HashInfo info;
        HasherCreator creator;
    };
    std::vector<Entry> _entries;
};

} // namespace lib7z::core

#endif // LIB7Z_CORE_CODECREGISTRY_H
