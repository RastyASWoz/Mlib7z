// CodecRegistry.cpp — Implementation
#include "lib7z/core/CodecRegistry.h"

#include "Registration.h"

namespace lib7z::core {

// ====================================================================
// CodecRegistry
// ====================================================================
auto CodecRegistry::instance() -> CodecRegistry& {
    detail::ensureRegistrationObjectsLinked();
    static CodecRegistry reg;
    return reg;
}

auto CodecRegistry::add(CodecInfo info, CoderCreatorFn createDecoder, CoderCreatorFn createEncoder,
                        FilterCreatorFn createFilter) -> void {
    // Merge with existing entry if same ID
    for (auto& e : _entries) {
        if (e.info.id == info.id) {
            if (createDecoder) {
                e.createDecoder = std::move(createDecoder);
                e.info.decoderIsAssigned = true;
            }
            if (createEncoder) {
                e.createEncoder = std::move(createEncoder);
                e.info.encoderIsAssigned = true;
            }
            if (createFilter) {
                e.createFilter = std::move(createFilter);
            }
            return;
        }
    }
    _entries.push_back({std::move(info), std::move(createDecoder), std::move(createEncoder), std::move(createFilter)});
}

auto CodecRegistry::codecCount() const -> SizeT {
    return _entries.size();
}

auto CodecRegistry::codecInfo(SizeT index) const -> const CodecInfo& {
    return _entries[index].info;
}

auto CodecRegistry::createDecoder(UInt32 methodId) -> std::unique_ptr<codec::ICoder> {
    for (auto& e : _entries) {
        if (e.info.id == methodId && e.createDecoder)
            return e.createDecoder();
    }
    return nullptr;
}

auto CodecRegistry::createEncoder(UInt32 methodId) -> std::unique_ptr<codec::ICoder> {
    for (auto& e : _entries) {
        if (e.info.id == methodId && e.createEncoder)
            return e.createEncoder();
    }
    return nullptr;
}

auto CodecRegistry::createFilter(UInt32 methodId) -> std::unique_ptr<codec::IFilter> {
    for (auto& e : _entries) {
        if (e.info.id == methodId && e.createFilter)
            return e.createFilter();
    }
    return nullptr;
}

auto CodecRegistry::findByName(const std::string& name) const -> const CodecInfo* {
    for (auto& e : _entries) {
        if (e.info.name == name)
            return &e.info;
    }
    return nullptr;
}

auto CodecRegistry::findById(UInt32 id) const -> const CodecInfo* {
    for (auto& e : _entries) {
        if (e.info.id == id)
            return &e.info;
    }
    return nullptr;
}

// ====================================================================
// HashRegistry
// ====================================================================
auto HashRegistry::instance() -> HashRegistry& {
    detail::ensureRegistrationObjectsLinked();
    static HashRegistry reg;
    return reg;
}

auto HashRegistry::add(HashInfo info, HasherCreator creator) -> void {
    _entries.push_back({std::move(info), std::move(creator)});
}

auto HashRegistry::createHasher(UInt32 id) -> std::unique_ptr<codec::IHasher> {
    for (auto& e : _entries) {
        if (e.info.id == id && e.creator)
            return e.creator();
    }
    return nullptr;
}

auto HashRegistry::createHasher(const std::string& name) -> std::unique_ptr<codec::IHasher> {
    for (auto& e : _entries) {
        if (e.info.name == name && e.creator)
            return e.creator();
    }
    return nullptr;
}

auto HashRegistry::hashCount() const -> SizeT {
    return _entries.size();
}

auto HashRegistry::hashInfo(SizeT index) const -> const HashInfo& {
    return _entries[index].info;
}

} // namespace lib7z::core
