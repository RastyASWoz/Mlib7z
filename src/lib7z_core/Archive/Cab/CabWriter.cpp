// Standard Cabinet stored writer. CFDATA chunks cover the complete folder,
// not individual files: only the final folder chunk may be shorter than 32 KiB.
#include "lib7z/core/ArchiveRegistry.h"
#include "lib7z/time/FileTime.h"

#include "../HandlerUtil.h"
#include "CabUtils.h"

#include <algorithm>
#include <vector>

namespace lib7z::archive {
namespace {
class CabWriter : public ArchiveWriter {
  public:
    auto updateItems(std::unique_ptr<io::SequentialWriter> output, UInt32 count, IArchiveUpdateCallback* callback)
        -> VoidResult override {
        if (!callback || !count || count > 65535)
            return ErrorCode::Unsupported;
        struct File {
            std::string name;
            UInt32 offset, size;
            UInt16 date, clock, attributes;
        };
        std::vector<File> files;
        std::vector<Byte> data;
        for (UInt32 index = 0; index < count; ++index) {
            Int32 newData = 1, newProperties = 1;
            UInt32 archiveIndex = 0;
            Z7_TRY(callback->getUpdateItemInfo(index, &newData, &newProperties, &archiveIndex));
            std::unique_ptr<io::SequentialReader> input;
            Z7_TRY(callback->getStream(index, &input));
            File file{};
            file.name = "file" + std::to_string(index);
            std::string name;
            if (callback->getArchiveName(index, &name) && !name.empty())
                file.name = std::move(name);
            if (file.name.size() > 8192 || data.size() > UINT32_MAX)
                return ErrorCode::Unsupported;
            file.offset = (UInt32)data.size();
            file.attributes = (UInt16)(0x80 | (!input ? 0x10 : 0));
            FileTime modified{2020, 1, 1, 0, 0, 0, 0};
            callback->getArchiveMTime(index, &modified);
            auto dos = time::toDos(modified);
            file.date = dos.first;
            file.clock = dos.second;
            if (input) {
                Byte buffer[32768];
                for (;;) {
                    auto result = input->read(buffer, sizeof(buffer));
                    if (!result)
                        return result.error();
                    if (!result.value())
                        break;
                    if (result.value() > UINT32_MAX - data.size())
                        return ErrorCode::Unsupported;
                    data.insert(data.end(), buffer, buffer + result.value());
                }
            }
            file.size = (UInt32)(data.size() - file.offset);
            if (!input)
                file.offset = 0; // Directory entries do not advance the folder stream.
            files.push_back(std::move(file));
        }
        UInt64 blocks = (data.size() + UInt64(32767)) / 32768;
        if (blocks > 65535)
            return ErrorCode::Unsupported;
        UInt64 dataOffset = 44;
        for (const auto& file : files)
            dataOffset += 16 + file.name.size() + 1;
        UInt64 total = dataOffset + blocks * 8 + data.size();
        if (total > UINT32_MAX)
            return ErrorCode::Unsupported;
        Byte header[44] = {};
        std::memcpy(header, "MSCF", 4);
        SetUi32(header + 8, (UInt32)total);
        SetUi32(header + 16, 44);
        header[24] = 3;
        header[25] = 1;
        SetUi16(header + 26, 1);
        SetUi16(header + 28, (UInt16)count);
        SetUi32(header + 36, (UInt32)dataOffset);
        SetUi16(header + 40, (UInt16)blocks);
        Z7_TRY(output->writeExact(header, sizeof(header)));
        for (const auto& file : files) {
            Byte entry[16] = {};
            SetUi32(entry, file.size);
            SetUi32(entry + 4, file.offset);
            SetUi16(entry + 10, file.date);
            SetUi16(entry + 12, file.clock);
            SetUi16(entry + 14, file.attributes);
            Z7_TRY(output->writeExact(entry, sizeof(entry)));
            Z7_TRY(output->writeExact(reinterpret_cast<const Byte*>(file.name.c_str()), file.name.size() + 1));
        }
        for (SizeT offset = 0; offset < data.size();) {
            UInt16 size = (UInt16)std::min<SizeT>(32768, data.size() - offset);
            Byte block[8] = {};
            SetUi16(block + 4, size);
            SetUi16(block + 6, size);
            SetUi32(block, cabChecksum(block + 4, 4) ^ cabChecksum(data.data() + offset, size));
            Z7_TRY(output->writeExact(block, sizeof(block)));
            Z7_TRY(output->writeExact(data.data() + offset, size));
            offset += size;
        }
        for (UInt32 index = 0; index < count; ++index)
            Z7_TRY(callback->setOperationResult(0));
        return {};
    }
};
struct CabWriterRegistration {
    CabWriterRegistration() {
        core::ArchiveRegistry::instance().add(core::ArchiveHandlerEntry{
            ArchiveFormatInfo{"Cab", {"cab"}, "cab", {'M', 'S', 'C', 'F'}, 0, true, 0, "Cabinet (stored)"}, nullptr,
            [] { return std::make_unique<CabWriter>(); }, nullptr});
    }
} registration;
} // namespace
} // namespace lib7z::archive
