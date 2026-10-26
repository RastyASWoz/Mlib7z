// ISO 9660 primary aliases plus Joliet names, real path tables and sector packing.
class IsoWriter : public ArchiveWriter {
    static void big16(Byte* data, UInt16 value) {
        data[0] = (Byte)(value >> 8);
        data[1] = (Byte)value;
    }
    struct Node {
        std::string name, path, alias;
        std::vector<Byte> unicode, data;
        bool dir = true, explicitItem = false;
        UInt32 parent = 0, index = 1, lba[2]{}, fileLba = 0;
        FileTime time{1970, 1, 1, 0, 0, 0, 0};
        std::vector<UInt32> children;
        std::vector<Byte> directory[2];
    };
    static void number32(Byte* data, UInt32 value) {
        SetUi32(data, value);
        SetBe32(data + 4, value);
    }
    static void number16(Byte* data, UInt16 value) {
        SetUi16(data, value);
        big16(data + 2, value);
    }
    static auto identifier(const Node& node, bool unicode) -> std::vector<Byte> {
        if (unicode)
            return node.unicode;
        std::string name = node.alias + (node.dir ? "" : ";1");
        return std::vector<Byte>(name.begin(), name.end());
    }
    static auto entry(const Node& node, UInt32 lba, UInt32 size, const std::vector<Byte>& name) -> std::vector<Byte> {
        SizeT length = 33 + name.size() + (name.size() % 2 ? 0 : 1);
        std::vector<Byte> data(length);
        data[0] = (Byte)length;
        number32(data.data() + 2, lba);
        number32(data.data() + 10, size);
        data[18] = (Byte)(node.time.year - 1900);
        data[19] = node.time.month;
        data[20] = node.time.day;
        data[21] = node.time.hour;
        data[22] = node.time.minute;
        data[23] = node.time.second;
        data[25] = node.dir ? 2 : 0;
        number16(data.data() + 28, 1);
        data[32] = (Byte)name.size();
        std::copy(name.begin(), name.end(), data.begin() + 33);
        return data;
    }
    static void append(std::vector<Byte>& directory, const std::vector<Byte>& record) {
        if (directory.size() % kSector + record.size() > kSector)
            directory.resize((directory.size() + kSector - 1) / kSector * kSector);
        directory.insert(directory.end(), record.begin(), record.end());
    }
    static void pad(std::vector<Byte>& bytes) { bytes.resize((bytes.size() + kSector - 1) / kSector * kSector); }

  public:
    auto updateItems(std::unique_ptr<io::SequentialWriter> output, UInt32 count, IArchiveUpdateCallback* callback)
        -> VoidResult override {
        if (!output || (count && !callback))
            return ErrorCode::InvalidArg;
        std::vector<Node> nodes(1);
        std::map<std::string, UInt32> paths{{"", 0}};
        UInt64 buffered = 0;
        for (UInt32 i = 0; i < count; ++i) {
            Int32 newData = 1, newProperties = 1;
            UInt32 old = 0;
            Z7_TRY(callback->getUpdateItemInfo(i, &newData, &newProperties, &old));
            if (!newData)
                return ErrorCode::Unsupported;
            std::string name;
            Z7_TRY(callback->getArchiveName(i, &name));
            std::replace(name.begin(), name.end(), '\\', '/');
            if (name.empty() || name.front() == '/')
                return ErrorCode::InvalidArg;
            if (name.size() > 4096)
                return ErrorCode::Unsupported;
            std::unique_ptr<io::SequentialReader> input;
            Z7_TRY(callback->getStream(i, &input));
            bool directory = !input;
            while (!name.empty() && name.back() == '/')
                name.pop_back();
            UInt32 parent = 0;
            unsigned depth = 0;
            SizeT start = 0;
            for (;;) {
                if (++depth > 256)
                    return ErrorCode::Unsupported;
                SizeT slash = name.find('/', start);
                bool last = slash == std::string::npos;
                std::string part = name.substr(start, last ? std::string::npos : slash - start);
                if (part.empty() || part == "." || part == ".." || part.find(':') != std::string::npos ||
                    part.find('\0') != std::string::npos)
                    return ErrorCode::InvalidArg;
                std::string path = nodes[parent].path.empty() ? part : nodes[parent].path + "/" + part;
                auto found = paths.find(path);
                UInt32 index;
                if (found == paths.end()) {
                    if (nodes.size() >= 65535)
                        return ErrorCode::Unsupported;
                    index = (UInt32)nodes.size();
                    Node node;
                    node.name = part;
                    node.path = path;
                    node.parent = parent;
                    node.dir = !last || directory;
                    char alias[16];
                    std::snprintf(alias, sizeof(alias), node.dir ? "D%07u" : "F%07u.BIN", index);
                    node.alias = alias;
                    try {
                        auto chars = text::utf8ToUtf16(part);
                        if (chars.empty() || chars.size() > 103)
                            return ErrorCode::Unsupported;
                        for (char16_t c : chars) {
                            if (c >= 0xD800 && c <= 0xDFFF)
                                return ErrorCode::Unsupported;
                            node.unicode.push_back((Byte)(c >> 8));
                            node.unicode.push_back((Byte)c);
                        }
                    } catch (const std::range_error&) { return ErrorCode::InvalidArg; }
                    nodes.push_back(std::move(node));
                    nodes[parent].children.push_back(index);
                    paths.emplace(path, index);
                } else {
                    index = found->second;
                    if (!nodes[index].dir || (last && !directory))
                        return ErrorCode::InvalidArg;
                }
                parent = index;
                if (last)
                    break;
                start = slash + 1;
            }
            auto& node = nodes[parent];
            if (node.explicitItem)
                return ErrorCode::InvalidArg;
            node.explicitItem = true;
            FileTime stamp{};
            auto timeResult = callback->getArchiveMTime(i, &stamp);
            if (timeResult)
                node.time = stamp;
            else if (timeResult.error() != ErrorCode::NotImplemented)
                return timeResult.error();
            if (node.time.year < 1900 || node.time.year > 2155 || !time::toNtfs(node.time))
                return ErrorCode::InvalidArg;
            if (input) {
                Byte buffer[65536];
                for (;;) {
                    auto read = input->read(buffer, sizeof(buffer));
                    if (!read)
                        return read.error();
                    if (!read.value())
                        break;
                    if (read.value() > sizeof(buffer) || read.value() > (256u << 20) - buffered)
                        return ErrorCode::Unsupported;
                    node.data.insert(node.data.end(), buffer, buffer + read.value());
                    buffered += read.value();
                }
            }
            Z7_TRY(callback->setOperationResult(0));
        }
        std::vector<UInt32> directories{0};
        for (SizeT i = 0; i < directories.size(); ++i) {
            UInt32 index = directories[i];
            nodes[index].index = (UInt32)i + 1;
            for (UInt32 child : nodes[index].children)
                if (nodes[child].dir)
                    directories.push_back(child);
        }
        UInt32 next = 19;
        std::vector<Byte> tables[4];
        UInt32 tableLba[4]{};
        for (unsigned variant = 0; variant < 2; ++variant) {
            SizeT size = 0;
            for (UInt32 id : directories) {
                auto name = id ? identifier(nodes[id], variant != 0) : std::vector<Byte>{0};
                size += 8 + name.size() + (name.size() & 1);
            }
            for (unsigned endian = 0; endian < 2; ++endian) {
                unsigned table = variant * 2 + endian;
                tables[table].resize(size);
                tableLba[table] = next;
                next += (UInt32)((size + kSector - 1) / kSector);
            }
        }
        // First pack with placeholder LBAs to determine each directory's size.
        for (unsigned variant = 0; variant < 2; ++variant)
            for (UInt32 id : directories) {
                auto& node = nodes[id];
                auto& bytes = node.directory[variant];
                append(bytes, entry(node, 0, 0, {0}));
                append(bytes, entry(nodes[node.parent], 0, 0, {1}));
                auto children = node.children;
                std::sort(children.begin(), children.end(), [&](UInt32 a, UInt32 b) {
                    return identifier(nodes[a], variant != 0) < identifier(nodes[b], variant != 0);
                });
                for (UInt32 child : children)
                    append(bytes, entry(nodes[child], 0, 0, identifier(nodes[child], variant != 0)));
                pad(bytes);
                node.lba[variant] = next;
                next += (UInt32)(bytes.size() / kSector);
            }
        for (auto& node : nodes)
            if (!node.dir) {
                node.fileLba = next;
                next += (UInt32)((node.data.size() + kSector - 1) / kSector);
            }
        for (unsigned variant = 0; variant < 2; ++variant) {
            for (unsigned endian = 0; endian < 2; ++endian) {
                auto& bytes = tables[variant * 2 + endian];
                SizeT offset = 0;
                for (UInt32 id : directories) {
                    const auto& node = nodes[id];
                    auto name = id ? identifier(node, variant != 0) : std::vector<Byte>{0};
                    bytes[offset] = (Byte)name.size();
                    UInt16 parent = (UInt16)nodes[node.parent].index;
                    if (endian) {
                        SetBe32(bytes.data() + offset + 2, node.lba[variant]);
                        big16(bytes.data() + offset + 6, parent);
                    } else {
                        SetUi32(bytes.data() + offset + 2, node.lba[variant]);
                        SetUi16(bytes.data() + offset + 6, parent);
                    }
                    std::copy(name.begin(), name.end(), bytes.begin() + offset + 8);
                    offset += 8 + name.size() + (name.size() & 1);
                }
            }
            for (UInt32 id : directories) {
                auto& node = nodes[id];
                auto& bytes = node.directory[variant];
                SizeT offset = 0;
                auto write = [&](const std::vector<Byte>& record) {
                    if (offset % kSector + record.size() > kSector)
                        offset = (offset + kSector - 1) / kSector * kSector;
                    std::copy(record.begin(), record.end(), bytes.begin() + offset);
                    offset += record.size();
                };
                write(entry(node, node.lba[variant], (UInt32)bytes.size(), {0}));
                write(entry(nodes[node.parent], nodes[node.parent].lba[variant],
                            (UInt32)nodes[node.parent].directory[variant].size(), {1}));
                auto children = node.children;
                std::sort(children.begin(), children.end(), [&](UInt32 a, UInt32 b) {
                    return identifier(nodes[a], variant != 0) < identifier(nodes[b], variant != 0);
                });
                for (UInt32 child : children) {
                    const auto& value = nodes[child];
                    write(entry(value, value.dir ? value.lba[variant] : value.fileLba,
                                value.dir ? (UInt32)value.directory[variant].size() : (UInt32)value.data.size(),
                                identifier(value, variant != 0)));
                }
            }
        }
        Byte zeros[kSector]{};
        for (unsigned i = 0; i < 16; ++i)
            Z7_TRY(output->writeExact(zeros, kSector));
        for (unsigned variant = 0; variant < 2; ++variant) {
            Byte descriptor[kSector]{};
            descriptor[0] = (Byte)(variant ? 2 : 1);
            std::memcpy(descriptor + 1, "CD001", 5);
            descriptor[6] = 1;
            std::fill(descriptor + 8, descriptor + 72, Byte(' '));
            if (variant)
                for (unsigned i = 8; i < 72; i += 2)
                    descriptor[i] = 0;
            number32(descriptor + 80, next);
            number16(descriptor + 120, 1);
            number16(descriptor + 124, 1);
            number16(descriptor + 128, kSector);
            number32(descriptor + 132, (UInt32)tables[variant * 2].size());
            SetUi32(descriptor + 140, tableLba[variant * 2]);
            SetBe32(descriptor + 148, tableLba[variant * 2 + 1]);
            if (variant) {
                descriptor[88] = 0x25;
                descriptor[89] = 0x2F;
                descriptor[90] = 0x45;
            }
            auto root = entry(nodes[0], nodes[0].lba[variant], (UInt32)nodes[0].directory[variant].size(), {0});
            std::copy(root.begin(), root.end(), descriptor + 156);
            descriptor[881] = 1;
            Z7_TRY(output->writeExact(descriptor, kSector));
        }
        Byte terminator[kSector]{};
        terminator[0] = 255;
        std::memcpy(terminator + 1, "CD001", 5);
        terminator[6] = 1;
        Z7_TRY(output->writeExact(terminator, kSector));
        for (auto& table : tables) {
            pad(table);
            Z7_TRY(output->writeExact(table.data(), table.size()));
        }
        for (unsigned variant = 0; variant < 2; ++variant)
            for (UInt32 id : directories) {
                const auto& bytes = nodes[id].directory[variant];
                Z7_TRY(output->writeExact(bytes.data(), bytes.size()));
            }
        for (const auto& node : nodes)
            if (!node.dir) {
                Z7_TRY(output->writeExact(node.data.data(), node.data.size()));
                SizeT remainder = node.data.size() % kSector;
                if (remainder)
                    Z7_TRY(output->writeExact(zeros, kSector - remainder));
            }
        return {};
    }
};
