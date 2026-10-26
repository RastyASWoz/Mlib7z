// Independent fixture tool only: Windows ole32 writes / verifies CFB streams.
// This is never linked into Mlib7z or its active CMake targets.
#define NOMINMAX
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <map>
#include <stdexcept>
#include <string>
#include <vector>

#include <objbase.h>
#include <windows.h>
static std::string phase = "open";
static void check(HRESULT code) {
    if (FAILED(code)) {
        std::fprintf(stderr, "%s: HRESULT %08lx\n", phase.c_str(), (unsigned long)code);
        throw std::runtime_error("ole32");
    }
}
static std::wstring wide(const std::string& text) {
    int n = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, text.data(), (int)text.size(), nullptr, 0);
    if (!n && !text.empty())
        throw std::runtime_error("utf8");
    std::wstring out((size_t)n, 0);
    if (n)
        MultiByteToWideChar(CP_UTF8, 0, text.data(), (int)text.size(), out.data(), n);
    return out;
}
int wmain(int argc, wchar_t** argv) {
    if (argc != 5)
        return 2;
    try {
        bool verify = std::wstring(argv[1]) == L"verify";
        IStorage* root = nullptr;
        STGOPTIONS options{};
        options.usVersion = 1;
        options.ulSectorSize = (ULONG)_wtoi(argv[4]);
        if (verify)
            check(StgOpenStorageEx(argv[2], STGM_READ | STGM_SHARE_DENY_WRITE, STGFMT_DOCFILE, 0, nullptr, nullptr,
                                   IID_IStorage, (void**)&root));
        else
            check(StgCreateStorageEx(argv[2], STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, STGFMT_DOCFILE, 0,
                                     &options, nullptr, IID_IStorage, (void**)&root));
        std::map<std::wstring, IStorage*> storages{{L"", root}};
        std::vector<IStorage*> owned{root};
        std::ifstream plan{std::filesystem::path(argv[3])};
        if (!plan)
            throw std::runtime_error("plan");
        std::string line;
        unsigned files = 0, dirs = 0;
        FILETIME created{0xd53e8000, 0x01d6de3e}, modified{0x2bd40000, 0x01da3c45};
        while (std::getline(plan, line)) {
            phase = line;
            auto tab = line.find('\t');
            if (tab == std::string::npos)
                continue;
            auto second = line.find('\t', tab + 1);
            auto path = wide(line.substr(tab + 1, second == std::string::npos ? second : second - tab - 1));
            auto slash = path.rfind(L'/');
            auto parent = slash == std::wstring::npos ? L"" : path.substr(0, slash);
            auto name = path.substr(slash == std::wstring::npos ? 0 : slash + 1);
            IStorage* storage = storages.at(parent);
            if (line[0] == 'D') {
                IStorage* child = nullptr;
                if (verify)
                    check(storage->OpenStorage(name.c_str(), nullptr, STGM_READ | STGM_SHARE_EXCLUSIVE, nullptr, 0,
                                               &child));
                else
                    check(storage->CreateStorage(name.c_str(), STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0,
                                                 0, &child));
                storages[path] = child;
                owned.push_back(child);
                ++dirs;
            } else {
                std::ifstream source{std::filesystem::u8path(line.substr(second + 1)), std::ios::binary};
                if (!source)
                    throw std::runtime_error("source");
                std::vector<char> expected((std::istreambuf_iterator<char>(source)), std::istreambuf_iterator<char>());
                IStream* stream = nullptr;
                if (verify)
                    check(storage->OpenStream(name.c_str(), nullptr, STGM_READ | STGM_SHARE_EXCLUSIVE, 0, &stream));
                else
                    check(storage->CreateStream(name.c_str(), STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, 0,
                                                &stream));
                ULONG size = 0;
                char empty = 0;
                if (verify) {
                    STATSTG stat{};
                    check(stream->Stat(&stat, STATFLAG_NONAME));
                    if (stat.cbSize.QuadPart != expected.size())
                        throw std::runtime_error("size");
                    std::vector<char> bytes(expected.size());
                    check(stream->Read(bytes.empty() ? &empty : bytes.data(), (ULONG)bytes.size(), &size));
                    if (size != expected.size() || bytes != expected)
                        throw std::runtime_error("bytes");
                } else {
                    check(stream->Write(expected.empty() ? &empty : expected.data(), (ULONG)expected.size(), &size));
                    if (size != expected.size())
                        throw std::runtime_error("write");
                }
                stream->Release();
                ++files;
            }
        }
        for (auto it = owned.rbegin(); it != owned.rend(); ++it) {
            phase = "commit";
            if (!verify)
                check((*it)->Commit(STGC_DEFAULT));
            (*it)->Release();
            if (!verify && *it != root)
                for (const auto& entry : storages)
                    if (entry.second == *it) {
                        auto slash = entry.first.rfind(L'/');
                        auto parent = slash == std::wstring::npos ? L"" : entry.first.substr(0, slash);
                        auto name = entry.first.substr(slash == std::wstring::npos ? 0 : slash + 1);
                        phase = "storage timestamps";
                        check(storages.at(parent)->SetElementTimes(name.c_str(), &created, nullptr, &modified));
                    }
        }
        std::printf("%s: %u streams / %u storages verified\n", verify ? "read" : "write", files, dirs);
    } catch (const std::exception& e) {
        std::fprintf(stderr, "%s\n", e.what());
        return 1;
    }
    return 0;
}
