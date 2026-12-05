// 7z CLI: argument parsing and high-level command dispatch.
#include "lib7z/core/ArchiveRegistry.h"
#include "lib7z/core/CodecRegistry.h"
#include "lib7z/mlib7z.hpp"
#include "lib7z/text/Utf.h"

#include "Common.h"

#include <cctype>
#include <charconv>
#include <cstdio>
#include <cwchar>
#include <exception>
#include <limits>
#include <thread>
#include <utility>

using namespace lib7z;
namespace fs = std::filesystem;

static bool parseUnsigned(const std::string& text, uint32_t& value) {
    const auto result = std::from_chars(text.data(), text.data() + text.size(), value);
    return !text.empty() && result.ec == std::errc{} && result.ptr == text.data() + text.size();
}

static void parseBenchArg(const std::string& arg, Options& opts) {
    uint32_t value = 0;
    if (parseUnsigned(arg, value)) {
        if (value == 0 || value > static_cast<uint32_t>(std::numeric_limits<int>::max())) {
            opts.argumentError = "Benchmark iterations must be 1..INT_MAX";
        } else {
            opts.benchIterations = static_cast<int>(value);
        }
    } else if (arg.find("-md") == 0) {
        auto size = arg.substr(3);
        if (!size.empty() && size.front() == '=')
            size.erase(0, 1);
        unsigned shift = 0;
        if (!size.empty()) {
            switch (size.back()) {
            case 'b':
            case 'B':
                shift = 0;
                break;
            case 'k':
            case 'K':
                shift = 10;
                break;
            case 'm':
            case 'M':
                shift = 20;
                break;
            case 'g':
            case 'G':
                shift = 30;
                break;
            default:
                shift = 32;
                break; // No suffix: dictionary exponent.
            }
        }
        const bool bytes = !size.empty() && shift != 32;
        if (bytes)
            size.pop_back();
        bool valid = parseUnsigned(size, value);
        uint32_t bits = value;
        if (valid && bytes) {
            valid = value != 0 && (value & (value - 1)) == 0;
            bits = shift;
            while (value > 1) {
                value >>= 1;
                ++bits;
            }
        }
        if (!valid || bits < 10 || bits > 30) {
            opts.argumentError = "Benchmark dictionary must be a power of two from 1 KiB to 1 GiB (-md16 or -md16m)";
        } else {
            opts.benchDictBits = bits;
            opts.benchDictDefined = true;
        }
    } else if (arg.find("-mmt") == 0) {
        auto threads = arg.substr(4);
        if (!threads.empty() && threads.front() == '=')
            threads.erase(0, 1);
        if (threads.empty() || threads == "on") {
            value = std::thread::hardware_concurrency();
            if (value == 0)
                value = 1;
        } else if (threads == "off") {
            value = 1;
        } else if (!parseUnsigned(threads, value)) {
            opts.argumentError = "Invalid benchmark thread count: " + arg;
            return;
        }
        if (value == 0 || value > 4096) {
            opts.argumentError = "Benchmark threads must be 1..4096";
        } else {
            opts.benchThreads = value;
        }
    } else if (arg.find("-mm") == 0) {
        auto method = arg.substr(3);
        if (!method.empty() && method.front() == '=')
            method.erase(0, 1);
        for (auto& c : method)
            c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
        if (method.find("bzip2") != std::string::npos) {
            opts.benchMethod = "BZip2";
        } else if (method.find("deflate") != std::string::npos || method.find("zip") != std::string::npos) {
            opts.benchMethod = "Deflate";
        } else if (method.find("copy") != std::string::npos || method.find("tar") != std::string::npos ||
                   method.find("store") != std::string::npos) {
            opts.benchMethod = "Copy";
        } else if (method.find("lzma2") != std::string::npos || method == "xz") {
            opts.benchMethod = "LZMA2";
        } else if (method.find("lzma") != std::string::npos) {
            opts.benchMethod = "LZMA";
        } else {
            opts.argumentError = "Unsupported benchmark method: " + arg;
        }
    } else {
        opts.argumentError = "Invalid benchmark argument: " + arg;
    }
}

static auto parseArgs(int argc, char** argv) -> Options {
    Options opts;
    if (argc < 2) {
        opts.cmd = Command::Help;
        return opts;
    }
    std::string cmd = argv[1];
    if (cmd == "l") {
        opts.cmd = Command::List;
    } else if (cmd == "x") {
        opts.cmd = Command::Extract;
    } else if (cmd == "e") {
        opts.cmd = Command::ExtractNoPath;
    } else if (cmd == "t") {
        opts.cmd = Command::Test;
    } else if (cmd == "h") {
        opts.cmd = Command::Hash;
    } else if (cmd == "b") {
        opts.cmd = Command::Bench;
    } else if (cmd == "i") {
        opts.cmd = Command::Info;
    } else if (cmd == "a") {
        opts.cmd = Command::Add;
    } else if (cmd == "d") {
        opts.cmd = Command::Delete;
    } else if (cmd == "rn") {
        opts.cmd = Command::Rename;
    } else if (cmd == "--help" || cmd == "-h") {
        opts.cmd = Command::Help;
    } else {
        opts.cmd = Command::Unknown;
        return opts;
    }
    for (int i = 2; i < argc; i++) {
        std::string arg = argv[i];
        if (opts.cmd == Command::Bench) {
            parseBenchArg(arg, opts);
        } else if (arg.find("-o") == 0) {
            opts.outputDir = arg.size() > 2 ? arg.substr(2) : (i + 1 < argc ? argv[++i] : "");
        } else if (arg.find("-p") == 0) {
            opts.password = arg.substr(2);
        } else if (arg.find("-t") == 0 && arg.size() > 2) {
            opts.archiveType = arg.substr(2);
        } else if (arg == "-r") {
            opts.recursive = true;
        } else if (arg == "-r-") {
            opts.recursive = false;
        } else if (arg == "-slt") {
            opts.showTechInfo = true;
        } else if (arg == "-sns") {
            opts.alternateStreams = true;
        } else if (arg == "-so") {
            opts.stdoutMode = true;
        } else if (arg == "-y") {
            opts.yesToAll = true;
        } else if (arg.find("-mmt") == 0) {
            auto text = arg.substr(4);
            if (!text.empty() && text.front() == '=') text.erase(0, 1);
            uint32_t count = 0;
            if (text.empty() || text == "on") count = std::min(8u, std::max(1u, std::thread::hardware_concurrency()));
            else if (text == "off") count = 1;
            else if (!parseUnsigned(text, count)) opts.argumentError = "Invalid thread count: " + arg;
            if (!count || count > 8) opts.argumentError = "Compression threads must be 1..8";
            else opts.threads = count;
        } else if (arg.find("-mx") == 0) {
            auto value = arg.substr(arg.size() > 3 && arg[3] == '=' ? 4 : 3);
            if (value.size() != 1 || value[0] < '0' || value[0] > '9') {
                opts.argumentError = "Compression level must be 0..9";
            } else {
                opts.compressionLevel = value[0] - '0';
            }
        } else if (arg == "-mhe=on" || arg == "-mhe=off") {
            opts.headerEncryption = arg == "-mhe=on";
        } else if (arg == "-ms=on" || arg == "-ms=off") {
            opts.solid = arg == "-ms=on";
        } else if (arg.find("-m0=") == 0) {
            opts.writeMethod = arg.substr(4);
        } else if (arg.find("-mem=") == 0) {
            opts.encryptionMethod = arg.substr(5);
        } else if (arg.find("-mm=") == 0) {
            if (opts.cmd == Command::Hash) {
                opts.hashMethod = arg.substr(4);
            } else {
                opts.writeMethod = arg.substr(4);
            }
        } else if (arg.find("-m") == 0) {
            opts.argumentError = "Unsupported method switch: " + arg;
        } else if (arg.find("-aoa") == 0) {
            opts.overwriteMode = OverwriteMode::Always;
        } else if (arg == "-aou") {
            opts.overwriteMode = OverwriteMode::RenameOutput;
        } else if (arg == "-aot") {
            opts.overwriteMode = OverwriteMode::RenameExisting;
        } else if (arg.find("-aos") == 0) {
            opts.overwriteMode = OverwriteMode::Skip;
        } else if (arg[0] != '-' && opts.archivePath.empty()) {
            opts.archivePath = arg;
        } else if (arg[0] != '-') {
            opts.filters.push_back(arg);
        }
    }
    if (opts.cmd == Command::Delete || opts.cmd == Command::Rename) {
        for (auto& filter : opts.filters) {
            filter = entryName(filter);
        }
    }
    return opts;
}

static void printHelp() {
    std::printf("Mlib7z 1.5.0  Copyright (c) 2026 Mlib7z contributors\nBased on 7-Zip / LZMA SDK by Igor Pavlov\n\n"
                "Usage: 7z COMMAND [OPTIONS] ARCHIVE [FILES...]\n\n"
                "Archive actions: a=create/append, d=remove entries, l=inspect, t=verify\n"
                "Unpack: x=preserve folders, e=flatten folders\n"
                "Tools: h=file checksums, i=available features, b=codec benchmark\n\n"
                "Paths and access: -o{folder}, -p{password}, -t{format}\n"
                "Compression: -mmt{1..8} workers, -mx{0..9} effort (0 stores bytes)\n"
                "7z encoding: -m0={Copy|LZMA|LZMA2}, -ms={on|off} solid mode\n"
                "ZIP encoding: -mm={Copy|Store|Deflate}\n"
                "ZIP encryption: -mem={ZipCrypto|AES256} with -p{password}\n"
                "Checksum selection: -mm{CRC32|SHA1|SHA256|SHA512|BLAKE2sp|MD5|XXH64}\n"
                "Existing files: -aoa replaces, -aos skips; -y accepts prompts\n"
                "Streams: -sns includes NTFS streams; -so writes unpacked bytes to stdout\n\n"
                "Benchmark: 7z b [iterations] [-md{bits|size[k|m|g]}] [-mmt{threads|=on}]\n"
                "Choose -mm={LZMA|LZMA2|XZ|Deflate|BZip2|Copy}; XZ benchmarks LZMA2.\n");
}

static mlib7z::CreateOptions createOptions(const Options& opts) {
    mlib7z::CreateOptions options;
    options.format = opts.archiveType;
    options.threads = opts.threads ? opts.threads : std::min(8u, std::max(1u, std::thread::hardware_concurrency()));
    options.compressionLevel = opts.compressionLevel;
    options.method = opts.writeMethod.value_or("");
    options.solid = opts.solid;
    options.password = opts.password;
    options.headerEncryption = opts.headerEncryption;
    options.encryptionMethod = opts.encryptionMethod;
    return options;
}

static int writeExitCode(const mlib7z::VoidResult& result) {
    if (result) {
        std::printf("Updated archive\n");
        return 0;
    }
    std::fprintf(stderr, "ERROR: Archive update failed (code=%d)\n", static_cast<int>(result.error()));
    switch (result.error()) {
    case ErrorCode::InvalidArg:
    case ErrorCode::FileNotFound:
    case ErrorCode::NoArchive:
    case ErrorCode::PasswordRequired:
    case ErrorCode::WrongPassword:
        return 1;
    default:
        return 2;
    }
}

static int cmdAdd(const Options& opts) {
    if (opts.archivePath.empty() || opts.filters.empty()) {
        return 1;
    }
    std::vector<fs::path> files;
    std::vector<std::string> names;
    if (!collectAddInputs(opts, files, names)) {
        return 1;
    }
    mlib7z::ArchiveTransaction transaction(fs::u8path(opts.archivePath), createOptions(opts));
    for (size_t i = 0; i < files.size(); ++i) {
        if (!transaction.addFile(files[i], names[i])) {
            return 1;
        }
    }
    return writeExitCode(transaction.commit());
}

static int cmdDelete(const Options& opts) {
    if (opts.archivePath.empty() || opts.filters.empty()) {
        return 1;
    }
    return writeExitCode(mlib7z::Archive::removeFiles(fs::u8path(opts.archivePath), opts.filters, createOptions(opts)));
}

static int cmdRename(const Options& opts) {
    if (opts.archivePath.empty() || opts.filters.empty() || opts.filters.size() % 2) {
        return 1;
    }
    std::vector<std::pair<std::string, std::string>> renames;
    for (size_t i = 0; i < opts.filters.size(); i += 2) {
        renames.emplace_back(opts.filters[i], opts.filters[i + 1]);
    }
    return writeExitCode(mlib7z::Archive::renameFiles(fs::u8path(opts.archivePath), renames, createOptions(opts)));
}

static int runMain(int argc, char** argv) {
    auto opts = parseArgs(argc, argv);
    if (!opts.argumentError.empty()) {
        std::fprintf(stderr, "ERROR: %s\n", opts.argumentError.c_str());
        return 1;
    }
    if (opts.stdoutMode && opts.cmd != Command::Extract && opts.cmd != Command::ExtractNoPath &&
        opts.cmd != Command::Test) {
        std::fprintf(stderr, "ERROR: -so is supported for x/e only\n");
        return 1;
    }
    switch (opts.cmd) {
    case Command::List:
        return cmdList(opts);
    case Command::Extract:
        return cmdExtract(opts, false);
    case Command::ExtractNoPath:
        return cmdExtract(opts, false, true); // e command: strip directory paths
    case Command::Test:
        return cmdExtract(opts, true);
    case Command::Hash:
        return cmdHash(opts);
    case Command::Add:
        return cmdAdd(opts);
    case Command::Delete:
        return cmdDelete(opts);
    case Command::Rename:
        return cmdRename(opts);
    case Command::Bench:
        return cmdBench(opts);
    case Command::Info: {
        auto& reg = core::ArchiveRegistry::instance();
        std::printf("Supported archive formats: %zu\n", reg.formatCount());
        auto& creg = core::CodecRegistry::instance();
        std::printf("Supported codecs: %zu\n", creg.codecCount());
        auto& hreg = core::HashRegistry::instance();
        std::printf("Supported hashers: %zu\n", hreg.hashCount());
        return 0;
    }
    case Command::Unknown:
        std::fprintf(stderr, "ERROR: Unknown command: %s\n", argv[1]);
        return 1;
    case Command::Help:
    default:
        printHelp();
        return 0;
    }
}

static int safeMain(int argc, char** argv) {
    try {
        return runMain(argc, argv);
    } catch (const std::exception& error) {
        std::fprintf(stderr, "ERROR: %s\n", error.what());
        return 2;
    }
}
#ifdef _WIN32
int wmain(int argc, wchar_t** argv) {
    std::vector<std::string> arguments;
    for (int i = 0; i < argc; ++i) {
        arguments.push_back(text::utf16ToUtf8(reinterpret_cast<const UInt16*>(argv[i]), std::wcslen(argv[i])));
    }
    std::vector<char*> pointers;
    for (auto& argument : arguments) {
        pointers.push_back(argument.data());
    }
    return safeMain(argc, pointers.data());
}
#else
int main(int argc, char** argv) {
    return safeMain(argc, argv);
}
#endif
