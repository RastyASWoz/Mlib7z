#pragma once

#include <cstdint>
#include <filesystem>
#include <optional>
#include <string>
#include <vector>

enum class Command { List, Extract, ExtractNoPath, Test, Hash, Bench, Help, Info, Add, Delete, Rename, Unknown };
enum class OverwriteMode { Ask, Always, Skip, RenameOutput, RenameExisting };

struct Options {
    Command cmd = Command::Help;
    std::string archivePath, outputDir, hashMethod = "SHA256", archiveType, password;
    std::optional<std::string> writeMethod, encryptionMethod;
    std::optional<bool> solid, headerEncryption;
    std::string argumentError;
    std::vector<std::string> filters;
    bool recursive = true, showTechInfo = false, yesToAll = false;
    bool alternateStreams = false;
    bool stdoutMode = false;
    uint32_t threads = 0;
    int compressionLevel = -1; // -1=default, 0=store, 1-9=level
    int benchIterations = 1;
    std::string benchMethod = "LZMA";
    uint32_t benchDictBits = 16;
    bool benchDictDefined = false;
    uint32_t benchThreads = 1;
    OverwriteMode overwriteMode = OverwriteMode::Ask;
};

bool wildcardMatch(const std::string& name, const std::string& pattern);
bool matchesFilter(const std::string& value, const std::string& filter);
std::string entryName(std::string name);
bool collectAddInputs(const Options& opts, std::vector<std::filesystem::path>& files,
                      std::vector<std::string>& names);
int cmdList(const Options& opts);
int cmdExtract(const Options& opts, bool testMode, bool stripPath = false);
int cmdHash(const Options& opts);
int cmdBench(const Options& opts);
