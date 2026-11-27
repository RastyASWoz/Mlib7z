#include "lib7z/mlib7z.hpp"
#ifdef MLIB7Z_TEST_FFI
    #include "lib7z/ffi/lib7z.h"
#endif

#include <algorithm>
#include <chrono>
#include <cstdio>
#include <fstream>
#include <iterator>
#include <stdexcept>
#include <thread>

namespace fs = std::filesystem;
using namespace mlib7z;

#define REQUIRE(value)                                                                              \
    do {                                                                                            \
        if (!(value))                                                                               \
            throw std::runtime_error(std::string(#value) + " at line " + std::to_string(__LINE__)); \
    } while (0)

namespace {
struct TempDirectory {
    fs::path path = fs::temp_directory_path() /
                    ("mlib7z-progress-" + std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));
    TempDirectory() { REQUIRE(fs::create_directory(path)); }
    ~TempDirectory() {
        std::error_code ignored;
        fs::remove_all(path, ignored);
    }
};

void writeFile(const fs::path& path, const std::string& data) {
    std::ofstream output(path, std::ios::binary);
    output.write(data.data(), static_cast<std::streamsize>(data.size()));
    REQUIRE(output.good());
}

auto readFile(const fs::path& path) -> std::string {
    std::ifstream input(path, std::ios::binary);
    REQUIRE(input.good());
    return {std::istreambuf_iterator<char>(input), std::istreambuf_iterator<char>()};
}

void noTemporaryArchives(const fs::path& path) {
    for (const auto& entry : fs::directory_iterator(path))
        REQUIRE(entry.path().filename().u8string().find(".mlib7z-create-") != 0);
}

struct Observer {
    ProgressInfo last;
    size_t calls = 0;
    bool intermediate = false;

    auto record(const ProgressInfo& info) -> bool {
        REQUIRE(!info.currentItem.empty());
        REQUIRE(info.completedItems <= info.totalItems);
        REQUIRE(info.currentItemBytes <= info.currentItemTotalBytes);
        REQUIRE(info.totalBytesProcessed <= info.totalBytesExpected);
        if (calls) {
            REQUIRE(info.totalItems == last.totalItems);
            REQUIRE(info.totalBytesProcessed >= last.totalBytesProcessed);
            REQUIRE(info.completedItems >= last.completedItems);
            if (info.currentItem == last.currentItem)
                REQUIRE(info.currentItemBytes >= last.currentItemBytes);
        }
        intermediate |= info.currentItemBytes > 0 && info.currentItemBytes < info.currentItemTotalBytes;
        last = info;
        ++calls;
        return true;
    }

    void finished(size_t count, uint64_t bytes, bool knownSize = true) const {
        REQUIRE(calls > 2);
        REQUIRE(!knownSize || intermediate);
        REQUIRE(last.totalItems == count && last.completedItems == count);
        REQUIRE(last.totalBytesExpected == bytes && last.totalBytesProcessed == bytes);
        REQUIRE(last.currentItemBytes == last.currentItemTotalBytes);
    }
};

void testFormats(const fs::path& root, const fs::path& source, const std::string& payload) {
    for (const char* extension : {"7z", "zip", "tar", "gz", "bz2", "xz"}) {
        const std::string format(extension);
        const auto path = root / ("payload.bin." + format);
        Observer creation;
        CreateOptions create;
        create.onProgress = [&](const ProgressInfo& info) { return creation.record(info); };
        REQUIRE(Archive::create(path, source, create));
        creation.finished(1, payload.size());

        auto archive = Archive::open(path);
        REQUIRE(archive);
        Observer extraction;
        ExtractOptions extract;
        extract.onProgress = [&](const ProgressInfo& info) { return extraction.record(info); };
        const auto destination = root / ("out-" + format);
        REQUIRE((*archive)->extractAll(destination, extract));
        extraction.finished(1, payload.size(), (*archive)->item(0)->size != 0);
        REQUIRE(readFile(destination / "payload.bin") == payload);

        // Cancel after physical output has started, before this item completes.
        size_t cancelled = 0;
        extract.errorPolicy = ErrorPolicy::SkipAndContinue;
        extract.onProgress = [&](const ProgressInfo& info) {
            REQUIRE(cancelled == 0);
            if (info.currentItemBytes >= 65536) {
                ++cancelled;
                return false;
            }
            return true;
        };
        const auto aborted = root / ("abort-" + format);
        REQUIRE((*archive)->extractAll(aborted, extract).error() == ErrorCode::ProgressAbort);
        REQUIRE(cancelled == 1 && !fs::exists(aborted / "payload.bin"));

        // A failed creation must preserve its existing destination atomically.
        const auto incomplete = root / ("cancelled." + format);
        writeFile(incomplete, "original archive");
        create.onProgress = [](const ProgressInfo& info) { return info.currentItemBytes < 65536; };
        REQUIRE(Archive::create(incomplete, source, create).error() == ErrorCode::ProgressAbort);
        REQUIRE(readFile(incomplete) == "original archive");
        noTemporaryArchives(root);

        // Cancel after writing the archive, while it is still temporary.
        bool stoppedBeforeCommit = false;
        create.onProgress = [&](const ProgressInfo& info) {
            if (info.phase != ProgressPhase::Completed && info.totalBytesWritten &&
                info.totalBytesProcessed == info.totalBytesExpected) {
                stoppedBeforeCommit = true;
                return false;
            }
            return true;
        };
        REQUIRE(Archive::create(incomplete, source, create).error() == ErrorCode::ProgressAbort);
        REQUIRE(stoppedBeforeCommit && readFile(incomplete) == "original archive");
        noTemporaryArchives(root);
    }
}

void testSelectionAndCleanup(const fs::path& root, const fs::path& source, const std::string& payload) {
    const auto second = root / "second.bin";
    writeFile(second, payload);
    const auto path = root / "multiple.zip";
    CreateOptions create;
    create.method = "Copy";
    Observer creation;
    create.onProgress = [&](const ProgressInfo& info) { return creation.record(info); };
    REQUIRE(Archive::create(path, std::vector<fs::path>{source, second}, create));
    creation.finished(2, payload.size() * 2);
    auto archive = Archive::open(path);
    REQUIRE(archive);

    Observer selected;
    ExtractOptions options;
    options.onProgress = [&](const ProgressInfo& info) { return selected.record(info); };
    REQUIRE((*archive)->extract({1, 1}, root / "selected", options));
    selected.finished(1, payload.size());
    REQUIRE(!fs::exists(root / "selected/payload.bin"));

    options.onProgress = [](const ProgressInfo& info) {
        return info.currentItem != "second.bin" || info.currentItemBytes < 65536;
    };
    REQUIRE((*archive)->extractAll(root / "partial", options).error() == ErrorCode::ProgressAbort);
    REQUIRE(readFile(root / "partial/payload.bin") == payload);
    REQUIRE(!fs::exists(root / "partial/second.bin"));

    const auto exact = root / "exact.bin";
    writeFile(exact, "existing file");
    options.onProgress = [](const ProgressInfo&) { return false; };
    REQUIRE((*archive)->extractItem(0, exact, options).error() == ErrorCode::ProgressAbort);
    REQUIRE(readFile(exact) == "existing file");

    // A completion callback can still cancel before the item is committed.
    options.onProgress = [](const ProgressInfo& info) { return info.completedItems == 0; };
    REQUIRE((*archive)->extractItem(0, exact, options).error() == ErrorCode::ProgressAbort);
    REQUIRE(!fs::exists(exact));

    options.onProgress = [](const ProgressInfo& info) -> bool {
        if (info.currentItemBytes)
            throw std::runtime_error("callback failed");
        return true;
    };
    REQUIRE((*archive)->extractItem(0, exact, options).error() == ErrorCode::Fail);
    REQUIRE(!fs::exists(exact));

    // Corrupt stored ZIP data without changing the archive's directory/metadata.
    auto bytes = readFile(path);
    const auto position = bytes.find(payload);
    REQUIRE(position != std::string::npos);
    bytes[position] ^= 1;
    auto corrupt = Archive::openMemory(reinterpret_cast<const uint8_t*>(bytes.data()), bytes.size());
    REQUIRE(corrupt);
    REQUIRE((*corrupt)->extractItem(0, exact).error() == ErrorCode::CRCError);
    REQUIRE(!fs::exists(exact));
    options = {};
    options.errorPolicy = ErrorPolicy::SkipAndContinue;
    auto continued = (*corrupt)->extract({}, root / "continued", options);
    REQUIRE(continued && continued->okCount == 1 && continued->errCount == 1);
    REQUIRE(!fs::exists(root / "continued/payload.bin"));
    REQUIRE(readFile(root / "continued/second.bin") == payload);
}

void testSolidProgress(const fs::path& root, size_t fileSize) {
    const auto first = root / "solid-first.bin";
    const auto second = root / "solid-second.bin";
    std::string data(fileSize, '\0');
    uint32_t random = 1;
    for (size_t i = 0; i < data.size(); ++i) {
        random ^= random << 13;
        random ^= random >> 17;
        random ^= random << 5;
        data[i] = i % 16 < 8 ? static_cast<char>(random) : 0;
    }
    writeFile(first, data);
    writeFile(second, data);
    const auto path = root / "encrypted-solid.7z";
    CreateOptions create;
    create.solid = true;
    create.password = "solid-progress";
    create.compressionLevel = 1;
    create.solidBlockSize = fileSize * 2;
    REQUIRE(Archive::create(path, std::vector<fs::path>{first, second}, create));

    auto archive = Archive::open(path, create.password);
    REQUIRE(archive);
    bool reading = false;
    bool decrypting = false;
    bool decoding = false;
    bool indeterminate = false;
    bool paused = false;
    uint64_t written = 0;
    uint64_t decoded = 0;
    uint64_t read = 0;
    ExtractOptions options;
    options.onProgress = [&](const ProgressInfo& info) {
        REQUIRE(info.totalBytesProcessed >= written && info.totalBytesEncoded >= decoded &&
                info.totalBytesRead >= read);
        written = info.totalBytesProcessed;
        decoded = info.totalBytesEncoded;
        read = info.totalBytesRead;
        if (info.phase == ProgressPhase::Reading)
            reading |= info.phaseBytesWritten > 0;
        if (info.phase == ProgressPhase::Decrypting) {
            decrypting |= info.phaseBytesWritten > 0;
            indeterminate |= info.phaseBytesExpected == 0;
        }
        if (info.phase == ProgressPhase::Decoding && info.phaseBytesWritten > 0 &&
            info.phaseBytesWritten < info.phaseBytesExpected) {
            REQUIRE(info.totalBytesProcessed == 0 && info.totalBytesWritten == 0);
            decoding = true;
            if (!paused) {
                std::this_thread::sleep_for(std::chrono::milliseconds(20));
                paused = true;
            }
        }
        return true;
    };
    const auto output = root / "solid-output";
    REQUIRE((*archive)->extractAll(output, options));
    REQUIRE(reading && decrypting && decoding && indeterminate && paused);
    REQUIRE(written == fileSize * 2 && decoded >= fileSize * 2 && read > 0);
    REQUIRE(readFile(output / first.filename()) == data && readFile(output / second.filename()) == data);

    for (auto phase : {ProgressPhase::Reading, ProgressPhase::Decrypting, ProgressPhase::Decoding}) {
        archive = Archive::open(path, create.password);
        REQUIRE(archive);
        bool cancelled = false;
        options.onProgress = [&](const ProgressInfo& info) {
            if (info.phase == phase && info.phaseBytesWritten > 0)
                cancelled = true;
            return !cancelled;
        };
        const auto aborted = root / "solid-abort";
        REQUIRE((*archive)->extractAll(aborted, options).error() == ErrorCode::ProgressAbort);
        REQUIRE(cancelled && !fs::exists(aborted / first.filename()));
    }
#ifdef MLIB7Z_TEST_FFI
    mlib7z_archive_t handle = nullptr;
    REQUIRE(mlib7z_open_file(path.u8string().c_str(), create.password.c_str(), &handle) == LIB7Z_OK);
    const auto callback = [](const mlib7z_progress_info_t* info, void* context) -> int {
        auto& observed = *static_cast<bool*>(context);
        if (info->phase == MLIB7Z_PROGRESS_DECODING && info->phase_bytes_written > 0)
            observed = true;
        return observed ? 1 : 0;
    };
    bool observed = false;
    const auto status =
        mlib7z_extract_all_with_progress(handle, (root / "solid-c-abort").u8string().c_str(), callback, &observed);
    mlib7z_close(handle);
    REQUIRE(status == LIB7Z_ERR_ABORTED && observed);
#endif
}

#ifdef MLIB7Z_TEST_FFI
struct CObserver {
    Observer observer;
    bool cancel = false;
    bool throwOnWrite = false;
    bool cancelled = false;

    static int callback(const mlib7z_progress_info_t* info, void* userData) {
        auto& self = *static_cast<CObserver*>(userData);
        REQUIRE(info && info->current_item && !self.cancelled);
        self.observer.record({info->current_item, info->current_item_bytes, info->current_item_total_bytes,
                              info->total_bytes_processed, info->total_bytes_expected, info->completed_items,
                              info->total_items});
        if (self.throwOnWrite && info->current_item_bytes)
            throw std::runtime_error("C callback failed");
        self.cancelled = self.cancel && info->current_item_bytes >= 65536;
        return self.cancelled ? 7 : 0;
    }
};

void testC(const fs::path& root, const fs::path& source, const std::string& payload) {
    const std::pair<lib7z_error_t, ErrorCode> errors[] = {{LIB7Z_ERR_OUTPUT_EOF, ErrorCode::OutputEof},
                                                          {LIB7Z_ERR_THREAD_ERROR, ErrorCode::ThreadError},
                                                          {LIB7Z_ERR_ARCHIVE_ERROR, ErrorCode::ArchiveError},
                                                          {LIB7Z_ERR_NO_ARCHIVE, ErrorCode::NoArchive},
                                                          {LIB7Z_ERR_CLASS_NOT_AVAILABLE, ErrorCode::ClassNotAvailable},
                                                          {LIB7Z_ERR_INTERNAL_ERROR, ErrorCode::InternalError},
                                                          {LIB7Z_ERR_ACCESS_DENIED, ErrorCode::AccessDenied}};
    for (const auto& error : errors)
        REQUIRE(static_cast<int>(error.first) == static_cast<int>(error.second));
    REQUIRE(std::string(lib7z_error_string(LIB7Z_ERR_NO_ARCHIVE)) == "No archive found");
    mlib7z_archive_t invalid = nullptr;
    const uint8_t unknown[]{1, 2, 3};
    REQUIRE(mlib7z_open_memory(unknown, sizeof(unknown), nullptr, &invalid) == LIB7Z_ERR_NO_ARCHIVE);
    REQUIRE(!invalid);
    const auto path = (root / "ffi.tar").u8string();
    const auto input = source.u8string();
    const char* inputs[]{input.c_str()};
    CObserver created;
    REQUIRE(mlib7z_create_archive_with_progress(path.c_str(), inputs, 1, nullptr, CObserver::callback, &created) ==
            LIB7Z_OK);
    created.observer.finished(1, payload.size());
    mlib7z_archive_t handle = nullptr;
    REQUIRE(mlib7z_open_file(path.c_str(), nullptr, &handle) == LIB7Z_OK);
    const std::unique_ptr<mlib7z_archive_s, decltype(&mlib7z_close)> guard(handle, mlib7z_close);
    CObserver extracted;
    const auto destination = root / "ffi-out";
    REQUIRE(mlib7z_extract_all_with_progress(handle, destination.u8string().c_str(), CObserver::callback, &extracted) ==
            LIB7Z_OK);
    extracted.observer.finished(1, payload.size());
    REQUIRE(readFile(destination / "payload.bin") == payload);

    CObserver cancelled;
    cancelled.cancel = true;
    const auto aborted = root / "ffi-abort";
    REQUIRE(mlib7z_extract_all_with_progress(handle, aborted.u8string().c_str(), CObserver::callback, &cancelled) ==
            LIB7Z_ERR_ABORTED);
    REQUIRE(cancelled.cancelled && !fs::exists(aborted / "payload.bin"));
    cancelled = {};
    cancelled.cancel = true;
    const auto incomplete = (root / "ffi-incomplete.tar").u8string();
    REQUIRE(mlib7z_create_archive_with_progress(incomplete.c_str(), inputs, 1, nullptr, CObserver::callback,
                                                &cancelled) == LIB7Z_ERR_ABORTED);
    REQUIRE(cancelled.cancelled && !fs::exists(fs::u8path(incomplete)));
    noTemporaryArchives(root);

    CObserver throwing;
    throwing.throwOnWrite = true;
    REQUIRE(mlib7z_extract_all_with_progress(handle, aborted.u8string().c_str(), CObserver::callback, &throwing) ==
            LIB7Z_ERR_FAIL);
    REQUIRE(!fs::exists(aborted / "payload.bin"));
    REQUIRE(mlib7z_extract_all_with_progress(nullptr, "out", nullptr, nullptr) == LIB7Z_ERR_INVALID_ARG);
    REQUIRE(mlib7z_create_archive_with_progress(nullptr, inputs, 1, nullptr, nullptr, nullptr) ==
            LIB7Z_ERR_INVALID_ARG);
}
#endif
} // namespace

int main() {
    try {
        TempDirectory temporary;
        const auto source = temporary.path / "payload.bin";
        std::string payload(3 * 1024 * 1024, '\0');
        for (size_t i = 0; i < payload.size(); ++i)
            payload[i] = static_cast<char>((i * 37 + i / 251) & 255);
        writeFile(source, payload);
        testFormats(temporary.path, source, payload);
        testSelectionAndCleanup(temporary.path, source, payload);
        testSolidProgress(temporary.path, 4 * 1024 * 1024);
#ifdef MLIB7Z_TEST_FFI
        testC(temporary.path, source, payload);
#endif
        std::puts("Progress and cancellation passed");
        return 0;
    } catch (const std::exception& error) {
        std::fprintf(stderr, "%s\n", error.what());
        return 1;
    }
}
