#include "lib7z/core/CodecRegistry.h"
#include "lib7z/io/MemoryStream.h"

#include "7zCrc.h"
#include "Common.h"

#include <algorithm>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <ctime>
#include <future>
#include <iterator>
#include <stdexcept>
#include <thread>
#include <type_traits>

#ifdef _WIN32
    #define NOMINMAX
    #include <windows.h>
#endif

using namespace lib7z;

namespace {
using Clock = std::chrono::steady_clock;
constexpr UInt32 kLzma = 0x30101;
constexpr UInt32 kLzma2 = 0x21;
constexpr UInt32 kDeflate = 0x40108;
constexpr UInt32 kBZip2 = 0x40202;
constexpr UInt32 kCopy = 0x00;
constexpr double kSampleSeconds = 0.5;

// Ported from reference/upstream-7z-official/CPP/7zip/UI/Common/Bench.cpp.
// Native codec benchmarks use GenerateLz(32).
class CBenchRandomGenerator {
    UInt32 a1 = 362436069, a2 = 521288629, salt;
    UInt32 random() {
        a1 = 36969 * (a1 & 0xffff) + (a1 >> 16);
        a2 = 18000 * (a2 & 0xffff) + (a2 >> 16);
        return salt ^ ((a1 << 16) + a2);
    }
    static UInt32 getVal(UInt32& value, unsigned bits) {
        const UInt32 result = value & ((UInt32{1} << bits) - 1);
        value >>= bits;
        return result;
    }
    static UInt32 getLen(UInt32& value) {
        const unsigned bits = 1 + getVal(value, 2);
        return getVal(value, bits);
    }

  public:
    explicit CBenchRandomGenerator(UInt32 seed) : salt(seed) {}
    void GenerateLz(std::vector<Byte>& data, unsigned dictBits) {
        size_t pos = 0, rep0 = 1;
        unsigned posBits = 1;
        while (pos < data.size()) {
            UInt32 r = random();
            if (getVal(r, 1) == 0 || pos < 1024) {
                data[pos++] = static_cast<Byte>(r);
                continue;
            }
            UInt32 len = 1 + getLen(r);
            if (getVal(r, 3) != 0) {
                len += getLen(r);
                while ((UInt64{1} << posBits) < pos)
                    ++posBits;
                const unsigned maxBits = std::min(dictBits, posBits);
                const unsigned logBits = maxBits <= 21 ? 4 : 5;
                for (;;) {
                    const unsigned bits = getVal(r, logBits) + 6;
                    r = random();
                    if (bits > maxBits)
                        continue;
                    rep0 = static_cast<size_t>(r & ((UInt64{1} << bits) - 1));
                    if (rep0 < pos)
                        break;
                    r = random();
                }
                ++rep0;
            }
            len = static_cast<UInt32>(std::min<size_t>(len, data.size() - pos));
            for (UInt32 i = 0; i < len; ++i, ++pos)
                data[pos] = data[pos - rep0];
        }
    }
};

UInt32 crcTableValue(UInt32 value) {
    for (unsigned bit = 0; bit < 8; ++bit)
        value = (value >> 1) ^ (0xedb88320u & (0u - (value & 1)));
    return value;
}

UInt32 calcCrc32(const Byte* data, size_t size) {
    return CrcCalc(data, size);
}

// Mirror the native CCrcOutStream: batch CRC without an output allocation/copy.
class BenchmarkCrcWriter : public io::SequentialWriter {
    UInt32 _crc = 0xFFFFFFFF;
    UInt64 _size = 0;

  public:
    void init() {
        _crc = 0xFFFFFFFF;
        _size = 0;
    }
    auto write(const Byte* data, SizeT size) -> Result<SizeT> override {
        _crc = CrcUpdate(_crc, data, size);
        _size += size;
        return size;
    }
    UInt32 digest() const { return _crc ^ 0xFFFFFFFF; }
    UInt64 size() const { return _size; }
};

double GetCompressRating(UInt32 dictSize, double elapsedSec, double dataSize) {
    // Power-of-two dictionaries have an exact integer GetLogSize_Sub value.
    unsigned bits = 0;
    while (dictSize > 1) {
        dictSize >>= 1;
        ++bits;
    }
    const unsigned t = std::max(bits, 18u) - 18;
    return dataSize * (870 + t * t * 5) / elapsedSec / 1e6;
}

double GetDecompressRating(double elapsedSec, double inSize, double outSize) {
    return (inSize * 190 + outSize * 4) / elapsedSec / 1e6;
}

double cpuSeconds() {
#ifdef _WIN32
    FILETIME created, exited, kernel, user;
    if (!GetProcessTimes(GetCurrentProcess(), &created, &exited, &kernel, &user))
        throw std::runtime_error("GetProcessTimes failed");
    const auto ticks = [](FILETIME value) { return (UInt64{value.dwHighDateTime} << 32) | value.dwLowDateTime; };
    return static_cast<double>(ticks(kernel) + ticks(user)) / 1e7;
#else
    const auto ticks = std::clock();
    if (ticks == static_cast<std::clock_t>(-1))
        throw std::runtime_error("CPU timer failed");
    return static_cast<double>(ticks) / CLOCKS_PER_SEC;
#endif
}

void require(const VoidResult& result, const char* action) {
    if (!result)
        throw std::runtime_error(std::string(action) + " (code=" + std::to_string(static_cast<int>(result.error())) +
                                 ")");
}

struct EncoderJob {
    std::unique_ptr<codec::ICoder> coder;
    std::vector<Byte> data;
    UInt32 crc = 0;
    io::MemoryWriter compressed;
    UInt64 passes = 0;
    bool checkPackedCrc = false;
    UInt32 packedCrc = 0;
    bool packedCrcDefined = false;
    void run() {
        io::MemoryReader input(data);
        compressed.buffer().clear();
        require(coder->code(input, compressed, data.size(), {}, nullptr), "Compression failed");
        if (checkPackedCrc) {
            const UInt32 digest = calcCrc32(compressed.data(), compressed.size());
            if (packedCrcDefined && digest != packedCrc)
                throw std::runtime_error("Benchmark compressed CRC mismatch");
            packedCrc = digest;
            packedCrcDefined = true;
        }
    }
};

struct DecoderJob {
    std::unique_ptr<codec::ICoder> coder;
    EncoderJob* encoder = nullptr;
    BenchmarkCrcWriter crcWriter;
    UInt64 passes = 0;
    void run() {
        io::MemoryReader input(encoder->compressed.buffer());
        crcWriter.init();
        // Raw LZMA has no EOS by default: the original length is mandatory.
        require(coder->code(input, crcWriter, encoder->compressed.size(), encoder->data.size(), nullptr),
                "Decompression failed");
        verify();
    }
    void verify() const {
        if (crcWriter.digest() != encoder->crc || crcWriter.size() != encoder->data.size()) {
            throw std::runtime_error("Benchmark CRC or size mismatch");
        }
    }
};

struct Metrics {
    double speed = 0, usage = 0, rpu = 0, rating = 0;
    Metrics& operator+=(const Metrics& other) {
        speed += other.speed;
        usage += other.usage;
        rpu += other.rpu;
        rating += other.rating;
        return *this;
    }
    Metrics average(int count) const { return {speed / count, usage / count, rpu / count, rating / count}; }
};

template <class Job>
Metrics measure(std::vector<Job>& jobs, UInt32 dictSize, bool compressing, UInt32 methodId) {
    // Warm-up and allocations precede timing. Public stream/codec overhead is timed.
    std::promise<void> start;
    const auto ready = start.get_future().share();
    Clock::time_point deadline;
    std::vector<std::future<void>> futures;
    futures.reserve(jobs.size());
    try {
        for (auto& job : jobs) {
            job.passes = 0;
            auto* worker = &job;
            futures.push_back(std::async(std::launch::async, [&, worker, ready] {
                ready.get();
                do {
                    worker->run();
                    ++worker->passes;
                } while (Clock::now() < deadline);
            }));
        }
    } catch (...) {
        start.set_exception(std::current_exception());
        throw;
    }
    // Release waiting workers even if acquiring the CPU timer fails.
    double cpuStart;
    try {
        cpuStart = cpuSeconds();
    } catch (...) {
        start.set_exception(std::current_exception());
        throw;
    }
    const auto wallStart = Clock::now();
    deadline = wallStart + std::chrono::duration_cast<Clock::duration>(std::chrono::duration<double>(kSampleSeconds));
    start.set_value();
    for (auto& future : futures)
        future.get();
    const double wall = std::chrono::duration<double>(Clock::now() - wallStart).count();
    const double cpu = cpuSeconds() - cpuStart;
    double unpacked = 0, packed = 0;
    for (const auto& job : jobs) {
        const auto& encoder = [&]() -> const EncoderJob& {
            if constexpr (std::is_same_v<Job, EncoderJob>)
                return job;
            else
                return *job.encoder;
        }();
        unpacked += static_cast<double>(encoder.data.size()) * job.passes;
        packed += static_cast<double>(encoder.compressed.size()) * job.passes;
    }
    const double rating =
        (methodId == kDeflate) ? (compressing ? unpacked * 376 : packed * 40 + unpacked * 14) / wall / 1e6
        : (methodId == kBZip2)
            ? (compressing ? unpacked * 815 : packed * 122 + unpacked * 122) / wall / 1e6
            : (compressing ? GetCompressRating(dictSize, wall, unpacked) : GetDecompressRating(wall, packed, unpacked));
    const double usage = cpu / wall;
    return {unpacked / wall / 1024, usage * 100, usage > 0 ? rating / usage : 0, rating};
}

void printMetrics(const Metrics& m) {
    std::printf(" %10.0f %5.0f %6.0f %6.0f", m.speed, m.usage, m.rpu, m.rating);
}

void printSystemInfo(const Options& opts, size_t dataSize, unsigned encoders, unsigned decoders,
                     unsigned codecThreads) {
#ifdef _MSC_VER
    std::printf("Compiler: MSC %d\n", _MSC_VER);
#elif defined(__VERSION__)
    std::printf("Compiler: %s\n", __VERSION__);
#endif
#ifdef _WIN32
    MEMORYSTATUSEX memory{};
    memory.dwLength = sizeof(memory);
    if (GlobalMemoryStatusEx(&memory))
        std::printf("RAM size: %llu MiB\n", static_cast<unsigned long long>(memory.ullTotalPhys >> 20));
    if (const char* cpu = std::getenv("PROCESSOR_IDENTIFIER"))
        std::printf("CPU: %s\n", cpu);
    std::printf("System: Windows, %zu-bit\n", sizeof(void*) * 8);
#else
    std::printf("System: POSIX, %zu-bit\n", sizeof(void*) * 8);
#endif
    std::printf("Hardware threads: %u, Benchmark threads: %u\n", std::thread::hardware_concurrency(),
                opts.benchThreads);
    std::printf("Buffer/dictionary: %u bytes, Data: %zu bytes/encoder, Iterations: %d\n",
                UInt32{1} << opts.benchDictBits, dataSize, opts.benchIterations);
    std::printf("Workers: %u encoder(s) x %u codec thread(s), %u decoder(s)\n", encoders, codecThreads, decoders);
    std::printf("Native GenerateLz(32), CLI workload, CRC sink; >= %.1f s per phase\n\n", kSampleSeconds);
}
} // namespace

int cmdBench(const Options& options) {
    Options opts = options;
    const bool isCopy = (opts.benchMethod == "Copy" || opts.benchMethod == "Tar" || opts.benchMethod == "Store");
    const bool deflate = opts.benchMethod == "Deflate";
    const bool bzip2 = opts.benchMethod == "BZip2";
    const bool lzma2 = opts.benchMethod == "LZMA2";
    if ((deflate || bzip2 || isCopy) && !opts.benchDictDefined)
        opts.benchDictBits = 22;
    const UInt32 methodId = isCopy ? kCopy : deflate ? kDeflate : bzip2 ? kBZip2 : lzma2 ? kLzma2 : kLzma;
    const bool hasCoderProperties = methodId == kLzma || methodId == kLzma2;
    const UInt32 dictSize = UInt32{1} << opts.benchDictBits;
    // Native CLI path (Bench.cpp:4976): small dictionaries use exactly dictSize.
    // The GUI/callback path instead adds 64 KiB unconditionally.
    constexpr size_t kAdditionalSize = size_t{1} << 16;
    const size_t dataSize = static_cast<size_t>(dictSize) + (dictSize >= (1u << 18) ? kAdditionalSize : 0);
    // Only legacy LZMA pairs benchmark threads inside an encoder upstream.
    // Other methods use one single-threaded encoder per benchmark worker.
    const unsigned codecThreads = (methodId == kLzma && opts.benchThreads > 1) ? 2 : 1;
    const unsigned numEncoders = (opts.benchThreads + codecThreads - 1) / codecThreads;
    const unsigned numDecoders = numEncoders * codecThreads;
    std::printf("7-Zip 26.01 (lib7z) %s Benchmark\n\n", opts.benchMethod.c_str());
    printSystemInfo(opts, dataSize, numEncoders, numDecoders, codecThreads);
    CrcGenerateTable(); // Initialize before any worker can call the batch CRC.
    std::vector<EncoderJob> encoders(numEncoders);
    std::vector<DecoderJob> decoders(numDecoders);
    for (unsigned i = 0; i < numEncoders; ++i) {
        auto& job = encoders[i];
        job.coder = core::CodecRegistry::instance().createEncoder(methodId);
        if (!job.coder)
            throw std::runtime_error(opts.benchMethod + " encoder not available");
        if (hasCoderProperties) {
            const codec::CoderProperty props[] = {{codec::CoderPropID::DictionarySize, dictSize},
                                                  {codec::CoderPropID::NumThreads, UInt32{codecThreads}},
                                                  {codec::CoderPropID::Level, UInt32{5}},
                                                  {codec::CoderPropID::EndMarker, false}};
            require(job.coder->setProperties(props, std::size(props)), "Set encoder properties failed");
        } else if (deflate || bzip2) {
            const codec::CoderProperty props[] = {{codec::CoderPropID::Level, UInt32{5}}};
            require(job.coder->setProperties(props, std::size(props)), "Set encoder properties failed");
        }
        job.checkPackedCrc = deflate || bzip2 || lzma2 || isCopy;
        job.data.resize(dataSize);
        CBenchRandomGenerator(crcTableValue(i & 255) ^ (crcTableValue(i >> 8) << 3)).GenerateLz(job.data, 32);
        job.crc = calcCrc32(job.data.data(), job.data.size());
        job.compressed.buffer().reserve(dataSize + 1024);
        job.run();
        io::MemoryWriter properties;
        if (hasCoderProperties)
            require(job.coder->writeCoderProperties(properties), "Write coder properties failed");
        std::printf("Worker %u: unpacked=%zu, packed=%zu bytes (%.2f%%), CRC32=%08X\n", i, dataSize,
                    job.compressed.size(), 100.0 * job.compressed.size() / (dataSize ? dataSize : 1), job.crc);
        for (unsigned j = 0; j < codecThreads; ++j) {
            auto& decoder = decoders[i * codecThreads + j];
            decoder.encoder = &job;
            decoder.coder = core::CodecRegistry::instance().createDecoder(methodId);
            if (!decoder.coder)
                throw std::runtime_error(opts.benchMethod + " decoder not available");
            if (hasCoderProperties)
                require(decoder.coder->setDecoderProperties(properties.data(), properties.size()),
                        "Set decoder properties failed");
            require(decoder.coder->setFinishMode(1), "Set decoder finish mode failed");
            decoder.run();
            decoder.verify();
        }
    }
    std::printf("                       Compressing |                    Decompressing\n"
                "Dict      Speed Usage    R/U Rating |      Speed Usage    R/U Rating\n"
                "          KiB/s     %%   MIPS   MIPS |      KiB/s     %%   MIPS   MIPS\n\n");
    Metrics compTotal, decompTotal;
    for (int i = 0; i < opts.benchIterations; ++i) {
        const auto comp = measure(encoders, dictSize, true, methodId);
        const auto decomp = measure(decoders, dictSize, false, methodId);
        for (const auto& decoder : decoders)
            decoder.verify();
        compTotal += comp;
        decompTotal += decomp;
        std::printf("%2u:", opts.benchDictBits);
        printMetrics(comp);
        std::printf(" | ");
        printMetrics(decomp);
        std::printf("\n");
    }
    const auto comp = compTotal.average(opts.benchIterations);
    const auto decomp = decompTotal.average(opts.benchIterations);
    std::printf("------------------------------------ | --------------------------------\nAvr:");
    printMetrics(comp);
    std::printf(" | ");
    printMetrics(decomp);
    std::printf("\nTot:            %5.0f %6.0f %6.0f\n", (comp.usage + decomp.usage) / 2, (comp.rpu + decomp.rpu) / 2,
                (comp.rating + decomp.rating) / 2);
    return 0;
}
