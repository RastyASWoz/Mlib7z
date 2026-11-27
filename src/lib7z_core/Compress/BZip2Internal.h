// Private BZip2 CRC and lifetime-scoped worker queue.
#pragma once
#include "lib7z/types.h"
#include <array>
#include <condition_variable>
#include <functional>
#include <future>
#include <mutex>
#include <queue>
#include <thread>
#include <vector>

namespace lib7z::codec {
class BZip2Crc {
    using Tables = std::array<std::array<UInt32, 256>, 8>;
    UInt32 _v = 0xFFFFFFFFu;
    static const Tables& tables() {
        static const Tables value = [] {
            Tables t{};
            for (unsigned i = 0; i < 256; ++i) {
                UInt32 v = i << 24;
                for (unsigned j = 0; j < 8; ++j)
                    v = (v << 1) ^ ((v >> 31) ? 0x04C11DB7u : 0u);
                t[0][i] = v;
            }
            for (unsigned j = 1; j < 8; ++j)
                for (unsigned i = 0; i < 256; ++i) {
                    const UInt32 v = t[j - 1][i];
                    t[j][i] = (v << 8) ^ t[0][v >> 24];
                }
            return t;
        }();
        return value;
    }
public:
    void init() { _v = 0xFFFFFFFFu; }
    void update(Byte b) { _v = (_v << 8) ^ tables()[0][(_v >> 24) ^ b]; }
    void update(const Byte* p, SizeT n) {
        const auto& t = tables();
        UInt32 v = _v;
        while (n >= 8) {
            v ^= (UInt32(p[0]) << 24) | (UInt32(p[1]) << 16) | (UInt32(p[2]) << 8) | p[3];
            v = t[7][v >> 24] ^ t[6][(v >> 16) & 255] ^ t[5][(v >> 8) & 255] ^ t[4][v & 255]
              ^ t[3][p[4]] ^ t[2][p[5]] ^ t[1][p[6]] ^ t[0][p[7]];
            p += 8; n -= 8;
        }
        while (n--) v = (v << 8) ^ t[0][(v >> 24) ^ *p++];
        _v = v;
    }
    void repeat(Byte b, SizeT n) {
        Byte bytes[259];
        bytes[0] = b;
        for (SizeT i = 1; i < sizeof(bytes); ++i) bytes[i] = b;
        while (n) {
            const SizeT count = n < sizeof(bytes) ? n : sizeof(bytes);
            update(bytes, count); n -= count;
        }
    }
    UInt32 digest() const { return _v ^ 0xFFFFFFFFu; }
};

class BzWorkers {
    std::mutex _mutex;
    std::condition_variable _ready;
    std::queue<std::function<void()>> _jobs;
    std::vector<std::thread> _threads;
    bool _stop = false;
public:
    explicit BzWorkers(unsigned count) {
        try {
            for (unsigned i = 0; i < count; ++i)
                _threads.emplace_back([this] {
                    for (;;) {
                        std::function<void()> job;
                        {
                            std::unique_lock<std::mutex> lock(_mutex);
                            _ready.wait(lock, [this] { return _stop || !_jobs.empty(); });
                            if (_jobs.empty()) return;
                            job = std::move(_jobs.front()); _jobs.pop();
                        }
                        job();
                    }
                });
        } catch (...) { finish(); throw; }
    }
    BzWorkers(const BzWorkers&) = delete;
    BzWorkers& operator=(const BzWorkers&) = delete;
    ~BzWorkers() { finish(); }
    void finish() {
        { std::lock_guard<std::mutex> lock(_mutex); _stop = true; }
        _ready.notify_all();
        for (auto& thread : _threads) if (thread.joinable()) thread.join();
    }
    std::future<void> submit(std::function<void()> job) {
        auto task = std::make_shared<std::packaged_task<void()>>(std::move(job));
        auto result = task->get_future();
        { std::lock_guard<std::mutex> lock(_mutex); _jobs.emplace([task] { (*task)(); }); }
        _ready.notify_one();
        return result;
    }
};
} // namespace lib7z::codec
