#pragma once
#include <condition_variable>
#include <functional>
#include <future>
#include <mutex>
#include <queue>
#include <thread>
#include <vector>
namespace lib7z {
class BoundedWorkers {
    std::mutex mutex;
    std::condition_variable ready;
    std::queue<std::function<void()>> jobs;
    std::vector<std::thread> threads;
    bool stop = false;
    void finish() {
        { std::lock_guard<std::mutex> lock(mutex); stop = true; }
        ready.notify_all();
        for (auto& t : threads) if (t.joinable()) t.join();
    }
  public:
    explicit BoundedWorkers(unsigned count) {
        try {
            for (unsigned i = 0; i < count; ++i) threads.emplace_back([this] {
                for (;;) {
                    std::function<void()> job;
                    { std::unique_lock<std::mutex> lock(mutex);
                      ready.wait(lock, [this] { return stop || !jobs.empty(); });
                      if (jobs.empty()) return;
                      job = std::move(jobs.front()); jobs.pop(); }
                    job();
                }
            });
        } catch (...) { finish(); throw; }
    }
    BoundedWorkers(const BoundedWorkers&) = delete;
    BoundedWorkers& operator=(const BoundedWorkers&) = delete;
    ~BoundedWorkers() { finish(); }
    std::future<void> submit(std::function<void()> job) {
        auto task = std::make_shared<std::packaged_task<void()>>(std::move(job));
        auto result = task->get_future();
        { std::lock_guard<std::mutex> lock(mutex); jobs.emplace([task] { (*task)(); }); }
        ready.notify_one(); return result;
    }
};
}
