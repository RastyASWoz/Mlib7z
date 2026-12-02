#ifndef LIB7Z_RAR_WINDOW_H
#define LIB7Z_RAR_WINDOW_H

#include "RarBits.h"

#include <cstring>
#include <deque>

namespace lib7z::codec::rar {

class Dictionary {
    std::vector<Byte> _data;
    UInt64 _position = 0;
    SizeT _history = 0;

    SizeT offset(UInt64 position) const { return (SizeT)position & (_data.size() - 1); }

  public:
    void reset() {
        _position = 0;
        _history = 0;
    }
    void prepare(SizeT capacity, bool keep) {
        if (!keep)
            reset();
        if (capacity <= _data.size())
            return;
        std::vector<Byte> expanded(capacity);
        for (UInt64 position = _position - _history; position < _position;) {
            SizeT destination = (SizeT)position & (capacity - 1);
            SizeT size =
                (SizeT)std::min<UInt64>(_position - position, std::min(contiguous(position), capacity - destination));
            std::memcpy(expanded.data() + destination, at(position), size);
            position += size;
        }
        _data.swap(expanded);
    }

    UInt64 position() const { return _position; }
    SizeT history() const { return _history; }
    const Byte* at(UInt64 position) const { return _data.data() + offset(position); }
    Byte* next() { return _data.data() + offset(_position); }
    void commit(SizeT size) {
        _position += size;
        _history = std::min(_history + size, _data.size());
    }
    SizeT contiguous(UInt64 position) const { return _data.size() - offset(position); }
    void trim(SizeT size) { _history = std::min(_history, size); }

    void put(Byte value) {
        _data[offset(_position++)] = value;
        _history = std::min(_history + 1, _data.size());
    }

    void copy(SizeT distance, SizeT size) {
        _history = std::min(_history + size, _data.size());
        while (size) {
            SizeT destination = offset(_position);
            SizeT source = offset(_position - distance);
            SizeT count = std::min(size, _data.size() - std::max(destination, source));
            Byte* dest = _data.data() + destination;
            const Byte* src = _data.data() + source;
            if (distance == 1) {
                std::memset(dest, *src, count);
            } else if (dest + count <= src || src + count <= dest) {
                std::memcpy(dest, src, count);
            } else if (dest != src) {
                SizeT i = 0;
                if (distance >= sizeof(UInt64))
                    for (; i + sizeof(UInt64) <= count; i += sizeof(UInt64)) {
                        UInt64 word;
                        std::memcpy(&word, src + i, sizeof(word));
                        std::memcpy(dest + i, &word, sizeof(word));
                    }
                for (; i < count; ++i)
                    dest[i] = src[i];
            }
            _position += count;
            size -= count;
        }
    }
};

struct Filter {
    UInt64 offset;
    UInt32 size;
    unsigned type;
    std::array<UInt32, 7> registers;
};

class WindowWriter {
    static constexpr SizeT kChunkSize = 512 * 1024;
    using ApplyFilter = void (*)(const Filter&, Byte*, std::vector<Byte>&);

    Dictionary& _dictionary;
    io::SequentialWriter& _output;
    IProgress* _progress;
    ApplyFilter _applyFilter;
    UInt64 _start, _expected;
    SizeT _distanceLimit;
    UInt64 _written = 0, _flushAt = kChunkSize;
    std::deque<Filter> _filters;
    std::vector<Byte> _filtered, _scratch;

    void write(const Byte* data, SizeT size) {
        while (size) {
            SizeT count = std::min(size, _expected < kChunkSize ? SizeT{65536} : kChunkSize);
            auto result = _output.writeExact(data, count);
            if (!result)
                throw Invalid{result.error()};
            _written += count;
            if (_progress && !_progress->onProgress(nullptr, &_written))
                throw Invalid{ErrorCode::ProgressAbort};
            data += count;
            size -= count;
        }
    }

    void writeRaw(UInt64 end) {
        while (_written < end) {
            UInt64 position = _start + _written;
            SizeT size = (SizeT)std::min<UInt64>(end - _written, _dictionary.contiguous(position));
            write(_dictionary.at(position), size);
        }
    }

    void flush() {
        UInt64 produced = position();
        while (!_filters.empty() && _filters.front().offset <= produced) {
            Filter first = _filters.front();
            writeRaw(first.offset);
            UInt64 end = first.offset + first.size;
            if (end > produced) {
                _flushAt = end;
                return;
            }
            _filtered.resize(std::max<SizeT>(first.size, 1));
            UInt64 raw = _start + first.offset;
            SizeT initial = std::min<SizeT>(first.size, _dictionary.contiguous(raw));
            std::memcpy(_filtered.data(), _dictionary.at(raw), initial);
            if (initial < first.size)
                std::memcpy(_filtered.data() + initial, _dictionary.at(raw + initial), first.size - initial);
            do {
                _applyFilter(_filters.front(), _filtered.data(), _scratch);
                _filters.pop_front();
            } while (!_filters.empty() && _filters.front().offset == first.offset &&
                     _filters.front().size == first.size);
            write(_filtered.data(), first.size);
        }
        writeRaw(produced);
        _flushAt = produced + kChunkSize;
    }

  public:
    WindowWriter(Dictionary& dictionary, io::SequentialWriter& output, IProgress* progress, ApplyFilter applyFilter,
                 UInt64 expected, SizeT distanceLimit)
        : _dictionary(dictionary),
          _output(output),
          _progress(progress),
          _applyFilter(applyFilter),
          _start(dictionary.position()),
          _expected(expected),
          _distanceLimit(distanceLimit),
          _flushAt(expected > 65536 && expected < kChunkSize ? 65536 : kChunkSize) {}

    UInt64 position() const { return _dictionary.position() - _start; }
    const UInt64& written() const { return _written; }

    Byte* literalData(SizeT& available) {
        const UInt64 produced = position();
        available = (SizeT)std::min<UInt64>(std::min(_expected, _flushAt) - produced,
                                            _dictionary.contiguous(_dictionary.position()));
        if (!available)
            throw Invalid{};
        return _dictionary.next();
    }
    void commitLiterals(SizeT size) {
        _dictionary.commit(size);
        if (position() == _flushAt)
            flush();
    }

    void put(Byte value) {
        if (position() == _expected)
            throw Invalid{};
        _dictionary.put(value);
        if (position() == _flushAt)
            flush();
    }

    void copy(UInt64 distance, UInt32 size) {
        if (!distance || distance > std::min(_distanceLimit, _dictionary.history()) || size > _expected - position())
            throw Invalid{};
        while (size) {
            UInt32 count = (UInt32)std::min<UInt64>(size, _flushAt - position());
            _dictionary.copy((SizeT)distance, count);
            size -= count;
            if (position() == _flushAt)
                flush();
        }
    }

    void addFilter(Filter filter, bool chain) {
        if (filter.offset > _expected || filter.size > _expected - filter.offset || _filters.size() >= 8192)
            throw Invalid{};
        if (!_filters.empty()) {
            const auto& previous = _filters.back();
            if (filter.offset < previous.offset + previous.size &&
                !(chain && filter.offset == previous.offset && filter.size == previous.size))
                throw Invalid{};
        }
        _filters.push_back(filter);
    }

    void finish() {
        if (position() != _expected)
            throw Invalid{};
        flush();
        if (!_filters.empty())
            throw Invalid{};
        _dictionary.trim(_distanceLimit);
    }
};
} // namespace lib7z::codec::rar

#endif
