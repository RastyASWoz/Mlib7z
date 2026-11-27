#include "lib7z/text/Encoding.h"

#include "lib7z/text/Utf.h"

#include "EncodingDetail.h"

#include <cerrno>
#include <limits>
#include <new>

#ifdef _WIN32
    #ifndef NOMINMAX
        #define NOMINMAX
    #endif
    #include <windows.h>
#else
    #include <iconv.h>
#endif

namespace lib7z::text {
namespace {

auto codePage(const std::string& charset) -> Result<UInt32> {
    std::string name;
    for (const unsigned char ch : charset) {
        if (ch == '-' || ch == '_')
            continue;
        name.push_back(static_cast<char>(ch >= 'a' && ch <= 'z' ? ch - 'a' + 'A' : ch));
    }
    if (name == "UTF8")
        return UInt32{65001};
    if (name == "GBK")
        return UInt32{936};
    if (name == "GB2312")
        return UInt32{20936};
    if (name == "GB18030")
        return UInt32{54936};
    if (name == "BIG5")
        return UInt32{950};
    if (name == "SHIFTJIS" || name == "SJIS")
        return UInt32{932};
    if (name == "EUCJP")
        return UInt32{51932};
    if (name == "EUCKR")
        return UInt32{51949};
    if (name.compare(0, 7, "WINDOWS") == 0)
        name.erase(0, 7);
    else if (name.compare(0, 2, "CP") == 0)
        name.erase(0, 2);
    if (name.empty())
        return ErrorCode::InvalidArg;
    UInt32 value = 0;
    for (const char ch : name) {
        if (ch < '0' || ch > '9')
            return ErrorCode::Unsupported;
        const auto digit = static_cast<UInt32>(ch - '0');
        if (value > (std::numeric_limits<UInt32>::max() - digit) / 10)
            return ErrorCode::Unsupported;
        value = value * 10 + digit;
    }
    // Do not depend on machine-specific ACP/OEM/thread code page pseudo-values.
    if (value <= 3)
        return ErrorCode::Unsupported;
    return value;
}

#ifndef _WIN32
class IconvHandle {
  public:
    explicit IconvHandle(const std::string& source, const char* target = "UTF-8")
        : handle_(iconv_open(target, source.c_str())) {}

    ~IconvHandle() {
        if (valid())
            iconv_close(handle_);
    }

    IconvHandle(const IconvHandle&) = delete;
    IconvHandle& operator=(const IconvHandle&) = delete;

    bool valid() const noexcept { return handle_ != reinterpret_cast<iconv_t>(-1); }

    static int convert(void* context, const char** input, size_t* inputLeft, char** output, size_t* outputLeft) {
        auto& converter = *static_cast<IconvHandle*>(context);
        // POSIX iconv advances the input pointer without changing its bytes.
        char* next = input ? const_cast<char*>(*input) : nullptr;
        const auto result = iconv(converter.handle_, input ? &next : nullptr, inputLeft, output, outputLeft);
        const int error = result == static_cast<size_t>(-1) ? errno : 0;
        if (input)
            *input = next;
        return error;
    }

  private:
    iconv_t handle_;
};
#endif

} // namespace

namespace detail {

auto iconvCharset(UInt32 page) -> std::string {
    switch (page) {
    case 65001:
        return "UTF-8";
    case 936:
        return "GBK";
    case 950:
        return "BIG5";
    case 932:
        return "CP932";
    case 20936:
        return "GB2312";
    case 54936:
        return "GB18030";
    case 51932:
        return "EUC-JP";
    case 51949:
        return "EUC-KR";
    default:
        if (page >= 1250 && page <= 1258)
            return "WINDOWS-" + std::to_string(page);
        return "CP" + std::to_string(page);
    }
}

auto runIconvConversion(const std::string& rawBytes, void* context, IconvStep step, size_t initialOutputSize)
    -> Result<std::string> {
    if (!step)
        return ErrorCode::InvalidArg;
    try {
        std::string out(initialOutputSize ? initialOutputSize : 1, '\0');
        const char* input = rawBytes.data();
        size_t inputLeft = rawBytes.size();
        size_t written = 0;
        bool flushing = false;
        for (;;) {
            char* output = out.data() + written;
            size_t outputLeft = out.size() - written;
            const int error =
                step(context, flushing ? nullptr : &input, flushing ? nullptr : &inputLeft, &output, &outputLeft);
            written = out.size() - outputLeft;
            if (error == E2BIG) {
                // Rebuild the output pointer after resize; iconv may already
                // have consumed input and produced a partial result.
                if (out.size() == out.max_size())
                    return ErrorCode::OutOfMemory;
                const auto nextSize = out.size() > out.max_size() / 2 ? out.max_size() : out.size() * 2;
                out.resize(nextSize);
                continue;
            }
            if (error == EILSEQ || error == EINVAL)
                return ErrorCode::DataError;
            if (error)
                return ErrorCode::Fail;
            if (flushing) {
                out.resize(written);
                return out;
            }
            if (inputLeft)
                return ErrorCode::DataError;
            // Flush shift state as well, with the same E2BIG growth handling.
            flushing = true;
        }
    } catch (const std::bad_alloc&) { return ErrorCode::OutOfMemory; } catch (const std::length_error&) {
        return ErrorCode::OutOfMemory;
    }
}

} // namespace detail

auto convertToUtf8(const std::string& rawBytes, const std::string& charset) -> Result<std::string> {
    try {
        auto page = codePage(charset);
        if (!page)
            return page.error();
        if (*page == 65001) {
            (void)utf8ToUtf16(rawBytes);
            return rawBytes;
        }
        if (*page == 437)
            return cp437ToUtf8(rawBytes);
#ifdef _WIN32
        if (!IsValidCodePage(*page))
            return ErrorCode::Unsupported;
        if (rawBytes.empty())
            return std::string{};
        if (rawBytes.size() > static_cast<size_t>(std::numeric_limits<int>::max()))
            return ErrorCode::InvalidArg;
        const auto length = static_cast<int>(rawBytes.size());
        DWORD flags = MB_ERR_INVALID_CHARS;
        int required = MultiByteToWideChar(*page, flags, rawBytes.data(), length, nullptr, 0);
        if (!required && GetLastError() == ERROR_INVALID_FLAGS) {
            flags = 0;
            required = MultiByteToWideChar(*page, flags, rawBytes.data(), length, nullptr, 0);
        }
        if (!required)
            return ErrorCode::DataError;
        std::wstring wide(static_cast<size_t>(required), L'\0');
        if (MultiByteToWideChar(*page, flags, rawBytes.data(), length, wide.data(), required) != required)
            return ErrorCode::DataError;
        const std::vector<UInt16> utf16(wide.begin(), wide.end());
        return utf16ToUtf8(utf16.data(), utf16.size());
#else
        IconvHandle converter(detail::iconvCharset(*page));
        if (!converter.valid())
            return ErrorCode::Unsupported;
        return detail::runIconvConversion(rawBytes, &converter, IconvHandle::convert);
#endif
    } catch (const std::range_error&) { return ErrorCode::DataError; } catch (const std::bad_alloc&) {
        return ErrorCode::OutOfMemory;
    } catch (const std::length_error&) { return ErrorCode::OutOfMemory; }
}

auto convertToGbk(const std::string& utf8) -> Result<std::string> {
#ifdef _WIN32
    const auto utf16 = utf8ToUtf16(utf8);
    if (utf16.empty())
        return std::string{};
    const std::wstring wide(utf16.begin(), utf16.end());
    const auto length = static_cast<int>(wide.size());
    BOOL replaced = FALSE;
    const int size = WideCharToMultiByte(936, WC_NO_BEST_FIT_CHARS, wide.data(), length, nullptr, 0, nullptr, &replaced);
    if (!size || replaced)
        return ErrorCode::DataError;
    std::string result(size, '\0');
    if (WideCharToMultiByte(936, WC_NO_BEST_FIT_CHARS, wide.data(), length, result.data(), size, nullptr, &replaced) != size || replaced)
        return ErrorCode::DataError;
    return result;
#else
    IconvHandle converter("UTF-8", "GBK");
    if (!converter.valid())
        return ErrorCode::Unsupported;
    return detail::runIconvConversion(utf8, &converter, IconvHandle::convert);
#endif
}

} // namespace lib7z::text
