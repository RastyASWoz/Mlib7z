// Bounded XML tree for DMG property lists. No DTD or external entity expansion.
#ifndef LIB7Z_DMG_XML_H
#define LIB7Z_DMG_XML_H

#include "lib7z/text/Utf.h"

#include "../HandlerUtil.h"

#include <cctype>
#include <map>

namespace lib7z::archive::dmgxml {

inline std::string trim(std::string value) {
    SizeT a = 0, b = value.size();
    while (a < b && std::isspace(static_cast<unsigned char>(value[a]))) {
        ++a;
    }
    while (b > a && std::isspace(static_cast<unsigned char>(value[b - 1]))) {
        --b;
    }
    return value.substr(a, b - a);
}

inline Result<UInt64> number(const std::string& text, unsigned base = 10) {
    auto value = trim(text);
    if (value.empty()) {
        return ErrorCode::DataError;
    }
    UInt64 result = 0;
    for (char c : value) {
        unsigned digit = 99;
        if (c >= '0' && c <= '9') {
            digit = unsigned(c - '0');
        } else if (c >= 'a' && c <= 'f') {
            digit = unsigned(c - 'a' + 10);
        } else if (c >= 'A' && c <= 'F') {
            digit = unsigned(c - 'A' + 10);
        }
        if (digit >= base || result > (UINT64_MAX - digit) / base) {
            return ErrorCode::DataError;
        }
        result = result * base + digit;
    }
    return result;
}

struct Node {
    std::string name, text;
    std::map<std::string, std::string> attributes;
    std::vector<Node> children;

    Result<const Node*> one(const std::string& key) const {
        const Node* found = nullptr;
        for (const auto& child : children) {
            if (child.name == key) {
                if (found) {
                    return ErrorCode::DataError;
                }
                found = &child;
            }
        }
        return found;
    }

    Result<const Node*> required(const std::string& key) const {
        const Node* child;
        Z7_TRY_VALUE(child, one(key));
        if (!child) {
            return ErrorCode::DataError;
        }
        return child;
    }

    std::string attr(const std::string& key) const {
        auto found = attributes.find(key);
        return found == attributes.end() ? "" : found->second;
    }
};

class Parser {
    const std::string& _source;
    SizeT _at = 0, _nodes = 0;

    bool starts(const char* text) const {
        return _source.compare(_at, std::char_traits<char>::length(text), text) == 0;
    }

    void skip() {
        while (_at < _source.size() && std::isspace(static_cast<unsigned char>(_source[_at]))) {
            ++_at;
        }
    }

    Result<std::string> name() {
        SizeT start = _at;
        while (_at < _source.size()) {
            unsigned char c = static_cast<unsigned char>(_source[_at]);
            if (!std::isalnum(c) && c != '_' && c != '-' && c != ':' && c != '.') {
                break;
            }
            ++_at;
        }
        if (_at == start || std::isdigit(static_cast<unsigned char>(_source[start]))) {
            return ErrorCode::DataError;
        }
        return _source.substr(start, _at - start);
    }

    VoidResult through(const char* end) {
        auto at = _source.find(end, _at);
        if (at == std::string::npos) {
            return ErrorCode::DataError;
        }
        _at = at + std::char_traits<char>::length(end);
        return {};
    }

    Result<std::string> decoded(const std::string& input) {
        std::string result;
        for (SizeT i = 0; i < input.size(); ++i) {
            if (input[i] != '&') {
                result += input[i];
                continue;
            }
            auto end = input.find(';', i);
            if (end == std::string::npos || end - i > 16) {
                return ErrorCode::DataError;
            }
            auto entity = input.substr(i + 1, end - i - 1);
            i = end;
            if (entity == "amp") {
                result += '&';
            } else if (entity == "lt") {
                result += '<';
            } else if (entity == "gt") {
                result += '>';
            } else if (entity == "quot") {
                result += '"';
            } else if (entity == "apos") {
                result += '\'';
            } else if (!entity.empty() && entity[0] == '#') {
                bool hex = entity.size() > 1 && entity[1] == 'x';
                UInt64 value;
                Z7_TRY_VALUE(value, number(entity.substr(hex ? 2 : 1), hex ? 16 : 10));
                if (!value || value > 0x10FFFF || (value >= 0xD800 && value <= 0xDFFF)) {
                    return ErrorCode::DataError;
                }
                UInt16 pair[2];
                SizeT count = 1;
                if (value < 0x10000) {
                    pair[0] = static_cast<UInt16>(value);
                } else {
                    value -= 0x10000;
                    pair[0] = UInt16(0xD800 + (value >> 10));
                    pair[1] = UInt16(0xDC00 + (value & 1023));
                    count = 2;
                }
                result += lib7z::text::utf16ToUtf8(pair, count);
            } else {
                return ErrorCode::Unsupported;
            }
        }
        return result;
    }

    Result<Node> element(unsigned depth) {
        if (depth > 256 || ++_nodes > 1000000 || _at == _source.size() || _source[_at++] != '<' || starts("!")) {
            return ErrorCode::DataError;
        }
        Node node;
        auto nodeName = name();
        if (!nodeName) {
            return nodeName.error();
        }
        node.name = std::move(*nodeName);
        for (;;) {
            skip();
            if (starts("/>")) {
                _at += 2;
                return node;
            }
            if (starts(">")) {
                ++_at;
                break;
            }
            auto key = name();
            if (!key) {
                return key.error();
            }
            skip();
            if (_at == _source.size() || _source[_at++] != '=') {
                return ErrorCode::DataError;
            }
            skip();
            if (_at == _source.size() || (_source[_at] != '\'' && _source[_at] != '"')) {
                return ErrorCode::DataError;
            }
            char quote = _source[_at++];
            auto end = _source.find(quote, _at);
            if (end == std::string::npos) {
                return ErrorCode::DataError;
            }
            auto value = decoded(_source.substr(_at, end - _at));
            if (!value) {
                return value.error();
            }
            _at = end + 1;
            if (!node.attributes.emplace(*key, std::move(*value)).second) {
                return ErrorCode::DataError;
            }
        }
        for (;;) {
            if (_at == _source.size()) {
                return ErrorCode::UnexpectedEnd;
            }
            if (starts("</")) {
                _at += 2;
                std::string end;
                Z7_TRY_VALUE(end, name());
                skip();
                if (end != node.name || _at == _source.size() || _source[_at++] != '>') {
                    return ErrorCode::DataError;
                }
                return node;
            }
            if (starts("<!--")) {
                _at += 4;
                Z7_TRY(through("-->"));
                continue;
            }
            if (starts("<![CDATA[")) {
                _at += 9;
                auto end = _source.find("]]>", _at);
                if (end == std::string::npos) {
                    return ErrorCode::DataError;
                }
                node.text += _source.substr(_at, end - _at);
                _at = end + 3;
                continue;
            }
            if (_source[_at] == '<') {
                Node child;
                Z7_TRY_VALUE(child, element(depth + 1));
                node.children.push_back(std::move(child));
            } else {
                auto end = _source.find('<', _at);
                if (end == std::string::npos) {
                    return ErrorCode::UnexpectedEnd;
                }
                std::string text;
                Z7_TRY_VALUE(text, decoded(_source.substr(_at, end - _at)));
                node.text += text;
                _at = end;
            }
        }
    }

  public:
    explicit Parser(const std::string& source) : _source(source) {}

    Result<Node> parse() {
        if (_source.find('\0') != std::string::npos) {
            return ErrorCode::DataError;
        }
        if (starts("\xEF\xBB\xBF")) {
            _at = 3;
        }
        for (;;) {
            skip();
            if (starts("<?xml")) {
                Z7_TRY(through("?>"));
                continue;
            }
            if (starts("<!--")) {
                Z7_TRY(through("-->"));
                continue;
            }
            break;
        }
        Node root;
        Z7_TRY_VALUE(root, element(0));
        skip();
        if (_at != _source.size()) {
            return ErrorCode::DataError;
        }
        return root;
    }
};

} // namespace lib7z::archive::dmgxml
#endif
