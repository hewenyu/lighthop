#pragma once

#include <cctype>
#include <charconv>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <locale>
#include <optional>
#include <sstream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <variant>
#include <vector>

namespace lighthop::ipc_json {

class Value {
public:
    struct Array {
        std::vector<Value> items;
    };
    struct Object {
        std::vector<std::pair<std::string, Value>> entries;
    };

    Value() : data_(nullptr) {}
    explicit Value(std::nullptr_t) : data_(nullptr) {}
    explicit Value(bool value) : data_(value) {}
    explicit Value(std::int64_t value, std::string raw_number = {})
        : data_(value), raw_number_(std::move(raw_number)) {}
    explicit Value(double value, std::string raw_number = {})
        : data_(value), raw_number_(std::move(raw_number)) {}
    explicit Value(std::string value) : data_(std::move(value)) {}
    explicit Value(Array value) : data_(std::move(value)) {}
    explicit Value(Object value) : data_(std::move(value)) {}

    bool is_null() const noexcept { return std::holds_alternative<std::nullptr_t>(data_); }
    bool is_bool() const noexcept { return std::holds_alternative<bool>(data_); }
    bool is_int() const noexcept { return std::holds_alternative<std::int64_t>(data_); }
    bool is_double() const noexcept { return std::holds_alternative<double>(data_); }
    bool is_string() const noexcept { return std::holds_alternative<std::string>(data_); }
    bool is_array() const noexcept { return std::holds_alternative<Array>(data_); }
    bool is_object() const noexcept { return std::holds_alternative<Object>(data_); }

    bool as_bool() const { return std::get<bool>(data_); }
    std::int64_t as_int() const { return std::get<std::int64_t>(data_); }
    double as_double() const { return std::get<double>(data_); }
    const std::string& raw_number() const noexcept { return raw_number_; }
    const std::string& as_string() const { return std::get<std::string>(data_); }
    const Array& as_array() const { return std::get<Array>(data_); }
    const Object& as_object() const { return std::get<Object>(data_); }

    const Value* find(std::string_view key) const noexcept {
        if (!is_object()) return nullptr;
        const auto& entries = as_object().entries;
        // Last-key-wins on duplicate object keys to match JS/Go JSON semantics.
        for (auto it = entries.rbegin(); it != entries.rend(); ++it) {
            if (it->first == key) return &it->second;
        }
        return nullptr;
    }

private:
    std::variant<std::nullptr_t, bool, std::int64_t, double, std::string, Array, Object> data_;
    std::string raw_number_;
};

inline void append_replacement_char(std::string& out) {
    out += "\xEF\xBF\xBD";
}

inline std::size_t valid_utf8_len(std::string_view input, std::size_t pos) noexcept {
    const std::size_t n = input.size();
    const auto b0 = static_cast<unsigned char>(input[pos]);
    if (b0 < 0x80u) return 1u;
    auto is_cont = [&](std::size_t idx) noexcept -> bool {
        if (idx >= n) return false;
        const auto c = static_cast<unsigned char>(input[idx]);
        return c >= 0x80u && c <= 0xBFu;
    };
    if (b0 >= 0xC2u && b0 <= 0xDFu) {
        return is_cont(pos + 1u) ? 2u : 0u;
    }
    if (b0 == 0xE0u) {
        if (pos + 2u >= n) return 0u;
        const auto b1 = static_cast<unsigned char>(input[pos + 1u]);
        return (b1 >= 0xA0u && b1 <= 0xBFu && is_cont(pos + 2u)) ? 3u : 0u;
    }
    if ((b0 >= 0xE1u && b0 <= 0xECu) || (b0 >= 0xEEu && b0 <= 0xEFu)) {
        return (is_cont(pos + 1u) && is_cont(pos + 2u)) ? 3u : 0u;
    }
    if (b0 == 0xEDu) {
        if (pos + 2u >= n) return 0u;
        const auto b1 = static_cast<unsigned char>(input[pos + 1u]);
        return (b1 >= 0x80u && b1 <= 0x9Fu && is_cont(pos + 2u)) ? 3u : 0u;
    }
    if (b0 == 0xF0u) {
        if (pos + 3u >= n) return 0u;
        const auto b1 = static_cast<unsigned char>(input[pos + 1u]);
        return (b1 >= 0x90u && b1 <= 0xBFu && is_cont(pos + 2u) && is_cont(pos + 3u)) ? 4u : 0u;
    }
    if (b0 >= 0xF1u && b0 <= 0xF3u) {
        return (is_cont(pos + 1u) && is_cont(pos + 2u) && is_cont(pos + 3u)) ? 4u : 0u;
    }
    if (b0 == 0xF4u) {
        if (pos + 3u >= n) return 0u;
        const auto b1 = static_cast<unsigned char>(input[pos + 1u]);
        return (b1 >= 0x80u && b1 <= 0x8Fu && is_cont(pos + 2u) && is_cont(pos + 3u)) ? 4u : 0u;
    }
    return 0u;
}

inline std::size_t maximal_invalid_subpart_len(std::string_view input, std::size_t pos) noexcept {
    const std::size_t n = input.size();
    const auto b0 = static_cast<unsigned char>(input[pos]);
    auto is_cont = [&](std::size_t idx) noexcept -> bool {
        if (idx >= n) return false;
        const auto c = static_cast<unsigned char>(input[idx]);
        return c >= 0x80u && c <= 0xBFu;
    };
    if (b0 >= 0xC2u && b0 <= 0xDFu) {
        return 1u;
    }
    if (b0 == 0xE0u) {
        if (pos + 1u < n) {
            const auto b1 = static_cast<unsigned char>(input[pos + 1u]);
            if (b1 >= 0xA0u && b1 <= 0xBFu) return 2u;
        }
        return 1u;
    }
    if ((b0 >= 0xE1u && b0 <= 0xECu) || (b0 >= 0xEEu && b0 <= 0xEFu)) {
        return is_cont(pos + 1u) ? 2u : 1u;
    }
    if (b0 == 0xEDu) {
        if (pos + 1u < n) {
            const auto b1 = static_cast<unsigned char>(input[pos + 1u]);
            if (b1 >= 0x80u && b1 <= 0x9Fu) return 2u;
        }
        return 1u;
    }
    if (b0 == 0xF0u) {
        if (pos + 1u < n) {
            const auto b1 = static_cast<unsigned char>(input[pos + 1u]);
            if (b1 >= 0x90u && b1 <= 0xBFu) {
                return is_cont(pos + 2u) ? 3u : 2u;
            }
        }
        return 1u;
    }
    if (b0 >= 0xF1u && b0 <= 0xF3u) {
        if (is_cont(pos + 1u)) {
            return is_cont(pos + 2u) ? 3u : 2u;
        }
        return 1u;
    }
    if (b0 == 0xF4u) {
        if (pos + 1u < n) {
            const auto b1 = static_cast<unsigned char>(input[pos + 1u]);
            if (b1 >= 0x80u && b1 <= 0x8Fu) {
                return is_cont(pos + 2u) ? 3u : 2u;
            }
        }
        return 1u;
    }
    return 1u;
}

inline std::string escape_string(std::string_view input) {
    std::string out;
    out.reserve(input.size() + 2u);
    out.push_back('"');
    static constexpr char kHex[] = "0123456789abcdef";
    std::size_t i = 0;
    while (i < input.size()) {
        const auto c = static_cast<unsigned char>(input[i]);
        if (c < 0x80u) {
            switch (c) {
                case '"': out += "\\\""; break;
                case '\\': out += "\\\\"; break;
                case '\b': out += "\\b"; break;
                case '\f': out += "\\f"; break;
                case '\n': out += "\\n"; break;
                case '\r': out += "\\r"; break;
                case '\t': out += "\\t"; break;
                default:
                    if (c < 0x20u) {
                        out += "\\u00";
                        out.push_back(kHex[(c >> 4) & 0x0fu]);
                        out.push_back(kHex[c & 0x0fu]);
                    } else {
                        out.push_back(static_cast<char>(c));
                    }
                    break;
            }
            ++i;
            continue;
        }
        const std::size_t valid = valid_utf8_len(input, i);
        if (valid > 0u) {
            out.append(input.data() + i, valid);
            i += valid;
        } else {
            append_replacement_char(out);
            i += maximal_invalid_subpart_len(input, i);
        }
    }
    out.push_back('"');
    return out;
}

inline std::optional<std::uint64_t> parse_u64_decimal(std::string_view text) noexcept {
    if (text.empty() || text.size() > 20u) return std::nullopt;
    for (char c : text) {
        if (c < '0' || c > '9') return std::nullopt;
    }
    std::uint64_t value = 0;
    const char* begin = text.data();
    const char* end = text.data() + text.size();
    const auto result = std::from_chars(begin, end, value);
    if (result.ec != std::errc{} || result.ptr != end) return std::nullopt;
    return value;
}

class Parser {
public:
    explicit Parser(std::string_view text) : text_(text) {}

    std::optional<Value> parse_document() {
        try {
            skip_ws();
            Value root = parse_value(0);
            skip_ws();
            if (pos_ != text_.size()) return std::nullopt;
            return root;
        } catch (...) {
            return std::nullopt;
        }
    }

private:
    static constexpr int kMaxDepth = 16;

    std::string_view text_;
    std::size_t pos_ = 0;

    [[noreturn]] void fail() const {
        throw std::runtime_error("invalid json");
    }

    void skip_ws() noexcept {
        while (pos_ < text_.size()) {
            const char c = text_[pos_];
            if (c != ' ' && c != '\t' && c != '\r' && c != '\n') break;
            ++pos_;
        }
    }

    void expect(char ch) {
        if (pos_ >= text_.size() || text_[pos_] != ch) fail();
        ++pos_;
    }

    bool consume(std::string_view literal) noexcept {
        if (text_.substr(pos_, literal.size()) != literal) return false;
        pos_ += literal.size();
        return true;
    }

    unsigned parse_hex4() {
        if (pos_ + 4u > text_.size()) fail();
        unsigned value = 0;
        for (int i = 0; i < 4; ++i) {
            const char c = text_[pos_++];
            value <<= 4;
            if (c >= '0' && c <= '9') value |= static_cast<unsigned>(c - '0');
            else if (c >= 'a' && c <= 'f') value |= static_cast<unsigned>(c - 'a' + 10);
            else if (c >= 'A' && c <= 'F') value |= static_cast<unsigned>(c - 'A' + 10);
            else fail();
        }
        return value;
    }

    static void append_utf8(std::string& out, std::uint32_t code) {
        if (code < 0x80u) {
            out.push_back(static_cast<char>(code));
        } else if (code < 0x800u) {
            out.push_back(static_cast<char>(0xC0u | (code >> 6)));
            out.push_back(static_cast<char>(0x80u | (code & 0x3Fu)));
        } else if (code < 0x10000u) {
            out.push_back(static_cast<char>(0xE0u | (code >> 12)));
            out.push_back(static_cast<char>(0x80u | ((code >> 6) & 0x3Fu)));
            out.push_back(static_cast<char>(0x80u | (code & 0x3Fu)));
        } else {
            out.push_back(static_cast<char>(0xF0u | (code >> 18)));
            out.push_back(static_cast<char>(0x80u | ((code >> 12) & 0x3Fu)));
            out.push_back(static_cast<char>(0x80u | ((code >> 6) & 0x3Fu)));
            out.push_back(static_cast<char>(0x80u | (code & 0x3Fu)));
        }
    }

    std::string parse_string() {
        expect('"');
        std::string out;
        while (pos_ < text_.size()) {
            const unsigned char c = static_cast<unsigned char>(text_[pos_++]);
            if (c == '"') return out;
            if (c < 0x20u) fail();
            if (c != '\\') {
                if (c < 0x80u) {
                    out.push_back(static_cast<char>(c));
                } else {
                    const std::size_t start = pos_ - 1u;
                    const std::size_t len = valid_utf8_len(text_, start);
                    if (len == 0u) fail();
                    out.append(text_.data() + start, len);
                    pos_ = start + len;
                }
                continue;
            }
            if (pos_ >= text_.size()) fail();
            const char esc = text_[pos_++];
            switch (esc) {
                case '"': out.push_back('"'); break;
                case '\\': out.push_back('\\'); break;
                case '/': out.push_back('/'); break;
                case 'b': out.push_back('\b'); break;
                case 'f': out.push_back('\f'); break;
                case 'n': out.push_back('\n'); break;
                case 'r': out.push_back('\r'); break;
                case 't': out.push_back('\t'); break;
                case 'u': {
                    const std::uint32_t unit1 = parse_hex4();
                    if (unit1 >= 0xD800u && unit1 <= 0xDBFFu) {
                        if (pos_ + 2u > text_.size() || text_[pos_] != '\\' || text_[pos_ + 1u] != 'u') {
                            fail();
                        }
                        pos_ += 2u;
                        const std::uint32_t unit2 = parse_hex4();
                        if (unit2 < 0xDC00u || unit2 > 0xDFFFu) {
                            fail();
                        }
                        const std::uint32_t codepoint =
                            0x10000u + (((unit1 - 0xD800u) << 10) | (unit2 - 0xDC00u));
                        append_utf8(out, codepoint);
                    } else if (unit1 >= 0xDC00u && unit1 <= 0xDFFFu) {
                        fail();
                    } else {
                        append_utf8(out, unit1);
                    }
                    break;
                }
                default: fail();
            }
        }
        fail();
    }

    Value parse_number() {
        const std::size_t start = pos_;
        if (pos_ < text_.size() && text_[pos_] == '-') ++pos_;
        if (pos_ >= text_.size() || !std::isdigit(static_cast<unsigned char>(text_[pos_]))) fail();
        if (text_[pos_] == '0') {
            ++pos_;
        } else {
            while (pos_ < text_.size() && std::isdigit(static_cast<unsigned char>(text_[pos_]))) ++pos_;
        }
        bool is_float = false;
        if (pos_ < text_.size() && text_[pos_] == '.') {
            is_float = true;
            ++pos_;
            if (pos_ >= text_.size() || !std::isdigit(static_cast<unsigned char>(text_[pos_]))) fail();
            while (pos_ < text_.size() && std::isdigit(static_cast<unsigned char>(text_[pos_]))) ++pos_;
        }
        if (pos_ < text_.size() && (text_[pos_] == 'e' || text_[pos_] == 'E')) {
            is_float = true;
            ++pos_;
            if (pos_ < text_.size() && (text_[pos_] == '+' || text_[pos_] == '-')) ++pos_;
            if (pos_ >= text_.size() || !std::isdigit(static_cast<unsigned char>(text_[pos_]))) fail();
            while (pos_ < text_.size() && std::isdigit(static_cast<unsigned char>(text_[pos_]))) ++pos_;
        }

        const std::string_view token = text_.substr(start, pos_ - start);
        if (!is_float) {
            std::int64_t ival = 0;
            const auto res = std::from_chars(token.data(), token.data() + token.size(), ival);
            if (res.ec == std::errc{} && res.ptr == token.data() + token.size()) {
                return Value(ival, std::string(token));
            }
        }
        double dval = 0.0;
#if !defined(__ANDROID__) && !defined(__APPLE__)
        const auto res = std::from_chars(token.data(), token.data() + token.size(), dval);
        if (res.ec != std::errc{} || res.ptr != token.data() + token.size() || !std::isfinite(dval)) fail();
#else
        std::istringstream iss{std::string(token)};
        iss.imbue(std::locale::classic());
        if (!(iss >> dval) || !iss.eof() || !std::isfinite(dval)) fail();
#endif
        return Value(dval, std::string(token));
    }

    Value parse_object(int depth) {
        if (depth >= kMaxDepth) fail();
        expect('{');
        Value::Object obj;
        skip_ws();
        if (pos_ < text_.size() && text_[pos_] == '}') {
            ++pos_;
            return Value(std::move(obj));
        }
        while (true) {
            skip_ws();
            std::string key = parse_string();
            skip_ws();
            expect(':');
            skip_ws();
            obj.entries.emplace_back(std::move(key), parse_value(depth + 1));
            skip_ws();
            if (pos_ >= text_.size()) fail();
            const char c = text_[pos_++];
            if (c == '}') return Value(std::move(obj));
            if (c != ',') fail();
        }
    }

    Value parse_array(int depth) {
        if (depth >= kMaxDepth) fail();
        expect('[');
        Value::Array arr;
        skip_ws();
        if (pos_ < text_.size() && text_[pos_] == ']') {
            ++pos_;
            return Value(std::move(arr));
        }
        while (true) {
            skip_ws();
            arr.items.push_back(parse_value(depth + 1));
            skip_ws();
            if (pos_ >= text_.size()) fail();
            const char c = text_[pos_++];
            if (c == ']') return Value(std::move(arr));
            if (c != ',') fail();
        }
    }

    Value parse_value(int depth) {
        if (pos_ >= text_.size()) fail();
        switch (text_[pos_]) {
            case '{': return parse_object(depth);
            case '[': return parse_array(depth);
            case '"': return Value(parse_string());
            case 't':
                if (!consume("true")) fail();
                return Value(true);
            case 'f':
                if (!consume("false")) fail();
                return Value(false);
            case 'n':
                if (!consume("null")) fail();
                return Value(nullptr);
            default:
                return parse_number();
        }
    }
};

inline std::optional<Value> parse(std::string_view text) {
    return Parser(text).parse_document();
}

}
