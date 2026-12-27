#pragma once

#include <cstddef>
#include <cstdlib>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <variant>
#include <vector>

namespace json_lite {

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
    explicit Value(double value) : data_(value) {}
    explicit Value(std::string value) : data_(std::move(value)) {}
    explicit Value(Array value) : data_(std::move(value)) {}
    explicit Value(Object value) : data_(std::move(value)) {}

    bool is_bool() const { return std::holds_alternative<bool>(data_); }
    bool is_string() const { return std::holds_alternative<std::string>(data_); }
    bool is_number() const { return std::holds_alternative<double>(data_); }
    bool is_object() const { return std::holds_alternative<Object>(data_); }
    bool is_array() const { return std::holds_alternative<Array>(data_); }

    const std::string& as_string() const {
        if (!is_string()) throw std::runtime_error("json: expected string");
        return std::get<std::string>(data_);
    }

    double as_number() const {
        if (!is_number()) throw std::runtime_error("json: expected number");
        return std::get<double>(data_);
    }

    const Array& as_array() const {
        if (!is_array()) throw std::runtime_error("json: expected array");
        return std::get<Array>(data_);
    }

    const Object& as_object() const {
        if (!is_object()) throw std::runtime_error("json: expected object");
        return std::get<Object>(data_);
    }

    const Value* find(const std::string& key) const {
        if (!is_object()) return nullptr;
        for (const auto& entry : as_object().entries) {
            if (entry.first == key) return &entry.second;
        }
        return nullptr;
    }

    const Value& at(const std::string& key) const {
        const Value* value = find(key);
        if (value == nullptr) throw std::runtime_error("json: missing key " + key);
        return *value;
    }

private:
    std::variant<std::nullptr_t, bool, double, std::string, Array, Object> data_;
};

class Parser {
public:
    explicit Parser(std::string text) : text_(std::move(text)) {}

    Value parse_document() {
        skip_whitespace();
        Value value = parse_value();
        skip_whitespace();
        if (position_ != text_.size()) fail("trailing characters");
        return value;
    }

private:
    std::string text_;
    std::size_t position_ = 0;

    [[noreturn]] void fail(const char* message) const {
        throw std::runtime_error(std::string("json: ") + message + " at offset " + std::to_string(position_));
    }

    void skip_whitespace() {
        while (position_ < text_.size()) {
            const char c = text_[position_];
            if (c != ' ' && c != '\t' && c != '\n' && c != '\r') break;
            ++position_;
        }
    }

    void require(char expected) {
        if (position_ >= text_.size() || text_[position_] != expected) {
            fail("unexpected character");
        }
        ++position_;
    }

    bool consume_literal(std::string_view literal) {
        if (text_.compare(position_, literal.size(), literal) != 0) return false;
        position_ += literal.size();
        return true;
    }

    unsigned parse_hex4() {
        if (position_ + 4 > text_.size()) fail("truncated unicode escape");
        unsigned code = 0;
        for (int i = 0; i < 4; ++i) {
            const char digit = text_[position_++];
            code <<= 4;
            if (digit >= '0' && digit <= '9') code |= static_cast<unsigned>(digit - '0');
            else if (digit >= 'a' && digit <= 'f') code |= static_cast<unsigned>(digit - 'a' + 10);
            else if (digit >= 'A' && digit <= 'F') code |= static_cast<unsigned>(digit - 'A' + 10);
            else fail("invalid unicode escape");
        }
        return code;
    }

    static void append_utf8(std::string& out, unsigned code) {
        if (code < 0x80u) {
            out.push_back(static_cast<char>(code));
        } else if (code < 0x800u) {
            out.push_back(static_cast<char>(0xC0u | (code >> 6)));
            out.push_back(static_cast<char>(0x80u | (code & 0x3Fu)));
        } else {
            out.push_back(static_cast<char>(0xE0u | (code >> 12)));
            out.push_back(static_cast<char>(0x80u | ((code >> 6) & 0x3Fu)));
            out.push_back(static_cast<char>(0x80u | (code & 0x3Fu)));
        }
    }

    std::string parse_string() {
        require('"');
        std::string out;
        while (true) {
            if (position_ >= text_.size()) fail("unterminated string");
            const char c = text_[position_++];
            if (c == '"') return out;
            if (c != '\\') {
                out.push_back(c);
                continue;
            }
            if (position_ >= text_.size()) fail("unterminated escape");
            const char escape = text_[position_++];
            switch (escape) {
                case '"': out.push_back('"'); break;
                case '\\': out.push_back('\\'); break;
                case '/': out.push_back('/'); break;
                case 'b': out.push_back('\b'); break;
                case 'f': out.push_back('\f'); break;
                case 'n': out.push_back('\n'); break;
                case 'r': out.push_back('\r'); break;
                case 't': out.push_back('\t'); break;
                case 'u': append_utf8(out, parse_hex4()); break;
                default: fail("unknown escape");
            }
        }
    }

    double parse_number() {
        const char* start = text_.c_str() + position_;
        char* end = nullptr;
        const double value = std::strtod(start, &end);
        if (end == start) fail("invalid number");
        position_ = static_cast<std::size_t>(end - text_.c_str());
        return value;
    }

    Value parse_object() {
        require('{');
        Value::Object object;
        skip_whitespace();
        if (position_ < text_.size() && text_[position_] == '}') {
            ++position_;
            return Value(std::move(object));
        }
        while (true) {
            skip_whitespace();
            std::string key = parse_string();
            skip_whitespace();
            require(':');
            skip_whitespace();
            object.entries.emplace_back(std::move(key), parse_value());
            skip_whitespace();
            if (position_ >= text_.size()) fail("unterminated object");
            const char c = text_[position_++];
            if (c == '}') return Value(std::move(object));
            if (c != ',') fail("expected ',' or '}'");
        }
    }

    Value parse_array() {
        require('[');
        Value::Array array;
        skip_whitespace();
        if (position_ < text_.size() && text_[position_] == ']') {
            ++position_;
            return Value(std::move(array));
        }
        while (true) {
            skip_whitespace();
            array.items.push_back(parse_value());
            skip_whitespace();
            if (position_ >= text_.size()) fail("unterminated array");
            const char c = text_[position_++];
            if (c == ']') return Value(std::move(array));
            if (c != ',') fail("expected ',' or ']'");
        }
    }

    Value parse_value() {
        if (position_ >= text_.size()) fail("unexpected end of input");
        switch (text_[position_]) {
            case '{': return parse_object();
            case '[': return parse_array();
            case '"': return Value(parse_string());
            case 't':
                if (!consume_literal("true")) fail("invalid literal");
                return Value(true);
            case 'f':
                if (!consume_literal("false")) fail("invalid literal");
                return Value(false);
            case 'n':
                if (!consume_literal("null")) fail("invalid literal");
                return Value(nullptr);
            default: return Value(parse_number());
        }
    }
};

inline Value parse(std::string text) {
    return Parser(std::move(text)).parse_document();
}

}
