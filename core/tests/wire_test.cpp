#include "json_lite.hpp"
#include "lighthop/wire.hpp"

#include <algorithm>
#include <array>
#include <charconv>
#include <cstdint>
#include <cstdio>
#include <fstream>
#include <sstream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

namespace {

int failures = 0;
int checks = 0;

void expect(bool condition, const std::string& context, const char* expression, const char* file, int line) {
    ++checks;
    if (!condition) {
        ++failures;
        std::fprintf(stderr, "FAIL %s:%d [%s]: %s\n", file, line, context.c_str(), expression);
    }
}

}

#define CHECK(expression) expect((expression), "global", #expression, __FILE__, __LINE__)

namespace {

using lighthop::wire::DatagramKind;
using lighthop::wire::Frame;
using lighthop::wire::Header;
using lighthop::wire::MessageType;
using lighthop::wire::WireError;

struct Vector {
    std::string name;
    std::string kind;
    std::uint8_t type = 0;
    std::string type_name;
    std::string session_tag;
    std::uint32_t key_id = 0;
    std::string tx_seq;
    std::string payload_hex;
    std::string frame_hex;
    std::string datagram_hex;
    std::string classify;
    std::string reason;
};

std::vector<std::uint8_t> from_hex(const std::string& hex) {
    if (hex.size() % 2 != 0) throw std::runtime_error("odd-length hex string");
    const auto nibble = [](char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        throw std::runtime_error("invalid hex digit");
    };
    std::vector<std::uint8_t> out;
    out.reserve(hex.size() / 2);
    for (std::size_t i = 0; i < hex.size(); i += 2) {
        out.push_back(static_cast<std::uint8_t>((nibble(hex[i]) << 4) | nibble(hex[i + 1])));
    }
    return out;
}

std::string to_hex(const std::vector<std::uint8_t>& bytes) {
    static constexpr char digits[] = "0123456789abcdef";
    std::string out;
    out.reserve(bytes.size() * 2);
    for (const auto byte : bytes) {
        out.push_back(digits[(byte >> 4) & 0x0f]);
        out.push_back(digits[byte & 0x0f]);
    }
    return out;
}

std::uint64_t parse_tx_seq(const std::string& text) {
    if (text.empty() || text.front() < '0' || text.front() > '9') {
        throw std::runtime_error("invalid tx_seq: " + text);
    }
    std::uint64_t value = 0;
    const char* begin = text.data();
    const char* end = begin + text.size();
    const auto [ptr, ec] = std::from_chars(begin, end, value, 10);
    if (ec != std::errc{} || ptr != end) {
        throw std::runtime_error("invalid tx_seq: " + text);
    }
    return value;
}

std::string string_field(const json_lite::Value& object, const char* key) {
    const auto* value = object.find(key);
    return value == nullptr ? std::string{} : value->as_string();
}

double number_field(const json_lite::Value& object, const char* key) {
    const auto* value = object.find(key);
    return value == nullptr ? 0.0 : value->as_number();
}

Vector read_vector(const json_lite::Value& value) {
    Vector vector;
    vector.name = string_field(value, "name");
    vector.kind = string_field(value, "kind");
    vector.type = static_cast<std::uint8_t>(number_field(value, "type"));
    vector.type_name = string_field(value, "type_name");
    vector.session_tag = string_field(value, "session_tag");
    vector.key_id = static_cast<std::uint32_t>(number_field(value, "key_id"));
    vector.tx_seq = string_field(value, "tx_seq");
    vector.payload_hex = string_field(value, "payload_hex");
    vector.frame_hex = string_field(value, "frame_hex");
    vector.datagram_hex = string_field(value, "datagram_hex");
    vector.classify = string_field(value, "classify");
    vector.reason = string_field(value, "reason");
    if (vector.name.empty()) throw std::runtime_error("vector is missing its name");
    return vector;
}

WireError expected_frame_error(const std::string& reason) {
    if (reason == "empty") return WireError::Empty;
    if (reason == "truncated_header") return WireError::FrameTooShort;
    if (reason == "bad_magic") return WireError::BadMagic;
    if (reason == "bad_version") return WireError::BadVersion;
    if (reason == "unknown_type") return WireError::UnknownType;
    if (reason == "zero_session_tag") return WireError::ZeroSessionTag;
    if (reason == "e2ee_key_id_zero" || reason == "nondata_key_id_nonzero") return WireError::BadKeyID;
    if (reason == "e2ee_tx_seq_zero" || reason == "nondata_tx_seq_nonzero") return WireError::BadTxSeq;
    if (reason == "e2ee_payload_too_short" || reason == "nondata_payload_empty") return WireError::BadPayloadLength;
    if (reason == "frame_too_large") return WireError::FrameTooLarge;
    return WireError::Ok;
}

#define VECTOR_CHECK(expression) expect((expression), name, #expression, __FILE__, __LINE__)

void test_frame_vector(const Vector& vector) {
    const std::string name = vector.name;
    const auto tag_bytes = from_hex(vector.session_tag);
    VECTOR_CHECK(tag_bytes.size() == 16);
    if (tag_bytes.size() != 16) return;

    Header header;
    header.type = static_cast<MessageType>(vector.type);
    std::copy(tag_bytes.begin(), tag_bytes.end(), header.session_tag.begin());
    header.key_id = vector.key_id;
    header.tx_seq = parse_tx_seq(vector.tx_seq);

    VECTOR_CHECK(std::string_view(lighthop::wire::message_type_name(header.type)) == vector.type_name);

    Frame frame;
    frame.header = header;
    frame.payload = from_hex(vector.payload_hex);
    std::vector<std::uint8_t> encoded;
    VECTOR_CHECK(lighthop::wire::encode_frame(frame, encoded) == WireError::Ok);
    VECTOR_CHECK(to_hex(encoded) == vector.frame_hex);

    const auto raw = from_hex(vector.frame_hex);
    Frame decoded;
    VECTOR_CHECK(lighthop::wire::decode_frame(raw, decoded) == WireError::Ok);
    VECTOR_CHECK(decoded.header.type == header.type);
    VECTOR_CHECK(decoded.header.session_tag == header.session_tag);
    VECTOR_CHECK(decoded.header.key_id == header.key_id);
    VECTOR_CHECK(decoded.header.tx_seq == header.tx_seq);
    VECTOR_CHECK(to_hex(decoded.payload) == vector.payload_hex);

    Header validated;
    VECTOR_CHECK(lighthop::wire::validate_frame(raw, &validated) == WireError::Ok);
    VECTOR_CHECK(validated.type == header.type);
    VECTOR_CHECK(validated.tx_seq == header.tx_seq);

    DatagramKind kind{};
    VECTOR_CHECK(lighthop::wire::classify_datagram(raw, kind) == WireError::Ok);
    VECTOR_CHECK(kind == DatagramKind::Lighthop);
}

void test_invalid_frame_vector(const Vector& vector) {
    const std::string name = vector.name;
    const auto raw = from_hex(vector.frame_hex);
    const auto expected = expected_frame_error(vector.reason);

    Header header;
    const auto validate_error = lighthop::wire::validate_frame(raw, &header);
    VECTOR_CHECK(validate_error != WireError::Ok);
    if (expected != WireError::Ok) VECTOR_CHECK(validate_error == expected);

    Frame frame;
    VECTOR_CHECK(lighthop::wire::decode_frame(raw, frame) != WireError::Ok);

    DatagramKind kind{};
    VECTOR_CHECK(lighthop::wire::classify_datagram(raw, kind) != WireError::Ok);
}

void test_datagram_vector(const Vector& vector) {
    const std::string name = vector.name;
    const auto raw = from_hex(vector.datagram_hex);
    DatagramKind kind{};
    const auto error = lighthop::wire::classify_datagram(raw, kind);
    if (vector.classify == "stun") {
        VECTOR_CHECK(error == WireError::Ok);
        VECTOR_CHECK(kind == DatagramKind::Stun);
    } else if (vector.classify == "lighthop") {
        VECTOR_CHECK(error == WireError::Ok);
        VECTOR_CHECK(kind == DatagramKind::Lighthop);
    } else if (vector.classify == "invalid_stun") {
        VECTOR_CHECK(error == WireError::InvalidStun);
    } else if (vector.classify == "invalid_frame") {
        VECTOR_CHECK(error != WireError::Ok);
        VECTOR_CHECK(error != WireError::InvalidStun);
    } else if (vector.classify == "empty") {
        VECTOR_CHECK(error == WireError::Empty);
    } else {
        VECTOR_CHECK(false);
    }
}

void test_constants() {
    CHECK(lighthop::wire::kHeaderBytes == 32);
    CHECK(lighthop::wire::kMaxFrameBytes == 1200);
    CHECK(lighthop::wire::kMaxPayloadBytes == 1168);
    CHECK(lighthop::wire::kAeadTagBytes == 16);
    CHECK(lighthop::wire::kMaxFrameBytes - lighthop::wire::kHeaderBytes == lighthop::wire::kMaxPayloadBytes);
}

void test_header_layout() {
    Header header;
    header.type = MessageType::E2eeData;
    for (std::size_t i = 0; i < header.session_tag.size(); ++i) {
        header.session_tag[i] = static_cast<std::uint8_t>(0x10u + i);
    }
    header.key_id = 0x01020304u;
    header.tx_seq = 0x0102030405060708ull;

    std::array<std::uint8_t, lighthop::wire::kHeaderBytes> bytes{};
    CHECK(lighthop::wire::encode_header(header, bytes) == WireError::Ok);
    CHECK(bytes[0] == 0x4c);
    CHECK(bytes[1] == 0x48);
    CHECK(bytes[2] == 0x01);
    CHECK(bytes[3] == 0x20);
    CHECK(bytes[4] == 0x10);
    CHECK(bytes[19] == 0x1f);
    CHECK(bytes[20] == 0x01);
    CHECK(bytes[21] == 0x02);
    CHECK(bytes[22] == 0x03);
    CHECK(bytes[23] == 0x04);
    CHECK(bytes[24] == 0x01);
    CHECK(bytes[31] == 0x08);

    Header decoded;
    CHECK(lighthop::wire::decode_header(bytes, decoded) == WireError::Ok);
    CHECK(decoded.type == header.type);
    CHECK(decoded.session_tag == header.session_tag);
    CHECK(decoded.key_id == header.key_id);
    CHECK(decoded.tx_seq == header.tx_seq);
}

void test_message_types() {
    const struct {
        std::uint8_t raw;
        const char* name;
    } types[] = {
        {0x01, "BindInit"},
        {0x02, "BindCookie"},
        {0x03, "BindProof"},
        {0x04, "BindAck"},
        {0x10, "HandshakeMsg1"},
        {0x11, "HandshakeMsg2"},
        {0x20, "E2eeData"},
    };
    for (const auto& entry : types) {
        CHECK(lighthop::wire::is_valid_message_type(entry.raw));
        CHECK(std::string_view(lighthop::wire::message_type_name(static_cast<MessageType>(entry.raw))) == entry.name);
    }
    constexpr std::array<std::uint8_t, 6> invalid_types{0x00u, 0x05u, 0x0fu, 0x12u, 0x21u, 0xffu};
    for (const std::uint8_t raw : invalid_types) {
        CHECK(!lighthop::wire::is_valid_message_type(raw));
    }
}

void test_parse_tx_seq() {
    CHECK(parse_tx_seq("0") == 0ull);
    CHECK(parse_tx_seq("1") == 1ull);
    CHECK(parse_tx_seq("9007199254740993") == 9007199254740993ull);
    CHECK(parse_tx_seq("18446744073709551615") == 18446744073709551615ull);
    const std::array<const char*, 6> invalid{"", "-1", "+1", " 1", "12a", "18446744073709551616"};
    for (const char* input : invalid) {
        bool threw = false;
        try {
            (void)parse_tx_seq(input);
        } catch (const std::runtime_error&) {
            threw = true;
        }
        CHECK(threw);
    }
}

}

int main(int argc, char** argv) {
    if (argc != 2) {
        std::fprintf(stderr, "usage: wire_test <path-to-wire-v1-vectors.json>\n");
        return 2;
    }
    try {
        std::ifstream input(argv[1], std::ios::binary);
        if (!input) {
            std::fprintf(stderr, "wire_test: cannot open %s\n", argv[1]);
            return 2;
        }
        std::ostringstream buffer;
        buffer << input.rdbuf();
        const auto document = json_lite::parse(buffer.str());
        CHECK(document.at("protocol").as_string() == "lighthop-wire-v1");
        CHECK(static_cast<std::size_t>(document.at("header_bytes").as_number()) == lighthop::wire::kHeaderBytes);
        CHECK(static_cast<std::size_t>(document.at("max_frame_bytes").as_number()) == lighthop::wire::kMaxFrameBytes);
        CHECK(static_cast<std::size_t>(document.at("max_payload_bytes").as_number()) == lighthop::wire::kMaxPayloadBytes);
        const auto& vectors = document.at("vectors").as_array().items;
        CHECK(!vectors.empty());

        std::size_t frame_count = 0;
        std::size_t invalid_count = 0;
        std::size_t datagram_count = 0;
        for (const auto& item : vectors) {
            const auto vector = read_vector(item);
            if (vector.kind == "frame") {
                ++frame_count;
                test_frame_vector(vector);
            } else if (vector.kind == "invalid_frame") {
                ++invalid_count;
                test_invalid_frame_vector(vector);
            } else if (vector.kind == "datagram") {
                ++datagram_count;
                test_datagram_vector(vector);
            } else {
                ++failures;
                std::fprintf(stderr, "FAIL unknown vector kind %s (%s)\n", vector.kind.c_str(), vector.name.c_str());
            }
        }
        CHECK(frame_count >= 7);
        CHECK(invalid_count > 0);
        CHECK(datagram_count > 0);

        test_constants();
        test_header_layout();
        test_message_types();
        test_parse_tx_seq();
    } catch (const std::exception& error) {
        std::fprintf(stderr, "wire_test: %s\n", error.what());
        return 1;
    }

    if (failures != 0) {
        std::fprintf(stderr, "wire_test: %d failure(s) across %d checks\n", failures, checks);
        return 1;
    }
    std::printf("wire_test: %d checks passed\n", checks);
    return 0;
}
