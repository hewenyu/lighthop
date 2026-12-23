#include "lighthop/wire.hpp"

#include <cstddef>
#include <cstdint>
#include <utility>

namespace lighthop::wire {
namespace {

bool all_zero(const std::array<std::uint8_t, 16>& tag) noexcept {
    for (const auto byte : tag) {
        if (byte != 0) return false;
    }
    return true;
}

bool valid_type(std::uint8_t raw) noexcept {
    switch (raw) {
        case 0x01:
        case 0x02:
        case 0x03:
        case 0x04:
        case 0x10:
        case 0x11:
        case 0x20:
            return true;
        default:
            return false;
    }
}

WireError validate_header_fields(const Header& header) noexcept {
    if (!valid_type(static_cast<std::uint8_t>(header.type))) return WireError::UnknownType;
    if (all_zero(header.session_tag)) return WireError::ZeroSessionTag;
    if (header.type == MessageType::E2eeData) {
        if (header.key_id == 0) return WireError::BadKeyID;
        if (header.tx_seq == 0) return WireError::BadTxSeq;
        return WireError::Ok;
    }
    if (header.key_id != 0) return WireError::BadKeyID;
    if (header.tx_seq != 0) return WireError::BadTxSeq;
    return WireError::Ok;
}

WireError validate_payload_length(MessageType type, std::size_t payload_bytes) noexcept {
    if (payload_bytes > kMaxPayloadBytes) return WireError::FrameTooLarge;
    if (type == MessageType::E2eeData) {
        if (payload_bytes < kAeadTagBytes) return WireError::BadPayloadLength;
        return WireError::Ok;
    }
    if (payload_bytes == 0) return WireError::BadPayloadLength;
    return WireError::Ok;
}

std::uint16_t read_be16(std::span<const std::uint8_t> bytes, std::size_t offset) noexcept {
    return static_cast<std::uint16_t>((static_cast<std::uint16_t>(bytes[offset]) << 8) |
                                      static_cast<std::uint16_t>(bytes[offset + 1]));
}

std::uint32_t read_be32(std::span<const std::uint8_t> bytes, std::size_t offset) noexcept {
    return (static_cast<std::uint32_t>(bytes[offset]) << 24) |
           (static_cast<std::uint32_t>(bytes[offset + 1]) << 16) |
           (static_cast<std::uint32_t>(bytes[offset + 2]) << 8) |
           static_cast<std::uint32_t>(bytes[offset + 3]);
}

std::uint64_t read_be64(std::span<const std::uint8_t> bytes, std::size_t offset) noexcept {
    std::uint64_t value = 0;
    for (std::size_t i = 0; i < 8; ++i) {
        value = (value << 8) | static_cast<std::uint64_t>(bytes[offset + i]);
    }
    return value;
}

void write_be32(std::span<std::uint8_t> bytes, std::size_t offset, std::uint32_t value) noexcept {
    bytes[offset] = static_cast<std::uint8_t>((value >> 24) & 0xffu);
    bytes[offset + 1] = static_cast<std::uint8_t>((value >> 16) & 0xffu);
    bytes[offset + 2] = static_cast<std::uint8_t>((value >> 8) & 0xffu);
    bytes[offset + 3] = static_cast<std::uint8_t>(value & 0xffu);
}

void write_be64(std::span<std::uint8_t> bytes, std::size_t offset, std::uint64_t value) noexcept {
    for (std::size_t i = 0; i < 8; ++i) {
        bytes[offset + i] = static_cast<std::uint8_t>((value >> (56u - 8u * i)) & 0xffu);
    }
}

WireError validate_stun(std::span<const std::uint8_t> bytes) noexcept {
    if (bytes.size() < kStunHeaderBytes) return WireError::InvalidStun;
    if (read_be32(bytes, 4) != kStunMagicCookie) return WireError::InvalidStun;
    const std::size_t message_length = read_be16(bytes, 2);
    if (message_length % 4 != 0) return WireError::InvalidStun;
    if (kStunHeaderBytes + message_length != bytes.size()) return WireError::InvalidStun;
    std::size_t position = kStunHeaderBytes;
    while (position < bytes.size()) {
        if (bytes.size() - position < 4) return WireError::InvalidStun;
        const std::size_t attribute_length = read_be16(bytes, position + 2);
        const std::size_t padded_length = (attribute_length + 3u) & ~std::size_t{3u};
        if (position + 4u + attribute_length > bytes.size()) return WireError::InvalidStun;
        if (position + 4u + padded_length > bytes.size()) return WireError::InvalidStun;
        position += 4u + padded_length;
    }
    return position == bytes.size() ? WireError::Ok : WireError::InvalidStun;
}

}

const char* message_type_name(MessageType type) noexcept {
    switch (type) {
        case MessageType::BindInit:
            return "BindInit";
        case MessageType::BindCookie:
            return "BindCookie";
        case MessageType::BindProof:
            return "BindProof";
        case MessageType::BindAck:
            return "BindAck";
        case MessageType::HandshakeMsg1:
            return "HandshakeMsg1";
        case MessageType::HandshakeMsg2:
            return "HandshakeMsg2";
        case MessageType::E2eeData:
            return "E2eeData";
    }
    return "Unknown";
}

bool is_valid_message_type(std::uint8_t raw) noexcept {
    return valid_type(raw);
}

const char* error_name(WireError error) noexcept {
    switch (error) {
        case WireError::Ok:
            return "ok";
        case WireError::Empty:
            return "empty";
        case WireError::FrameTooShort:
            return "frame_too_short";
        case WireError::FrameTooLarge:
            return "frame_too_large";
        case WireError::BadMagic:
            return "bad_magic";
        case WireError::BadVersion:
            return "bad_version";
        case WireError::UnknownType:
            return "unknown_type";
        case WireError::ZeroSessionTag:
            return "zero_session_tag";
        case WireError::BadKeyID:
            return "bad_key_id";
        case WireError::BadTxSeq:
            return "bad_tx_seq";
        case WireError::BadPayloadLength:
            return "bad_payload_length";
        case WireError::InvalidStun:
            return "invalid_stun";
    }
    return "unknown";
}

const char* datagram_kind_name(DatagramKind kind) noexcept {
    switch (kind) {
        case DatagramKind::Lighthop:
            return "Lighthop";
        case DatagramKind::Stun:
            return "STUN";
    }
    return "Unknown";
}

WireError encode_header(const Header& header, std::span<std::uint8_t, kHeaderBytes> out) noexcept {
    const auto error = validate_header_fields(header);
    if (error != WireError::Ok) return error;
    out[0] = 0x4C;
    out[1] = 0x48;
    out[2] = kVersion1;
    out[3] = static_cast<std::uint8_t>(header.type);
    for (std::size_t i = 0; i < header.session_tag.size(); ++i) {
        out[4 + i] = header.session_tag[i];
    }
    write_be32(out, 20, header.key_id);
    write_be64(out, 24, header.tx_seq);
    return WireError::Ok;
}

WireError encode_frame(const Frame& frame, std::vector<std::uint8_t>& out) {
    const auto header_error = validate_header_fields(frame.header);
    if (header_error != WireError::Ok) return header_error;
    if (frame.payload.size() > kMaxPayloadBytes) return WireError::FrameTooLarge;
    const auto payload_error = validate_payload_length(frame.header.type, frame.payload.size());
    if (payload_error != WireError::Ok) return payload_error;
    std::array<std::uint8_t, kHeaderBytes> header_bytes{};
    const auto encode_error = encode_header(frame.header, header_bytes);
    if (encode_error != WireError::Ok) return encode_error;
    std::vector<std::uint8_t> encoded;
    encoded.reserve(kHeaderBytes + frame.payload.size());
    encoded.insert(encoded.end(), header_bytes.begin(), header_bytes.end());
    encoded.insert(encoded.end(), frame.payload.begin(), frame.payload.end());
    out = std::move(encoded);
    return WireError::Ok;
}

WireError decode_header(std::span<const std::uint8_t> bytes, Header& out) noexcept {
    if (bytes.size() < kHeaderBytes) return WireError::FrameTooShort;
    if (bytes[0] != 0x4C || bytes[1] != 0x48) return WireError::BadMagic;
    if (bytes[2] != kVersion1) return WireError::BadVersion;
    Header header;
    header.type = static_cast<MessageType>(bytes[3]);
    for (std::size_t i = 0; i < header.session_tag.size(); ++i) {
        header.session_tag[i] = bytes[4 + i];
    }
    header.key_id = read_be32(bytes, 20);
    header.tx_seq = read_be64(bytes, 24);
    const auto error = validate_header_fields(header);
    if (error != WireError::Ok) return error;
    out = header;
    return WireError::Ok;
}

WireError validate_frame(std::span<const std::uint8_t> bytes, Header* out_header) noexcept {
    if (bytes.empty()) return WireError::Empty;
    if (bytes.size() < kHeaderBytes) return WireError::FrameTooShort;
    if (bytes.size() > kMaxFrameBytes) return WireError::FrameTooLarge;
    Header header;
    const auto header_error = decode_header(bytes, header);
    if (header_error != WireError::Ok) return header_error;
    const auto payload_error = validate_payload_length(header.type, bytes.size() - kHeaderBytes);
    if (payload_error != WireError::Ok) return payload_error;
    if (out_header != nullptr) *out_header = header;
    return WireError::Ok;
}

WireError decode_frame(std::span<const std::uint8_t> bytes, Frame& out) {
    Header header;
    const auto error = validate_frame(bytes, &header);
    if (error != WireError::Ok) return error;
    Frame frame;
    frame.header = header;
    frame.payload.assign(bytes.begin() + static_cast<std::ptrdiff_t>(kHeaderBytes), bytes.end());
    out = std::move(frame);
    return WireError::Ok;
}

WireError classify_datagram(std::span<const std::uint8_t> bytes, DatagramKind& out) noexcept {
    if (bytes.empty()) return WireError::Empty;
    if ((bytes[0] & 0xC0u) == 0u) {
        const auto stun_error = validate_stun(bytes);
        if (stun_error != WireError::Ok) return stun_error;
        out = DatagramKind::Stun;
        return WireError::Ok;
    }
    const auto frame_error = validate_frame(bytes, nullptr);
    if (frame_error != WireError::Ok) return frame_error;
    out = DatagramKind::Lighthop;
    return WireError::Ok;
}

}
