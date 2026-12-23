#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <vector>

namespace lighthop::wire {

inline constexpr std::size_t kHeaderBytes = 32;
inline constexpr std::size_t kMaxFrameBytes = 1200;
inline constexpr std::size_t kMaxPayloadBytes = 1168;
inline constexpr std::size_t kAeadTagBytes = 16;
inline constexpr std::uint8_t kVersion1 = 0x01;
inline constexpr std::size_t kStunHeaderBytes = 20;
inline constexpr std::uint32_t kStunMagicCookie = 0x2112A442u;

enum class MessageType : std::uint8_t {
    BindInit = 0x01,
    BindCookie = 0x02,
    BindProof = 0x03,
    BindAck = 0x04,
    HandshakeMsg1 = 0x10,
    HandshakeMsg2 = 0x11,
    E2eeData = 0x20,
};

const char* message_type_name(MessageType type) noexcept;
bool is_valid_message_type(std::uint8_t raw) noexcept;

enum class WireError : std::int32_t {
    Ok = 0,
    Empty,
    FrameTooShort,
    FrameTooLarge,
    BadMagic,
    BadVersion,
    UnknownType,
    ZeroSessionTag,
    BadKeyID,
    BadTxSeq,
    BadPayloadLength,
    InvalidStun,
};

const char* error_name(WireError error) noexcept;

struct Header {
    MessageType type = MessageType::BindInit;
    std::array<std::uint8_t, 16> session_tag{};
    std::uint32_t key_id = 0;
    std::uint64_t tx_seq = 0;
};

struct Frame {
    Header header;
    std::vector<std::uint8_t> payload;
};

enum class DatagramKind : std::uint8_t {
    Lighthop = 1,
    Stun = 2,
};

const char* datagram_kind_name(DatagramKind kind) noexcept;

WireError encode_header(const Header& header, std::span<std::uint8_t, kHeaderBytes> out) noexcept;
WireError encode_frame(const Frame& frame, std::vector<std::uint8_t>& out);
WireError decode_header(std::span<const std::uint8_t> bytes, Header& out) noexcept;
WireError validate_frame(std::span<const std::uint8_t> bytes, Header* out_header = nullptr) noexcept;
WireError decode_frame(std::span<const std::uint8_t> bytes, Frame& out);
WireError classify_datagram(std::span<const std::uint8_t> bytes, DatagramKind& out) noexcept;

}
