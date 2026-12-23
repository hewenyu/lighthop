// Package wire implements the Lighthop v1 outer frame and same-port STUN demux.
package wire

import (
	"encoding/binary"
	"errors"
	"fmt"
)

const (
	HeaderBytes          = 32
	MaxFrameBytes        = 1200
	MaxPayloadBytes      = 1168
	AEADTagBytes         = 16
	Version1        byte = 0x01

	stunHeaderBytes = 20
)

var (
	ErrEmpty            = errors.New("wire: empty datagram")
	ErrFrameTooShort    = errors.New("wire: frame shorter than the 32-byte header")
	ErrFrameTooLarge    = errors.New("wire: frame exceeds 1200 bytes")
	ErrBadMagic         = errors.New("wire: bad magic")
	ErrBadVersion       = errors.New("wire: unsupported version")
	ErrUnknownType      = errors.New("wire: unknown message type")
	ErrZeroSessionTag   = errors.New("wire: session_tag is all zero")
	ErrBadKeyID         = errors.New("wire: invalid key_id for message type")
	ErrBadTxSeq         = errors.New("wire: invalid tx_seq for message type")
	ErrBadPayloadLength = errors.New("wire: invalid payload length for message type")
	ErrInvalidStun      = errors.New("wire: invalid STUN datagram")
)

type MessageType uint8

const (
	TypeBindInit      MessageType = 0x01
	TypeBindCookie    MessageType = 0x02
	TypeBindProof     MessageType = 0x03
	TypeBindAck       MessageType = 0x04
	TypeHandshakeMsg1 MessageType = 0x10
	TypeHandshakeMsg2 MessageType = 0x11
	TypeE2eeData      MessageType = 0x20
)

func (t MessageType) Valid() bool {
	switch t {
	case TypeBindInit, TypeBindCookie, TypeBindProof, TypeBindAck,
		TypeHandshakeMsg1, TypeHandshakeMsg2, TypeE2eeData:
		return true
	default:
		return false
	}
}

func (t MessageType) String() string {
	switch t {
	case TypeBindInit:
		return "BindInit"
	case TypeBindCookie:
		return "BindCookie"
	case TypeBindProof:
		return "BindProof"
	case TypeBindAck:
		return "BindAck"
	case TypeHandshakeMsg1:
		return "HandshakeMsg1"
	case TypeHandshakeMsg2:
		return "HandshakeMsg2"
	case TypeE2eeData:
		return "E2eeData"
	default:
		return fmt.Sprintf("MessageType(0x%02x)", byte(t))
	}
}

type Header struct {
	Type       MessageType
	SessionTag [16]byte
	KeyID      uint32
	TxSeq      uint64
}

type Frame struct {
	Header  Header
	Payload []byte
}

type DatagramKind uint8

const (
	DatagramLighthop DatagramKind = iota + 1
	DatagramStun
)

func (k DatagramKind) String() string {
	switch k {
	case DatagramLighthop:
		return "Lighthop"
	case DatagramStun:
		return "STUN"
	default:
		return fmt.Sprintf("DatagramKind(%d)", k)
	}
}

func (h Header) validate() error {
	if !h.Type.Valid() {
		return ErrUnknownType
	}
	if h.SessionTag == ([16]byte{}) {
		return ErrZeroSessionTag
	}
	if h.Type == TypeE2eeData {
		if h.KeyID == 0 {
			return ErrBadKeyID
		}
		if h.TxSeq == 0 {
			return ErrBadTxSeq
		}
		return nil
	}
	if h.KeyID != 0 {
		return ErrBadKeyID
	}
	if h.TxSeq != 0 {
		return ErrBadTxSeq
	}
	return nil
}

func validatePayloadLength(t MessageType, payloadLen int) error {
	if payloadLen > MaxPayloadBytes {
		return ErrFrameTooLarge
	}
	if t == TypeE2eeData {
		if payloadLen < AEADTagBytes {
			return ErrBadPayloadLength
		}
		return nil
	}
	if payloadLen == 0 {
		return ErrBadPayloadLength
	}
	return nil
}

func EncodeHeader(h Header) ([HeaderBytes]byte, error) {
	var out [HeaderBytes]byte
	if err := h.validate(); err != nil {
		return out, err
	}
	out[0] = 0x4C
	out[1] = 0x48
	out[2] = Version1
	out[3] = byte(h.Type)
	copy(out[4:20], h.SessionTag[:])
	binary.BigEndian.PutUint32(out[20:24], h.KeyID)
	binary.BigEndian.PutUint64(out[24:32], h.TxSeq)
	return out, nil
}

func DecodeHeader(raw []byte) (Header, error) {
	var h Header
	if len(raw) < HeaderBytes {
		return h, ErrFrameTooShort
	}
	if raw[0] != 0x4C || raw[1] != 0x48 {
		return h, ErrBadMagic
	}
	if raw[2] != Version1 {
		return h, ErrBadVersion
	}
	h.Type = MessageType(raw[3])
	copy(h.SessionTag[:], raw[4:20])
	h.KeyID = binary.BigEndian.Uint32(raw[20:24])
	h.TxSeq = binary.BigEndian.Uint64(raw[24:32])
	if err := h.validate(); err != nil {
		return Header{}, err
	}
	return h, nil
}

func EncodeFrame(frame Frame) ([]byte, error) {
	if err := frame.Header.validate(); err != nil {
		return nil, err
	}
	if len(frame.Payload) > MaxPayloadBytes {
		return nil, ErrFrameTooLarge
	}
	if err := validatePayloadLength(frame.Header.Type, len(frame.Payload)); err != nil {
		return nil, err
	}
	header, err := EncodeHeader(frame.Header)
	if err != nil {
		return nil, err
	}
	out := make([]byte, HeaderBytes+len(frame.Payload))
	copy(out[:HeaderBytes], header[:])
	copy(out[HeaderBytes:], frame.Payload)
	return out, nil
}

func ValidateFrame(raw []byte) (Header, error) {
	var h Header
	if len(raw) == 0 {
		return h, ErrEmpty
	}
	if len(raw) < HeaderBytes {
		return h, ErrFrameTooShort
	}
	if len(raw) > MaxFrameBytes {
		return h, ErrFrameTooLarge
	}
	h, err := DecodeHeader(raw)
	if err != nil {
		return Header{}, err
	}
	if err := validatePayloadLength(h.Type, len(raw)-HeaderBytes); err != nil {
		return Header{}, err
	}
	return h, nil
}

func DecodeFrame(raw []byte) (Frame, error) {
	h, err := ValidateFrame(raw)
	if err != nil {
		return Frame{}, err
	}
	payload := make([]byte, len(raw)-HeaderBytes)
	copy(payload, raw[HeaderBytes:])
	return Frame{Header: h, Payload: payload}, nil
}

func validateStun(raw []byte) error {
	if len(raw) < stunHeaderBytes {
		return ErrInvalidStun
	}
	if binary.BigEndian.Uint32(raw[4:8]) != 0x2112A442 {
		return ErrInvalidStun
	}
	msgLen := int(binary.BigEndian.Uint16(raw[2:4]))
	if msgLen%4 != 0 || stunHeaderBytes+msgLen != len(raw) {
		return ErrInvalidStun
	}
	pos := stunHeaderBytes
	for pos < len(raw) {
		if len(raw)-pos < 4 {
			return ErrInvalidStun
		}
		attrLen := int(binary.BigEndian.Uint16(raw[pos+2 : pos+4]))
		padded := (attrLen + 3) &^ 3
		if pos+4+attrLen > len(raw) || pos+4+padded > len(raw) {
			return ErrInvalidStun
		}
		pos += 4 + padded
	}
	if pos != len(raw) {
		return ErrInvalidStun
	}
	return nil
}

func ClassifyDatagram(raw []byte) (DatagramKind, error) {
	if len(raw) == 0 {
		return 0, ErrEmpty
	}
	if raw[0]&0xC0 == 0x00 {
		if err := validateStun(raw); err != nil {
			return 0, err
		}
		return DatagramStun, nil
	}
	if _, err := ValidateFrame(raw); err != nil {
		return 0, err
	}
	return DatagramLighthop, nil
}
