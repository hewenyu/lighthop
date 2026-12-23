package wire

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"strconv"
	"testing"
)

type vectorFile struct {
	Protocol        string   `json:"protocol"`
	HeaderBytes     int      `json:"header_bytes"`
	MaxFrameBytes   int      `json:"max_frame_bytes"`
	MaxPayloadBytes int      `json:"max_payload_bytes"`
	Vectors         []vector `json:"vectors"`
}

type vector struct {
	Name        string `json:"name"`
	Kind        string `json:"kind"`
	Type        uint8  `json:"type"`
	TypeName    string `json:"type_name"`
	SessionTag  string `json:"session_tag"`
	KeyID       uint32 `json:"key_id"`
	TxSeq       string `json:"tx_seq"`
	PayloadHex  string `json:"payload_hex"`
	FrameHex    string `json:"frame_hex"`
	DatagramHex string `json:"datagram_hex"`
	Classify    string `json:"classify"`
	Reason      string `json:"reason"`
}

func loadVectors(t *testing.T) vectorFile {
	t.Helper()
	data, err := os.ReadFile("../../protocol/wire-v1-vectors.json")
	if err != nil {
		t.Fatalf("read shared vectors: %v", err)
	}
	var doc vectorFile
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatalf("parse shared vectors: %v", err)
	}
	if doc.Protocol != "lighthop-wire-v1" {
		t.Fatalf("protocol = %q, want lighthop-wire-v1", doc.Protocol)
	}
	if doc.HeaderBytes != HeaderBytes || doc.MaxFrameBytes != MaxFrameBytes || doc.MaxPayloadBytes != MaxPayloadBytes {
		t.Fatalf("vector limits (%d, %d, %d) do not match wire constants (%d, %d, %d)",
			doc.HeaderBytes, doc.MaxFrameBytes, doc.MaxPayloadBytes, HeaderBytes, MaxFrameBytes, MaxPayloadBytes)
	}
	if len(doc.Vectors) == 0 {
		t.Fatal("shared vectors contain no cases")
	}
	return doc
}

func mustHex(t *testing.T, value string) []byte {
	t.Helper()
	decoded, err := hex.DecodeString(value)
	if err != nil {
		t.Fatalf("decode hex %q: %v", value, err)
	}
	return decoded
}

func expectedFrameError(reason string) error {
	switch reason {
	case "empty":
		return ErrEmpty
	case "truncated_header":
		return ErrFrameTooShort
	case "bad_magic":
		return ErrBadMagic
	case "bad_version":
		return ErrBadVersion
	case "unknown_type":
		return ErrUnknownType
	case "zero_session_tag":
		return ErrZeroSessionTag
	case "e2ee_key_id_zero", "nondata_key_id_nonzero":
		return ErrBadKeyID
	case "e2ee_tx_seq_zero", "nondata_tx_seq_nonzero":
		return ErrBadTxSeq
	case "e2ee_payload_too_short", "nondata_payload_empty":
		return ErrBadPayloadLength
	case "frame_too_large":
		return ErrFrameTooLarge
	default:
		return nil
	}
}

func testFrameVector(t *testing.T, v vector) {
	t.Helper()
	tag := mustHex(t, v.SessionTag)
	if len(tag) != 16 {
		t.Fatalf("session_tag has %d bytes, want 16", len(tag))
	}
	txSeq, err := strconv.ParseUint(v.TxSeq, 10, 64)
	if err != nil {
		t.Fatalf("parse tx_seq %q: %v", v.TxSeq, err)
	}
	header := Header{Type: MessageType(v.Type), KeyID: v.KeyID, TxSeq: txSeq}
	copy(header.SessionTag[:], tag)
	if header.Type.String() != v.TypeName {
		t.Fatalf("type name = %q, want %q", header.Type.String(), v.TypeName)
	}
	payload := mustHex(t, v.PayloadHex)
	frame := Frame{Header: header, Payload: payload}

	encoded, err := EncodeFrame(frame)
	if err != nil {
		t.Fatalf("EncodeFrame: %v", err)
	}
	if got := hex.EncodeToString(encoded); got != v.FrameHex {
		t.Fatalf("encoded frame mismatch\n got: %s\nwant: %s", got, v.FrameHex)
	}

	raw := mustHex(t, v.FrameHex)
	decoded, err := DecodeFrame(raw)
	if err != nil {
		t.Fatalf("DecodeFrame: %v", err)
	}
	if decoded.Header != header {
		t.Fatalf("decoded header = %+v, want %+v", decoded.Header, header)
	}
	if got := hex.EncodeToString(decoded.Payload); got != v.PayloadHex {
		t.Fatalf("decoded payload = %s, want %s", got, v.PayloadHex)
	}

	validated, err := ValidateFrame(raw)
	if err != nil {
		t.Fatalf("ValidateFrame: %v", err)
	}
	if validated != header {
		t.Fatalf("validated header = %+v, want %+v", validated, header)
	}

	kind, err := ClassifyDatagram(raw)
	if err != nil {
		t.Fatalf("ClassifyDatagram: %v", err)
	}
	if kind != DatagramLighthop {
		t.Fatalf("ClassifyDatagram kind = %s, want Lighthop", kind)
	}
}

func testInvalidFrameVector(t *testing.T, v vector) {
	t.Helper()
	raw := mustHex(t, v.FrameHex)
	wantErr := expectedFrameError(v.Reason)
	if _, err := ValidateFrame(raw); err == nil {
		t.Fatalf("ValidateFrame accepted invalid frame (%s)", v.Reason)
	} else if wantErr != nil && !errors.Is(err, wantErr) {
		t.Fatalf("ValidateFrame error = %v, want %v", err, wantErr)
	}
	if _, err := DecodeFrame(raw); err == nil {
		t.Fatalf("DecodeFrame accepted invalid frame (%s)", v.Reason)
	}
	if _, err := ClassifyDatagram(raw); err == nil {
		t.Fatalf("ClassifyDatagram accepted invalid frame (%s)", v.Reason)
	}
}

func testDatagramVector(t *testing.T, v vector) {
	t.Helper()
	raw := mustHex(t, v.DatagramHex)
	kind, err := ClassifyDatagram(raw)
	switch v.Classify {
	case "stun":
		if err != nil {
			t.Fatalf("ClassifyDatagram: %v", err)
		}
		if kind != DatagramStun {
			t.Fatalf("kind = %s, want STUN", kind)
		}
	case "lighthop":
		if err != nil {
			t.Fatalf("ClassifyDatagram: %v", err)
		}
		if kind != DatagramLighthop {
			t.Fatalf("kind = %s, want Lighthop", kind)
		}
	case "invalid_stun":
		if !errors.Is(err, ErrInvalidStun) {
			t.Fatalf("error = %v, want ErrInvalidStun", err)
		}
	case "invalid_frame":
		if err == nil {
			t.Fatal("ClassifyDatagram accepted invalid Lighthop datagram")
		}
		if errors.Is(err, ErrInvalidStun) {
			t.Fatalf("error = %v, want frame error, not STUN error", err)
		}
	case "empty":
		if !errors.Is(err, ErrEmpty) {
			t.Fatalf("error = %v, want ErrEmpty", err)
		}
	default:
		t.Fatalf("unknown classify value %q", v.Classify)
	}
}

func TestSharedVectors(t *testing.T) {
	doc := loadVectors(t)
	counts := map[string]int{}
	for _, v := range doc.Vectors {
		counts[v.Kind]++
		t.Run(v.Name, func(t *testing.T) {
			switch v.Kind {
			case "frame":
				testFrameVector(t, v)
			case "invalid_frame":
				testInvalidFrameVector(t, v)
			case "datagram":
				testDatagramVector(t, v)
			default:
				t.Fatalf("unknown vector kind %q", v.Kind)
			}
		})
	}
	for _, kind := range []string{"frame", "invalid_frame", "datagram"} {
		if counts[kind] == 0 {
			t.Fatalf("shared vectors contain no %s cases", kind)
		}
	}
}

func TestHeaderLayout(t *testing.T) {
	header := Header{
		Type:  TypeE2eeData,
		KeyID: 0x01020304,
		TxSeq: 0x0102030405060708,
	}
	for i := range header.SessionTag {
		header.SessionTag[i] = byte(0x10 + i)
	}
	raw, err := EncodeHeader(header)
	if err != nil {
		t.Fatalf("EncodeHeader: %v", err)
	}
	if raw[0] != 0x4C || raw[1] != 0x48 || raw[2] != 0x01 || raw[3] != 0x20 {
		t.Fatalf("header prefix = %x, want 4c480120", raw[:4])
	}
	if raw[4] != 0x10 || raw[19] != 0x1f {
		t.Fatalf("session_tag bytes = %x..%x, want 10..1f", raw[4], raw[19])
	}
	if raw[20] != 0x01 || raw[21] != 0x02 || raw[22] != 0x03 || raw[23] != 0x04 {
		t.Fatalf("key_id bytes = %x, want 01020304", raw[20:24])
	}
	if raw[24] != 0x01 || raw[31] != 0x08 {
		t.Fatalf("tx_seq bytes = %x, want 0102030405060708", raw[24:32])
	}
}

func TestMessageTypes(t *testing.T) {
	valid := []MessageType{
		TypeBindInit, TypeBindCookie, TypeBindProof, TypeBindAck,
		TypeHandshakeMsg1, TypeHandshakeMsg2, TypeE2eeData,
	}
	for _, messageType := range valid {
		if !messageType.Valid() {
			t.Fatalf("%s reported invalid", messageType)
		}
	}
	for _, raw := range []MessageType{0x00, 0x05, 0x0f, 0x12, 0x21, 0xff} {
		if raw.Valid() {
			t.Fatalf("type 0x%02x reported valid", byte(raw))
		}
	}
}

func TestLimits(t *testing.T) {
	if HeaderBytes != 32 || MaxFrameBytes != 1200 || MaxPayloadBytes != 1168 || AEADTagBytes != 16 {
		t.Fatalf("wire limits changed: header=%d frame=%d payload=%d tag=%d", HeaderBytes, MaxFrameBytes, MaxPayloadBytes, AEADTagBytes)
	}
	if MaxFrameBytes-HeaderBytes != MaxPayloadBytes {
		t.Fatalf("max frame (%d) - header (%d) != max payload (%d)", MaxFrameBytes, HeaderBytes, MaxPayloadBytes)
	}
}
