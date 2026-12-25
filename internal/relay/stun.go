package relay

import (
	"encoding/binary"
	"net/netip"
)

const (
	stunMagicCookie        uint32 = 0x2112A442
	stunTypeBindingRequest uint16 = 0x0001
	stunTypeBindingSuccess uint16 = 0x0101
	stunAttrXorMappedAddr  uint16 = 0x0020
)

func buildSTUNBindingResponse(req []byte, remote netip.AddrPort) ([]byte, bool) {
	if len(req) < 20 {
		return nil, false
	}
	msgType := binary.BigEndian.Uint16(req[0:2])
	if msgType != stunTypeBindingRequest {
		return nil, false
	}
	if binary.BigEndian.Uint32(req[4:8]) != stunMagicCookie {
		return nil, false
	}
	txID := req[8:20]
	addr := remote.Addr().Unmap()
	port := remote.Port() ^ uint16(stunMagicCookie>>16)

	if addr.Is4() {
		rawIP := addr.As4()
		var cookieBytes [4]byte
		binary.BigEndian.PutUint32(cookieBytes[:], stunMagicCookie)
		out := make([]byte, 20+12)
		binary.BigEndian.PutUint16(out[0:2], stunTypeBindingSuccess)
		binary.BigEndian.PutUint16(out[2:4], 12)
		binary.BigEndian.PutUint32(out[4:8], stunMagicCookie)
		copy(out[8:20], txID)
		binary.BigEndian.PutUint16(out[20:22], stunAttrXorMappedAddr)
		binary.BigEndian.PutUint16(out[22:24], 8)
		out[24] = 0
		out[25] = 0x01
		binary.BigEndian.PutUint16(out[26:28], port)
		for i := 0; i < 4; i++ {
			out[28+i] = rawIP[i] ^ cookieBytes[i]
		}
		return out, true
	}

	if addr.Is6() {
		rawIP := addr.As16()
		var xorKey [16]byte
		binary.BigEndian.PutUint32(xorKey[0:4], stunMagicCookie)
		copy(xorKey[4:16], txID)
		out := make([]byte, 20+24)
		binary.BigEndian.PutUint16(out[0:2], stunTypeBindingSuccess)
		binary.BigEndian.PutUint16(out[2:4], 24)
		binary.BigEndian.PutUint32(out[4:8], stunMagicCookie)
		copy(out[8:20], txID)
		binary.BigEndian.PutUint16(out[20:22], stunAttrXorMappedAddr)
		binary.BigEndian.PutUint16(out[22:24], 20)
		out[24] = 0
		out[25] = 0x02
		binary.BigEndian.PutUint16(out[26:28], port)
		for i := 0; i < 16; i++ {
			out[28+i] = rawIP[i] ^ xorKey[i]
		}
		return out, true
	}

	return nil, false
}
