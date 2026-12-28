// Package ws provides a zero-dependency RFC 6455 WebSocket server upgrader and client dialer.
package ws

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/sha1"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

const (
	OpcodeContinuation byte = 0x0
	OpcodeText         byte = 0x1
	OpcodeBinary       byte = 0x2
	OpcodeClose        byte = 0x8
	OpcodePing         byte = 0x9
	OpcodePong         byte = 0xA

	DefaultMaxMessageBytes      = 64 << 10
	maxConsecutiveControlFrames = 16
	wsGUID                      = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
)

var (
	ErrBadHandshake           = errors.New("ws: invalid handshake")
	ErrFrameTooLarge          = errors.New("ws: message exceeds size limit")
	ErrProtocol               = errors.New("ws: protocol violation")
	ErrClosed                 = errors.New("ws: connection closed")
	errTooManyControlFrames   = fmt.Errorf("%w: too many consecutive control frames", ErrProtocol)
)

type UpgradeOptions struct {
	MaxMessageBytes int
	CheckOrigin     func(r *http.Request) bool
}

type Conn struct {
	conn     net.Conn
	br       *bufio.Reader
	isServer bool
	maxBytes int

	readMu  sync.Mutex
	writeMu sync.Mutex

	// Separate lock so SetWriteDeadline can interrupt a blocked Write holding writeMu.
	writeDeadlineMu sync.Mutex
	writeDeadline   time.Time
	writeGen        uint64

	closeOnce sync.Once
	closed    chan struct{}

	pongMu      sync.Mutex
	pongHandler func(appData []byte)
}

func computeAccept(key string) string {
	sum := sha1.Sum([]byte(key + wsGUID))
	return base64.StdEncoding.EncodeToString(sum[:])
}

func headerContainsToken(values []string, token string) bool {
	for _, v := range values {
		for _, part := range strings.Split(v, ",") {
			if strings.EqualFold(strings.TrimSpace(part), token) {
				return true
			}
		}
	}
	return false
}

func Upgrade(w http.ResponseWriter, r *http.Request, opts UpgradeOptions) (*Conn, error) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return nil, fmt.Errorf("%w: method %s", ErrBadHandshake, r.Method)
	}
	if !r.ProtoAtLeast(1, 1) {
		http.Error(w, "http/1.1 required", http.StatusHTTPVersionNotSupported)
		return nil, fmt.Errorf("%w: HTTP/%d.%d not supported", ErrBadHandshake, r.ProtoMajor, r.ProtoMinor)
	}
	if opts.CheckOrigin != nil && !opts.CheckOrigin(r) {
		http.Error(w, "forbidden origin", http.StatusForbidden)
		return nil, fmt.Errorf("%w: origin rejected", ErrBadHandshake)
	}
	if !headerContainsToken(r.Header.Values("Connection"), "upgrade") ||
		!headerContainsToken(r.Header.Values("Upgrade"), "websocket") {
		http.Error(w, "upgrade required", http.StatusBadRequest)
		return nil, fmt.Errorf("%w: missing upgrade headers", ErrBadHandshake)
	}
	versions := r.Header.Values("Sec-WebSocket-Version")
	if len(versions) != 1 || strings.TrimSpace(versions[0]) != "13" {
		http.Error(w, "unsupported websocket version", http.StatusBadRequest)
		return nil, fmt.Errorf("%w: bad version", ErrBadHandshake)
	}
	keys := r.Header.Values("Sec-WebSocket-Key")
	if len(keys) != 1 {
		http.Error(w, "missing websocket key", http.StatusBadRequest)
		return nil, fmt.Errorf("%w: bad key count", ErrBadHandshake)
	}
	key := strings.TrimSpace(keys[0])
	decodedKey, err := base64.StdEncoding.DecodeString(key)
	if err != nil || len(decodedKey) != 16 {
		http.Error(w, "invalid websocket key", http.StatusBadRequest)
		return nil, fmt.Errorf("%w: invalid key", ErrBadHandshake)
	}

	hijacker, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "hijack unsupported", http.StatusInternalServerError)
		return nil, fmt.Errorf("%w: response writer not hijackable", ErrBadHandshake)
	}
	netConn, rw, err := hijacker.Hijack()
	if err != nil {
		return nil, fmt.Errorf("%w: hijack: %v", ErrBadHandshake, err)
	}
	if rw.Reader.Buffered() != 0 {
		_ = netConn.Close()
		return nil, fmt.Errorf("%w: unexpected pipelined bytes", ErrBadHandshake)
	}

	accept := computeAccept(key)
	resp := "HTTP/1.1 101 Switching Protocols\r\n" +
		"Upgrade: websocket\r\n" +
		"Connection: Upgrade\r\n" +
		"Sec-WebSocket-Accept: " + accept + "\r\n\r\n"
	if err := netConn.SetWriteDeadline(time.Now().Add(5 * time.Second)); err != nil {
		_ = netConn.Close()
		return nil, err
	}
	if _, err := netConn.Write([]byte(resp)); err != nil {
		_ = netConn.Close()
		return nil, err
	}
	_ = netConn.SetReadDeadline(time.Time{})
	_ = netConn.SetWriteDeadline(time.Time{})

	maxBytes := opts.MaxMessageBytes
	if maxBytes <= 0 {
		maxBytes = DefaultMaxMessageBytes
	}
	return &Conn{
		conn:     netConn,
		br:       rw.Reader,
		isServer: true,
		maxBytes: maxBytes,
		closed:   make(chan struct{}),
	}, nil
}

func Dial(ctx context.Context, rawURL string, headers http.Header, tlsCfg *tls.Config, maxMessageBytes int) (*Conn, *http.Response, error) {
	if strings.ContainsAny(rawURL, "\r\n") {
		return nil, nil, fmt.Errorf("%w: invalid control character in URL", ErrBadHandshake)
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: %v", ErrBadHandshake, err)
	}
	if strings.ContainsAny(u.Host, "\r\n") {
		return nil, nil, fmt.Errorf("%w: invalid control character in host", ErrBadHandshake)
	}
	var isTLS bool
	switch u.Scheme {
	case "ws":
		isTLS = false
	case "wss":
		isTLS = true
	default:
		return nil, nil, fmt.Errorf("%w: unsupported scheme %q", ErrBadHandshake, u.Scheme)
	}
	host := u.Host
	if u.Port() == "" {
		if isTLS {
			host = net.JoinHostPort(u.Hostname(), "443")
		} else {
			host = net.JoinHostPort(u.Hostname(), "80")
		}
	}

	var dialer net.Dialer
	netConn, err := dialer.DialContext(ctx, "tcp", host)
	if err != nil {
		return nil, nil, err
	}
	if isTLS {
		cfg := tlsCfg.Clone()
		if cfg == nil {
			cfg = &tls.Config{}
		}
		if cfg.ServerName == "" {
			cfg.ServerName = u.Hostname()
		}
		tlsConn := tls.Client(netConn, cfg)
		if err := tlsConn.HandshakeContext(ctx); err != nil {
			_ = netConn.Close()
			return nil, nil, err
		}
		netConn = tlsConn
	}

	var keyRaw [16]byte
	if _, err := rand.Read(keyRaw[:]); err != nil {
		_ = netConn.Close()
		return nil, nil, err
	}
	secKey := base64.StdEncoding.EncodeToString(keyRaw[:])

	path := u.RequestURI()
	if path == "" {
		path = "/"
	}
	if strings.ContainsAny(path, "\r\n") {
		_ = netConn.Close()
		return nil, nil, fmt.Errorf("%w: invalid control character in request path", ErrBadHandshake)
	}
	var sb strings.Builder
	fmt.Fprintf(&sb, "GET %s HTTP/1.1\r\n", path)
	fmt.Fprintf(&sb, "Host: %s\r\n", u.Host)
	sb.WriteString("Upgrade: websocket\r\n")
	sb.WriteString("Connection: Upgrade\r\n")
	sb.WriteString("Sec-WebSocket-Version: 13\r\n")
	fmt.Fprintf(&sb, "Sec-WebSocket-Key: %s\r\n", secKey)
	for k, vals := range headers {
		if strings.ContainsAny(k, "\r\n") {
			_ = netConn.Close()
			return nil, nil, fmt.Errorf("%w: invalid header name", ErrBadHandshake)
		}
		if strings.EqualFold(k, "Host") || strings.EqualFold(k, "Upgrade") ||
			strings.EqualFold(k, "Connection") || strings.EqualFold(k, "Sec-WebSocket-Version") ||
			strings.EqualFold(k, "Sec-WebSocket-Key") {
			continue
		}
		for _, v := range vals {
			if strings.ContainsAny(v, "\r\n") {
				_ = netConn.Close()
				return nil, nil, fmt.Errorf("%w: invalid header value for %q", ErrBadHandshake, k)
			}
			fmt.Fprintf(&sb, "%s: %s\r\n", k, v)
		}
	}
	sb.WriteString("\r\n")

	if deadline, ok := ctx.Deadline(); ok {
		_ = netConn.SetDeadline(deadline)
	}
	stopCancel := context.AfterFunc(ctx, func() {
		_ = netConn.Close()
	})
	if _, err := io.WriteString(netConn, sb.String()); err != nil {
		stopCancel()
		_ = netConn.Close()
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, nil, ctxErr
		}
		return nil, nil, err
	}

	br := bufio.NewReader(netConn)
	req := &http.Request{Method: http.MethodGet, URL: u}
	resp, err := http.ReadResponse(br, req)
	if !stopCancel() {
		if resp != nil && resp.Body != nil {
			_ = resp.Body.Close()
		}
		_ = netConn.Close()
		return nil, nil, ctx.Err()
	}
	if err != nil {
		_ = netConn.Close()
		return nil, nil, err
	}
	if resp.Body != nil {
		_ = resp.Body.Close()
	}
	_ = netConn.SetDeadline(time.Time{})

	if resp.StatusCode != http.StatusSwitchingProtocols {
		_ = netConn.Close()
		return nil, resp, fmt.Errorf("%w: unexpected status %d", ErrBadHandshake, resp.StatusCode)
	}
	if !headerContainsToken(resp.Header.Values("Upgrade"), "websocket") ||
		!headerContainsToken(resp.Header.Values("Connection"), "upgrade") {
		_ = netConn.Close()
		return nil, resp, fmt.Errorf("%w: missing upgrade response headers", ErrBadHandshake)
	}
	if resp.Header.Get("Sec-WebSocket-Accept") != computeAccept(secKey) {
		_ = netConn.Close()
		return nil, resp, fmt.Errorf("%w: bad Sec-WebSocket-Accept", ErrBadHandshake)
	}

	maxBytes := maxMessageBytes
	if maxBytes <= 0 {
		maxBytes = DefaultMaxMessageBytes
	}
	return &Conn{
		conn:     netConn,
		br:       br,
		isServer: false,
		maxBytes: maxBytes,
		closed:   make(chan struct{}),
	}, resp, nil
}

func (c *Conn) SetPongHandler(fn func(appData []byte)) {
	c.pongMu.Lock()
	c.pongHandler = fn
	c.pongMu.Unlock()
}

func (c *Conn) SetReadDeadline(t time.Time) error {
	return c.conn.SetReadDeadline(t)
}

func (c *Conn) SetWriteDeadline(t time.Time) error {
	c.writeDeadlineMu.Lock()
	c.writeDeadline = t
	c.writeGen++
	err := c.conn.SetWriteDeadline(t)
	c.writeDeadlineMu.Unlock()
	return err
}

func (c *Conn) RemoteAddr() net.Addr {
	return c.conn.RemoteAddr()
}

func (c *Conn) Close() error {
	var err error
	c.closeOnce.Do(func() {
		close(c.closed)
		err = c.conn.Close()
	})
	return err
}

func (c *Conn) CloseWithCode(code uint16, reason string) error {
	payload := make([]byte, 2+len(reason))
	binary.BigEndian.PutUint16(payload[:2], code)
	copy(payload[2:], reason)
	_ = c.WriteMessageTimeout(OpcodeClose, payload, 2*time.Second)
	return c.Close()
}

func (c *Conn) WriteMessage(opcode byte, payload []byte) error {
	return c.WriteMessageTimeout(opcode, payload, 0)
}

func (c *Conn) WriteMessageTimeout(opcode byte, payload []byte, timeout time.Duration) error {
	if opcode != OpcodeText && opcode != OpcodeBinary && opcode != OpcodePing && opcode != OpcodePong && opcode != OpcodeClose {
		return ErrProtocol
	}
	c.writeMu.Lock()
	defer c.writeMu.Unlock()

	if timeout > 0 {
		c.writeDeadlineMu.Lock()
		prev := c.writeDeadline
		gen := c.writeGen
		temp := time.Now().Add(timeout)
		if !prev.IsZero() && prev.Before(temp) {
			temp = prev
		}
		_ = c.conn.SetWriteDeadline(temp)
		c.writeDeadlineMu.Unlock()
		defer func() {
			c.writeDeadlineMu.Lock()
			if c.writeGen == gen {
				_ = c.conn.SetWriteDeadline(prev)
			}
			c.writeDeadlineMu.Unlock()
		}()
	}
	return c.writeFrameLocked(opcode, payload)
}

func (c *Conn) writeFrameLocked(opcode byte, payload []byte) error {
	select {
	case <-c.closed:
		return ErrClosed
	default:
	}

	var hdr [14]byte
	hdrLen := 2
	hdr[0] = 0x80 | (opcode & 0x0F)

	var maskBit byte
	if !c.isServer {
		maskBit = 0x80
	}
	n := len(payload)
	switch {
	case n <= 125:
		hdr[1] = maskBit | byte(n)
	case n <= 65535:
		hdr[1] = maskBit | 126
		binary.BigEndian.PutUint16(hdr[2:4], uint16(n))
		hdrLen = 4
	default:
		hdr[1] = maskBit | 127
		binary.BigEndian.PutUint64(hdr[2:10], uint64(n))
		hdrLen = 10
	}

	var out []byte
	if !c.isServer {
		var mask [4]byte
		if _, err := rand.Read(mask[:]); err != nil {
			return err
		}
		copy(hdr[hdrLen:hdrLen+4], mask[:])
		hdrLen += 4
		out = make([]byte, hdrLen+n)
		copy(out[:hdrLen], hdr[:hdrLen])
		for i := 0; i < n; i++ {
			out[hdrLen+i] = payload[i] ^ mask[i&3]
		}
	} else {
		out = make([]byte, hdrLen+n)
		copy(out[:hdrLen], hdr[:hdrLen])
		copy(out[hdrLen:], payload)
	}

	_, err := c.conn.Write(out)
	return err
}

func isValidCloseCode(code uint16) bool {
	if code < 1000 || code > 4999 {
		return false
	}
	switch code {
	case 1004, 1005, 1006, 1015:
		return false
	default:
		return true
	}
}

func (c *Conn) readSingleFrame() (fin bool, opcode byte, payload []byte, err error) {
	var hdr [2]byte
	if _, err = io.ReadFull(c.br, hdr[:]); err != nil {
		return false, 0, nil, err
	}
	if hdr[0]&0x70 != 0 {
		return false, 0, nil, fmt.Errorf("%w: rsv bits set", ErrProtocol)
	}
	fin = hdr[0]&0x80 != 0
	opcode = hdr[0] & 0x0F
	masked := hdr[1]&0x80 != 0
	length := uint64(hdr[1] & 0x7F)

	if c.isServer && !masked {
		return false, 0, nil, fmt.Errorf("%w: unmasked client frame", ErrProtocol)
	}
	if !c.isServer && masked {
		return false, 0, nil, fmt.Errorf("%w: masked server frame", ErrProtocol)
	}

	switch length {
	case 126:
		var ext [2]byte
		if _, err = io.ReadFull(c.br, ext[:]); err != nil {
			return false, 0, nil, err
		}
		length = uint64(binary.BigEndian.Uint16(ext[:]))
		if length < 126 {
			return false, 0, nil, fmt.Errorf("%w: non-minimal 16-bit length %d", ErrProtocol, length)
		}
	case 127:
		var ext [8]byte
		if _, err = io.ReadFull(c.br, ext[:]); err != nil {
			return false, 0, nil, err
		}
		length = binary.BigEndian.Uint64(ext[:])
		if length&(1<<63) != 0 {
			return false, 0, nil, fmt.Errorf("%w: invalid 64-bit length", ErrProtocol)
		}
		if length <= 65535 {
			return false, 0, nil, fmt.Errorf("%w: non-minimal 64-bit length %d", ErrProtocol, length)
		}
	}

	isControl := opcode >= 0x8
	if isControl && (!fin || length > 125) {
		return false, 0, nil, fmt.Errorf("%w: invalid control frame", ErrProtocol)
	}
	if opcode == OpcodeClose && length == 1 {
		return false, 0, nil, fmt.Errorf("%w: invalid 1-byte close frame", ErrProtocol)
	}
	if length > uint64(c.maxBytes) {
		return false, 0, nil, ErrFrameTooLarge
	}

	var mask [4]byte
	if masked {
		if _, err = io.ReadFull(c.br, mask[:]); err != nil {
			return false, 0, nil, err
		}
	}

	if length > 0 {
		const initialChunk = 4096
		target := int(length)
		initCap := target
		if initCap > initialChunk {
			initCap = initialChunk
		}
		payload = make([]byte, 0, initCap)
		var scratch [initialChunk]byte
		remaining := target
		for remaining > 0 {
			step := remaining
			if step > len(scratch) {
				step = len(scratch)
			}
			if _, err = io.ReadFull(c.br, scratch[:step]); err != nil {
				return false, 0, nil, err
			}
			payload = append(payload, scratch[:step]...)
			remaining -= step
		}
		if masked {
			for i := range payload {
				payload[i] ^= mask[i&3]
			}
		}
	}
	if opcode == OpcodeClose && len(payload) >= 2 {
		code := binary.BigEndian.Uint16(payload[:2])
		if !isValidCloseCode(code) {
			return false, 0, nil, fmt.Errorf("%w: invalid close code %d", ErrProtocol, code)
		}
		if !utf8.Valid(payload[2:]) {
			return false, 0, nil, fmt.Errorf("%w: invalid UTF-8 in close reason", ErrProtocol)
		}
	}
	return fin, opcode, payload, nil
}

func (c *Conn) ReadMessage() (opcode byte, payload []byte, err error) {
	c.readMu.Lock()
	defer c.readMu.Unlock()

	var (
		fragOpcode    byte
		fragBuf       []byte
		inFrag        bool
		controlFrames int
	)

	for {
		fin, op, data, err := c.readSingleFrame()
		if err != nil {
			return 0, nil, err
		}

		switch op {
		case OpcodePing:
			controlFrames++
			if controlFrames > maxConsecutiveControlFrames {
				_ = c.Close()
				return 0, nil, errTooManyControlFrames
			}
			if err := c.WriteMessageTimeout(OpcodePong, data, 5*time.Second); err != nil {
				_ = c.Close()
				return 0, nil, err
			}
			continue
		case OpcodePong:
			controlFrames++
			if controlFrames > maxConsecutiveControlFrames {
				_ = c.Close()
				return 0, nil, errTooManyControlFrames
			}
			c.pongMu.Lock()
			fn := c.pongHandler
			c.pongMu.Unlock()
			if fn != nil {
				fn(data)
			}
			continue
		case OpcodeClose:
			_ = c.WriteMessageTimeout(OpcodeClose, nil, 5*time.Second)
			_ = c.Close()
			return 0, nil, io.EOF
		case OpcodeText, OpcodeBinary:
			controlFrames = 0
			if inFrag {
				return 0, nil, fmt.Errorf("%w: nested data frame", ErrProtocol)
			}
			if fin {
				if op == OpcodeText && !utf8.Valid(data) {
					return 0, nil, fmt.Errorf("%w: invalid UTF-8 in text frame", ErrProtocol)
				}
				return op, data, nil
			}
			inFrag = true
			fragOpcode = op
			fragBuf = data
		case OpcodeContinuation:
			controlFrames = 0
			if !inFrag {
				return 0, nil, fmt.Errorf("%w: unexpected continuation", ErrProtocol)
			}
			if len(fragBuf)+len(data) > c.maxBytes {
				return 0, nil, ErrFrameTooLarge
			}
			fragBuf = append(fragBuf, data...)
			if fin {
				if fragOpcode == OpcodeText && !utf8.Valid(fragBuf) {
					return 0, nil, fmt.Errorf("%w: invalid UTF-8 in text frame", ErrProtocol)
				}
				return fragOpcode, fragBuf, nil
			}
		default:
			return 0, nil, fmt.Errorf("%w: unknown opcode %d", ErrProtocol, op)
		}
	}
}
