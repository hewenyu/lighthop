package ws

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestUpgradeAndDialRoundTrip(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := Upgrade(w, r, UpgradeOptions{MaxMessageBytes: 4096})
		if err != nil {
			return
		}
		defer conn.Close()
		for {
			op, msg, err := conn.ReadMessage()
			if err != nil {
				return
			}
			if err := conn.WriteMessage(op, msg); err != nil {
				return
			}
		}
	}))
	defer srv.Close()

	wsURL := "ws" + strings.TrimPrefix(srv.URL, "http")
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	client, resp, err := Dial(ctx, wsURL, nil, nil, 4096)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer client.Close()
	if resp.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("status=%d", resp.StatusCode)
	}

	if err := client.WriteMessage(OpcodeText, []byte("hello lighthop")); err != nil {
		t.Fatalf("WriteMessage text: %v", err)
	}
	op, got, err := client.ReadMessage()
	if err != nil || op != OpcodeText || string(got) != "hello lighthop" {
		t.Fatalf("echo text op=%d got=%q err=%v", op, got, err)
	}

	bin := bytes.Repeat([]byte{0x4C, 0x48, 0x01, 0x20}, 300)
	if err := client.WriteMessage(OpcodeBinary, bin); err != nil {
		t.Fatalf("WriteMessage binary: %v", err)
	}
	op, got, err = client.ReadMessage()
	if err != nil || op != OpcodeBinary || !bytes.Equal(got, bin) {
		t.Fatalf("echo binary op=%d len=%d err=%v", op, len(got), err)
	}

	if err := client.CloseWithCode(1000, "bye"); err != nil && !errors.Is(err, io.EOF) {
		t.Fatalf("CloseWithCode: %v", err)
	}
}

func TestUpgradeRejectsBadOriginAndOversize(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := Upgrade(w, r, UpgradeOptions{
			MaxMessageBytes: 64,
			CheckOrigin: func(req *http.Request) bool {
				return req.Header.Get("Origin") == ""
			},
		})
		if err != nil {
			return
		}
		defer conn.Close()
		_, _, _ = conn.ReadMessage()
	}))
	defer srv.Close()

	wsURL := "ws" + strings.TrimPrefix(srv.URL, "http")
	h := http.Header{}
	h.Set("Origin", "https://evil.example")
	if _, resp, err := Dial(context.Background(), wsURL, h, nil, 64); err == nil || resp == nil || resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for bad origin, resp=%v err=%v", resp, err)
	}
}

func TestDialRejectsCRLFInjection(t *testing.T) {
	if _, _, err := Dial(context.Background(), "ws://127.0.0.1:1/\r\nX-Evil:1", nil, nil, 1024); err == nil {
		t.Fatal("expected CRLF URL to be rejected")
	}
	h := http.Header{}
	h.Add("X-Custom", "ok\r\nX-Injected: true")
	if _, _, err := Dial(context.Background(), "ws://127.0.0.1:1/ws", h, nil, 1024); err == nil {
		t.Fatal("expected CRLF header value to be rejected")
	}
}

func TestReadMessageRejectsInvalidUTF8AndOneByteClose(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := Upgrade(w, r, UpgradeOptions{MaxMessageBytes: 1024})
		if err != nil {
			return
		}
		defer conn.Close()
		_, _, err = conn.ReadMessage()
		if !errors.Is(err, ErrProtocol) {
			t.Errorf("expected ErrProtocol, got %v", err)
		}
	}))
	defer srv.Close()

	wsURL := "ws" + strings.TrimPrefix(srv.URL, "http")
	// Invalid UTF-8 in text frame.
	c1, _, err := Dial(context.Background(), wsURL, nil, nil, 1024)
	if err != nil {
		t.Fatalf("Dial c1: %v", err)
	}
	if err := c1.WriteMessage(OpcodeText, []byte{0xff, 0xfe}); err != nil {
		t.Fatalf("WriteMessage invalid utf8: %v", err)
	}
	_ = c1.Close()

	// 1-byte close frame.
	c2, _, err := Dial(context.Background(), wsURL, nil, nil, 1024)
	if err != nil {
		t.Fatalf("Dial c2: %v", err)
	}
	if err := c2.WriteMessage(OpcodeClose, []byte{0x03}); err != nil {
		t.Fatalf("WriteMessage 1-byte close: %v", err)
	}
	_ = c2.Close()
}

func TestWriteMessageTimeoutConcurrent(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := Upgrade(w, r, UpgradeOptions{MaxMessageBytes: 4096})
		if err != nil {
			return
		}
		defer conn.Close()
		for {
			if _, _, err := conn.ReadMessage(); err != nil {
				return
			}
		}
	}))
	defer srv.Close()

	wsURL := "ws" + strings.TrimPrefix(srv.URL, "http")
	c, _, err := Dial(context.Background(), wsURL, nil, nil, 4096)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer c.Close()

	done := make(chan struct{}, 2)
	for g := 0; g < 2; g++ {
		go func() {
			defer func() { done <- struct{}{} }()
			for i := 0; i < 40; i++ {
				_ = c.WriteMessageTimeout(OpcodePing, []byte("p"), 500*time.Millisecond)
			}
		}()
	}
	<-done
	<-done
}

type fakeConn struct {
	net.Conn
	mu             sync.Mutex
	closed         bool
	writeErr       error
	writeDeadlines []time.Time
}

func (f *fakeConn) Write(p []byte) (int, error) {
	f.mu.Lock()
	err := f.writeErr
	f.mu.Unlock()
	if err != nil {
		return 0, err
	}
	return f.Conn.Write(p)
}

func (f *fakeConn) Close() error {
	f.mu.Lock()
	f.closed = true
	f.mu.Unlock()
	return f.Conn.Close()
}

func (f *fakeConn) SetWriteDeadline(t time.Time) error {
	f.mu.Lock()
	f.writeDeadlines = append(f.writeDeadlines, t)
	f.mu.Unlock()
	return f.Conn.SetWriteDeadline(t)
}

func (f *fakeConn) isClosed() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.closed
}

func (f *fakeConn) deadlines() []time.Time {
	f.mu.Lock()
	defer f.mu.Unlock()
	cp := make([]time.Time, len(f.writeDeadlines))
	copy(cp, f.writeDeadlines)
	return cp
}

func makeMaskedFrame(fin bool, opcode byte, payload []byte) []byte {
	var hdr [14]byte
	if fin {
		hdr[0] = 0x80
	}
	hdr[0] |= opcode & 0x0F
	hdrLen := 2
	n := len(payload)
	switch {
	case n <= 125:
		hdr[1] = 0x80 | byte(n)
	case n <= 65535:
		hdr[1] = 0x80 | 126
		binary.BigEndian.PutUint16(hdr[2:4], uint16(n))
		hdrLen = 4
	default:
		hdr[1] = 0x80 | 127
		binary.BigEndian.PutUint64(hdr[2:10], uint64(n))
		hdrLen = 10
	}
	mask := [4]byte{0x12, 0x34, 0x56, 0x78}
	copy(hdr[hdrLen:hdrLen+4], mask[:])
	hdrLen += 4
	out := make([]byte, hdrLen+n)
	copy(out[:hdrLen], hdr[:hdrLen])
	for i := 0; i < n; i++ {
		out[hdrLen+i] = payload[i] ^ mask[i&3]
	}
	return out
}

func TestReadMessageClosesOnPongWriteError(t *testing.T) {
	rawServer, rawClient := net.Pipe()
	defer rawClient.Close()
	wantErr := errors.New("pong write failed")
	fc := &fakeConn{Conn: rawServer, writeErr: wantErr}
	srvConn := &Conn{
		conn:     fc,
		br:       bufio.NewReader(fc),
		isServer: true,
		maxBytes: 1024,
		closed:   make(chan struct{}),
	}
	defer srvConn.Close()
	_ = srvConn.SetReadDeadline(time.Now().Add(500 * time.Millisecond))

	go func() {
		_, _ = rawClient.Write(makeMaskedFrame(true, OpcodePing, []byte("hi")))
	}()

	_, _, err := srvConn.ReadMessage()
	if !errors.Is(err, wantErr) {
		t.Fatalf("ReadMessage err = %v, want %v", err, wantErr)
	}
	if !fc.isClosed() {
		t.Fatal("expected underlying conn to be closed after pong write error")
	}
}

func TestReadMessageCapsConsecutiveControlFrames(t *testing.T) {
	var buf bytes.Buffer
	for i := 0; i < 16; i++ {
		buf.Write(makeMaskedFrame(true, OpcodePong, []byte("p")))
	}
	buf.Write(makeMaskedFrame(true, OpcodeText, []byte("ok")))

	rawServer, rawClient := net.Pipe()
	defer rawClient.Close()
	fc1 := &fakeConn{Conn: rawServer}
	srv1 := &Conn{
		conn:     fc1,
		br:       bufio.NewReader(&buf),
		isServer: true,
		maxBytes: 1024,
		closed:   make(chan struct{}),
	}
	op, msg, err := srv1.ReadMessage()
	if err != nil || op != OpcodeText || string(msg) != "ok" {
		t.Fatalf("16 control frames then text failed: op=%d msg=%q err=%v", op, msg, err)
	}

	var bufTooMany bytes.Buffer
	for i := 0; i < 17; i++ {
		bufTooMany.Write(makeMaskedFrame(true, OpcodePong, []byte("p")))
	}
	bufTooMany.Write(makeMaskedFrame(true, OpcodeText, []byte("never")))
	rawServer2, rawClient2 := net.Pipe()
	defer rawClient2.Close()
	fc2 := &fakeConn{Conn: rawServer2}
	srv2 := &Conn{
		conn:     fc2,
		br:       bufio.NewReader(&bufTooMany),
		isServer: true,
		maxBytes: 1024,
		closed:   make(chan struct{}),
	}
	_, _, err = srv2.ReadMessage()
	if !errors.Is(err, errTooManyControlFrames) || !errors.Is(err, ErrProtocol) {
		t.Fatalf("17 control frames err = %v, want errTooManyControlFrames", err)
	}
	if !fc2.isClosed() {
		t.Fatal("expected underlying conn to be closed after exceeding control frame cap")
	}
}

func TestReadSingleFrameRejectsNonMinimalAndOversizeControl(t *testing.T) {
	mask := [4]byte{1, 2, 3, 4}
	cases := []struct {
		name  string
		frame []byte
	}{
		{
			name: "16-bit length below 126",
			frame: func() []byte {
				b := make([]byte, 0, 18)
				b = append(b, 0x82, 0x80|126, 0x00, 10)
				b = append(b, mask[:]...)
				b = append(b, make([]byte, 10)...)
				return b
			}(),
		},
		{
			name: "64-bit length within 16-bit range",
			frame: func() []byte {
				b := make([]byte, 10)
				b[0] = 0x82
				b[1] = 0x80 | 127
				binary.BigEndian.PutUint64(b[2:10], 65535)
				b = append(b, mask[:]...)
				return b
			}(),
		},
		{
			name: "control frame with extended length 126",
			frame: func() []byte {
				b := make([]byte, 0, 134)
				b = append(b, 0x80|OpcodePing, 0x80|126, 0x00, 126)
				b = append(b, mask[:]...)
				b = append(b, make([]byte, 126)...)
				return b
			}(),
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := &Conn{
				br:       bufio.NewReader(bytes.NewReader(tc.frame)),
				isServer: true,
				maxBytes: 1 << 20,
				closed:   make(chan struct{}),
			}
			if _, _, _, err := c.readSingleFrame(); !errors.Is(err, ErrProtocol) {
				t.Fatalf("readSingleFrame err = %v, want ErrProtocol", err)
			}
		})
	}
}

func TestUpgradeRejectsHTTP10AndPipelinedBytes(t *testing.T) {
	upgradeErrCh := make(chan error, 4)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := Upgrade(w, r, UpgradeOptions{MaxMessageBytes: 1024})
		upgradeErrCh <- err
		if err != nil {
			return
		}
		_ = conn.Close()
	}))
	defer srv.Close()

	addr := srv.Listener.Addr().String()
	key := "dGhlIHNhbXBsZSBub25jZQ=="

	// HTTP/1.0 must be rejected.
	c1, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatalf("dial c1: %v", err)
	}
	defer c1.Close()
	req10 := fmt.Sprintf("GET / HTTP/1.0\r\nHost: %s\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: %s\r\n\r\n", addr, key)
	if _, err := io.WriteString(c1, req10); err != nil {
		t.Fatalf("write http/1.0: %v", err)
	}
	_ = c1.SetReadDeadline(time.Now().Add(2 * time.Second))
	line, err := bufio.NewReader(c1).ReadString('\n')
	if err != nil {
		t.Fatalf("read http/1.0 resp: %v", err)
	}
	if strings.Contains(line, "101") {
		t.Fatalf("HTTP/1.0 unexpectedly upgraded: %q", line)
	}
	if uerr := <-upgradeErrCh; !errors.Is(uerr, ErrBadHandshake) {
		t.Fatalf("HTTP/1.0 upgrade err = %v, want ErrBadHandshake", uerr)
	}

	// Pipelined bytes after HTTP/1.1 upgrade request must be rejected.
	c2, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatalf("dial c2: %v", err)
	}
	defer c2.Close()
	reqPipe := fmt.Sprintf("GET / HTTP/1.1\r\nHost: %s\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: %s\r\n\r\n", addr, key)
	if _, err := c2.Write(append([]byte(reqPipe), makeMaskedFrame(true, OpcodeText, []byte("early"))...)); err != nil {
		t.Fatalf("write pipelined req: %v", err)
	}
	if uerr := <-upgradeErrCh; !errors.Is(uerr, ErrBadHandshake) {
		t.Fatalf("pipelined upgrade err = %v, want ErrBadHandshake", uerr)
	}
}

func TestDialRespectsCanceledContextWithoutDeadline(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()

	accepted := make(chan struct{})
	doneSrv := make(chan struct{})
	go func() {
		defer close(doneSrv)
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		close(accepted)
		_, _ = io.Copy(io.Discard, conn)
	}()

	ctx, cancel := context.WithCancel(context.Background())
	errCh := make(chan error, 1)
	go func() {
		_, _, dialErr := Dial(ctx, "ws://"+ln.Addr().String()+"/ws", nil, nil, 1024)
		errCh <- dialErr
	}()

	<-accepted
	time.Sleep(50 * time.Millisecond)
	cancel()

	select {
	case dialErr := <-errCh:
		if !errors.Is(dialErr, context.Canceled) {
			t.Fatalf("Dial err = %v, want context.Canceled", dialErr)
		}
	case <-time.After(1 * time.Second):
		t.Fatal("Dial did not abort promptly on ctx cancel without deadline")
	}
	<-doneSrv
}

func TestWriteMessageTimeoutPreservesExistingWriteDeadline(t *testing.T) {
	rawClient, rawServer := net.Pipe()
	defer rawClient.Close()
	defer rawServer.Close()
	go func() { _, _ = io.Copy(io.Discard, rawServer) }()

	fc := &fakeConn{Conn: rawClient}
	c := &Conn{
		conn:     fc,
		br:       bufio.NewReader(fc),
		isServer: false,
		maxBytes: 1024,
		closed:   make(chan struct{}),
	}

	later := time.Now().Add(30 * time.Second).Truncate(time.Millisecond)
	if err := c.SetWriteDeadline(later); err != nil {
		t.Fatalf("SetWriteDeadline later: %v", err)
	}
	if err := c.WriteMessageTimeout(OpcodeBinary, []byte("hello"), 100*time.Millisecond); err != nil {
		t.Fatalf("WriteMessageTimeout: %v", err)
	}
	dls := fc.deadlines()
	if len(dls) < 2 || !dls[len(dls)-1].Equal(later) {
		t.Fatalf("expected restored deadline %v, got %v", later, dls)
	}

	// Stricter pre-existing deadline must not be extended.
	fc.mu.Lock()
	fc.writeDeadlines = nil
	fc.mu.Unlock()
	earlier := time.Now().Add(50 * time.Millisecond).Truncate(time.Millisecond)
	if err := c.SetWriteDeadline(earlier); err != nil {
		t.Fatalf("SetWriteDeadline earlier: %v", err)
	}
	if err := c.WriteMessageTimeout(OpcodeBinary, []byte("world"), 5*time.Second); err != nil {
		t.Fatalf("WriteMessageTimeout stricter: %v", err)
	}
	dls = fc.deadlines()
	if len(dls) < 3 {
		t.Fatalf("unexpected deadlines: %v", dls)
	}
	if dls[1].After(earlier) {
		t.Fatalf("WriteMessageTimeout extended stricter deadline %v to %v", earlier, dls[1])
	}
	if !dls[len(dls)-1].Equal(earlier) {
		t.Fatalf("expected restored earlier deadline %v, got %v", earlier, dls[len(dls)-1])
	}
}
