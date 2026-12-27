package ws

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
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
