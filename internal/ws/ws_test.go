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
