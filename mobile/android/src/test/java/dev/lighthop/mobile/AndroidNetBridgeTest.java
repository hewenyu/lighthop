package dev.lighthop.mobile;

import java.io.BufferedReader;
import java.io.DataInputStream;
import java.io.InputStreamReader;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Arrays;
import java.util.Base64;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;

public final class AndroidNetBridgeTest {
    private static void upgrade(Socket peer) throws Exception {
        var reader = new BufferedReader(new InputStreamReader(peer.getInputStream(), StandardCharsets.US_ASCII));
        String key = null;
        for (String line; (line = reader.readLine()) != null && !line.isEmpty();) {
            if (line.startsWith("Sec-WebSocket-Key:")) key = line.substring(line.indexOf(':') + 1).trim();
        }
        if (key == null) throw new AssertionError("missing handshake");
        byte[] challenge = (key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").getBytes(StandardCharsets.US_ASCII);
        String accept = Base64.getEncoder().encodeToString(MessageDigest.getInstance("SHA-1").digest(challenge));
        String reply = "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n"
            + "Sec-WebSocket-Accept: " + accept + "\r\n\r\n";
        peer.getOutputStream().write(reply.getBytes(StandardCharsets.US_ASCII));
    }

    private interface SocketCheck {
        void run(Socket peer, long id) throws Exception;
    }

    private static void withPeer(SocketCheck check) throws Exception {
        try (ServerSocket server = new ServerSocket(0, 1, InetAddress.getByName("127.0.0.1"))) {
            server.setSoTimeout(5000);
            server.setReceiveBufferSize(4096);
            String url = "ws://127.0.0.1:" + server.getLocalPort() + "/relay";
            var connection = CompletableFuture.supplyAsync(() ->
                AndroidNetBridge.wsConnect(url, null, "", true, 5000));
            try (Socket peer = server.accept()) {
                peer.setSoTimeout(5000);
                upgrade(peer);
                long id = connection.get(5, TimeUnit.SECONDS);
                if (id <= 0) throw new AssertionError("connection failed");
                try {
                    check.run(peer, id);
                } finally {
                    CompletableFuture.runAsync(() -> AndroidNetBridge.wsClose(id)).get(3, TimeUnit.SECONDS);
                }
                if (AndroidNetBridge.wsIsOpen(id)) throw new AssertionError("connection still open after close");
            }
        }
    }

    private static void checkBackpressure(Socket peer, long id) throws Exception {
        var count = CompletableFuture.supplyAsync(() -> {
            byte[] data = new byte[64 * 1024];
            for (int i = 0; i < 512; ++i) {
                if (AndroidNetBridge.wsSend(id, 2, data) != 0) return i;
            }
            return 512;
        });
        try {
            int accepted = count.get(5, TimeUnit.SECONDS);
            if (accepted <= 0 || accepted == 512) throw new AssertionError("expected a bounded write queue");
        } catch (TimeoutException blocked) {
            throw new AssertionError("slow WebSocket peer blocked the caller", blocked);
        }
    }

    private static void expectByteFrame(DataInputStream input, int opcode, int expected) throws Exception {
        if (input.readUnsignedByte() != (0x80 | opcode) || input.readUnsignedByte() != 0x81) {
            throw new AssertionError("expected masked one-byte frame with opcode " + opcode);
        }
        int mask = input.readInt() >>> 24;
        if ((input.readUnsignedByte() ^ mask) != expected) throw new AssertionError("frame changed or delivered out of order");
    }

    private static void checkWriteOrder(Socket peer, long id) throws Exception {
        byte[] data = new byte[1];
        for (int i = 0; i < 32; ++i) {
            data[0] = (byte) i;
            if (AndroidNetBridge.wsSend(id, 2, data) != 0) throw new AssertionError("frame rejected");
        }
        AndroidNetBridge.wsClose(id);
        var input = new DataInputStream(peer.getInputStream());
        for (int i = 0; i < 32; ++i) expectByteFrame(input, 2, i);
        if (input.read() != -1 || AndroidNetBridge.wsSend(id, 2, data) == 0) throw new AssertionError("write after close");
    }

    private static void checkReadTimeoutAndPing(Socket peer, long id) throws Exception {
        var output = peer.getOutputStream();
        output.write(new byte[]{(byte) 0x82, 4, 11});
        output.flush();
        if (!Arrays.equals(AndroidNetBridge.wsRecv(id, 100), new byte[0])) {
            throw new AssertionError("expected timeout on partial frame");
        }
        output.write(new byte[]{12, 13, 14, (byte) 0x89, 1, 42, (byte) 0x82, 1, 21});
        output.flush();
        if (!Arrays.equals(AndroidNetBridge.wsRecv(id, 500), new byte[]{2, 11, 12, 13, 14})
                || !Arrays.equals(AndroidNetBridge.wsRecv(id, 500), new byte[]{2, 21})) {
            throw new AssertionError("lost WebSocket frame across a read timeout");
        }
        expectByteFrame(new DataInputStream(peer.getInputStream()), 0xA, 42);
        peer.shutdownOutput();
        if (AndroidNetBridge.wsRecv(id, 500) != null || AndroidNetBridge.wsIsOpen(id)) {
            throw new AssertionError("ignored peer disconnect");
        }
    }

    private static void checkHeaderInjectionRejected() {
        String[] badHeaders = new String[]{"X-Test", "ok\r\nEvil: 1"};
        byte[] http = AndroidNetBridge.httpRequest("GET", "http://127.0.0.1:1/test", badHeaders, null, "", true, 1000);
        int status = ((http[0] & 0xFF) << 24) | ((http[1] & 0xFF) << 16) | ((http[2] & 0xFF) << 8) | (http[3] & 0xFF);
        if (status != -1) {
            throw new AssertionError("expected LH_ERR_INVALID_ARG for HTTP header CRLF, got " + status);
        }
        long ws = AndroidNetBridge.wsConnect("ws://127.0.0.1:1/relay", badHeaders, "", true, 1000);
        if (ws != -1L) {
            throw new AssertionError("expected LH_ERR_INVALID_ARG for WS header CRLF, got " + ws);
        }
    }

    private static void checkFragmentedMessageAndInterleavedPing(Socket peer, long id) throws Exception {
        var output = peer.getOutputStream();
        output.write(new byte[]{0x02, 2, 1, 2});
        output.write(new byte[]{(byte) 0x89, 1, 77});
        output.write(new byte[]{0x00, 2, 3, 4});
        output.write(new byte[]{(byte) 0x80, 1, 5});
        output.flush();
        byte[] msg = AndroidNetBridge.wsRecv(id, 500);
        if (!Arrays.equals(msg, new byte[]{2, 1, 2, 3, 4, 5})) {
            throw new AssertionError("bad fragmented reassembly: " + Arrays.toString(msg));
        }
        expectByteFrame(new DataInputStream(peer.getInputStream()), 0xA, 77);
    }

    private static void checkCleartextPolicyEnforced() {
        byte[] http = AndroidNetBridge.httpRequest("GET", "http://example.com/test", null, null, "", true, 1000);
        int status = ((http[0] & 0xFF) << 24) | ((http[1] & 0xFF) << 16) | ((http[2] & 0xFF) << 8) | (http[3] & 0xFF);
        if (status != -8) {
            throw new AssertionError("expected LH_ERR_AUTH_FAILED (-8) for non-loopback cleartext HTTP, got " + status);
        }
        long ws = AndroidNetBridge.wsConnect("ws://example.com/relay", null, "", true, 1000);
        if (ws != -8L) {
            throw new AssertionError("expected LH_ERR_AUTH_FAILED (-8) for non-loopback cleartext WS, got " + ws);
        }
    }

    private static void checkSpoofed101Rejected() throws Exception {
        try (ServerSocket server = new ServerSocket(0, 1, InetAddress.getByName("127.0.0.1"))) {
            server.setSoTimeout(5000);
            String url = "ws://127.0.0.1:" + server.getLocalPort() + "/relay";
            var connection = CompletableFuture.supplyAsync(() ->
                AndroidNetBridge.wsConnect(url, null, "", true, 5000));
            try (Socket peer = server.accept()) {
                peer.setSoTimeout(5000);
                var reader = new BufferedReader(new InputStreamReader(peer.getInputStream(), StandardCharsets.US_ASCII));
                String key = null;
                for (String line; (line = reader.readLine()) != null && !line.isEmpty();) {
                    if (line.startsWith("Sec-WebSocket-Key:")) key = line.substring(line.indexOf(':') + 1).trim();
                }
                byte[] challenge = (key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").getBytes(StandardCharsets.US_ASCII);
                String accept = Base64.getEncoder().encodeToString(MessageDigest.getInstance("SHA-1").digest(challenge));
                String spoof = "HTTP/1.1 200 OK\r\nX-Note: 101 \r\nConnection: Upgrade\r\nUpgrade: websocket\r\n"
                    + "Sec-WebSocket-Accept: " + accept + "\r\n\r\n";
                peer.getOutputStream().write(spoof.getBytes(StandardCharsets.US_ASCII));
                peer.getOutputStream().flush();
                long id = connection.get(5, TimeUnit.SECONDS);
                if (id > 0) {
                    AndroidNetBridge.wsClose(id);
                    throw new AssertionError("accepted spoofed HTTP 200 response containing substring ' 101 '");
                }
            }
        }
    }

    private static void checkRsvBitsRejected(int rsv) throws Exception {
        withPeer((peer, id) -> {
            var output = peer.getOutputStream();
            output.write(new byte[]{(byte) (0x80 | rsv | 0x02), 1, 9});
            output.flush();
            byte[] got = AndroidNetBridge.wsRecv(id, 500);
            if (got != null || AndroidNetBridge.wsIsOpen(id)) {
                throw new AssertionError("expected non-zero RSV 0x" + Integer.toHexString(rsv) + " frame to be rejected");
            }
        });
    }

    private static void checkCloseFrameEchoed(Socket peer, long id) throws Exception {
        var output = peer.getOutputStream();
        output.write(new byte[]{(byte) 0x88, 2, 0x03, (byte) 0xE8});
        output.flush();
        byte[] got = AndroidNetBridge.wsRecv(id, 500);
        if (got != null) {
            throw new AssertionError("expected null on Close frame, got " + Arrays.toString(got));
        }
        var input = new DataInputStream(peer.getInputStream());
        int b0 = input.read();
        int b1 = input.read();
        if (b0 != 0x88 || b1 != 0x82) {
            throw new AssertionError("expected masked Close reply frame (0x88 0x82), got 0x"
                + Integer.toHexString(b0) + " 0x" + Integer.toHexString(b1));
        }
        byte[] mask = new byte[4];
        input.readFully(mask);
        int c0 = input.readUnsignedByte() ^ (mask[0] & 0xFF);
        int c1 = input.readUnsignedByte() ^ (mask[1] & 0xFF);
        if (c0 != 0x03 || c1 != 0xE8) {
            throw new AssertionError("expected Close status 1000 echoed, got " + ((c0 << 8) | c1));
        }
        if (AndroidNetBridge.wsIsOpen(id)) {
            throw new AssertionError("connection still open after Close");
        }
    }

    private static void checkBoundedWriterThreads() throws Exception {
        int count = 24;
        long[] ids = new long[count];
        ServerSocket[] servers = new ServerSocket[count];
        Socket[] peers = new Socket[count];
        try {
            for (int i = 0; i < count; i++) {
                servers[i] = new ServerSocket(0, 1, InetAddress.getByName("127.0.0.1"));
                servers[i].setSoTimeout(5000);
                String url = "ws://127.0.0.1:" + servers[i].getLocalPort() + "/relay";
                var fut = CompletableFuture.supplyAsync(() -> AndroidNetBridge.wsConnect(url, null, "", true, 5000));
                peers[i] = servers[i].accept();
                upgrade(peers[i]);
                ids[i] = fut.get(5, TimeUnit.SECONDS);
                if (ids[i] <= 0) throw new AssertionError("connection " + i + " failed");
                AndroidNetBridge.wsSend(ids[i], 2, new byte[]{1});
            }
            long writerThreads = Thread.getAllStackTraces().keySet().stream()
                .filter(t -> t.isAlive() && t.getName().contains("lighthop-ws-writer"))
                .count();
            if (writerThreads > 16) {
                throw new AssertionError("expected <= 16 lighthop-ws-writer threads, got " + writerThreads);
            }
        } finally {
            for (int i = 0; i < count; i++) {
                if (ids[i] > 0) AndroidNetBridge.wsClose(ids[i]);
                if (peers[i] != null) peers[i].close();
                if (servers[i] != null) servers[i].close();
            }
        }
    }

    private static void checkIpv6AndCleartextHelper() {
        if (!"::1".equals(AndroidNetBridge.stripIpv6Brackets("[::1]"))
                || !"2001:db8::1".equals(AndroidNetBridge.stripIpv6Brackets("[2001:db8::1]"))
                || !"127.0.0.1".equals(AndroidNetBridge.stripIpv6Brackets("127.0.0.1"))) {
            throw new AssertionError("stripIpv6Brackets mismatch");
        }
        var seen = new java.util.ArrayList<String>();
        java.util.function.Predicate<String> deny = host -> {
            seen.add(host);
            return false;
        };
        if (!AndroidNetBridge.isCleartextPermitted("127.0.0.1", deny)
                || !AndroidNetBridge.isCleartextPermitted("[::1]", deny)
                || !AndroidNetBridge.isCleartextPermitted("LOCALHOST", deny)) {
            throw new AssertionError("loopback hosts must be allowed even when non-loopback policy denies");
        }
        if (AndroidNetBridge.isCleartextPermitted("[2001:db8::1]", deny)) {
            throw new AssertionError("expected denied non-loopback IPv6 host");
        }
        if (!seen.equals(java.util.List.of("2001:db8::1"))) {
            throw new AssertionError("expected bracket-stripped host passed to policy, got " + seen);
        }
    }

    private static void checkHandshakeParserEdgeCases() {
        String ok = "HTTP/1.1 101 Switching Protocols\r\nConnection: keep-alive, Upgrade\r\nUpgrade: websocket\r\n"
            + "Sec-WebSocket-Accept: abc=\r\n\r\n";
        if (AndroidNetBridge.parseWsHandshakeResponse(ok, "abc=") != 0) {
            throw new AssertionError("valid 101 handshake rejected");
        }
        String[] invalid = new String[]{
            "HTTP/1.0 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: abc=\r\n\r\n",
            "HTTP/1.1 1010 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: abc=\r\n\r\n",
            "HTTP/1.1 200 OK\r\nX-Note: 101 \r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: abc=\r\n\r\n",
            "HTTP/1.1 101\r\n\r\n",
            "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: wrong=\r\n\r\n",
            "HTTP/1.1 101 Switching Protocols\r\nConnection: close\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: abc=\r\n\r\n"
        };
        for (String bad : invalid) {
            if (AndroidNetBridge.parseWsHandshakeResponse(bad, "abc=") == 0) {
                throw new AssertionError("accepted invalid handshake: " + bad);
            }
        }
        if (AndroidNetBridge.parseWsHandshakeResponse("HTTP/1.1 401 Unauthorized\r\n\r\n", "abc=") != -8) {
            throw new AssertionError("expected LH_ERR_AUTH_FAILED (-8) for HTTP 401");
        }
    }

    @FunctionalInterface
    private interface Check {
        void run() throws Exception;
    }

    private static void runCheck(String name, Check check, java.util.List<String> failures) {
        try {
            check.run();
        } catch (Throwable t) {
            failures.add(name + ": " + t.getMessage());
        }
    }

    public static void main(String[] args) throws Exception {
        var failures = new java.util.ArrayList<String>();
        runCheck("headerInjection", AndroidNetBridgeTest::checkHeaderInjectionRejected, failures);
        runCheck("ipv6AndCleartextHelper", AndroidNetBridgeTest::checkIpv6AndCleartextHelper, failures);
        runCheck("handshakeParserEdgeCases", AndroidNetBridgeTest::checkHandshakeParserEdgeCases, failures);
        runCheck("cleartextPolicy", AndroidNetBridgeTest::checkCleartextPolicyEnforced, failures);
        runCheck("spoofed101", AndroidNetBridgeTest::checkSpoofed101Rejected, failures);
        runCheck("backpressure", () -> withPeer(AndroidNetBridgeTest::checkBackpressure), failures);
        runCheck("writeOrder", () -> withPeer(AndroidNetBridgeTest::checkWriteOrder), failures);
        runCheck("readTimeoutAndPing", () -> withPeer(AndroidNetBridgeTest::checkReadTimeoutAndPing), failures);
        runCheck("fragmented", () -> withPeer(AndroidNetBridgeTest::checkFragmentedMessageAndInterleavedPing), failures);
        runCheck("rsv1", () -> checkRsvBitsRejected(0x40), failures);
        runCheck("rsv2", () -> checkRsvBitsRejected(0x20), failures);
        runCheck("rsv3", () -> checkRsvBitsRejected(0x10), failures);
        runCheck("closeReply", () -> withPeer(AndroidNetBridgeTest::checkCloseFrameEchoed), failures);
        runCheck("boundedWriters", AndroidNetBridgeTest::checkBoundedWriterThreads, failures);
        if (!failures.isEmpty()) {
            for (String f : failures) System.err.println("FAIL " + f);
            throw new AssertionError(failures.size() + " test(s) failed");
        }
        System.out.println("Android WebSocket header validation, cleartext policy, IPv6 stripping, strict 101, RSV, Close reply, bounded pool, backpressure, write order, close, ping, fragmentation and partial-frame tests passed");
    }
}
