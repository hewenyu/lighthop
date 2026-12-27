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

    public static void main(String[] args) throws Exception {
        checkHeaderInjectionRejected();
        withPeer(AndroidNetBridgeTest::checkBackpressure);
        withPeer(AndroidNetBridgeTest::checkWriteOrder);
        withPeer(AndroidNetBridgeTest::checkReadTimeoutAndPing);
        withPeer(AndroidNetBridgeTest::checkFragmentedMessageAndInterleavedPing);
        System.out.println("Android WebSocket header validation, backpressure, write order, close, ping, fragmentation and partial-frame tests passed");
    }
}
