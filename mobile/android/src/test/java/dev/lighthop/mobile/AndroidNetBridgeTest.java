package dev.lighthop.mobile;

import java.io.BufferedReader;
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

    public static void main(String[] args) throws Exception {
        try (ServerSocket server = new ServerSocket(0, 1, InetAddress.getByName("127.0.0.1"))) {
            server.setSoTimeout(5000);
            String url = "ws://127.0.0.1:" + server.getLocalPort() + "/relay";
            var connection = CompletableFuture.supplyAsync(() ->
                AndroidNetBridge.wsConnect(url, null, "", true, 5000));
            try (Socket peer = server.accept()) {
                peer.setSoTimeout(5000);
                upgrade(peer);
                long id = connection.get(5, TimeUnit.SECONDS);
                if (id <= 0) throw new AssertionError("connection failed");
                try {
                    var output = peer.getOutputStream();
                    output.write(new byte[]{(byte) 0x82, 4, 11});
                    output.flush();
                    if (!Arrays.equals(AndroidNetBridge.wsRecv(id, 100), new byte[0])) {
                        throw new AssertionError("expected timeout on partial frame");
                    }
                    output.write(new byte[]{12, 13, 14, (byte) 0x82, 1, 21});
                    output.flush();
                    if (!Arrays.equals(AndroidNetBridge.wsRecv(id, 500), new byte[]{2, 11, 12, 13, 14})
                            || !Arrays.equals(AndroidNetBridge.wsRecv(id, 500), new byte[]{2, 21})) {
                        throw new AssertionError("lost WebSocket frame across a read timeout");
                    }
                } finally {
                    AndroidNetBridge.wsClose(id);
                }
            }
        }
        System.out.println("Android WebSocket partial-frame test passed");
    }
}
