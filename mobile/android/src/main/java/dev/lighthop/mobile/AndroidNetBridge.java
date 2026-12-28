package dev.lighthop.mobile;

import java.io.BufferedInputStream;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.EOFException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.net.URI;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.security.KeyStore;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.security.cert.Certificate;
import java.security.cert.CertificateFactory;
import java.util.Base64;
import java.util.Collection;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicLong;
import javax.net.ssl.HttpsURLConnection;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.SSLSocketFactory;
import javax.net.ssl.TrustManagerFactory;

public final class AndroidNetBridge {
    private static final int LH_OK = 0;
    private static final int LH_ERR_INVALID_ARG = -1;
    private static final int LH_ERR_AUTH_FAILED = -8;
    private static final int LH_ERR_IO = -9;
    private static final int LH_ERR_TIMEOUT = -18;
    private static final String WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
    private static final int MAX_WS_PAYLOAD = 256 * 1024;
    private static final int MAX_WS_MESSAGE = 512 * 1024;

    private static final SecureRandom RNG = new SecureRandom();
    private static final AtomicLong NEXT_ID = new AtomicLong(1L);
    private static final ConcurrentHashMap<Long, WsConn> WS_CONNS = new ConcurrentHashMap<>();

    private AndroidNetBridge() {}

    private static boolean hasCtl(String s) {
        if (s == null) return false;
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c < 0x20 || c == 0x7F) return true;
        }
        return false;
    }

    private static boolean headersValid(String[] headerPairs) {
        if (headerPairs == null) return true;
        for (int i = 0; i + 1 < headerPairs.length; i += 2) {
            String k = headerPairs[i];
            String v = headerPairs[i + 1];
            if (k == null || k.isEmpty() || v == null || k.indexOf(':') >= 0 || hasCtl(k) || hasCtl(v)) {
                return false;
            }
        }
        return true;
    }

    private static final class WsConn {
        final long id = NEXT_ID.getAndIncrement();
        final Socket socket;
        final BufferedInputStream in;
        final OutputStream out;
        final Object readLock = new Object();
        final ThreadPoolExecutor writer = new ThreadPoolExecutor(
            1, 1, 0L, TimeUnit.MILLISECONDS, new ArrayBlockingQueue<>(64),
            task -> new Thread(task, "lighthop-ws-writer"));
        int fragOpcode;
        ByteArrayOutputStream fragBuf;
        volatile boolean open = true;

        WsConn(Socket socket, InputStream in, OutputStream out) {
            this.socket = socket;
            this.in = new BufferedInputStream(in);
            this.out = out;
        }

        int send(int opcode, byte[] data) {
            if (!open) return LH_ERR_IO;
            if (data != null && data.length > MAX_WS_PAYLOAD) return LH_ERR_INVALID_ARG;
            byte[] payload = data == null ? new byte[0] : data.clone();
            try {
                writer.execute(() -> writeFrame(this, opcode, payload));
                return LH_OK;
            } catch (RejectedExecutionException fullOrClosed) {
                return LH_ERR_IO;
            }
        }

        void finish() {
            writer.shutdown();
            try {
                writer.awaitTermination(250, TimeUnit.MILLISECONDS);
            } catch (InterruptedException interrupted) {
                Thread.currentThread().interrupt();
            } finally {
                close();
            }
        }

        void close() {
            open = false;
            WS_CONNS.remove(id, this);
            writer.shutdownNow();
            try {
                socket.close();
            } catch (Exception ignored) {
            }
        }
    }

    private static SSLSocketFactory buildSslSocketFactory(String caCertPem) throws Exception {
        if (caCertPem == null || caCertPem.trim().isEmpty()) {
            return (SSLSocketFactory) SSLSocketFactory.getDefault();
        }
        CertificateFactory cf = CertificateFactory.getInstance("X.509");
        ByteArrayInputStream bais = new ByteArrayInputStream(caCertPem.getBytes(StandardCharsets.UTF_8));
        Collection<? extends Certificate> certs = cf.generateCertificates(bais);
        if (certs == null || certs.isEmpty()) {
            throw new IllegalArgumentException("empty custom CA PEM");
        }
        KeyStore ks = KeyStore.getInstance(KeyStore.getDefaultType());
        ks.load(null, null);
        int idx = 0;
        for (Certificate cert : certs) {
            ks.setCertificateEntry("ca-" + (idx++), cert);
        }
        TrustManagerFactory tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
        tmf.init(ks);
        SSLContext ctx = SSLContext.getInstance("TLS");
        ctx.init(null, tmf.getTrustManagers(), RNG);
        return ctx.getSocketFactory();
    }

    private static byte[] packHttpResult(int statusOrErr, byte[] body) {
        int bodyLen = body == null ? 0 : body.length;
        byte[] out = new byte[4 + bodyLen];
        out[0] = (byte) ((statusOrErr >> 24) & 0xFF);
        out[1] = (byte) ((statusOrErr >> 16) & 0xFF);
        out[2] = (byte) ((statusOrErr >> 8) & 0xFF);
        out[3] = (byte) (statusOrErr & 0xFF);
        if (bodyLen > 0) {
            System.arraycopy(body, 0, out, 4, bodyLen);
        }
        return out;
    }

    private static byte[] readAllBytes(InputStream is) throws Exception {
        if (is == null) return new byte[0];
        ByteArrayOutputStream bos = new ByteArrayOutputStream();
        byte[] buf = new byte[4096];
        int n;
        while ((n = is.read(buf)) >= 0) {
            if (n > 0) bos.write(buf, 0, n);
        }
        return bos.toByteArray();
    }

    public static byte[] httpRequest(
        String method,
        String urlStr,
        String[] headerPairs,
        byte[] body,
        String caCertPem,
        boolean allowInsecure,
        int timeoutMs
    ) {
        HttpURLConnection conn = null;
        try {
            URL url = new URL(urlStr);
            String scheme = url.getProtocol().toLowerCase();
            boolean isTls = "https".equals(scheme);
            if (!isTls && !allowInsecure) {
                return packHttpResult(LH_ERR_AUTH_FAILED, null);
            }
            if (!isTls && !"http".equals(scheme)) {
                return packHttpResult(LH_ERR_INVALID_ARG, null);
            }
            int effTimeout = timeoutMs > 0 ? timeoutMs : 5000;
            conn = (HttpURLConnection) url.openConnection();
            conn.setConnectTimeout(effTimeout);
            conn.setReadTimeout(effTimeout);
            conn.setInstanceFollowRedirects(false);
            conn.setRequestMethod(method);
            if (isTls && conn instanceof HttpsURLConnection) {
                HttpsURLConnection https = (HttpsURLConnection) conn;
                if (caCertPem != null && !caCertPem.trim().isEmpty()) {
                    https.setSSLSocketFactory(buildSslSocketFactory(caCertPem));
                }
            }
            if (!headersValid(headerPairs)) {
                return packHttpResult(LH_ERR_INVALID_ARG, null);
            }
            if (headerPairs != null) {
                for (int i = 0; i + 1 < headerPairs.length; i += 2) {
                    conn.setRequestProperty(headerPairs[i], headerPairs[i + 1]);
                }
            }
            if (body != null && body.length > 0) {
                conn.setDoOutput(true);
                conn.setFixedLengthStreamingMode(body.length);
                try (OutputStream os = conn.getOutputStream()) {
                    os.write(body);
                    os.flush();
                }
            }
            int status = conn.getResponseCode();
            InputStream stream = status >= 400 ? conn.getErrorStream() : conn.getInputStream();
            byte[] respBody = readAllBytes(stream);
            if (stream != null) stream.close();
            return packHttpResult(status, respBody);
        } catch (SocketTimeoutException e) {
            return packHttpResult(LH_ERR_TIMEOUT, null);
        } catch (javax.net.ssl.SSLException e) {
            return packHttpResult(LH_ERR_AUTH_FAILED, null);
        } catch (Exception e) {
            return packHttpResult(LH_ERR_IO, null);
        } finally {
            if (conn != null) conn.disconnect();
        }
    }

    public static long wsConnect(
        String urlStr,
        String[] headerPairs,
        String caCertPem,
        boolean allowInsecure,
        int timeoutMs
    ) {
        Socket sock = null;
        try {
            if (!headersValid(headerPairs)) {
                return LH_ERR_INVALID_ARG;
            }
            URI uri = URI.create(urlStr);
            String scheme = uri.getScheme() == null ? "" : uri.getScheme().toLowerCase();
            boolean isTls = "wss".equals(scheme);
            if (!isTls && !"ws".equals(scheme)) {
                return LH_ERR_INVALID_ARG;
            }
            if (!isTls && !allowInsecure) {
                return LH_ERR_AUTH_FAILED;
            }
            String host = uri.getHost();
            if (host == null || host.isEmpty()) {
                return LH_ERR_INVALID_ARG;
            }
            int port = uri.getPort();
            if (port <= 0) port = isTls ? 443 : 80;
            String target = uri.getRawPath();
            if (target == null || target.isEmpty()) target = "/";
            if (uri.getRawQuery() != null && !uri.getRawQuery().isEmpty()) {
                target = target + "?" + uri.getRawQuery();
            }
            int effTimeout = timeoutMs > 0 ? timeoutMs : 5000;

            Socket raw = new Socket();
            raw.connect(new InetSocketAddress(host, port), effTimeout);
            raw.setSoTimeout(effTimeout);
            if (isTls) {
                SSLSocketFactory factory = buildSslSocketFactory(caCertPem);
                SSLSocket ssl = (SSLSocket) factory.createSocket(raw, host, port, true);
                SSLParameters params = ssl.getSSLParameters();
                params.setEndpointIdentificationAlgorithm("HTTPS");
                ssl.setSSLParameters(params);
                ssl.startHandshake();
                sock = ssl;
            } else {
                sock = raw;
            }

            byte[] nonce = new byte[16];
            RNG.nextBytes(nonce);
            String secKey = Base64.getEncoder().encodeToString(nonce);
            MessageDigest sha1 = MessageDigest.getInstance("SHA-1");
            String acceptExpected = Base64.getEncoder().encodeToString(
                sha1.digest((secKey + WS_GUID).getBytes(StandardCharsets.US_ASCII)));

            StringBuilder req = new StringBuilder();
            req.append("GET ").append(target).append(" HTTP/1.1\r\n");
            req.append("Host: ").append(host);
            if ((isTls && port != 443) || (!isTls && port != 80)) {
                req.append(':').append(port);
            }
            req.append("\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\n");
            req.append("Sec-WebSocket-Key: ").append(secKey).append("\r\n");
            if (headerPairs != null) {
                for (int i = 0; i + 1 < headerPairs.length; i += 2) {
                    String k = headerPairs[i];
                    String lk = k.toLowerCase();
                    if ("host".equals(lk) || "upgrade".equals(lk) || "connection".equals(lk)
                        || "sec-websocket-version".equals(lk) || "sec-websocket-key".equals(lk)) {
                        continue;
                    }
                    req.append(k).append(": ").append(headerPairs[i + 1]).append("\r\n");
                }
            }
            req.append("\r\n");

            OutputStream os = sock.getOutputStream();
            os.write(req.toString().getBytes(StandardCharsets.ISO_8859_1));
            os.flush();

            BufferedInputStream bis = new BufferedInputStream(sock.getInputStream());
            ByteArrayOutputStream hdrBuf = new ByteArrayOutputStream();
            int state = 0;
            while (hdrBuf.size() < 16384) {
                int b = bis.read();
                if (b < 0) throw new EOFException("closed during handshake");
                hdrBuf.write(b);
                if (state == 0 && b == '\r') state = 1;
                else if (state == 1 && b == '\n') state = 2;
                else if (state == 2 && b == '\r') state = 3;
                else if (state == 3 && b == '\n') break;
                else state = (b == '\r') ? 1 : 0;
            }
            String head = hdrBuf.toString(StandardCharsets.ISO_8859_1.name());
            if (!head.contains(" 101 ")) {
                sock.close();
                return (head.contains(" 401 ") || head.contains(" 403 ")) ? LH_ERR_AUTH_FAILED : LH_ERR_IO;
            }
            if (!head.contains(acceptExpected)) {
                sock.close();
                return LH_ERR_IO;
            }
            WsConn conn = new WsConn(sock, bis, os);
            WS_CONNS.put(conn.id, conn);
            return conn.id;
        } catch (javax.net.ssl.SSLException e) {
            if (sock != null) try { sock.close(); } catch (Exception ignored) {}
            return LH_ERR_AUTH_FAILED;
        } catch (SocketTimeoutException e) {
            if (sock != null) try { sock.close(); } catch (Exception ignored) {}
            return LH_ERR_TIMEOUT;
        } catch (Exception e) {
            if (sock != null) try { sock.close(); } catch (Exception ignored) {}
            return LH_ERR_IO;
        }
    }

    private static void writeFrame(WsConn conn, int opcode, byte[] data) {
        if (!conn.open) return;
        int n = data.length;
        byte[] mask = new byte[4];
        RNG.nextBytes(mask);
        ByteArrayOutputStream frame = new ByteArrayOutputStream(14 + n);
        frame.write(0x80 | (opcode & 0x0F));
        if (n <= 125) {
            frame.write(0x80 | n);
        } else if (n <= 65535) {
            frame.write(0x80 | 126);
            frame.write((n >> 8) & 0xFF);
            frame.write(n & 0xFF);
        } else {
            frame.write(0x80 | 127);
            long ln = n;
            for (int i = 7; i >= 0; i--) {
                frame.write((int) ((ln >>> (i * 8)) & 0xFFL));
            }
        }
        frame.write(mask, 0, 4);
        for (int i = 0; i < n; i++) {
            frame.write((data[i] & 0xFF) ^ (mask[i & 3] & 0xFF));
        }
        try {
            conn.out.write(frame.toByteArray());
            conn.out.flush();
        } catch (Exception e) {
            conn.close();
        }
    }

    public static int wsSend(long id, int opcode, byte[] data) {
        WsConn conn = WS_CONNS.get(id);
        return conn == null ? LH_ERR_IO : conn.send(opcode, data);
    }

    private static void readFully(InputStream in, byte[] dst, int len) throws Exception {
        int off = 0;
        while (off < len) {
            int n = in.read(dst, off, len - off);
            if (n < 0) throw new EOFException();
            off += n;
        }
    }

    public static byte[] wsRecv(long id, int timeoutMs) {
        WsConn conn = WS_CONNS.get(id);
        if (conn == null || !conn.open) return null;
        synchronized (conn.readLock) {
            try {
                conn.socket.setSoTimeout(timeoutMs > 0 ? timeoutMs : 500);
                while (conn.open) {
                    conn.in.mark(MAX_WS_PAYLOAD + 14);
                    int b0 = conn.in.read();
                    if (b0 < 0) {
                        conn.close();
                        return null;
                    }
                    int b1 = conn.in.read();
                    if (b1 < 0) {
                        conn.close();
                        return null;
                    }
                    boolean fin = (b0 & 0x80) != 0;
                    int op = b0 & 0x0F;
                    boolean masked = (b1 & 0x80) != 0;
                    long len = b1 & 0x7F;
                    if (len == 126) {
                        byte[] ext = new byte[2];
                        readFully(conn.in, ext, 2);
                        len = ((ext[0] & 0xFFL) << 8) | (ext[1] & 0xFFL);
                    } else if (len == 127) {
                        byte[] ext = new byte[8];
                        readFully(conn.in, ext, 8);
                        len = 0;
                        for (int i = 0; i < 8; i++) {
                            len = (len << 8) | (ext[i] & 0xFFL);
                        }
                    }
                    if (len < 0 || len > MAX_WS_PAYLOAD || (op >= 0x8 && (!fin || len > 125))) {
                        conn.close();
                        return null;
                    }
                    byte[] maskKey = null;
                    if (masked) {
                        maskKey = new byte[4];
                        readFully(conn.in, maskKey, 4);
                    }
                    byte[] payload = new byte[(int) len];
                    if (len > 0) readFully(conn.in, payload, (int) len);
                    if (masked && maskKey != null) {
                        for (int i = 0; i < payload.length; i++) {
                            payload[i] = (byte) ((payload[i] & 0xFF) ^ (maskKey[i & 3] & 0xFF));
                        }
                    }
                    if (op == 0x9) {
                        if (conn.send(0xA, payload) != LH_OK) {
                            conn.close();
                            return null;
                        }
                        continue;
                    }
                    if (op == 0xA) continue;
                    if (op == 0x8) {
                        conn.close();
                        return null;
                    }
                    if (op == 0x0) {
                        if (conn.fragBuf == null || conn.fragBuf.size() + payload.length > MAX_WS_MESSAGE) {
                            conn.close();
                            return null;
                        }
                        conn.fragBuf.write(payload);
                        if (fin) {
                            byte[] full = conn.fragBuf.toByteArray();
                            byte[] out = new byte[1 + full.length];
                            out[0] = (byte) conn.fragOpcode;
                            System.arraycopy(full, 0, out, 1, full.length);
                            conn.fragOpcode = 0;
                            conn.fragBuf = null;
                            return out;
                        }
                        continue;
                    }
                    if (op == 0x1 || op == 0x2) {
                        if (conn.fragBuf != null) {
                            conn.close();
                            return null;
                        }
                        if (fin) {
                            byte[] out = new byte[1 + payload.length];
                            out[0] = (byte) op;
                            System.arraycopy(payload, 0, out, 1, payload.length);
                            return out;
                        }
                        if (payload.length > MAX_WS_MESSAGE) {
                            conn.close();
                            return null;
                        }
                        conn.fragOpcode = op;
                        conn.fragBuf = new ByteArrayOutputStream(payload.length);
                        conn.fragBuf.write(payload);
                        continue;
                    }
                }
                return null;
            } catch (SocketTimeoutException e) {
                try {
                    conn.in.reset();
                } catch (java.io.IOException incomplete) {
                    conn.close();
                    return null;
                }
                return new byte[0];
            } catch (Exception e) {
                conn.close();
                return null;
            }
        }
    }

    public static void wsClose(long id) {
        WsConn conn = WS_CONNS.remove(id);
        if (conn != null) conn.finish();
    }

    public static boolean wsIsOpen(long id) {
        WsConn conn = WS_CONNS.get(id);
        return conn != null && conn.open;
    }
}
