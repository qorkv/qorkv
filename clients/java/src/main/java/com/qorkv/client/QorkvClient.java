package com.qorkv.client;

import javax.net.ssl.SSLSocketFactory;
import java.io.*;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.*;

/**
 * Zero-dependency Java 17+ RESP2/3 client for QorKV (Core Key-Value Engine).
 * Supports TLS, tenant AUTH, RESP3 HELLO, KV, SQL Document, AI Vector, and Delayed Queue operations.
 */
public final class QorkvClient implements AutoCloseable {
    private final Socket socket;
    private final BufferedInputStream in;
    private final BufferedOutputStream out;

    public QorkvClient(String host, int port, boolean useTls, String tenantToken) throws IOException {
        this.socket = useTls
                ? SSLSocketFactory.getDefault().createSocket(host, port)
                : new Socket(host, port);
        this.socket.setTcpNoDelay(true);
        this.in = new BufferedInputStream(this.socket.getInputStream(), 65536);
        this.out = new BufferedOutputStream(this.socket.getOutputStream(), 65536);
        if (tenantToken != null && !tenantToken.isEmpty()) {
            auth(tenantToken);
        }
    }

    public static QorkvClient connect(String host, int port) throws IOException {
        return new QorkvClient(host, port, false, null);
    }

    public Object auth(String token) throws IOException {
        return command("AUTH", token);
    }

    public Object hello(int protoVersion) throws IOException {
        return command("HELLO", String.valueOf(protoVersion));
    }

    public String get(String key) throws IOException {
        Object res = command("GET", key);
        return res == null ? null : res.toString();
    }

    public boolean set(String key, String value, Integer ttlSeconds) throws IOException {
        Object res = (ttlSeconds != null && ttlSeconds > 0)
                ? command("SET", key, value, "EX", String.valueOf(ttlSeconds))
                : command("SET", key, value);
        return "OK".equalsIgnoreCase(String.valueOf(res));
    }

    public long del(String... keys) throws IOException {
        if (keys.length == 0) return 0L;
        String[] args = new String[keys.length + 1];
        args[0] = "DEL";
        System.arraycopy(keys, 0, args, 1, keys.length);
        Object res = command(args);
        return (res instanceof Long l) ? l : 0L;
    }

    public Object query(String sql) throws IOException {
        return command("QOR.SQL", sql);
    }

    public Object vecSearch(String index, float[] vector, int topK) throws IOException {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < vector.length; i++) {
            if (i > 0) sb.append(',');
            sb.append(vector[i]);
        }
        return command("VEC.SEARCH", index, sb.toString(), String.valueOf(topK));
    }

    public Object queuePush(String queue, String payload, int delaySeconds) throws IOException {
        return command("QOR.QUEUE.PUSH", queue, payload, String.valueOf(delaySeconds));
    }

    public synchronized Object command(String... args) throws IOException {
        StringBuilder sb = new StringBuilder();
        sb.append('*').append(args.length).append("\r\n");
        for (String arg : args) {
            byte[] bytes = arg.getBytes(StandardCharsets.UTF_8);
            sb.append('$').append(bytes.length).append("\r\n").append(arg).append("\r\n");
        }
        out.write(sb.toString().getBytes(StandardCharsets.UTF_8));
        out.flush();
        return readResp();
    }

    private Object readResp() throws IOException {
        int prefix = in.read();
        if (prefix < 0) throw new EOFException("QorKV connection closed");
        return switch (prefix) {
            case '+' -> readLine();
            case '-' -> throw new IllegalStateException("QorKV error: " + readLine());
            case ':' -> Long.parseLong(readLine());
            case '$' -> readBulkString();
            case '*' -> readArray();
            case '%' -> readMap();
            case '_' -> {
                readLine();
                yield null;
            }
            default -> throw new IOException("Unexpected RESP prefix: " + (char) prefix);
        };
    }

    private String readBulkString() throws IOException {
        int len = Integer.parseInt(readLine());
        if (len < 0) return null;
        byte[] buf = in.readNBytes(len);
        if (buf.length != len) throw new EOFException("Unexpected EOF in bulk string");
        if (in.read() < 0 || in.read() < 0) throw new EOFException("Missing CRLF");
        return new String(buf, StandardCharsets.UTF_8);
    }

    private List<Object> readArray() throws IOException {
        int count = Integer.parseInt(readLine());
        if (count < 0) return null;
        List<Object> list = new ArrayList<>(count);
        RuntimeException firstErr = null;
        for (int i = 0; i < count; i++) {
            try {
                list.add(readResp());
            } catch (IllegalStateException ex) {
                // Drain remaining elements so stream stays synchronized
                if (firstErr == null) firstErr = ex;
                list.add(null);
            }
        }
        if (firstErr != null) throw firstErr;
        return list;
    }

    private Map<String, Object> readMap() throws IOException {
        int pairs = Integer.parseInt(readLine());
        if (pairs < 0) return null;
        Map<String, Object> map = new LinkedHashMap<>(pairs);
        for (int i = 0; i < pairs; i++) {
            Object k = readResp();
            Object v = readResp();
            map.put(String.valueOf(k), v);
        }
        return map;
    }

    private String readLine() throws IOException {
        ByteArrayOutputStream baos = new ByteArrayOutputStream(64);
        while (true) {
            int b = in.read();
            if (b < 0) throw new EOFException("Unexpected EOF reading line");
            if (b == '\r') {
                int lf = in.read();
                if (lf == '\n') break;
                baos.write(b);
                if (lf >= 0) baos.write(lf);
            } else {
                baos.write(b);
            }
        }
        return baos.toString(StandardCharsets.UTF_8);
    }

    @Override
    public void close() throws IOException {
        socket.close();
    }
}
