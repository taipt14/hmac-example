package com.example.hmac.filter;

import jakarta.servlet.ReadListener;
import jakarta.servlet.ServletInputStream;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletRequestWrapper;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;

/**
 * Wraps HttpServletRequest to allow the request body to be read more than once.
 *
 * Problem: HttpServletRequest.getInputStream() is a one-shot stream.
 * The HMAC filter reads it to compute the signature; without this wrapper
 * the controller would receive an empty body.
 *
 * Solution: read the body into a byte array once, then serve it from memory
 * for any subsequent getInputStream() call.
 */
public class CachedBodyHttpServletRequest extends HttpServletRequestWrapper {

    private final byte[] cachedBody;

    public CachedBodyHttpServletRequest(HttpServletRequest request) throws IOException {
        super(request);
        this.cachedBody = request.getInputStream().readAllBytes();
    }

    /** Returns the raw body bytes (used by the filter for HMAC computation). */
    public byte[] getCachedBody() {
        return cachedBody;
    }

    /** Every caller gets a fresh stream backed by the in-memory copy. */
    @Override
    public ServletInputStream getInputStream() {
        return new CachedBodyServletInputStream(cachedBody);
    }

    // ── Inner stream ──────────────────────────────────────────────────────────

    private static final class CachedBodyServletInputStream extends ServletInputStream {

        private final InputStream source;

        CachedBodyServletInputStream(byte[] body) {
            this.source = new ByteArrayInputStream(body);
        }

        @Override
        public boolean isFinished() {
            try { return source.available() == 0; }
            catch (IOException e) { return true; }
        }

        @Override
        public boolean isReady() { return true; }

        @Override
        public void setReadListener(ReadListener listener) {
            throw new UnsupportedOperationException("Async not supported");
        }

        @Override
        public int read() throws IOException { return source.read(); }
    }
}
