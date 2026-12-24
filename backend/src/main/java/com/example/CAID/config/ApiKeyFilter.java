package com.example.CAID.config;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.net.InetAddress;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;

/** Requires the shared key on every request. Without a configured key, only this computer may call the API. */
@Component
@Slf4j
public class ApiKeyFilter extends OncePerRequestFilter {

    public static final String HEADER = "X-API-Key";
    private final byte[] key;

    public ApiKeyFilter(@Value("${caid.api-key:}") String key) {
        this.key = key.trim().getBytes(StandardCharsets.UTF_8);
        if (this.key.length == 0) log.warn("CAID_API_KEY is not set: the API accepts requests from this computer only");
    }

    @Override
    protected boolean shouldNotFilter(HttpServletRequest request) {
        // Browsers send OPTIONS checks without custom headers; they carry no data. Every other address is
        // protected, because checking for "/api" can be dodged with spellings such as "/%61pi".
        return "OPTIONS".equals(request.getMethod());
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
            throws ServletException, IOException {
        if (allowed(request)) {
            chain.doFilter(request, response);
            return;
        }
        response.setStatus(HttpServletResponse.SC_UNAUTHORIZED);
        response.setContentType("application/json");
        response.getWriter().write("{\"error\":\"Missing or wrong X-API-Key\"}");
    }

    private boolean allowed(HttpServletRequest request) throws IOException {
        if (key.length == 0) return InetAddress.getByName(request.getRemoteAddr()).isLoopbackAddress();
        String sent = request.getHeader(HEADER);
        return sent != null && MessageDigest.isEqual(key, sent.getBytes(StandardCharsets.UTF_8));
    }
}
