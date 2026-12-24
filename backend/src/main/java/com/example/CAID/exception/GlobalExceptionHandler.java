package com.example.CAID.exception;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.HttpStatus;
import org.springframework.http.HttpStatusCode;
import org.springframework.http.ResponseEntity;
import org.springframework.http.converter.HttpMessageNotReadableException;
import org.springframework.web.ErrorResponse;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.RestControllerAdvice;
import org.springframework.web.context.request.async.AsyncRequestNotUsableException;

import java.util.Map;

@RestControllerAdvice
public class GlobalExceptionHandler {

    private static final Logger log = LoggerFactory.getLogger(GlobalExceptionHandler.class);

    @ExceptionHandler(IllegalArgumentException.class)
    public ResponseEntity<Map<String, String>> handleNotFound(IllegalArgumentException ex) {
        return reply(HttpStatus.NOT_FOUND, ex.getMessage());
    }

    @ExceptionHandler(HttpMessageNotReadableException.class)
    public ResponseEntity<Map<String, String>> handleUnreadable(HttpMessageNotReadableException ex) {
        return reply(HttpStatus.BAD_REQUEST, "The request body is missing or is not valid JSON");
    }

    /** The browser closed its live-update connection, so there is nobody left to answer. */
    @ExceptionHandler(AsyncRequestNotUsableException.class)
    public void handleClosedConnection(AsyncRequestNotUsableException ex) {
        log.debug("Live-update client disconnected");
    }

    @ExceptionHandler(Exception.class)
    public ResponseEntity<Map<String, String>> handleGeneric(Exception ex) {
        // Spring already knows the right status for a wrong address, method or content type.
        if (ex instanceof ErrorResponse known) {
            return reply(known.getStatusCode(), known.getBody().getDetail());
        }
        log.error("Unexpected error", ex);
        return reply(HttpStatus.INTERNAL_SERVER_ERROR, "Internal server error");
    }

    private static ResponseEntity<Map<String, String>> reply(HttpStatusCode status, String message) {
        return ResponseEntity.status(status).body(Map.of("error", message != null ? message : "Request failed"));
    }
}
