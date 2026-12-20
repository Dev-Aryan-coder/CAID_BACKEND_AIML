package com.example.CAID.controller;

import com.example.CAID.service.sse.SseService;
import lombok.RequiredArgsConstructor;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.servlet.mvc.method.annotation.SseEmitter;

@RestController
@RequestMapping("/api/stream")
@RequiredArgsConstructor
public class StreamController {

    private final SseService sseService;

    @GetMapping("/incidents")
    public SseEmitter streamIncidents() {
        return sseService.subscribe();
    }
}
