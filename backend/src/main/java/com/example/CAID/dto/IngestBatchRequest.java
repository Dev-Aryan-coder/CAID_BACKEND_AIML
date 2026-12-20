package com.example.CAID.dto;

import lombok.Data;
import java.util.List;
import java.util.Map;

@Data
public class IngestBatchRequest {
    private List<Map<String, Object>> logs;
}
