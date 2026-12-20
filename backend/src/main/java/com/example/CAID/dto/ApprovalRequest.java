package com.example.CAID.dto;

import lombok.Data;

@Data
public class ApprovalRequest {
    private String actionId;
    private String decision; // APPROVED | REJECTED
    private String approvedBy;
}
