package com.example.CAID.service.normalization;

import org.springframework.stereotype.Component;
import tools.jackson.databind.ObjectMapper;
import lombok.RequiredArgsConstructor;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.*;

/**
 * Recognises real Windows (Security, Sysmon, PowerShell) and AWS CloudTrail records and adds the
 * simple field names the normalizer expects. Other logs pass through unchanged.
 */
@Component
@RequiredArgsConstructor
public class LogFormatAdapter {

    public static final String FORMAT = "_format";
    private static final Set<String> SHARED_ACCOUNTS =
            Set.of("system", "local service", "network service", "anonymous logon");
    private static final Set<String> IDENTITY_EVENTS =
            Set.of("4624", "4625", "4720", "4728", "4732", "4756");

    private final ObjectMapper objectMapper;

    public Map<String, Object> adapt(Map<String, Object> raw) {
        Map<String, Object> out = new LinkedHashMap<>(raw);
        if (raw.get("eventName") != null && raw.get("eventSource") != null) {
            adaptCloudTrail(raw, out);
        } else if (raw.get("EventID") != null && (raw.get("Channel") != null || raw.get("Computer") != null)) {
            adaptWindows(raw, out);
        } else {
            out.put(FORMAT, "generic");
        }
        // The same record always gets the same ID, so sending it twice does not count it twice.
        if (text(out.get("event_id")).isBlank()) out.put("event_id", "LOG-" + hash(json(raw), 28));
        return out;
    }

    /** Lower-case field names with nested objects joined by dots, for rule matching. */
    public Map<String, String> attributes(Map<String, Object> adapted) {
        Map<String, String> flat = new HashMap<>();
        flatten("", adapted, flat);
        return flat;
    }

    private void adaptWindows(Map<String, Object> raw, Map<String, Object> out) {
        String id = text(raw.get("EventID"));
        String channel = text(raw.get("Channel")).toLowerCase(Locale.ROOT);
        boolean sysmon = channel.contains("sysmon");
        boolean security = channel.equals("security");
        String host = first(raw, "Hostname", "Computer");
        String shortHost = host.contains(".") ? host.substring(0, host.indexOf('.')) : host;

        boolean logon = security && (id.equals("4624") || id.equals("4625"));
        String user = logon ? first(raw, "TargetUserName") : first(raw, "User", "SourceUser", "SubjectUserName", "AccountName");
        if (id.equals("4769") && user.isBlank()) user = first(raw, "TargetUserName").replaceAll("@.*", "");
        String actor = user.contains("\\") ? user.substring(user.indexOf('\\') + 1) : user;
        // SYSTEM on one computer is not the same identity as SYSTEM on another.
        if (actor.isBlank() || actor.endsWith("$") || SHARED_ACCOUNTS.contains(actor.toLowerCase(Locale.ROOT))) {
            actor = shortHost + "\\" + (actor.isBlank() || actor.endsWith("$") ? "SYSTEM" : actor);
        }

        String process = first(raw, "Image", "NewProcessName", "SourceImage", "ProcessName");
        String action = "Windows " + id;
        if (logon) {
            // Services and scheduled jobs log on constantly; only people and remote logons count as logins.
            boolean person = Set.of("2", "3", "7", "8", "10", "11").contains(text(raw.get("LogonType")));
            if (person && !actor.contains("\\")) action = "Logon";
            out.put("remote_logon", Set.of("3", "10").contains(text(raw.get("LogonType"))));
        } else if (!process.isBlank()) {
            action += " " + process.substring(process.lastIndexOf('\\') + 1);
        }

        String target = host;
        if (sysmon && id.equals("3")) target = first(raw, "DestinationIp");
        out.put(FORMAT, "windows");
        // Event numbers repeat between channels, so Sysmon rules must not match other logs.
        out.put("rule_event_id", sysmon || security || Integer.parseInt(id.matches("\\d{1,8}") ? id : "0") > 99 ? id : "");
        out.put("timestamp", utc(first(raw, "@timestamp", "TimeCreated", "TimeGenerated")));
        out.put("source_system", security && IDENTITY_EVENTS.contains(id) ? "identity" : "endpoint");
        out.put("user", actor);
        out.put("source_host", host);
        out.put("target", target.isBlank() ? host : target);
        out.put("event_name", action);
        out.put("outcome", id.equals("4625") ? "failure" : "success");
        out.put("source_ip", usableIp(logon ? first(raw, "IpAddress") : first(raw, "SourceIp")));
        out.put("process", process);
        out.put("parent", first(raw, "ParentImage", "ParentProcessName"));
        out.put("servicecommand", first(raw, "ServiceFileName", "ImagePath"));
    }

    private void adaptCloudTrail(Map<String, Object> raw, Map<String, Object> out) {
        Map<?, ?> identity = raw.get("userIdentity") instanceof Map<?, ?> m ? m : Map.of();
        String arn = text(identity.get("arn"));
        String actor = text(identity.get("userName"));
        if (actor.isBlank()) actor = arn.contains("/") ? arn.substring(arn.lastIndexOf('/') + 1) : arn;
        if (actor.isBlank()) actor = "Root".equals(text(identity.get("type"))) ? "aws-root" : text(identity.get("principalId"));
        if (actor.isBlank()) actor = first(raw, "sourceIPAddress");

        String service = text(raw.get("eventSource")).replace(".amazonaws.com", "");
        Map<?, ?> params = raw.get("requestParameters") instanceof Map<?, ?> m ? m : Map.of();
        Map<?, ?> response = raw.get("responseElements") instanceof Map<?, ?> m ? m : Map.of();
        String subject = text(params.get("userName"));
        boolean failed = !text(raw.get("errorCode")).isBlank() || "Failure".equals(text(response.get("ConsoleLogin")));

        out.put(FORMAT, "cloudtrail");
        if (raw.get("eventID") != null) out.put("event_id", raw.get("eventID"));
        out.put("timestamp", raw.get("eventTime"));
        out.put("source_system", "cloud_iam");
        out.put("principal", actor);
        out.put("source_ip", usableIp(first(raw, "sourceIPAddress")));
        // Identity services control the whole account, so they map to the registered cloud IAM asset.
        out.put("resource", Set.of("iam", "sts", "signin").contains(service) ? "AST-AWS-PROD-IAM" : "aws:" + service);
        out.put("event_name", raw.get("eventName"));
        out.put("outcome", failed ? "failure" : "success");
        out.put("other_user", !subject.isBlank() && !subject.equalsIgnoreCase(actor));
    }

    private void flatten(String prefix, Map<?, ?> map, Map<String, String> flat) {
        map.forEach((k, v) -> {
            String key = prefix + k.toString().toLowerCase(Locale.ROOT);
            if (v instanceof Map<?, ?> nested) {
                flat.put(key, json(nested));
                flatten(key + ".", nested, flat);
            } else if (v != null) {
                flat.put(key, v instanceof Collection<?> ? json(v) : v.toString());
            }
        });
    }

    private String utc(String ts) {
        String t = ts.trim().replace(' ', 'T');
        return t.isBlank() || t.endsWith("Z") || t.matches(".*[+-]\\d{2}:\\d{2}$") ? t : t + "Z";
    }

    private String usableIp(String ip) {
        String v = ip.startsWith("::ffff:") ? ip.substring(7) : ip;
        return v.equals("::1") || v.startsWith("127.") || !v.matches("[0-9a-fA-F.:]+") ? null : v;
    }

    private String first(Map<String, Object> map, String... keys) {
        for (String k : keys) {
            String v = text(map.get(k));
            if (!v.isBlank() && !v.equals("-")) return v;
        }
        return "";
    }

    private String text(Object v) {
        return v == null ? "" : v.toString();
    }

    private String json(Object v) {
        return objectMapper.writeValueAsString(v);
    }

    /** Shortens a value to fit its column, keeping it unique. */
    public static String fit(String value, int max) {
        if (value == null || value.length() <= max) return value;
        return value.substring(0, max - 9) + "~" + hash(value, 8);
    }

    private static String hash(String value, int length) {
        try {
            byte[] d = MessageDigest.getInstance("SHA-256").digest(value.getBytes(StandardCharsets.UTF_8));
            return HexFormat.of().formatHex(d).substring(0, length);
        } catch (java.security.NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }
}
