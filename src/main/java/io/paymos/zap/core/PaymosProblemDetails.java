package io.paymos.zap.core;

import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.regex.Pattern;

/**
 * Strict RFC 9457 Problem Details representation, parser, and serializer for Paymos Merchant API
 * errors and HTTP security hygiene inspection.
 */
public record PaymosProblemDetails(
        String type,
        String title,
        int status,
        String detail,
        String code,
        String field,
        String traceId,
        List<FieldError> errors
) {

    /** Base RFC 9457 Problem Details media type without charset parameter. */
    public static final String PROBLEM_JSON_MEDIA_TYPE_BASE = "application/problem+json";

    /** Canonical RFC 9457 Problem Details media type with UTF-8 charset. */
    public static final String PROBLEM_JSON_MEDIA_TYPE = "application/problem+json; charset=utf-8";

    /** Canonical Paymos error documentation base URL. */
    public static final String ERROR_CODES_DOCS_URL = PaymosCatalog.ERROR_CODES_DOCS_URL;

    /** Maximum number of field errors accepted from an RFC 9457 {@code errors} array. */
    public static final int MAX_FIELD_ERRORS = 50;

    /** Maximum length of sanitized problem text fields. */
    public static final int MAX_TEXT_LENGTH = 512;

    /** Maximum raw JSON payload size accepted by strict and fallback parsers (1 MiB). */
    public static final int MAX_BODY_BYTES = PaymosCatalog.MAX_PROBLEM_BODY_BYTES;

    private static final Pattern VALID_CODE_PATTERN = Pattern.compile("\\A[a-z0-9_.-]{1,64}\\z");
    private static final Pattern SAFE_FRAGMENT_PATTERN = Pattern.compile("\\A[A-Za-z0-9_.-]{1,128}\\z");

    public PaymosProblemDetails {
        Objects.requireNonNull(title, "title");
        Objects.requireNonNull(detail, "detail");
        if (status < 400 || status > 599) {
            throw new IllegalArgumentException("RFC 9457 ProblemDetails status must be between 400 and 599.");
        }
        if (!isValidTypeUri(type)) {
            throw new IllegalArgumentException(
                    "RFC 9457 ProblemDetails type must be 'about:blank' or a safe https://paymos.io/... URI.");
        }
        if (code != null && !isSafeCode(code)) {
            throw new IllegalArgumentException(
                    "Problem code must match ^[a-z0-9_.-]{1,64}$ and must not contain Paymos credential prefixes.");
        }
        if (errors == null) {
            errors = List.of();
        } else if (errors.size() > MAX_FIELD_ERRORS) {
            throw new IllegalArgumentException(
                    "ProblemDetails errors cannot exceed " + MAX_FIELD_ERRORS + " entries.");
        } else {
            errors = List.copyOf(errors);
        }
    }

    /** Convenience constructor omitting {@code traceId}. */
    public PaymosProblemDetails(
            String type,
            String title,
            int status,
            String detail,
            String code,
            String field,
            List<FieldError> errors
    ) {
        this(type, title, status, detail, code, field, null, errors);
    }

    /** Individual field validation failure item inside an RFC 9457 {@code errors} array. */
    public record FieldError(String code, String field, String message) {
        public FieldError {
            if (!isSafeCode(code)) {
                throw new IllegalArgumentException(
                        "FieldError code must match ^[a-z0-9_.-]{1,64}$ and must not contain Paymos credential prefixes.");
            }
        }
    }

    public static boolean isValidCode(String code) {
        return code != null && VALID_CODE_PATTERN.matcher(code).matches();
    }

    public static boolean isSafeCode(String code, String... activeSecrets) {
        return isValidCode(code)
                && !PaymosRedactor.containsAnchoredSecretPrefix(code)
                && PaymosRedactor.redact(code, activeSecrets).equals(code);
    }

    /**
     * Returns {@code true} iff {@code uri} is strictly {@code "about:blank"} or a safe
     * printable-ASCII {@code https://paymos.io/...} URI verified via {@link URI#create(String)}
     * without credentials, explicit ports, query strings, disallowed URI delimiters, traversal
     * segments, encoded controls, or raw/encoded secrets.
     */
    public static boolean isValidTypeUri(String uri, String... activeSecrets) {
        if (uri == null || uri.isEmpty() || uri.length() > MAX_TEXT_LENGTH) {
            return false;
        }
        if ("about:blank".equals(uri)) {
            return true;
        }
        if (!PaymosCheckoutUrlValidator.isPrintableAsciiOnly(uri)
                || PaymosCheckoutUrlValidator.containsDisallowedUriDelimiter(uri)) {
            return false;
        }
        for (int i = 0; i < uri.length(); i++) {
            char c = uri.charAt(i);
            if (c == '\\' || c == '@' || c == '?') {
                return false;
            }
        }
        if (!uri.startsWith("https://paymos.io")) {
            return false;
        }
        String rest = uri.substring("https://paymos.io".length());
        final String pathPart;
        final String fragmentPart;
        if (rest.isEmpty()) {
            pathPart = "/";
            fragmentPart = null;
        } else if (rest.charAt(0) == '/') {
            int hashIdx = rest.indexOf('#');
            if (hashIdx >= 0) {
                pathPart = rest.substring(0, hashIdx);
                fragmentPart = rest.substring(hashIdx + 1);
            } else {
                pathPart = rest;
                fragmentPart = null;
            }
        } else if (rest.charAt(0) == '#') {
            pathPart = "/";
            fragmentPart = rest.substring(1);
        } else {
            return false;
        }

        final URI parsedUri;
        try {
            parsedUri = URI.create(uri);
        } catch (IllegalArgumentException ex) {
            return false;
        }
        if (!"https".equals(parsedUri.getScheme())
                || !"paymos.io".equals(parsedUri.getHost())
                || parsedUri.getPort() != -1
                || parsedUri.getRawUserInfo() != null
                || parsedUri.getRawQuery() != null) {
            return false;
        }

        try {
            PaymosCheckoutUrlValidator.validateApiPath(pathPart);
        } catch (IllegalArgumentException ex) {
            return false;
        }

        if (fragmentPart != null && !SAFE_FRAGMENT_PATTERN.matcher(fragmentPart).matches()) {
            return false;
        }

        PaymosCheckoutUrlValidator.MultiPassResult pathPasses =
                PaymosCheckoutUrlValidator.inspectMultiPass(pathPart);
        PaymosCheckoutUrlValidator.MultiPassResult uriPasses =
                PaymosCheckoutUrlValidator.inspectMultiPass(uri);
        if (pathPasses.exceededMaxPasses() || uriPasses.exceededMaxPasses()) {
            return false;
        }
        for (String pass : pathPasses.passes()) {
            if (!isSafeDecodedTypePass(pass, activeSecrets)) {
                return false;
            }
        }
        for (String pass : uriPasses.passes()) {
            if (!isSafeDecodedTypePass(pass, activeSecrets)) {
                return false;
            }
        }
        return true;
    }

    private static boolean isSafeDecodedTypePass(String pass, String... activeSecrets) {
        return !PaymosRedactor.containsControlChar(pass)
                && !PaymosCheckoutUrlValidator.containsDisallowedUriDelimiter(pass)
                && !PaymosRedactor.containsAnchoredSecretPrefix(pass)
                && PaymosRedactor.redact(pass, activeSecrets).equals(pass);
    }

    public static String typeUri(String code) {
        if (!isSafeCode(code)) {
            return ERROR_CODES_DOCS_URL;
        }
        return ERROR_CODES_DOCS_URL + "#" + code;
    }

    public static String defaultCodeForStatus(int httpStatus) {
        String mapped = PaymosCatalog.httpErrorCategory(httpStatus);
        if (mapped != null) {
            return mapped;
        }
        return switch (httpStatus) {
            case 413 -> "payload_too_large";
            case 415 -> "unsupported_media_type";
            case 502 -> "bad_gateway";
            case 504 -> "request_timeout";
            default -> "api_error";
        };
    }

    public static String defaultTitleForStatus(int httpStatus) {
        return switch (httpStatus) {
            case 400 -> "Bad Request";
            case 401 -> "Authentication Failed";
            case 403 -> "Permission Denied";
            case 404 -> "Not Found";
            case 409 -> "Conflict";
            case 410 -> "Gone";
            case 413 -> "Payload Too Large";
            case 415 -> "Unsupported Media Type";
            case 429 -> "Rate Limit Exceeded";
            case 500 -> "Server Error";
            case 502 -> "Bad Gateway";
            case 503 -> "Service Unavailable";
            case 504 -> "Gateway Timeout";
            default -> "Paymos API Error";
        };
    }

    public static Optional<PaymosProblemDetails> parseStrict(
            String rawBody,
            Integer expectedHttpStatus,
            String... activeSecrets
    ) {
        if (rawBody == null || rawBody.isBlank()) {
            return Optional.empty();
        }
        if (rawBody.length() > MAX_BODY_BYTES
                || rawBody.getBytes(StandardCharsets.UTF_8).length > MAX_BODY_BYTES) {
            return Optional.empty();
        }
        if (expectedHttpStatus != null && (expectedHttpStatus < 400 || expectedHttpStatus > 599)) {
            return Optional.empty();
        }

        final Map<String, Object> map;
        try {
            map = PaymosJson.parseObject(rawBody);
        } catch (PaymosJson.JsonException ex) {
            return Optional.empty();
        }
        return parseStrictMap(map, expectedHttpStatus, activeSecrets);
    }

    public static Optional<PaymosProblemDetails> parseStrictMap(
            Map<String, Object> map,
            Integer expectedHttpStatus,
            String... activeSecrets
    ) {
        if (map == null) {
            return Optional.empty();
        }
        if (expectedHttpStatus != null && (expectedHttpStatus < 400 || expectedHttpStatus > 599)) {
            return Optional.empty();
        }

        Object rawStatusObj = map.get("status");
        Integer bodyStatus = null;
        if (rawStatusObj != null) {
            Long parsedLong = PaymosJson.getLong(map, "status");
            if (parsedLong == null || parsedLong < 400L || parsedLong > 599L) {
                return Optional.empty();
            }
            bodyStatus = parsedLong.intValue();
            if (expectedHttpStatus != null && !bodyStatus.equals(expectedHttpStatus)) {
                return Optional.empty();
            }
        }

        Integer resolvedStatus = bodyStatus != null ? bodyStatus : expectedHttpStatus;
        if (resolvedStatus == null || resolvedStatus < 400 || resolvedStatus > 599) {
            return Optional.empty();
        }

        Object rawTypeObj = map.get("type");
        final String resolvedType;
        if (rawTypeObj == null) {
            resolvedType = "about:blank";
        } else if (rawTypeObj instanceof String typeStr && isValidTypeUri(typeStr, activeSecrets)) {
            resolvedType = typeStr;
        } else {
            return Optional.empty();
        }

        Object rawCodeObj = map.get("code");
        final String resolvedCode;
        if (rawCodeObj == null) {
            resolvedCode = null;
        } else if (rawCodeObj instanceof String codeStr && isSafeCode(codeStr, activeSecrets)) {
            resolvedCode = codeStr;
        } else {
            return Optional.empty();
        }

        Object rawTitleObj = map.get("title");
        Object rawDetailObj = map.get("detail");
        Object rawFieldObj = map.get("field");
        Object rawTraceIdObj = map.get("trace_id");
        if ((rawTitleObj != null && !(rawTitleObj instanceof String))
                || (rawDetailObj != null && !(rawDetailObj instanceof String))
                || (rawFieldObj != null && !(rawFieldObj instanceof String))
                || (rawTraceIdObj != null && !(rawTraceIdObj instanceof String))) {
            return Optional.empty();
        }
        String rawTitle = (String) rawTitleObj;
        String rawDetail = (String) rawDetailObj;
        String rawField = (String) rawFieldObj;
        String rawTraceId = (String) rawTraceIdObj;

        String cleanedTitle = rawTitle == null ? "" : cleanText(rawTitle, 160, activeSecrets);
        String cleanedDetail = rawDetail == null ? "" : cleanText(rawDetail, MAX_TEXT_LENGTH, activeSecrets);
        String cleanedField = rawField == null ? "" : cleanText(rawField, 128, activeSecrets);
        String cleanedTraceId = rawTraceId == null ? "" : cleanText(rawTraceId, 128, activeSecrets);

        Object rawErrorsObj = map.get("errors");
        List<FieldError> fieldErrors = new ArrayList<>();
        if (rawErrorsObj != null) {
            if (!(rawErrorsObj instanceof List<?> rawList)) {
                return Optional.empty();
            }
            for (Object item : rawList) {
                if (fieldErrors.size() >= MAX_FIELD_ERRORS) {
                    break;
                }
                if (!(item instanceof Map<?, ?>)) {
                    return Optional.empty();
                }
                @SuppressWarnings("unchecked")
                Map<String, Object> errObj = (Map<String, Object>) item;
                String rawErrCode = PaymosJson.getString(errObj, "code");
                Object rawErrFieldObj = errObj.get("field");
                String eMsg = PaymosJson.getString(errObj, "message");
                if (rawErrCode == null || eMsg == null || !isSafeCode(rawErrCode, activeSecrets)) {
                    return Optional.empty();
                }
                if (rawErrFieldObj != null && !(rawErrFieldObj instanceof String)) {
                    return Optional.empty();
                }
                String cleanedMsg = cleanText(eMsg, 240, activeSecrets);
                if (cleanedMsg.isEmpty()) {
                    return Optional.empty();
                }
                String cleanedErrField = rawErrFieldObj == null
                        ? ""
                        : cleanText((String) rawErrFieldObj, 128, activeSecrets);
                fieldErrors.add(new FieldError(
                        rawErrCode,
                        cleanedErrField.isEmpty() ? null : cleanedErrField,
                        cleanedMsg
                ));
            }
        }

        boolean hasMarker = !cleanedTitle.isEmpty()
                || !cleanedDetail.isEmpty()
                || resolvedCode != null
                || !fieldErrors.isEmpty();
        if (!hasMarker) {
            return Optional.empty();
        }

        String safeTitle = !cleanedTitle.isEmpty() ? cleanedTitle : defaultTitleForStatus(resolvedStatus);
        String safeDetail = !cleanedDetail.isEmpty() ? cleanedDetail : safeTitle;
        String safeField = cleanedField.isEmpty() ? null : cleanedField;
        String safeTraceId = cleanedTraceId.isEmpty() ? null : cleanedTraceId;

        return Optional.of(new PaymosProblemDetails(
                resolvedType,
                safeTitle,
                resolvedStatus,
                safeDetail,
                resolvedCode,
                safeField,
                safeTraceId,
                fieldErrors
        ));
    }

    public static PaymosProblemDetails parseOrFallback(
            int httpStatus,
            String rawBody,
            String... activeSecrets
    ) {
        int baseStatus = (httpStatus >= 400 && httpStatus <= 599) ? httpStatus : 502;
        if (rawBody != null
                && !rawBody.isBlank()
                && rawBody.length() <= MAX_BODY_BYTES
                && rawBody.getBytes(StandardCharsets.UTF_8).length <= MAX_BODY_BYTES) {
            Optional<PaymosProblemDetails> strict = parseStrict(rawBody, baseStatus, activeSecrets);
            if (strict.isPresent()) {
                return strict.get();
            }
            try {
                Map<String, Object> map = PaymosJson.parseObject(rawBody);
                String rawTitle = PaymosJson.getString(map, "title");
                String rawDetail = PaymosJson.getString(map, "detail");
                String rawCode = PaymosJson.getString(map, "code");
                String rawType = PaymosJson.getString(map, "type");
                String rawField = PaymosJson.getString(map, "field");
                String rawTraceId = PaymosJson.getString(map, "trace_id");

                String cleanedTitle = rawTitle == null ? "" : cleanText(rawTitle, 160, activeSecrets);
                String cleanedDetail = rawDetail == null ? "" : cleanText(rawDetail, MAX_TEXT_LENGTH, activeSecrets);
                String cleanedField = rawField == null ? "" : cleanText(rawField, 128, activeSecrets);
                String cleanedTraceId = rawTraceId == null ? "" : cleanText(rawTraceId, 128, activeSecrets);

                List<FieldError> fieldErrors = new ArrayList<>();
                List<Object> rawErrors = PaymosJson.getArray(map, "errors");
                if (rawErrors != null) {
                    for (Object item : rawErrors) {
                        if (fieldErrors.size() >= MAX_FIELD_ERRORS) {
                            break;
                        }
                        if (item instanceof Map<?, ?>) {
                            @SuppressWarnings("unchecked")
                            Map<String, Object> errObj = (Map<String, Object>) item;
                            String rawErrCode = PaymosJson.getString(errObj, "code");
                            String eField = PaymosJson.getString(errObj, "field");
                            String eMsg = PaymosJson.getString(errObj, "message");
                            if (rawErrCode != null && eMsg != null) {
                                String cleanedMsg = cleanText(eMsg, 240, activeSecrets);
                                if (cleanedMsg.isEmpty()) {
                                    continue;
                                }
                                String safeErrCode = isSafeCode(rawErrCode, activeSecrets)
                                        ? rawErrCode
                                        : defaultCodeForStatus(baseStatus);
                                String cleanedErrField = eField == null ? "" : cleanText(eField, 128, activeSecrets);
                                fieldErrors.add(new FieldError(
                                        safeErrCode,
                                        cleanedErrField.isEmpty() ? null : cleanedErrField,
                                        cleanedMsg
                                ));
                            }
                        }
                    }
                }

                boolean hasUsableContent = !cleanedTitle.isEmpty()
                        || !cleanedDetail.isEmpty()
                        || isSafeCode(rawCode, activeSecrets)
                        || !fieldErrors.isEmpty();
                if (hasUsableContent) {
                    String safeCode = isSafeCode(rawCode, activeSecrets)
                            ? rawCode
                            : defaultCodeForStatus(baseStatus);
                    String safeType = isValidTypeUri(rawType, activeSecrets)
                            ? rawType
                            : typeUri(safeCode);
                    String safeTitle = !cleanedTitle.isEmpty() ? cleanedTitle : defaultTitleForStatus(baseStatus);
                    String safeDetail = !cleanedDetail.isEmpty() ? cleanedDetail : safeTitle;
                    String safeField = cleanedField.isEmpty() ? null : cleanedField;
                    String safeTraceId = cleanedTraceId.isEmpty() ? null : cleanedTraceId;
                    return new PaymosProblemDetails(
                            safeType, safeTitle, baseStatus, safeDetail, safeCode, safeField, safeTraceId, fieldErrors);
                }
            } catch (PaymosJson.JsonException ignored) {
                // Fall through to safe fixed status summary (never leak HTML or raw bodies).
            }
        }
        String fallbackCode = defaultCodeForStatus(baseStatus);
        String fallbackTitle = defaultTitleForStatus(baseStatus);
        return new PaymosProblemDetails(
                typeUri(fallbackCode),
                fallbackTitle,
                baseStatus,
                "Paymos API returned HTTP " + baseStatus + " (" + fallbackTitle + ").",
                fallbackCode,
                null,
                null,
                List.of()
        );
    }

    public static PaymosProblemDetails localError(int status, String code, String title, String detail) {
        if (status < 400 || status > 599) {
            throw new IllegalArgumentException("RFC 9457 ProblemDetails status must be between 400 and 599.");
        }
        String safeCode = isSafeCode(code) ? code : defaultCodeForStatus(status);
        String cleanedTitle = title == null ? "" : cleanText(title, 160);
        String cleanedDetail = detail == null ? "" : cleanText(detail, MAX_TEXT_LENGTH);
        String safeTitle = cleanedTitle.isEmpty() ? defaultTitleForStatus(status) : cleanedTitle;
        String safeDetail = cleanedDetail.isEmpty() ? safeTitle : cleanedDetail;
        return new PaymosProblemDetails(
                typeUri(safeCode), safeTitle, status, safeDetail, safeCode, null, null, List.of());
    }

    public Map<String, Object> toMap() {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("type", type);
        body.put("title", title);
        body.put("status", status);
        body.put("detail", detail);
        if (code != null) {
            body.put("code", code);
        }
        if (field != null) {
            body.put("field", field);
        }
        if (traceId != null) {
            body.put("trace_id", traceId);
        }
        if (!errors.isEmpty()) {
            List<Map<String, Object>> errList = new ArrayList<>(errors.size());
            for (FieldError item : errors) {
                Map<String, Object> errMap = new LinkedHashMap<>();
                errMap.put("code", item.code());
                if (item.field() != null) {
                    errMap.put("field", item.field());
                }
                errMap.put("message", item.message());
                errList.add(errMap);
            }
            body.put("errors", errList);
        }
        return body;
    }

    public String toJson() {
        return PaymosJson.stringify(toMap());
    }

    public String toSafeSummary() {
        StringBuilder sb = new StringBuilder();
        sb.append("HTTP ").append(status).append(' ');
        if (code != null && !code.isBlank()) {
            sb.append('[').append(code).append("] ");
        }
        if (detail != null && !detail.isBlank()) {
            sb.append(detail);
        } else if (title != null && !title.isBlank()) {
            sb.append(title);
        } else {
            sb.append("Request failed.");
        }
        if (field != null && !field.isBlank()) {
            sb.append(" (field: ").append(field).append(')');
        } else if (!errors.isEmpty()) {
            FieldError first = errors.get(0);
            sb.append(" (");
            if (first.field() != null && !first.field().isBlank()) {
                sb.append(first.field()).append(": ");
            }
            sb.append(first.message()).append(')');
        }
        return sb.toString();
    }

    private static String cleanText(String value, int maxLen, String... activeSecrets) {
        String sanitized = PaymosRedactor.sanitizeForDisplay(value, activeSecrets);
        if (sanitized.length() <= maxLen) {
            return sanitized;
        }
        int cut = maxLen;
        if (cut > 0 && Character.isHighSurrogate(sanitized.charAt(cut - 1))) {
            cut--;
        }
        return sanitized.substring(0, cut) + "...";
    }
}
