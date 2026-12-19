package io.paymos.zap.pscan;

import io.paymos.zap.core.PaymosRedactor;
import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.util.Locale;
import java.util.Set;
import org.parosproxy.paros.network.HttpBody;

/**
 * Shared bounded body reader, binary content filter, and sanitize-before-truncate helpers for
 * Paymos OWASP ZAP passive scan rules.
 */
final class PaymosScanSupport {

    /** Maximum number of bytes sampled for NUL-byte sniffing when Content-Type is absent. */
    static final int NUL_SNIFF_BYTES = 512;

    private static final Set<String> BINARY_APPLICATION_TYPES = Set.of(
            "application/octet-stream",
            "application/pdf",
            "application/zip",
            "application/x-zip-compressed",
            "application/gzip",
            "application/x-gzip",
            "application/x-tar",
            "application/x-bzip2",
            "application/x-7z-compressed",
            "application/x-rar-compressed",
            "application/wasm",
            "application/font-woff",
            "application/font-woff2",
            "application/vnd.ms-fontobject",
            "application/x-font-ttf",
            "application/x-font-otf",
            "application/x-font-woff",
            "application/protobuf",
            "application/x-protobuf",
            "application/grpc",
            "application/grpc+proto",
            "application/msgpack",
            "application/cbor",
            "application/msword",
            "application/vnd.ms-excel",
            "application/vnd.ms-powerpoint"
    );

    private PaymosScanSupport() {
    }

    /** Extracts the lowercase MIME media type before any {@code ';'} parameter separator. */
    static String extractMediaType(String contentType) {
        if (contentType == null || contentType.isBlank()) {
            return "";
        }
        int semi = contentType.indexOf(';');
        String base = semi >= 0 ? contentType.substring(0, semi) : contentType;
        return base.trim().toLowerCase(Locale.ROOT);
    }

    /**
     * Returns {@code true} if {@code contentType} identifies a binary media type that should be
     * skipped by text-based passive scanning. Allows {@code image/svg+xml} and text/JSON/XML/JS
     * media types while skipping raster images, audio, video, fonts, archives, gzip, protobuf,
     * Office binaries, and {@code application/octet-stream}.
     */
    static boolean isBinaryContentType(String contentType) {
        String mediaType = extractMediaType(contentType);
        if (mediaType.isEmpty()) {
            return false;
        }
        if ("image/svg+xml".equals(mediaType)) {
            return false;
        }
        if (mediaType.startsWith("image/")
                || mediaType.startsWith("audio/")
                || mediaType.startsWith("video/")
                || mediaType.startsWith("font/")) {
            return true;
        }
        if (BINARY_APPLICATION_TYPES.contains(mediaType)) {
            return true;
        }
        return mediaType.startsWith("application/vnd.openxmlformats-officedocument.");
    }

    /**
     * Reads at most {@code maxBytes} bytes from {@code body} directly via
     * {@link HttpBody#getBytes()} (avoiding unbounded {@code toString()} allocations), skipping
     * binary media types and NUL-byte-containing bodies when {@code Content-Type} is absent.
     */
    static String readBoundedTextBody(HttpBody body, String contentType, int maxBytes) {
        if (body == null || maxBytes <= 0) {
            return "";
        }
        if (isBinaryContentType(contentType)) {
            return "";
        }
        byte[] raw = body.getBytes();
        if (raw == null || raw.length == 0) {
            return "";
        }
        if (extractMediaType(contentType).isEmpty() && containsNulInPrefix(raw, NUL_SNIFF_BYTES)) {
            return "";
        }
        int sliceLen = Math.min(raw.length, maxBytes);
        try {
            return StandardCharsets.UTF_8.newDecoder()
                    .onMalformedInput(CodingErrorAction.REPLACE)
                    .onUnmappableCharacter(CodingErrorAction.REPLACE)
                    .decode(ByteBuffer.wrap(raw, 0, sliceLen))
                    .toString();
        } catch (CharacterCodingException ex) {
            // Unreachable with CodingErrorAction.REPLACE
            return "";
        }
    }

    /**
     * Strictly sanitizes and redacts {@code raw} BEFORE truncating to {@code maxLen}, guaranteeing
     * raw secrets are never revealed and {@code [REDACTED]} / UTF-16 surrogate pairs are never split.
     */
    static String sanitizeAndTruncate(String raw, int maxLen, String... explicitSecrets) {
        String sanitized = PaymosRedactor.sanitizeForDisplay(raw, explicitSecrets);
        return PaymosRedactor.safeTruncate(sanitized, maxLen);
    }

    private static boolean containsNulInPrefix(byte[] bytes, int maxPrefix) {
        int limit = Math.min(bytes.length, maxPrefix);
        for (int i = 0; i < limit; i++) {
            if (bytes[i] == 0x00) {
                return true;
            }
        }
        return false;
    }
}
