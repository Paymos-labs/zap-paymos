package io.paymos.zap;

import org.parosproxy.paros.Constant;
import org.parosproxy.paros.extension.ExtensionAdaptor;

/**
 * OWASP ZAP extension entry point for the Paymos Security Scanner add-on ({@code paymos}).
 *
 * <p>Passive scan rules in {@code io.paymos.zap.pscan} are discovered automatically by ZAP via
 * {@code ZapAddOn.xml} ({@code <pscanrules>}), while this extension exposes add-on metadata,
 * i18n message bundle prefix {@code "paymos"}, and clean dynamic unload support.
 */
public class ExtensionPaymos extends ExtensionAdaptor {

    /** Canonical ZAP extension identifier. */
    public static final String NAME = "ExtensionPaymos";

    /** Resource bundle i18n prefix matching {@code ZapAddOn.xml}. */
    protected static final String PREFIX = "paymos";

    private static final String DEFAULT_UI_NAME = "Paymos Security Scanner";
    private static final String DEFAULT_DESCRIPTION =
            "Passive security scanner rules for Paymos custodial crypto payment integrations: "
                    + "detects leaked credentials, cleartext or non-canonical API hosts, "
                    + "non-canonical webhook headers, unsafe Hosted Checkout URLs, and RFC 9457 error hygiene issues.";

    public ExtensionPaymos() {
        super(NAME);
    }

    @Override
    public String getI18nPrefix() {
        return PREFIX;
    }

    @Override
    public String getUIName() {
        return getMessageOrDefault(PREFIX + ".name", DEFAULT_UI_NAME);
    }

    @Override
    public String getDescription() {
        return getMessageOrDefault(PREFIX + ".desc", DEFAULT_DESCRIPTION);
    }

    @Override
    public String getAuthor() {
        return "Paymos Labs";
    }

    @Override
    public boolean canUnload() {
        return true;
    }

    @Override
    public boolean supportsDb(String type) {
        return true;
    }

    @Override
    public boolean supportsLowMemory() {
        return true;
    }

    static String getMessageOrDefault(String key, String fallback) {
        if (Constant.messages != null && Constant.messages.containsKey(key)) {
            return Constant.messages.getString(key);
        }
        return fallback;
    }
}
