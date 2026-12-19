package io.paymos.zap;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.ByteArrayInputStream;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.HashSet;
import java.util.Set;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;
import javax.xml.XMLConstants;
import javax.xml.parsers.DocumentBuilderFactory;
import org.junit.jupiter.api.Test;
import org.w3c.dom.Document;

/**
 * Verifies {@link ExtensionPaymos} metadata/lifecycle and validates the assembled {@code .zap}
 * add-on archive ({@code ZapAddOn.xml}, compiled classes, JavaHelp docs/index at
 * {@code io/paymos/zap/help/}, {@code pscan} dependency, and zero extraneous bundled libraries).
 */
class ZapAddOnArchiveTest {

    @Test
    void extensionMetadataAndLifecycleAreValid() {
        ExtensionPaymos ext = new ExtensionPaymos();
        assertEquals("ExtensionPaymos", ext.getName());
        assertEquals("paymos", ext.getI18nPrefix());
        assertEquals("Paymos Security Scanner", ext.getUIName());
        assertEquals("Paymos Labs", ext.getAuthor());
        assertFalse(ext.getDescription().isBlank());
        assertTrue(ext.canUnload());
        assertTrue(ext.supportsDb("hsqldb"));
        assertTrue(ext.supportsLowMemory());
    }

    @Test
    void assembledZapArchiveContainsManifestClassesJavaHelpAndZeroExtraneousDeps() throws Exception {
        String archivePathProp = System.getProperty("zap.addon.archive");
        assertNotNull(archivePathProp, "System property zap.addon.archive must point to assembled .zap archive");

        Path archivePath = Path.of(archivePathProp);
        assertTrue(Files.isRegularFile(archivePath), "Assembled .zap archive must exist: " + archivePath);
        assertTrue(archivePath.getFileName().toString().endsWith(".zap"), "Archive must use .zap extension");

        Set<String> entryNames = new HashSet<>();
        String manifestXml;

        try (ZipFile zip = new ZipFile(archivePath.toFile())) {
            var entries = zip.entries();
            while (entries.hasMoreElements()) {
                ZipEntry entry = entries.nextElement();
                entryNames.add(entry.getName());
            }

            ZipEntry manifestEntry = zip.getEntry("ZapAddOn.xml");
            assertNotNull(manifestEntry, "ZapAddOn.xml must exist at archive root");
            try (InputStream in = zip.getInputStream(manifestEntry)) {
                manifestXml = new String(in.readAllBytes(), StandardCharsets.UTF_8);
            }
        }

        // Parse ZapAddOn.xml strictly to prove well-formed XML.
        DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();
        dbf.setFeature(XMLConstants.FEATURE_SECURE_PROCESSING, true);
        dbf.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
        Document doc = dbf.newDocumentBuilder().parse(
                new ByteArrayInputStream(manifestXml.getBytes(StandardCharsets.UTF_8)));
        assertEquals("zapaddon", doc.getDocumentElement().getTagName());

        assertTrue(manifestXml.contains("<name>Paymos Security Scanner</name>"), manifestXml);
        assertTrue(manifestXml.contains("<version>1.0.0</version>"), manifestXml);
        assertTrue(manifestXml.contains("<author>Paymos Labs</author>"), manifestXml);
        assertTrue(manifestXml.contains("<url>https://paymos.io/docs/overview</url>"), manifestXml);
        assertTrue(manifestXml.contains("<repo>https://github.com/Paymos-labs/zap-paymos</repo>"), manifestXml);
        assertTrue(manifestXml.contains("io.paymos.zap.ExtensionPaymos"), manifestXml);
        assertTrue(manifestXml.contains("io.paymos.zap.pscan.PaymosCredentialLeakScanRule"), manifestXml);
        assertTrue(manifestXml.contains("io.paymos.zap.pscan.PaymosIntegrationHygieneScanRule"), manifestXml);
        assertTrue(manifestXml.contains("io.paymos.zap.resources.Messages"), manifestXml);
        // H1: JavaHelp outside resources/help to prevent duplicate HelpSet loading in ZAP Desktop
        assertTrue(manifestXml.contains("io.paymos.zap.help%LC%.helpset"), manifestXml);
        assertFalse(manifestXml.contains("io.paymos.zap.resources.help"), manifestXml);
        // M6: Explicit ZAP 2.16+ pscan add-on dependency
        assertTrue(manifestXml.contains("<id>pscan</id>"), manifestXml);

        // Compiled classes present
        assertTrue(entryNames.contains("io/paymos/zap/ExtensionPaymos.class"));
        assertTrue(entryNames.contains("io/paymos/zap/pscan/PaymosScanSupport.class"));
        assertTrue(entryNames.contains("io/paymos/zap/pscan/PaymosCredentialLeakScanRule.class"));
        assertTrue(entryNames.contains("io/paymos/zap/pscan/PaymosIntegrationHygieneScanRule.class"));
        assertTrue(entryNames.contains("io/paymos/zap/core/PaymosCatalog.class"));
        assertTrue(entryNames.contains("io/paymos/zap/core/PaymosSigner.class"));
        assertTrue(entryNames.contains("io/paymos/zap/core/PaymosWebhookVerifier.class"));
        assertTrue(entryNames.contains("io/paymos/zap/core/PaymosCheckoutUrlValidator.class"));
        assertTrue(entryNames.contains("io/paymos/zap/core/PaymosRedactor.class"));
        assertTrue(entryNames.contains("io/paymos/zap/core/PaymosProblemDetails.class"));
        assertTrue(entryNames.contains("io/paymos/zap/core/PaymosJson.class"));

        // Message bundle and JavaHelp files + search index at io/paymos/zap/help/ (H1)
        assertTrue(entryNames.contains("io/paymos/zap/resources/Messages.properties"));
        assertTrue(entryNames.contains("io/paymos/zap/help/helpset.hs"));
        assertTrue(entryNames.contains("io/paymos/zap/help/toc.xml"));
        assertTrue(entryNames.contains("io/paymos/zap/help/map.jhm"));
        assertTrue(entryNames.contains("io/paymos/zap/help/index.xml"));
        assertTrue(entryNames.contains("io/paymos/zap/help/contents/paymos.html"));
        assertTrue(entryNames.contains("io/paymos/zap/help/contents/credential-leak.html"));
        assertTrue(entryNames.contains("io/paymos/zap/help/contents/integration-hygiene.html"));
        assertTrue(
                entryNames.stream().anyMatch(n -> n.startsWith("io/paymos/zap/help/JavaHelpSearch/")),
                "Expected JavaHelpSearch index under io/paymos/zap/help/JavaHelpSearch/"
        );
        assertFalse(
                entryNames.stream().anyMatch(n -> n.startsWith("io/paymos/zap/resources/help/")),
                "JavaHelp must not be packaged under io/paymos/zap/resources/help/"
        );

        // Zero extraneous bundled third-party jars or non-io/paymos classes
        assertFalse(entryNames.stream().anyMatch(n -> n.endsWith(".jar")), "No extraneous JARs should be bundled");
        assertFalse(
                entryNames.stream().anyMatch(n -> n.endsWith(".class") && !n.startsWith("io/paymos/zap/")),
                "Only io.paymos.zap classes should be bundled in the .zap archive"
        );
    }
}
