import org.gradle.external.javadoc.StandardJavadocDocletOptions
import org.zaproxy.gradle.addon.AddOnStatus
import org.zaproxy.gradle.addon.misc.ConvertMarkdownToHtml

plugins {
    `java-library`
    id("org.zaproxy.add-on") version "0.13.1"
}

group = "io.paymos.zap"
description =
    "OWASP ZAP passive security scanner add-on for Paymos integrations: detects exposed credentials, cleartext or non-canonical API hosts, malformed webhook headers, unsafe Hosted Checkout URLs, and RFC 9457 error hygiene issues."

repositories {
    mavenCentral()
}

zapAddOn {
    addOnId.set("paymos")
    addOnName.set("Paymos Security Scanner")
    addOnVersion.set(project.version.toString())
    zapVersion.set("2.16.0")
    addOnStatus.set(AddOnStatus.BETA)

    releaseLink.set("https://github.com/Paymos-labs/zap-paymos/compare/v@PREVIOUS_VERSION@...v@CURRENT_VERSION@")
    unreleasedLink.set("https://github.com/Paymos-labs/zap-paymos/compare/v@CURRENT_VERSION@...HEAD")

    manifest {
        author.set("Paymos Labs")
        url.set("https://paymos.io/docs/overview")
        repo.set("https://github.com/Paymos-labs/zap-paymos")
        changesFile.set(
            tasks.named<ConvertMarkdownToHtml>("generateManifestChanges").flatMap { it.html }
        )
        notBeforeVersion.set("2.16.0")

        dependencies {
            javaVersion.set("17")
            addOns {
                register("pscan")
            }
        }

        bundle {
            baseName.set("io.paymos.zap.resources.Messages")
            prefix.set("paymos")
        }

        helpSet {
            baseName.set("io.paymos.zap.help%LC%.helpset")
            localeToken.set("%LC%")
        }
    }
}

java {
    sourceCompatibility = JavaVersion.VERSION_17
    targetCompatibility = JavaVersion.VERSION_17
}

dependencies {
    testImplementation(platform("org.junit:junit-bom:5.11.4"))
    testImplementation("org.junit.jupiter:junit-jupiter")
    testRuntimeOnly("org.junit.platform:junit-platform-launcher")
}

tasks.withType<JavaCompile>().configureEach {
    options.encoding = "UTF-8"
    options.release.set(17)
    options.compilerArgs.addAll(listOf("-Xlint:all", "-Werror"))
}

tasks.withType<Javadoc>().configureEach {
    options.encoding = "UTF-8"
    (options as StandardJavadocDocletOptions).apply {
        addStringOption("Xdoclint:all,-missing", "-quiet")
    }
}

tasks.jar {
    manifest {
        attributes(
            "Automatic-Module-Name" to "io.paymos.zap",
            "Implementation-Title" to "Paymos Security Scanner for OWASP ZAP",
            "Implementation-Version" to project.version.toString(),
            "Implementation-Vendor" to "Paymos Labs"
        )
    }
}

val jarZapAddOnTask = tasks.named<Jar>("jarZapAddOn")

tasks.test {
    dependsOn(jarZapAddOnTask)
    useJUnitPlatform()
    systemProperty(
        "zap.addon.archive",
        jarZapAddOnTask.flatMap { it.archiveFile }.get().asFile.absolutePath
    )
    testLogging {
        events("passed", "skipped", "failed")
        showStandardStreams = false
    }
}
