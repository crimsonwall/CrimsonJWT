import org.zaproxy.gradle.addon.AddOnStatus

plugins {
    id("java-library")
    alias(libs.plugins.spotless)
    alias(libs.plugins.zaproxy.addon)
    alias(libs.plugins.zaproxy.common)
}

description = "Extracts, decodes, and analyses JSON Web Tokens from proxy traffic."

zapAddOn {
    addOnName.set("Crimson JWT")
    addOnStatus.set(AddOnStatus.BETA)

    manifest {
        zapVersion.set("2.17.0")
        author.set("Renico Koen / CrimsonWall")
        url.set("https://github.com/crimsonwall/crimsonjwt")
        extensions {
            register("com.crimsonwall.crimsonjwt.ExtensionCrimsonJwt")
        }
    }
}

repositories {
    mavenCentral()
}

group = "org.zaproxy.addon"

configure<JavaPluginExtension> {
    sourceCompatibility = JavaVersion.VERSION_17
    targetCompatibility = JavaVersion.VERSION_17
}

tasks.withType<JavaCompile>().configureEach {
    options.compilerArgs = options.compilerArgs + "-Xlint:processing"
    options.compilerArgs = options.compilerArgs - "-Werror"
}

dependencies {
    compileOnly("org.zaproxy:zap:2.17.0")
    compileOnly("biz.aQute.bnd:biz.aQute.bnd.annotation:7.2.3")
    compileOnly("com.google.code.findbugs:findbugs-annotations:3.0.1")
    implementation("org.json:json:20240303")

    implementation("org.jfree:jfreechart:1.5.6")
    implementation("net.sf.jung:jung-api:2.1.1")
    implementation("net.sf.jung:jung-graph-impl:2.1.1")
    implementation("net.sf.jung:jung-algorithms:2.1.1")
    implementation("net.sf.jung:jung-visualization:2.1.1")

    testImplementation("org.junit.jupiter:junit-jupiter:5.10.2")
    testRuntimeOnly("org.junit.platform:junit-platform-launcher:1.10.2")
    testImplementation("org.zaproxy:zap:2.17.0")
}

tasks.test {
    useJUnitPlatform()
}

spotless {
    java {
        clearSteps()
        licenseHeader(
            """
            /*
             * Crimson JWT - JWT Analyser for ZAP.
             *
             * Renico Koen / Crimson Wall / 2026
             *
             * Licensed under the Apache License, Version 2.0 (the "License");
             * you may not use this file except in compliance with the License.
             * You may obtain a copy of the License at
             *
             *     http://www.apache.org/licenses/LICENSE-2.0
             *
             * Unless required by applicable law or agreed to in writing, software
             * distributed under the License is distributed on an "AS IS" BASIS,
             * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
             * See the License for the specific language governing permissions and
             * limitations under the License.
             */
            """.trimIndent(),
        )
    }
}
