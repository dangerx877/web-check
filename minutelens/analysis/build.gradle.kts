plugins {
    kotlin("jvm")
}
java {
    sourceCompatibility = JavaVersion.VERSION_17
    targetCompatibility = JavaVersion.VERSION_17
}
kotlin { compilerOptions { jvmTarget.set(org.jetbrains.kotlin.gradle.dsl.JvmTarget.JVM_17) } }
dependencies {
    testImplementation(kotlin("test"))
    testImplementation("org.junit.jupiter:junit-jupiter:5.11.4")
    // Test-only: parse the contract fixture and the reference cases (JsonElement API, no compiler plugin needed).
    testImplementation("org.jetbrains.kotlinx:kotlinx-serialization-json:1.9.0")
    testRuntimeOnly("org.junit.platform:junit-platform-launcher")
}
tasks.test {
    useJUnitPlatform()
    // Paths the tests resolve against (module dir = analysis/, repository root = ..).
    systemProperty("minutelens.analysisDir", projectDir.absolutePath)
    systemProperty("minutelens.casesFile", layout.buildDirectory.file("reference-cases/random_cases.json").get().asFile.absolutePath)
    inputs.dir("reference")
    inputs.file("../contract/fixtures/acceptance_example.json")
    testLogging { events("passed", "skipped", "failed"); showStandardStreams = true }
}
