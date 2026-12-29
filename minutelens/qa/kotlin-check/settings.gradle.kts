// Standalone QA project: compiles ../../analysis/src/main as sources (no product build file is edited).
pluginManagement { repositories { mavenCentral(); gradlePluginPortal() } }
dependencyResolutionManagement { repositories { mavenCentral() } }
rootProject.name = "minutelens-qa-kotlin-check"
