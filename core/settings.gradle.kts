// Only used when this module is built by itself. The app includes it as a subproject.
pluginManagement {
    repositories {
        mavenCentral()
        gradlePluginPortal()
    }
    plugins { id("org.jetbrains.kotlin.jvm") version "2.0.21" }
}
dependencyResolutionManagement {
    repositories { mavenCentral() }
}
rootProject.name = "idbeam-core"
