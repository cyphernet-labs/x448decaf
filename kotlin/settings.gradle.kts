pluginManagement {
    repositories {
        gradlePluginPortal()
        mavenCentral()
    }
}

rootProject.name = "x448decaf"

if (file("../deps/decaf448/kotlin").isDirectory) {
    includeBuild("../deps/decaf448/kotlin")
}
