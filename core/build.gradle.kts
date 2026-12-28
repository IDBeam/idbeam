plugins {
    id("org.jetbrains.kotlin.jvm")
}

java {
    sourceCompatibility = JavaVersion.VERSION_17
    targetCompatibility = JavaVersion.VERSION_17
}
kotlin {
    compilerOptions { jvmTarget.set(org.jetbrains.kotlin.gradle.dsl.JvmTarget.JVM_17) }
}

dependencies {
    // Android ships org.json itself, so it is only needed to compile and test.
    compileOnly("org.json:json:20240303")
    testImplementation("org.json:json:20240303")
}

// For linux/e2e_test.go, which runs this module against the real service.
tasks.register("printTestClasspath") {
    dependsOn("testClasses")
    val cp = sourceSets["test"].runtimeClasspath
    doLast { println(cp.asPath) }
}

tasks.register<JavaExec>("otpTest") {
    classpath = sourceSets["test"].runtimeClasspath
    mainClass.set("com.touhidshaikh.idbeam.core.OtpTestKt")
}
