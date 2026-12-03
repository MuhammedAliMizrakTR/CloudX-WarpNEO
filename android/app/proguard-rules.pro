# libbox JNI binding'leri isimleriyle çağrılır.
-keep class io.nekohasekai.libbox.** { *; }
-keep class go.** { *; }
-keepclasseswithmembernames class * {
    native <methods>;
}
-dontwarn org.bouncycastle.**
