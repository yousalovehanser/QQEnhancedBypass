# Keep Xposed entry point and all module classes.
# The release build loads the module reflectively from assets/xposed_init, so
# R8 must not strip or rename any of the module's own classes.
-keep class io.github.xalsace.qqbypass.** { *; }
-keep interface io.github.xalsace.qqbypass.** { *; }
-keep class io.github.xalsace.qqbypass.XposedEntry { public *; }

# Keep JNI bridge classes used by ByteHook and DexKit.
-keep class com.bytedance.android.bytehook.** { *; }
-keep class org.luckypray.dexkit.** { *; }
-keep class org.luckypray.dexkit.**$* { *; }

# Keep classes referenced by hook annotations, if any.
-keepclassmembers class * {
    @io.github.xalsace.qqbypass.annotation.KeepForHook *;
}

# Don't warn about the compileOnly Xposed API.
-dontwarn de.robv.android.xposed.**