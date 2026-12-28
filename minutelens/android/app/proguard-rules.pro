# kotlinx.serialization ships its own consumer rules; keep our @Serializable wire models' serializers.
-keepclassmembers @kotlinx.serialization.Serializable class app.minutelens.** {
    *** Companion;
    kotlinx.serialization.KSerializer serializer(...);
}
-keep,includedescriptorclasses class app.minutelens.**$$serializer { *; }
# Strip debug/verbose logging from release builds.
-assumenosideeffects class android.util.Log {
    public static int v(...);
    public static int d(...);
    public static int i(...);
}
