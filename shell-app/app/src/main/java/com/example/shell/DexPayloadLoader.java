package com.example.shell;

import android.content.Context;
import android.content.pm.ApplicationInfo;
import android.util.Log;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.lang.reflect.Array;
import java.lang.reflect.Field;
import java.util.Arrays;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;
import java.nio.ByteBuffer;

import javax.crypto.Cipher;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;

import dalvik.system.BaseDexClassLoader;
import dalvik.system.DexClassLoader;
import dalvik.system.InMemoryDexClassLoader;

public final class DexPayloadLoader {
    private static final String TAG = "DexPayloadLoader";
    private static final byte[] MAGIC = new byte[] { 'M', 'P', 'A', 'Y' };

    private DexPayloadLoader() {}

    public static boolean loadPayload(Context context, String key, String iv, String verifyClassName) {
        try {
            byte[] dexBytes = readOwnClassesDex(context);
            if (dexBytes == null || dexBytes.length < 8) {
                Log.w(TAG, "classes.dex not found or too small");
                return false;
            }

            int payloadLen = readLittleEndianInt(dexBytes, dexBytes.length - 4); //为什么减4
            byte[] magic = Arrays.copyOfRange(dexBytes, dexBytes.length - 8, dexBytes.length - 4);//减去8?
            if (!Arrays.equals(magic, MAGIC)) {
                Log.w(TAG, "Magic not found; no embedded payload");
                return false;
            }
            if (payloadLen <= 0 || payloadLen > dexBytes.length - 8) {
                Log.w(TAG, "Invalid payload length: " + payloadLen);
                return false;
            }

            int payloadStart = dexBytes.length - 8 - payloadLen;
            byte[] encrypted = Arrays.copyOfRange(dexBytes, payloadStart, payloadStart + payloadLen);
            byte[] decrypted = decryptAes(encrypted, key, iv);
            try {
                File dumpFile = new File(context.getExternalFilesDir(null), "dump_payload.dex");
                FileOutputStream fos = new FileOutputStream(dumpFile);
                fos.write(decrypted);
                fos.close();
                Log.e(TAG, "我已经把解密后的DEX写出到了: " + dumpFile.getAbsolutePath());
            } catch (Exception e) {
                e.printStackTrace();
            }
            if (decrypted == null || decrypted.length == 0) {
                Log.w(TAG, "Decryption failed or empty payload");
                return false;
            }
            ClassLoader payloadLoader;
            if (android.os.Build.VERSION.SDK_INT >= 26) {
                if (!looksLikeDex(decrypted)) {
                    Log.w(TAG, "Decrypted payload is not a dex file");
                    return false;
                }
                ByteBuffer buf = ByteBuffer.wrap(decrypted);
                payloadLoader = new InMemoryDexClassLoader(buf, context.getClassLoader());
            } else {
                java.io.File optDir = context.getCodeCacheDir();
                if (!looksLikeDex(decrypted)) {
                    Log.w(TAG, "Decrypted payload is not a dex file");
                    return false;
                }
                java.io.File payloadDex = new java.io.File(optDir, "payload.dex");
                writeFile(payloadDex, decrypted);
                payloadDex.setReadable(true, true);
                payloadDex.setWritable(false, true);
                String dexPath = payloadDex.getAbsolutePath();
                payloadLoader = new DexClassLoader(
                        dexPath,
                        optDir.getAbsolutePath(),
                        null,
                        context.getClassLoader()
                );
            }

            replaceAppClassLoader(context, payloadLoader);

            if (verifyClassName != null && !verifyClassName.isEmpty()) {
                try {
                    Class.forName(verifyClassName, false, payloadLoader);
                } catch (ClassNotFoundException e) {
                    Log.e(TAG, "Verify class not found in payload: " + verifyClassName, e);
                    return false;
                }
            }

            Log.i(TAG, "Payload dex loaded and app classloader replaced");
            return true;
        } catch (Throwable t) {
            Log.e(TAG, "loadPayload failed", t);
            return false;
        }
    }

    private static byte[] readOwnClassesDex(Context context) throws Exception {
        ApplicationInfo info = context.getApplicationInfo();
        String sourceDir = info.sourceDir;
        try (ZipFile zip = new ZipFile(sourceDir)) {
            ZipEntry entry = zip.getEntry("classes.dex");
            if (entry == null) {
                return null;
            }
            try (InputStream in = zip.getInputStream(entry)) {
                return readAllBytes(in);
            }
        }
    }

    private static byte[] decryptAes(byte[] data, String key, String iv) throws Exception {
        Cipher cipher = Cipher.getInstance("AES/CBC/PKCS5Padding");
        SecretKeySpec keySpec = new SecretKeySpec(key.getBytes("UTF-8"), "AES");
        IvParameterSpec ivSpec = new IvParameterSpec(iv.getBytes("UTF-8"));
        cipher.init(Cipher.DECRYPT_MODE, keySpec, ivSpec);
        return cipher.doFinal(data);
    }

    private static void writeFile(File file, byte[] data) throws Exception {
        File parent = file.getParentFile();
        if (parent != null && !parent.exists()) {
            parent.mkdirs();
        }
        try (FileOutputStream out = new FileOutputStream(file)) {
            out.write(data);
        }
    }

    private static byte[] readAllBytes(InputStream in) throws Exception {
        ByteArrayOutputStream baos = new ByteArrayOutputStream();
        byte[] buf = new byte[4096];
        int read;
        while ((read = in.read(buf)) != -1) {
            baos.write(buf, 0, read);
        }
        return baos.toByteArray();
    }

    private static int readLittleEndianInt(byte[] data, int offset) {
        return (data[offset] & 0xFF)
                | ((data[offset + 1] & 0xFF) << 8)
                | ((data[offset + 2] & 0xFF) << 16)
                | ((data[offset + 3] & 0xFF) << 24);
    }

    private static boolean looksLikeDex(byte[] data) {
        if (data.length < 8) {
            return false;
        }
        return data[0] == 'd' && data[1] == 'e' && data[2] == 'x' && data[3] == '\n';
    }

    private static void mergeDexElements(ClassLoader appLoader, ClassLoader payloadLoader) throws Exception {
        Object appPathList = getField(appLoader, BaseDexClassLoader.class, "pathList");
        Object payloadPathList = getField(payloadLoader, BaseDexClassLoader.class, "pathList");
        Object appElements = getField(appPathList, appPathList.getClass(), "dexElements");
        Object payloadElements = getField(payloadPathList, payloadPathList.getClass(), "dexElements");

        int appLength = Array.getLength(appElements);
        int payloadLength = Array.getLength(payloadElements);
        Object newElements = Array.newInstance(appElements.getClass().getComponentType(), appLength + payloadLength);

        // Put payload first so its classes take precedence
        for (int i = 0; i < payloadLength; i++) {
            Array.set(newElements, i, Array.get(payloadElements, i));
        }
        for (int i = 0; i < appLength; i++) {
            Array.set(newElements, payloadLength + i, Array.get(appElements, i));
        }

        setField(appPathList, appPathList.getClass(), "dexElements", newElements);
    }

    private static void replaceAppClassLoader(Context context, ClassLoader newLoader) throws Exception {
        // Replace LoadedApk.mClassLoader so framework uses our loader
        Object activityThread = getActivityThread();
        if (activityThread == null) {
            Log.w(TAG, "ActivityThread not found; cannot replace classloader");
            return;
        }
        String pkg = context.getPackageName();
        Object packages = getField(activityThread, activityThread.getClass(), "mPackages");
        Object ref = getFromMap(packages, pkg);
        if (ref instanceof java.lang.ref.WeakReference) {
            Object loadedApk = ((java.lang.ref.WeakReference<?>) ref).get();
            if (loadedApk != null) {
                setField(loadedApk, loadedApk.getClass(), "mClassLoader", newLoader);
            }
        }

        Object resPackages = null;
        try {
            resPackages = getField(activityThread, activityThread.getClass(), "mResourcePackages");
        } catch (Throwable ignored) {
            // not all versions have this
        }
        if (resPackages != null) {
            Object ref2 = getFromMap(resPackages, pkg);
            if (ref2 instanceof java.lang.ref.WeakReference) {
                Object loadedApk2 = ((java.lang.ref.WeakReference<?>) ref2).get();
                if (loadedApk2 != null) {
                    setField(loadedApk2, loadedApk2.getClass(), "mClassLoader", newLoader);
                }
            }
        }

        Thread.currentThread().setContextClassLoader(newLoader);
    }

    private static Object getActivityThread() {
        try {
            Class<?> at = Class.forName("android.app.ActivityThread");
            java.lang.reflect.Method m = at.getDeclaredMethod("currentActivityThread");
            m.setAccessible(true);
            return m.invoke(null);
        } catch (Throwable t) {
            return null;
        }
    }

    private static Object getFromMap(Object mapObj, String key) throws Exception {
        if (mapObj == null) {
            return null;
        }
        if (mapObj instanceof java.util.Map) {
            return ((java.util.Map<?, ?>) mapObj).get(key);
        }
        // android.util.ArrayMap
        java.lang.reflect.Method get = mapObj.getClass().getDeclaredMethod("get", Object.class);
        get.setAccessible(true);
        return get.invoke(mapObj, key);
    }

    private static Object getField(Object instance, Class<?> cls, String name) throws Exception {
        Field f = cls.getDeclaredField(name);
        f.setAccessible(true);
        return f.get(instance);
    }

    private static void setField(Object instance, Class<?> cls, String name, Object value) throws Exception {
        Field f = cls.getDeclaredField(name);
        f.setAccessible(true);
        f.set(instance, value);
    }
}
