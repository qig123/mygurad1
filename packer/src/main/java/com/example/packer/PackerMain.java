package com.example.packer;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Enumeration;
import java.util.List;
import java.util.zip.Adler32;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;
import java.util.zip.ZipOutputStream;

import javax.crypto.Cipher;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;

public final class PackerMain {
    private static final byte[] MAGIC = new byte[] { 'M', 'P', 'A', 'Y' };
    private static final String AES_TRANSFORM = "AES/CBC/PKCS5Padding";
    private static final String AES_KEY = "0123456789abcdef";
    private static final String AES_IV = "abcdef0123456789";

    public static void main(String[] args) throws Exception {
        if (args.length < 3) {
            usage();
            return;
        }

        String shellApk = args[0];
        String originApk = args[1];
        String outApk = args[2];

        String apksignerPath = null;
        if (args.length >= 4) {
            apksignerPath = args[3];
        }

        System.out.println("shellApk  = " + shellApk);
        System.out.println("originApk = " + originApk);
        System.out.println("outApk    = " + outApk);

        byte[] shellDex = readEntry(shellApk, "classes.dex");
        if (shellDex == null) {
            throw new IllegalStateException("shell apk missing classes.dex");
        }

        byte[] originDex = readEntry(originApk, "classes.dex");
        if (originDex == null) {
            throw new IllegalStateException("origin apk missing classes.dex");
        }

        String expectedClass = "com/example/original/MainActivity";
        if (!containsAscii(originDex, expectedClass)) {
            throw new IllegalStateException("origin dex does not contain " + expectedClass
                    + " (check origin apk path / package name)");
        }
        if (containsAscii(shellDex, expectedClass)) {
            System.out.println("Warning: shell dex contains " + expectedClass
                    + " (did you swap shell/origin paths?)");
        }

        byte[] encrypted = encryptAes(originDex, AES_KEY, AES_IV);
        byte[] mergedDex = mergeDex(shellDex, encrypted);

        File unsigned = new File(outApk);
        buildNewApk(shellApk, mergedDex, unsigned);

        File aligned = unsigned;
        String zipalignPath = findZipAlign();
        if (zipalignPath != null) {
            File alignedOut = new File(outApk.replace(".apk", "-aligned.apk"));
            zipAlign(zipalignPath, unsigned, alignedOut);
            aligned = alignedOut;
            System.out.println("Aligned APK: " + aligned.getAbsolutePath());
        } else {
            System.out.println("zipalign not found; skipping alignment.");
        }

        if (apksignerPath == null) {
            apksignerPath = findApkSigner();
        }

        if (apksignerPath != null) {
            String signedOut = outApk.replace(".apk", "-signed.apk");
            signWithDebug(apksignerPath, aligned, new File(signedOut));
            System.out.println("Signed APK: " + signedOut);
        } else {
            System.out.println("Unsigned APK: " + aligned.getAbsolutePath());
            System.out.println("apksigner not found; please sign manually.");
        }
    }

    private static void usage() {
        System.out.println("Usage: java -jar packer.jar <shell.apk> <origin.apk> <out.apk> [apksigner_path]");
    }

    private static byte[] mergeDex(byte[] shellDex, byte[] encryptedPayload) throws Exception {
        ByteArrayOutputStream baos = new ByteArrayOutputStream();
        baos.write(shellDex);
        baos.write(encryptedPayload);
        baos.write(MAGIC);
        writeIntLE(baos, encryptedPayload.length);
        byte[] merged = baos.toByteArray();

        // Update dex header
        writeIntLE(merged, 0x20, merged.length); // file_size
        updateSignatureAndChecksum(merged);
        return merged;
    }

    private static void updateSignatureAndChecksum(byte[] dex) throws Exception {
        // signature: SHA-1 of everything after 0x20
        MessageDigest sha1 = MessageDigest.getInstance("SHA-1");
        sha1.update(dex, 0x20, dex.length - 0x20);
        byte[] signature = sha1.digest();
        System.arraycopy(signature, 0, dex, 0x0C, 20);

        // checksum: Adler32 of everything after 0x0C
        Adler32 adler32 = new Adler32();
        adler32.update(dex, 0x0C, dex.length - 0x0C);
        int checksum = (int) adler32.getValue();
        writeIntLE(dex, 0x08, checksum);
    }

    private static byte[] encryptAes(byte[] data, String key, String iv) throws Exception {
        Cipher cipher = Cipher.getInstance(AES_TRANSFORM);
        SecretKeySpec keySpec = new SecretKeySpec(key.getBytes(StandardCharsets.UTF_8), "AES");
        IvParameterSpec ivSpec = new IvParameterSpec(iv.getBytes(StandardCharsets.UTF_8));
        cipher.init(Cipher.ENCRYPT_MODE, keySpec, ivSpec);
        return cipher.doFinal(data);
    }

    private static byte[] readEntry(String apkPath, String entryName) throws Exception {
        try (ZipFile zip = new ZipFile(apkPath)) {
            ZipEntry entry = zip.getEntry(entryName);
            if (entry == null) {
                return null;
            }
            try (InputStream in = zip.getInputStream(entry)) {
                return readAllBytes(in);
            }
        }
    }

    private static void buildNewApk(String shellApk, byte[] newDex, File outApk) throws Exception {
        try (ZipFile zip = new ZipFile(shellApk);
             ZipOutputStream zos = new ZipOutputStream(new FileOutputStream(outApk))) {

            Enumeration<? extends ZipEntry> entries = zip.entries();
            while (entries.hasMoreElements()) {
                ZipEntry e = entries.nextElement();
                String name = e.getName();

                if (name.equals("META-INF/")) {
                    continue;
                }
                if (name.startsWith("META-INF/")) {
                    // drop existing signature files
                    continue;
                }

                ZipEntry outEntry = new ZipEntry(name);
                outEntry.setTime(e.getTime());
                if (e.getComment() != null) {
                    outEntry.setComment(e.getComment());
                }
                if (e.getExtra() != null) {
                    outEntry.setExtra(e.getExtra());
                }

                if (name.equals("classes.dex")) {
                    if (e.getMethod() == ZipEntry.STORED) {
                        outEntry.setMethod(ZipEntry.STORED);
                        outEntry.setSize(newDex.length);
                        outEntry.setCompressedSize(newDex.length);
                        outEntry.setCrc(crc32(newDex));
                    } else {
                        outEntry.setMethod(ZipEntry.DEFLATED);
                    }
                    zos.putNextEntry(outEntry);
                    zos.write(newDex);
                } else {
                    try (InputStream in = zip.getInputStream(e)) {
                        if (e.getMethod() == ZipEntry.STORED) {
                            byte[] data = readAllBytes(in);
                            outEntry.setMethod(ZipEntry.STORED);
                            outEntry.setSize(data.length);
                            outEntry.setCompressedSize(data.length);
                            outEntry.setCrc(crc32(data));
                            zos.putNextEntry(outEntry);
                            zos.write(data);
                        } else {
                            outEntry.setMethod(ZipEntry.DEFLATED);
                            zos.putNextEntry(outEntry);
                            copy(in, zos);
                        }
                    }
                }
                zos.closeEntry();
            }
        }
    }

    private static void signWithDebug(String apksignerPath, File unsignedApk, File signedApk) throws Exception {
        File debugKs = findDebugKeystore();
        if (debugKs == null) {
            System.out.println("debug.keystore not found; output unsigned only");
            return;
        }

        List<String> cmd = new ArrayList<>();
        cmd.add(apksignerPath);
        cmd.add("sign");
        cmd.add("--ks");
        cmd.add(debugKs.getAbsolutePath());
        cmd.add("--ks-pass");
        cmd.add("pass:android");
        cmd.add("--key-pass");
        cmd.add("pass:android");
        cmd.add("--ks-key-alias");
        cmd.add("androiddebugkey");
        cmd.add("--out");
        cmd.add(signedApk.getAbsolutePath());
        cmd.add(unsignedApk.getAbsolutePath());

        ProcessBuilder pb = new ProcessBuilder(cmd);
        pb.inheritIO();
        Process p = pb.start();
        int code = p.waitFor();
        if (code != 0) {
            throw new IllegalStateException("apksigner failed: exit code " + code);
        }
    }

    private static void zipAlign(String zipalignPath, File inApk, File outApk) throws Exception {
        List<String> cmd = new ArrayList<>();
        cmd.add(zipalignPath);
        cmd.add("-f");
        cmd.add("4");
        cmd.add(inApk.getAbsolutePath());
        cmd.add(outApk.getAbsolutePath());

        ProcessBuilder pb = new ProcessBuilder(cmd);
        pb.inheritIO();
        Process p = pb.start();
        int code = p.waitFor();
        if (code != 0) {
            throw new IllegalStateException("zipalign failed: exit code " + code);
        }
    }

    private static File findDebugKeystore() {
        String userHome = System.getProperty("user.home");
        File ks = new File(userHome, ".android/debug.keystore");
        if (ks.exists()) {
            return ks;
        }
        return null;
    }

    private static String findApkSigner() {
        String sdkRoot = System.getenv("ANDROID_SDK_ROOT");
        if (sdkRoot == null || sdkRoot.isEmpty()) {
            sdkRoot = System.getenv("ANDROID_HOME");
        }
        if (sdkRoot == null || sdkRoot.isEmpty()) {
            return null;
        }
        File buildTools = new File(sdkRoot, "build-tools");
        if (!buildTools.exists()) {
            return null;
        }
        File[] versions = buildTools.listFiles();
        if (versions == null) {
            return null;
        }
        String best = null;
        for (File v : versions) {
            File apksigner = new File(v, "apksigner.bat");
            if (apksigner.exists()) {
                String ver = v.getName();
                if (best == null || ver.compareTo(best) > 0) {
                    best = ver;
                }
            }
        }
        if (best == null) {
            return null;
        }
        return new File(new File(buildTools, best), "apksigner.bat").getAbsolutePath();
    }

    private static String findZipAlign() {
        String sdkRoot = System.getenv("ANDROID_SDK_ROOT");
        if (sdkRoot == null || sdkRoot.isEmpty()) {
            sdkRoot = System.getenv("ANDROID_HOME");
        }
        if (sdkRoot == null || sdkRoot.isEmpty()) {
            return null;
        }
        File buildTools = new File(sdkRoot, "build-tools");
        if (!buildTools.exists()) {
            return null;
        }
        File[] versions = buildTools.listFiles();
        if (versions == null) {
            return null;
        }
        String best = null;
        for (File v : versions) {
            File zipalign = new File(v, "zipalign.exe");
            if (zipalign.exists()) {
                String ver = v.getName();
                if (best == null || ver.compareTo(best) > 0) {
                    best = ver;
                }
            }
        }
        if (best == null) {
            return null;
        }
        return new File(new File(buildTools, best), "zipalign.exe").getAbsolutePath();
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

    private static void copy(InputStream in, ZipOutputStream out) throws Exception {
        byte[] buf = new byte[4096];
        int read;
        while ((read = in.read(buf)) != -1) {
            out.write(buf, 0, read);
        }
    }

    private static void writeIntLE(ByteArrayOutputStream baos, int value) {
        baos.write(value & 0xFF);
        baos.write((value >> 8) & 0xFF);
        baos.write((value >> 16) & 0xFF);
        baos.write((value >> 24) & 0xFF);
    }

    private static void writeIntLE(byte[] data, int offset, int value) {
        data[offset] = (byte) (value & 0xFF);
        data[offset + 1] = (byte) ((value >> 8) & 0xFF);
        data[offset + 2] = (byte) ((value >> 16) & 0xFF);
        data[offset + 3] = (byte) ((value >> 24) & 0xFF);
    }

    private static long crc32(byte[] data) throws Exception {
        java.util.zip.CRC32 crc = new java.util.zip.CRC32();
        crc.update(data);
        return crc.getValue();
    }

    private static boolean containsAscii(byte[] data, String needle) {
        byte[] n = needle.getBytes(StandardCharsets.US_ASCII);
        outer:
        for (int i = 0; i <= data.length - n.length; i++) {
            for (int j = 0; j < n.length; j++) {
                if (data[i + j] != n[j]) {
                    continue outer;
                }
            }
            return true;
        }
        return false;
    }

}
