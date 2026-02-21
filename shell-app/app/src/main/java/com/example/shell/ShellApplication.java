package com.example.shell;

import android.app.Application;
import android.content.Context;
import android.content.Intent;
import android.util.Log;

public class ShellApplication extends Application {
    private static final String TAG = "ShellApp";
    private static final String ORIGIN_MAIN_ACTIVITY = "com.example.original.MainActivity";
    private static final String AES_KEY = "0123456789abcdef";
    private static final String AES_IV = "abcdef0123456789";

    private static volatile boolean payloadLoaded = false;

    @Override
    protected void attachBaseContext(Context base) {
        super.attachBaseContext(base);
        payloadLoaded = DexPayloadLoader.loadPayload(base, AES_KEY, AES_IV, ORIGIN_MAIN_ACTIVITY);
        Log.i(TAG, "payloadLoaded=" + payloadLoaded);
    }

    public static boolean isPayloadLoaded() {
        return payloadLoaded;
    }

    public static boolean tryStartOriginalActivity(Context context) {
        if (!payloadLoaded) {
            return false;
        }
        try {
            Intent intent = new Intent();
            intent.setClassName(context, ORIGIN_MAIN_ACTIVITY);
            intent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
            context.startActivity(intent);
            return true;
        } catch (Throwable t) {
            Log.e(TAG, "Failed to start original Activity", t);
            return false;
        }
    }
}
