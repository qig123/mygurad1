package com.example.shell;

import android.os.Bundle;
import android.widget.TextView;
import android.app.Activity;

public class MainActivity extends Activity {
    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        setContentView(R.layout.activity_main);

        if (ShellApplication.isPayloadLoaded()) {
            boolean started = ShellApplication.tryStartOriginalActivity(this);
            if (!started) {
                TextView tv = findViewById(R.id.text);
                tv.setText("Shell loaded payload, but failed to start original Activity.");
            }
        } else {
            TextView tv = findViewById(R.id.text);
            tv.setText("Shell App Running (payload not loaded yet).");
        }
    }
}
