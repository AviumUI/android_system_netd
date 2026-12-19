package com.android.internal.net;

/** Per-client software-forwarding counters. @hide */
parcelable TetherClientStatsParcel {
    String upstream;
    String downstream;
    String address;
    int tag;
    long rxBytes;
    long rxPackets;
    long txBytes;
    long txPackets;
    // Identifies this counter lifetime; changes on rule recreation or netd restart.
    long generation;
    // Final frozen snapshot; retain until the consumer explicitly acknowledges this generation.
    boolean retired;
}
