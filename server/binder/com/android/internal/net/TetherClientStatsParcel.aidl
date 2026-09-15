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
}
