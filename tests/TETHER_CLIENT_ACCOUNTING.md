# Client traffic accounting validation

The counters measure IP-layer bytes and packets forwarded between a downstream interface and
an upstream interface for a known client address. Link-layer overhead, packets to the hotspot
itself, and packets rejected before the tethering counters chain are not client forwarded usage.
Client addresses learned after traffic has already passed cannot retroactively classify that
traffic; it remains part of the interface total. Counters alone cannot reconstruct traffic lost
between a daemon crash and its last successful snapshot.

## Accounting invariants

- BPF-forwarded packets and netfilter-forwarded packets are complementary. Report both sets of
  tagged entries, without adding netfilter interface totals a second time.
- Hardware offload must remain stopped when client accounting is enabled, because its HAL does
  not provide client attribution. BPF offload remains available.
- Rule identity includes the upstream, downstream, normalized IP address and client tag. Several
  addresses may share a tag; a single address on an interface pair cannot have two owners.
- The client counting hook is a jump from `tetherctrl_counters`. It returns to the original
  accounting chain and never supplies an ACCEPT verdict.
- A read returns cumulative counters and a generation. Repeated snapshots in the same generation
  must not change reported usage. A new generation may begin at smaller values.
- Removal detaches the rule entrance before reading its final counters. Retired snapshots remain
  available until acknowledged after the consumer has accounted them.
- Failed reads do not advance consumer baselines. Failed installs do not publish an installed
  state in the daemon.

## Automated checks

Build `netd_unit_test` and `TetheringTests` using the configured Android build environment. Run
`TetherControllerTest.ClientCounters*` in the native test, and `BpfCoordinatorTest` plus
`TetheringTest.testClientAccountingKeepsHardwareOffloadStopped` in instrumentation.

`tether_client_accounting_netns.py` sends real Ethernet/IP packets through a disposable Linux
router namespace. It asserts packet counts, L3 byte counts, unchanged DROP behavior and detached
counter preservation. Run with `unshare -Urn python3 tether_client_accounting_netns.py` and the
appropriate `ip`, `iptables` and `ip6tables` tools available. `IPTABLES` and `IP6TABLES` override
the binary paths. A host nft backend check establishes rule semantics but does not replace an
Android legacy-iptables/BPF integration run.

## Device acceptance

Use the netd binary and Tethering APEX from the same build; the private OEM AIDL is updated as a
pair. Do not install only the Settings APK or only netd.

After installing the build, collect `dumpsys tethering`, `dumpsys netstats` and logcat. Confirm
the software service is connected and its successful snapshot count advances. Use two clients
with different addresses and capture the traffic at the upstream and downstream, then compare
L3 packet sizes by direction against the tagged usage increments. Repeat with IPv6, CLAT,
BPF disabled, connection-map exhaustion, address replacement, disconnect/reconnect and upstream
changes. Check that interface totals are not duplicated and that hardware offload remains stopped.
Run quota/drop checks separately: attempted or rejected traffic must not count as forwarded traffic.

Build success and mocked unit tests alone do not establish device-level accuracy. Record the ROM
build, packet capture, initial/final counters and observed discrepancy for every acceptance run.
