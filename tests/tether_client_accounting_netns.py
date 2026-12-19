#!/usr/bin/env python3
"""Exercise tether client counting rules with real IPv4/IPv6 forwarded packets.

Run inside a disposable user/network namespace, with ip and iptables on PATH:
  unshare -Urn python3 tether_client_accounting_netns.py
The namespace must start without wlan0, rmnet0, clientwire or serverwire.
This validates netfilter rule semantics, not Android Binder or BPF integration.
"""
import os
import socket
import struct
import subprocess


def run(*args):
    return subprocess.check_output(args, text=True).strip()


def checksum(data):
    data += b'\0' * (len(data) % 2)
    value = sum(struct.unpack('!%dH' % (len(data) // 2), data))
    while value >> 16:
        value = (value & 65535) + (value >> 16)
    return (~value) & 65535


def mac(iface):
    return bytes.fromhex(run('ip', '-o', 'link', 'show', iface).split('link/ether ')[1]
                         .split()[0].replace(':', ''))


def udp(src, dst, ipv6, payload, dport=34567):
    af = socket.AF_INET6 if ipv6 else socket.AF_INET
    source, dest = socket.inet_pton(af, src), socket.inet_pton(af, dst)
    length = 8 + len(payload)
    header = struct.pack('!HHHH', 23456, dport, length, 0)
    pseudo = source + dest + (struct.pack('!I3xB', length, 17) if ipv6
                             else struct.pack('!BBH', 0, 17, length))
    header = header[:6] + struct.pack('!H', checksum(pseudo + header + payload) or 65535)
    if ipv6:
        ip = struct.pack('!IHBB', 6 << 28, length, 17, 64) + source + dest
    else:
        ip = struct.pack('!BBHHHBBH', 0x45, 0, 20 + length, 123, 0, 64, 17, 0) + source + dest
        ip = ip[:10] + struct.pack('!H', checksum(ip)) + ip[12:]
    return ip + header + payload


def counters(tool, chain):
    lines = run(tool, '-nvx', '-L', chain).splitlines()[2:]
    values = [list(map(int, line.split()[:2])) for line in lines if line.strip()]
    assert len(values) == 1, (chain, lines)
    return values[0]


def main():
    for router, wire in [('wlan0', 'clientwire'), ('rmnet0', 'serverwire')]:
        run('ip', 'link', 'add', router, 'type', 'veth', 'peer', 'name', wire)
        run('ip', 'link', 'set', router, 'up')
        run('ip', 'link', 'set', wire, 'up')
    for family in ('ipv4', 'ipv6'):
        with open('/proc/sys/net/%s/conf/all/forwarding' % family, 'w') as f:
            f.write('1')
    for iface, v4, v6 in [('wlan0', '192.0.2.1/24', '2001:db8:1::1/64'),
                           ('rmnet0', '198.51.100.1/24', '2001:db8:2::1/64')]:
        run('ip', 'addr', 'add', v4, 'dev', iface)
        run('ip', '-6', 'addr', 'add', v6, 'dev', iface, 'nodad')
    for iface, wire, v4, v6 in [('wlan0', 'clientwire', '192.0.2.2', '2001:db8:1::2'),
                               ('rmnet0', 'serverwire', '198.51.100.2', '2001:db8:2::2')]:
        address = ':'.join('%02x' % x for x in mac(wire))
        run('ip', 'neigh', 'replace', v4, 'lladdr', address, 'nud', 'permanent', 'dev', iface)
        run('ip', '-6', 'neigh', 'replace', v6, 'lladdr', address, 'nud', 'permanent', 'dev', iface)

    for ipv6, tool, client, server in [
            (False, os.environ.get('IPTABLES', 'iptables'), '192.0.2.2', '198.51.100.2'),
            (True, os.environ.get('IP6TABLES', 'ip6tables'), '2001:db8:1::2', '2001:db8:2::2')]:
        for chain in ['tetherctrl_FORWARD', 'tetherctrl_counters', 'tetherctrl_clients',
                      'tetherc_1_r', 'tetherc_1_t']:
            run(tool, '-N', chain)
        run(tool, '-A', 'FORWARD', '-j', 'tetherctrl_FORWARD')
        run(tool, '-A', 'tetherctrl_FORWARD', '-p', 'udp', '--dport', '9', '-j', 'DROP')
        run(tool, '-A', 'tetherctrl_FORWARD', '-g', 'tetherctrl_counters')
        run(tool, '-A', 'tetherctrl_counters', '-j', 'tetherctrl_clients')
        for direction in ['r', 't']:
            run(tool, '-A', 'tetherctrl_clients', '-j', 'tetherc_1_' + direction)
        run(tool, '-A', 'tetherc_1_r', '-i', 'rmnet0', '-o', 'wlan0', '-d', client, '-j', 'RETURN')
        run(tool, '-A', 'tetherc_1_t', '-i', 'wlan0', '-o', 'rmnet0', '-s', client, '-j', 'RETURN')
        run(tool, '-A', 'tetherctrl_counters', '-i', 'wlan0', '-o', 'rmnet0', '-j', 'RETURN')
        run(tool, '-A', 'tetherctrl_counters', '-i', 'rmnet0', '-o', 'wlan0', '-j', 'RETURN')
        for tx, count in [(True, 7), (False, 11)]:
            wire, peer = ('clientwire', 'serverwire') if tx else ('serverwire', 'clientwire')
            router = 'wlan0' if tx else 'rmnet0'
            src, dst = (client, server) if tx else (server, client)
            payload = b'tethering-accuracy-' + b'x' * 101
            packet = udp(src, dst, ipv6, payload)
            ethertype = 0x86dd if ipv6 else 0x0800
            frame = mac(router) + mac(wire) + struct.pack('!H', ethertype) + packet
            with socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(ethertype)) as rx:
                rx.bind((peer, 0))
                rx.settimeout(3)
                with socket.socket(socket.AF_PACKET, socket.SOCK_RAW) as sender:
                    sender.bind((wire, 0))
                    for _ in range(count):
                        sender.send(frame)
                        while payload not in rx.recv(65535):
                            pass
            measured = counters(tool, 'tetherc_1_' + ('t' if tx else 'r'))
            assert measured == [count, count * len(packet)], (ipv6, tx, measured, len(packet))
            print(('IPv6' if ipv6 else 'IPv4'), ('tx' if tx else 'rx'), measured, 'PASS')
        interface_rows = run(tool, '-nvx', '-L', 'tetherctrl_counters').splitlines()[3:]
        interface_totals = [list(map(int, row.split()[:2])) for row in interface_rows
                            if row.strip()]
        assert interface_totals == [[7, 7 * len(packet)], [11, 11 * len(packet)]], interface_totals
        print('Interface totals preserved without duplicate client counting: PASS')
        before = counters(tool, 'tetherc_1_t')
        # Packets rejected by the original forwarding policy must not enter accounting.
        packet = udp(client, server, ipv6, b'policy-rejected-packet', dport=9)
        frame = mac('wlan0') + mac('clientwire') + struct.pack(
                '!H', 0x86dd if ipv6 else 0x0800) + packet
        with socket.socket(socket.AF_PACKET, socket.SOCK_RAW) as sender:
            sender.bind(('clientwire', 0))
            sender.send(frame)
        # The control command serializes after send; verify the DROP counter as well.
        dropped = run(tool, '-nvx', '-L', 'tetherctrl_FORWARD').splitlines()[2].split()
        assert list(map(int, dropped[:2])) == [1, len(packet)], dropped
        assert counters(tool, 'tetherc_1_t') == before
        print('Rejected traffic remains rejected and uncounted: PASS')
        run(tool, '-D', 'tetherctrl_clients', '-j', 'tetherc_1_t')
        assert counters(tool, 'tetherc_1_t') == before
        print('Final detached snapshot preserved: PASS')


if __name__ == '__main__':
    main()
