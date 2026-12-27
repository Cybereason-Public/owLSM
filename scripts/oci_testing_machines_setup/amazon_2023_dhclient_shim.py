#!/usr/bin/python3
"""Minimal dhclient-compatible shim.

Amazon Linux 2023's generic (non-EC2) KVM image does not package an ISC
dhclient binary at all (no "dhcp-client"/isc-dhcp-client package exists in
its repos), but cloud-init's Oracle (OCI) datasource shells out to a command
literally named "dhclient" to acquire a temporary lease before the OCI
metadata endpoint (also the DHCP server, at 169.254.169.254) is reachable.

This implements just enough of a real DHCPv4 DISCOVER/OFFER/REQUEST/ACK
client, daemonized and writing an ISC-dhclient-style lease file, to satisfy
cloud-init's cloudinit/net/dhcp.py `dhcp_discovery()` contract:

    dhclient -1 -v -lf LEASE_FILE -pf PID_FILE <iface> -sf /bin/true

cloud-init copies this file into a sandbox tmpdir and execs it with exactly
those arguments, then waits for both LEASE_FILE and PID_FILE to appear, polls
PID_FILE until the named pid's parent is pid 1 (i.e. until we have
daemonized), then SIGKILLs us and parses LEASE_FILE. So we must: send a real
DHCP request on the given interface, write a lease file in the exact format
`cloudinit.net.dhcp.parse_dhcp_lease_file()` expects, then double-fork so our
final pid is reparented to init, and keep that final process alive (just
sleeping) so cloud-init can observe ppid==1 before it kills us.

HOW THIS FILE IS USED
----------------------
Baked into the AL2023 *vanilla* custom image (amazon2023_kernel_61_vanilla)
as /usr/sbin/dhclient, by `amazon_2023.sh --repair-vanilla-image` (this same
directory). This file is kept here purely as the reproducible source for
that /usr/sbin/dhclient, in case the vanilla image is ever rebuilt from a
fresh upstream qcow2.
"""
import os
import random
import re
import socket
import struct
import sys
import time

MAGIC_COOKIE = b"\x63\x82\x53\x63"
DHCPDISCOVER = 1
DHCPREQUEST = 3


def get_mac(iface):
    with open("/sys/class/net/%s/address" % iface) as f:
        mac_str = f.read().strip()
    return bytes.fromhex(mac_str.replace(":", ""))


def build_packet(xid, mac, msg_type, extra_options=b""):
    chaddr = mac + b"\x00" * (16 - len(mac))
    packet = struct.pack(
        "!BBBBIHH4s4s4s4s16s64s128s",
        1, 1, 6, 0,                     # op, htype, hlen, hops
        xid,
        0, 0x8000,                      # secs, flags (broadcast bit set)
        b"\x00\x00\x00\x00",            # ciaddr
        b"\x00\x00\x00\x00",            # yiaddr
        b"\x00\x00\x00\x00",            # siaddr
        b"\x00\x00\x00\x00",            # giaddr
        chaddr,
        b"\x00" * 64,                   # sname
        b"\x00" * 128,                  # file
    )
    packet += MAGIC_COOKIE
    packet += bytes([53, 1, msg_type])
    packet += bytes([55, 4, 1, 3, 6, 28])  # param request list
    packet += extra_options
    packet += bytes([255])
    return packet


def parse_options(data):
    opts = {}
    i = 0
    n = len(data)
    while i < n:
        code = data[i]
        if code == 255:
            break
        if code == 0:
            i += 1
            continue
        length = data[i + 1]
        value = data[i + 2:i + 2 + length]
        opts[code] = value
        i += 2 + length
    return opts


def parse_reply(buf):
    if len(buf) < 240:
        return None
    xid = struct.unpack("!I", buf[4:8])[0]
    yiaddr = socket.inet_ntoa(buf[16:20])
    opts = parse_options(buf[240:])
    return xid, yiaddr, opts


def dbg(msg):
    with open("/var/log/owlsm-dhclient-shim.log", "a") as logf:
        logf.write("%s: %s\n" % (time.ctime(), msg))


def ip_checksum(data):
    if len(data) % 2:
        data += b"\x00"
    total = 0
    for i in range(0, len(data), 2):
        total += (data[i] << 8) + data[i + 1]
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def build_frame(src_mac, bootp_payload):
    # The OCI DHCP responder replies to the subnet's directed broadcast
    # address rather than the limited broadcast 255.255.255.255, and our
    # interface has no address/subnet configured yet at this point in boot,
    # so a plain UDP/IP socket's kernel-level local-delivery check silently
    # drops such a reply before it ever reaches userspace (confirmed by
    # comparing a parallel AF_PACKET sniff against our UDP socket during
    # development: the reply frame reliably appears on the wire but never
    # reaches recvfrom()). Build and parse raw Ethernet/IP/UDP frames
    # ourselves instead, exactly as the real ISC dhclient does, so delivery
    # never depends on the kernel's IP routing/local-address state.
    eth = b"\xff\xff\xff\xff\xff\xff" + src_mac + b"\x08\x00"

    udp_len = 8 + len(bootp_payload)
    udp_hdr = struct.pack("!HHHH", 68, 67, udp_len, 0)
    udp = udp_hdr + bootp_payload

    total_len = 20 + udp_len
    ip_hdr = struct.pack(
        "!BBHHHBBH4s4s",
        0x45, 0, total_len, 0, 0, 64, 17, 0,
        b"\x00\x00\x00\x00", b"\xff\xff\xff\xff",
    )
    csum = ip_checksum(ip_hdr)
    ip_hdr = struct.pack(
        "!BBHHHBBH4s4s",
        0x45, 0, total_len, 0, 0, 64, 17, csum,
        b"\x00\x00\x00\x00", b"\xff\xff\xff\xff",
    )
    return eth + ip_hdr + udp


def parse_frame(frame):
    """Return the BOOTP payload of an IPv4/UDP/dport=68 frame, else None."""
    if len(frame) < 14 + 20 + 8:
        return None
    if frame[12:14] != b"\x08\x00":
        return None
    ip_hdr = frame[14:34]
    ihl = (ip_hdr[0] & 0x0F) * 4
    proto = ip_hdr[9]
    if proto != 17:
        return None
    udp_off = 14 + ihl
    if len(frame) < udp_off + 8:
        return None
    sport, dport, udp_len = struct.unpack("!HHH", frame[udp_off:udp_off + 6])
    if dport != 68:
        return None
    return frame[udp_off + 8:]


def send_and_wait_once(psock, src_mac, bootp_packet, xid, timeout):
    frame = build_frame(src_mac, bootp_packet)
    n = psock.send(frame)
    dbg("sent %d bytes (frame), xid=%08x" % (n, xid))
    deadline = time.time() + timeout
    while time.time() < deadline:
        psock.settimeout(max(0.1, deadline - time.time()))
        try:
            buf = psock.recv(4096)
        except socket.timeout:
            dbg("recv timed out waiting for xid=%08x" % xid)
            return None
        except OSError as exc:
            dbg("recv OSError: %r" % exc)
            return None
        bootp = parse_frame(buf)
        if bootp is None:
            continue
        parsed = parse_reply(bootp)
        if parsed is None:
            dbg("bootp payload too short to parse (%d bytes)" % len(bootp))
            continue
        got_xid, yiaddr, opts = parsed
        dbg(
            "parsed xid=%08x yiaddr=%s msgtype=%r"
            % (got_xid, yiaddr, opts.get(53))
        )
        if got_xid == xid:
            return yiaddr, opts
    return None


def send_and_wait(psock, src_mac, packet, xid, attempts=6, per_attempt_timeout=2.0):
    # The OCI hypervisor's virtual switch port may not be ready to pass
    # broadcast DHCP traffic in the first second or so after the guest NIC
    # reports link-up (we are racing it, right at boot). A single long wait
    # does not help if the very first DISCOVER/REQUEST is dropped on the
    # floor, so retransmit a few times with a short per-attempt timeout
    # instead, mirroring real DHCP client retry behavior (RFC 2131).
    for attempt in range(attempts):
        dbg("attempt %d/%d" % (attempt + 1, attempts))
        result = send_and_wait_once(psock, src_mac, packet, xid, per_attempt_timeout)
        if result is not None:
            return result
    return None


def do_dhcp(iface):
    mac = get_mac(iface)
    dbg("iface=%s mac=%s" % (iface, mac.hex(":")))

    ETH_P_IP = 0x0800
    psock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(ETH_P_IP))
    psock.bind((iface, 0))
    dbg("raw packet socket bound to %s" % iface)

    xid = random.randint(0, 0xFFFFFFFF)
    discover = build_packet(xid, mac, DHCPDISCOVER)
    offer = send_and_wait(psock, mac, discover, xid)
    if offer is None:
        raise RuntimeError("no DHCPOFFER received")
    offered_ip, offer_opts = offer
    server_id = offer_opts.get(54)
    if server_id is None:
        raise RuntimeError("DHCPOFFER missing server identifier")

    extra = bytes([50, 4]) + socket.inet_aton(offered_ip)
    extra += bytes([54, 4]) + bytes(server_id)
    request = build_packet(xid, mac, DHCPREQUEST, extra_options=extra)
    ack = send_and_wait(psock, mac, request, xid)
    psock.close()
    if ack is None:
        raise RuntimeError("no DHCPACK received")
    final_ip, ack_opts = ack

    def ip_opt(code):
        v = ack_opts.get(code)
        return socket.inet_ntoa(v[:4]) if v else None

    return {
        "interface": iface,
        "fixed-address": final_ip,
        "subnet-mask": ip_opt(1),
        "routers": ip_opt(3),
        "broadcast-address": ip_opt(28),
        "dhcp-server-identifier": ip_opt(54),
    }


def write_lease_file(path, lease):
    lines = ["lease {"]
    lines.append('  interface "%s";' % lease["interface"])
    lines.append("  fixed-address %s;" % lease["fixed-address"])
    if lease.get("subnet-mask"):
        lines.append("  option subnet-mask %s;" % lease["subnet-mask"])
    if lease.get("routers"):
        lines.append("  option routers %s;" % lease["routers"])
    if lease.get("broadcast-address"):
        lines.append("  option broadcast-address %s;" % lease["broadcast-address"])
    if lease.get("dhcp-server-identifier"):
        lines.append(
            "  option dhcp-server-identifier %s;" % lease["dhcp-server-identifier"]
        )
    lines.append("}")
    with open(path, "w") as f:
        f.write("\n".join(lines) + "\n")


def main():
    args = sys.argv[1:]
    lease_file = None
    pid_file = None
    iface = None
    i = 0
    while i < len(args):
        a = args[i]
        if a == "-lf":
            lease_file = args[i + 1]
            i += 2
        elif a == "-pf":
            pid_file = args[i + 1]
            i += 2
        elif a == "-sf":
            i += 2
        elif a in ("-1", "-v", "-4"):
            i += 1
        elif not a.startswith("-"):
            iface = a
            i += 1
        else:
            i += 1

    if not (lease_file and pid_file and iface):
        sys.stderr.write("owlsm-dhclient-shim: missing required arguments\n")
        sys.exit(1)

    try:
        lease = do_dhcp(iface)
        write_lease_file(lease_file, lease)
    except Exception as exc:
        with open("/var/log/owlsm-dhclient-shim.log", "a") as logf:
            logf.write("%s: FAILED: %r\n" % (time.ctime(), exc))
        sys.exit(1)
    else:
        with open("/var/log/owlsm-dhclient-shim.log", "a") as logf:
            logf.write("%s: OK: %r\n" % (time.ctime(), lease))

    # Daemonize (double fork) so our final pid's ppid becomes 1, as
    # cloud-init's dhcp_discovery() requires before it will read the lease
    # file and SIGKILL us. cloud-init captures our stdout/stderr by reading
    # the pipe to EOF (subprocess.communicate()); EOF only happens once every
    # process holding a copy of that pipe fd closes it, so the long-lived
    # final daemon must redirect its inherited stdin/stdout/stderr away (to
    # /dev/null) or cloud-init hangs forever waiting for output that will
    # never end.
    if os.fork() > 0:
        os._exit(0)
    os.setsid()
    if os.fork() > 0:
        os._exit(0)

    devnull_fd = os.open(os.devnull, os.O_RDWR)
    os.dup2(devnull_fd, 0)
    os.dup2(devnull_fd, 1)
    os.dup2(devnull_fd, 2)

    with open(pid_file, "w") as f:
        f.write(str(os.getpid()) + "\n")

    # Wait to be killed by cloud-init.
    while True:
        time.sleep(1)


if __name__ == "__main__":
    main()
