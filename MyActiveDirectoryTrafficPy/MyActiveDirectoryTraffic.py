r"""
My Active Directory Traffic: what this computer says to domain controllers and DNS servers, call by call, and every other protocol and
broadcast on its network connections, each rated and explained.

Standard library only. Windows 10/11 and Windows Server.
    py MyActiveDirectoryTraffic.py                asks for Administrator rights (packet capture needs them), opens the page
    py MyActiveDirectoryTraffic.py --no-elevate   no prompt; open connections only, no packets
    py MyActiveDirectoryTraffic.py --demo         made-up domain and traffic, to try the page

With Npcap installed it reads complete frames (IPv4, IPv6, ARP and switch protocols). Without it, a Windows raw socket gives
IPv4 only. It only listens: it sends nothing to the domain controllers. Packet contents are not written to disk and
passwords and tickets are never read out. The capture code is shared with My Network (../MyNetworkPy/My_network.py).
"""

import argparse
import collections
import ctypes
import http.server
import ipaddress
import json
import os
import re
import secrets
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse
import webbrowser
import winreg

HERE = os.path.dirname(os.path.abspath(__file__))
FROZEN = getattr(sys, 'frozen', False)       # running as MyActiveDirectoryTraffic.exe
RESOURCES = getattr(sys, '_MEIPASS', HERE)
if not FROZEN:
    sys.path.insert(0, os.path.join(os.path.dirname(HERE), 'MyNetworkPy'))
    sys.path.insert(1, HERE)

import My_network as N      # noqa: E402  packet capture and Windows network calls
import adcalls as A         # noqa: E402
import protocols as P       # noqa: E402
import winlogs as W         # noqa: E402

APP_NAME = 'My Active Directory Traffic'
APP_VERSION = '0.1'
APP_DIR = os.path.join(os.environ.get('LOCALAPPDATA', HERE), 'MyActiveDirectoryTraffic')
SITE_ORIGINS = ('https://nesiam.com', 'https://www.nesiam.com', 'https://jaykaluza.github.io')
LINK_SCHEME = 'myactivedirectorytraffic'
LINK_PATTERN = re.compile(r'^myactivedirectorytraffic:(//)?(run|unregister)?/?$', re.I)
DASHBOARD_URL = re.compile(r'^http://localhost:\d{1,5}/\?k=[\w-]{20,}$')
CLOSED_GRACE_S = 8

MAX_CONVERSATIONS = 3000
MAX_CALLS = 8000        # AD calls remembered
MAX_DNS = 4000
MAX_LIVE = 1500
MAX_NAMES = 5000
MAX_DCS = 64
SAMPLES = 12            # latest messages kept per conversation

DOH_SERVERS = {'1.1.1.1', '1.0.0.1', '1.1.1.2', '1.0.0.2', '1.1.1.3', '1.0.0.3', '8.8.8.8', '8.8.4.4', '9.9.9.9', '149.112.112.112', '94.140.14.14', '94.140.15.15',
               '208.67.222.222', '208.67.220.220', '2606:4700:4700::1111', '2606:4700:4700::1001', '2001:4860:4860::8888', '2001:4860:4860::8844', '2620:fe::fe'}
L2_NAMES = {0x88CC: 'lldp', 0x888E: 'eapol', 0x88D9: 'lltd'}
EXTRA_PRIORITY = {'bad': 0, 'warn': 1, 'ok': 2, 'unknown': 3}


class Monitor:
    def __init__(self, mode='capture', note=''):
        self.mode, self.note, self.engine = mode, note, ''
        self.lock = threading.RLock()
        self.own = set()            # this PC's addresses
        self.own_macs = set()
        self.broadcasts = {'255.255.255.255'}
        self.gateways = set()
        self.domain, self.join = '', 'Not checked yet'
        self.domains = set()        # AD domain names seen or configured, lower case
        self.dc_hosts = set()       # domain controller host names, lower case
        self.dcs = {}               # address -> {'names': set, 'why': set}
        self.dns_servers = {}       # address -> where it came from
        self.names = collections.OrderedDict()   # address -> name, learned from DNS answers
        self.conversations = {}     # (protocol key, peer) -> dict
        self.calls = collections.deque(maxlen=MAX_CALLS)
        self.dns_log = collections.deque(maxlen=MAX_DNS)
        self.live = collections.deque(maxlen=MAX_LIVE)
        self.rpc_contexts = collections.OrderedDict()
        self.owners = {}            # (6 or 17, local port) -> program
        self.known_connections = set()
        self.seq = 0
        self.packets = 0
        self.signin = {'checked': False}    # Netlogon and Kerberos facts from Windows itself
        self.last_client = 0.0
        self.tab_closed_at = 0.0
        self.stopping = False
        self.stop = threading.Event()

    # ------------------------------------------------------------ small helpers

    def _next(self):
        self.seq += 1
        return self.seq

    def add_dc(self, address, why, name=''):
        if not address or address in self.own and why != 'This computer answers as one':
            return
        if address not in self.dcs and len(self.dcs) >= MAX_DCS:
            return
        entry = self.dcs.setdefault(address, {'names': set(), 'why': set()})
        entry['why'].add(why)
        if name:
            entry['names'].add(name.lower())
            self.dc_hosts.add(name.lower())

    def learn_name(self, address, name):
        self.names[address] = name
        self.names.move_to_end(address)
        while len(self.names) > MAX_NAMES:
            self.names.popitem(last=False)
        if name.lower() in self.dc_hosts:
            self.add_dc(address, 'DNS answer for a domain controller name', name)

    def role(self, address, cast=''):
        if cast:
            return cast.capitalize()
        if address in self.dcs:
            return 'Domain controller'
        if address in self.dns_servers:
            return 'DNS server'
        if address in self.gateways:
            return 'Router'
        if address in self.own:
            return 'This computer'
        try:
            ip = ipaddress.ip_address(address)
        except ValueError:
            return 'Local network'
        return 'Internet' if ip.is_global else 'Local network'

    def cast_kind(self, dst, eth_dst=''):
        if dst in self.broadcasts or eth_dst == 'ff:ff:ff:ff:ff:ff':
            return 'broadcast'
        try:
            if ipaddress.ip_address(dst).is_multicast:
                return 'multicast'
        except ValueError:
            pass
        return 'multicast' if eth_dst and int(eth_dst[:2], 16) & 1 else ''

    # ------------------------------------------------------------ frames in

    def ingest_frame(self, frame, ts=None):
        """One Ethernet frame, as captured by Npcap."""
        if len(frame) < 14:
            return
        ts = ts or time.time()
        kind, o = struct.unpack_from('!H', frame, 12)[0], 14
        if kind == 0x8100 and len(frame) >= 18:
            kind, o = struct.unpack_from('!H', frame, 16)[0], 18
        eth = (N.format_mac(frame[6:12]), N.format_mac(frame[:6]))
        body = frame[o:]
        try:
            if kind == 0x0800:
                self.ingest_ip4(body, ts, eth)
            elif kind == 0x86DD:
                self.ingest_ip6(body, ts, eth)
            elif kind == N.ARP:
                self.ingest_arp(body, ts, eth)
            else:
                if kind < 0x600:     # an 802.3 length: switch protocols
                    key = 'stp' if eth[1] == '01:80:c2:00:00:00' else 'cdp' if eth[1] == '01:00:0c:cc:cc:cc' else 'l2-other'
                else:
                    key = L2_NAMES.get(kind, 'l2-other')
                cast = self.cast_kind('', eth[1])
                if eth[0] in self.own_macs:
                    self.record(key, ts, 'out', eth[1], cast, 0, 0, len(frame), f'Frame type {kind:#06x}')
                elif cast or eth[1] in self.own_macs:
                    self.record(key, ts, 'in', eth[0], cast, 0, 0, len(frame), f'Frame type {kind:#06x} to {eth[1]}')
        except A.ERRORS:
            pass

    def ingest_arp(self, body, ts, eth):
        if len(body) < 28:
            return
        op = struct.unpack_from('!H', body, 6)[0]
        src, dst = socket.inet_ntoa(body[14:18]), socket.inet_ntoa(body[24:28])
        summary = f'Who has {dst}? Tell {src}' if op == 1 else f'{src} is at {N.format_mac(body[8:14])}'
        cast = self.cast_kind('', eth[1])
        if src in self.own:
            self.record('arp', ts, 'out', dst, cast, 0, 0, len(body) + 14, summary)
        elif cast or dst in self.own:
            self.record('arp', ts, 'in', src, cast, 0, 0, len(body) + 14, summary)

    def ingest_ip4(self, raw, ts=None, eth=None):
        if len(raw) < 20 or raw[0] >> 4 != 4:
            return
        ihl = (raw[0] & 15) * 4
        total = struct.unpack_from('!H', raw, 2)[0]
        data = raw[ihl:total] if ihl < total <= len(raw) else raw[ihl:]   # drops Ethernet padding; total is 0 on offloaded sends
        fragment = struct.unpack_from('!H', raw, 6)[0] & 0x1FFF
        src, dst = socket.inet_ntoa(raw[12:16]), socket.inet_ntoa(raw[16:20])
        if eth and src in self.own:
            self.own_macs.add(eth[0])
        self.ip_packet(raw[9], src, dst, b'' if fragment else data, max(total, len(raw)), ts or time.time(), eth)

    def ingest_ip6(self, raw, ts, eth=None):
        if len(raw) < 40 or raw[0] >> 4 != 6:
            return
        length, following = struct.unpack_from('!HB', raw, 4)
        src = socket.inet_ntop(socket.AF_INET6, raw[8:24])
        dst = socket.inet_ntop(socket.AF_INET6, raw[24:40])
        o, end, fragment = 40, 40 + length if 0 < length <= len(raw) - 40 else len(raw), 0
        for _ in range(8):      # extension headers
            if following in (0, 43, 60) and o + 8 <= end:
                following, size = raw[o], (raw[o + 1] + 1) * 8
                o += size
            elif following == 44 and o + 8 <= end:
                fragment = struct.unpack_from('!H', raw, o + 2)[0] >> 3
                following = raw[o]
                o += 8
            else:
                break
        if eth and src in self.own:
            self.own_macs.add(eth[0])
        self.ip_packet(following, src, dst, b'' if fragment else raw[o:end], end, ts, eth)

    def ip_packet(self, number, src, dst, data, size, ts, eth):
        if src.startswith('127.') or src == '::1':
            return
        cast = self.cast_kind(dst, eth[1] if eth else '')
        if src in self.own or (eth and eth[0] in self.own_macs):    # our network card: also IPv6 addresses not yet known
            direction, peer = 'out', dst
        elif dst in self.own or cast or (eth and eth[1] in self.own_macs):
            direction, peer = 'in', src
        elif src == '0.0.0.0':
            direction, peer, cast = 'out', dst, cast or 'broadcast'
        else:
            return      # between two other devices
        sport = dport = flags = 0
        payload = b''
        if number in (6, 17) and len(data) >= 8:
            sport, dport = struct.unpack_from('!HH', data)
            if number == 6:
                if len(data) < 20:
                    return
                flags = data[13]
                payload = data[(data[12] >> 4) * 4:]
            else:
                payload = data[8:]
        elif number in (1, 58):
            payload = data
        try:
            self.handle(number, src, sport, dst, dport, payload, flags, size, ts, direction, peer, cast)
        except A.ERRORS:
            pass

    # ------------------------------------------------------------ what a packet is

    def classify(self, number, sport, dport, payload, direction, peer, cast):
        if number in (1, 58):
            kind = payload[0] if payload else -1
            if number == 1:
                return ('icmp-redirect' if kind == 5 else 'irdp' if kind in (9, 10) else 'icmp'), 0
            return ('igmp' if kind in (130, 131, 132, 143) else 'icmpv6'), 0
        if number not in (6, 17):
            return P.IP_PROTOCOLS.get(number, 'ip-other'), 0
        table = P.TCP_PORTS if number == 6 else P.UDP_PORTS
        local, remote = (sport, dport) if direction == 'out' else (dport, sport)
        found = [p for p in (remote, local) if p in table and (p < 49152 or p == remote and number == 17 or sport == dport)]
        if found:
            port = min(found)
            key = table[port]
            if key in ('https', 'quic') and peer in DOH_SERVERS:
                key = 'doh'
            return key, port
        looks_rpc = len(payload) >= 16 and payload[:2] == b'\x05\x00' and payload[4:8] == b'\x10\x00\x00\x00'   # a DCE/RPC header
        if number == 6 and remote >= 1024 and (looks_rpc or peer in self.dcs and remote >= 49152):
            return 'rpc-dynamic', remote
        if cast:
            return cast + '-other', dport
        return ('tcp-other' if number == 6 else 'udp-other'), min(sport, dport)

    def handle(self, number, src, sport, dst, dport, payload, flags, size, ts, direction, peer, cast):
        key, port = self.classify(number, sport, dport, payload, direction, peer, cast)
        local = sport if direction == 'out' else dport
        program = self.owners.get((number, local), '') if number in (6, 17) else ''
        calls, extras = [], []
        flow = (number, peer, local, dport if direction == 'out' else sport)
        with self.lock:
            self.packets += 1
            try:
                key = self.inspect(key, number, payload, direction, peer, flow, calls, extras, ts, program)
            except A.ERRORS:
                pass
            if payload and number == 6 or number == 17 and payload:
                marker = payload.find(b'NTLMSSP\x00')
                if marker >= 0 and len(payload) > marker + 8:
                    step = {1: 'Negotiate', 2: 'Challenge', 3: 'Authenticate'}.get(payload[marker + 8], 'message')
                    extras.append('ntlm')
                    calls.append(dict(A.call(f'NTLM {step}', f'Legacy sign-in inside {P.LIBRARY[key]["name"]}'), ad=True, proto='ntlm'))
            summary = self.summary(key, number, sport, dport, payload, flags, calls)
            for name in [key] + list(dict.fromkeys(extras)):
                self.record(name, ts, direction, peer, cast, port, local, size, summary, program)
            self.log_ad(key, number, port or (dport if direction == 'out' else sport), payload, flags, direction, peer, calls, ts, program)

    def inspect(self, key, number, payload, direction, peer, flow, calls, extras, ts, program):
        """Reads inside the packet. Fills calls and extra protocols, learns domain controllers, returns the protocol key."""
        if not payload:
            return key
        tcp = number == 6
        if key in ('dns', 'llmnr', 'mdns'):
            self.read_dns(key, payload[2:] if tcp else payload, direction, peer, calls, extras, ts, program)
        elif key == 'cldap' or key in ('ldap', 'gc'):
            found = A.ldap(payload, key == 'cldap')
            for item in found:
                if item['op'].startswith('LDAP simple bind'):
                    extras.append('ldap-simple')
                    item['proto'] = 'ldap-simple'
                if item['op'].startswith('DC locator'):
                    match = re.search(r'\(DnsDomain=([^)]+)\)', item['detail'], re.I)
                    if match:
                        self.domains.add(match.group(1).rstrip('.').lower())
                if item['op'].startswith(('DC locator reply', 'LDAP bind response')) and direction == 'in':
                    self.add_dc(peer, 'Answered an LDAP request' if 'bind' in item['op'] else 'Answered the DC locator')
            calls += found
        elif key == 'kerberos':
            found = A.kerberos(payload, tcp)
            for item in found:
                if direction == 'in':
                    self.add_dc(peer, 'Answers Kerberos sign-ins')
                if item.get('weak'):
                    extras.append('kerberos-weak')
                    item['proto'] = 'kerberos-weak'
            calls += found
        elif key in ('smb', 'netbios-ssn'):
            found = A.smb(payload)
            for item in found:
                if item.get('smb1'):
                    extras.append('smb1')
                    item['proto'] = 'smb1'
                if item['op'].startswith('SMB Tree connect') and direction == 'out' and re.search(r'\\(SYSVOL|NETLOGON)$', item['detail'], re.I):
                    self.add_dc(peer, 'Holds the SYSVOL / NETLOGON share')
            calls += found
        elif key in ('rpc', 'rpc-dynamic'):
            contexts = self.rpc_contexts.setdefault(flow, {})
            while len(self.rpc_contexts) > 2000:
                self.rpc_contexts.popitem(last=False)
            for item in A.rpc(payload, contexts):
                if 'Netlogon' in item['detail']:
                    item['ad'] = True
                    if direction == 'out':
                        self.add_dc(peer, 'Netlogon service')
                if item.get('replication') and direction == 'out':
                    extras.append('dcsync')
                    item.update(ad=True, proto='dcsync')
                    self.add_dc(peer, 'Directory replication')
                calls.append(item)
        elif key == 'netbios-ns':
            calls += A.netbios_name_service(payload)
        elif key == 'netbios-dgm':
            calls += A.mailslot(payload)
        elif key == 'snmp-old':
            marker = payload.find(b'\x02\x01', 0, 8)
            if marker >= 0 and payload[marker + 2] == 3:
                return 'snmp3'
        elif tcp:
            if re.search(rb'\r\n(?:Proxy-)?Authorization: Basic ', payload):
                extras.append('http-basic')
            if re.match(rb'(GET|HEAD) [^ ]*/wpad\.dat', payload):
                extras.append('wpad')
            if len(payload) > 11 and payload[0] == 22 and payload[1] == 3 and payload[5] == 2 and payload[9] == 3 and payload[10] < 3:
                extras.append('tls-old')
            if key in ('ldaps', 'gcs', 'adws'):
                hello = N.parse_tls(payload)
                if hello and hello['hello']:
                    calls.append(A.call('Encrypted connection', f'TLS {hello["hello"]}' + (f' to {hello["sni"]}' if hello['sni'] else '')))
        return key

    def read_dns(self, key, payload, direction, peer, calls, extras, ts, program):
        info = A.dns(payload)
        name, lower = info['name'], info['name'].lower()
        if not name:
            return
        meaning = A.ad_meaning(lower, self.domains, self.dc_hosts)
        if key == 'dns' and direction == 'out' and not info['response']:
            self.dns_servers.setdefault(peer, 'Seen answering this computer')
        if meaning and ('_msdcs.' in lower or lower.startswith(('_ldap.', '_kerberos.', '_gc.', '_kpasswd.'))):
            domain = re.split(r'(?:^|\.)(?:_msdcs|_tcp|_udp)\.', lower)[-1]
            if '._sites.' in domain or domain.startswith(('dc._msdcs.', 'gc._msdcs.')):
                domain = domain.split('_msdcs.')[-1]
            if info['answers'] and not info['rcode'] and domain and not domain.startswith('_') and len(self.domains) < 64:
                self.domains.add(domain)
        if info['response']:
            if meaning and '_vlmcs' not in lower:
                for host in info['targets']:
                    if len(self.dc_hosts) < 256:
                        self.dc_hosts.add(host.lower())
            for owner, rtype, value, address, _direct in info['answers']:
                if address:
                    self.learn_name(address, owner)
        result = A.dns_result(info)
        if len(name) and (name.lower() == 'wpad' or name.lower().startswith('wpad.')):
            extras.append('wpad')
        row = {'seq': self._next(), 't': ts, 'proto': key, 'dir': direction, 'server': peer, 'name': name, 'type': info['type'], 'response': info['response'],
               'result': result, 'ad': meaning, 'program': program}
        self.dns_log.append(row)
        asked = f'{info["type"]} {name}'
        if info['update']:
            calls.append(dict(A.call('DNS dynamic update' + (' reply' if info['response'] else ''), f'Registers records in zone {name}', result), ad=True))
        elif meaning:
            calls.append(dict(A.call('DNS AD reply' if info['response'] else 'DNS AD query', f'{asked}: {meaning}', result), ad=True))
        elif peer in self.dcs:
            calls.append(A.call('DNS reply' if info['response'] else 'DNS query', asked, result))

    def summary(self, key, number, sport, dport, payload, flags, calls):
        if calls:
            first = calls[0]
            return ' '.join(x for x in (first['op'] + ':', first['detail'], f'[{first["result"]}]' if first['result'] else '') if x)[:300]
        if number in (6, 17) and payload:
            try:
                _layers, text, _name = N.application_layers(payload, number, sport, dport)
                if text:
                    return text[:300]
            except A.ERRORS:
                pass
        if number == 6:
            return f'TCP {sport} → {dport} [{N.tcp_flags(flags)}]' + (f' {len(payload)} bytes' if payload else '')
        if number == 17:
            return f'UDP {sport} → {dport}, {len(payload)} bytes'
        if number == 1 and payload:
            return f'ICMP {N.ICMP_TYPES.get(payload[0], f"type {payload[0]}")}'
        if number == 58 and payload:
            names = {128: 'Echo request', 129: 'Echo reply', 133: 'Router solicitation', 134: 'Router advertisement', 135: 'Neighbor solicitation', 136: 'Neighbor advertisement', 137: 'Redirect'}
            return f'ICMPv6 {names.get(payload[0], f"type {payload[0]}")}'
        return f'IP protocol {number}'

    def record(self, key, ts, direction, peer, cast, port, local, size, summary, program=''):
        with self.lock:
            c = self.conversations.get((key, peer))
            if c is None:
                if len(self.conversations) >= MAX_CONVERSATIONS:
                    oldest = min(self.conversations, key=lambda k: self.conversations[k]['last'])
                    del self.conversations[oldest]
                c = self.conversations[(key, peer)] = {'proto': key, 'peer': peer, 'first': ts, 'last': ts, 'out': 0, 'in': 0, 'bytes_out': 0, 'bytes_in': 0,
                                                       'cast': cast, 'ports': set(), 'programs': set(), 'samples': collections.deque(maxlen=SAMPLES)}
            c['last'] = max(c['last'], ts)
            c['cast'] = c['cast'] or cast
            if size:
                c[direction] += 1
                c['bytes_' + direction] += size
            if port and len(c['ports']) < 8:
                c['ports'].add(port)
            if program and len(c['programs']) < 6:
                c['programs'].add(program)
            if summary:
                c['samples'].append([ts, direction, summary])
                self.live.append({'seq': self._next(), 't': ts, 'proto': key, 'dir': direction, 'peer': peer, 'cast': cast, 'size': size, 'summary': summary, 'program': program})

    def log_ad(self, key, number, port, payload, flags, direction, peer, calls, ts, program):
        """Lists every call to do with Active Directory or a domain controller. Call with the lock held."""
        related = key in P.DC_PROTOCOLS or peer in self.dcs
        wanted = [c for c in calls if related or c.get('ad') or c.get('proto')]
        if related and not calls:
            op = ''
            if number == 6 and flags & 0x04:
                op = 'Connection reset'
            elif number == 6 and flags & 0x02:
                op = 'Connection accepted' if flags & 0x10 else 'Connection opened'
            elif number == 6 and flags & 0x01:
                op = 'Connection closed'
            if op:
                wanted = [A.call(op, f'{P.LIBRARY[key]["name"]}, port {port}')]
            elif payload or number not in (6, 17):
                kind = 'NTP time check' if key == 'ntp' else 'Encrypted connection data' if key in ('ldaps', 'gcs', 'https', 'adws', 'winrms') else 'Data'
                detail = f'{P.LIBRARY[key]["name"]}' + (f', port {port}' if port else '') + (f', {len(payload)} bytes' if payload else '')
                wanted = [A.call(kind, detail)]
        for c in wanted:
            self.calls.append({'seq': self._next(), 't': ts, 'dir': direction, 'peer': peer, 'proto': c.get('proto') or key, 'port': port, 'op': c['op'],
                               'detail': c['detail'], 'result': c['result'], 'program': program})

    # ------------------------------------------------------------ Windows' connection table (works without capture)

    def refresh_connections(self):
        tcp, udp = N.tcp_connections(), N.udp_owners()
        owners = {(17, port): N.process_info(pid)[0] for port, pid in udp.items()}
        rows = []
        for state, local, lport, remote, rport, pid in tcp:
            name = N.process_info(pid)[0] if pid else ''
            if pid:
                owners[(6, lport)] = name
            if state != 2 and remote != '0.0.0.0' and not remote.startswith('127.'):
                rows.append((state, lport, remote, rport, name))
        with self.lock:
            self.owners.update(owners)
            if len(self.owners) > 5000:
                self.owners = owners
            current = set()
            for state, lport, remote, rport, name in rows:
                key, port = self.classify(6, lport, rport, b'', 'out', remote, '')
                if (key, remote) in self.conversations and name:
                    self.conversations[(key, remote)]['programs'].add(name)
                if self.engine:
                    continue    # packets say more than the table does
                ident = (remote, rport, lport)
                current.add(ident)
                if ident in self.known_connections:
                    self.conversations.get((key, remote), {}).update(last=time.time())
                    continue
                self.record(key, time.time(), 'out', remote, '', port, lport, 0, f'Existing connection, {N.TCP_STATES.get(state, state)}, port {rport}', name)
                if key in P.DC_PROTOCOLS or remote in self.dcs:
                    self.calls.append({'seq': self._next(), 't': time.time(), 'dir': 'out', 'peer': remote, 'proto': key, 'port': rport, 'op': 'Existing connection',
                                       'detail': f'{P.LIBRARY[key]["name"]}, port {rport}', 'result': N.TCP_STATES.get(state, str(state)), 'program': name})
            self.known_connections = current

    # ------------------------------------------------------------ what the page asks for

    def state(self, since):
        with self.lock:
            convs = []
            for c in self.conversations.values():
                role = self.role(c['peer'], c['cast'] if c['cast'] and c['peer'] not in self.dcs else '')
                convs.append({**{k: c[k] for k in ('proto', 'peer', 'first', 'last', 'out', 'in', 'bytes_out', 'bytes_in', 'cast')},
                              'ports': sorted(c['ports']), 'programs': sorted(c['programs']), 'samples': list(c['samples']), 'role': role,
                              'name': self.names.get(c['peer'], ''), 'dc': c['peer'] in self.dcs})
            newer = lambda rows: [r for r in rows if r['seq'] > since]
            return {'app': APP_NAME, 'version': APP_VERSION, 'mode': self.mode, 'engine': self.engine, 'note': self.note, 'stopping': self.stopping, 'seq': self.seq,
                    'packets': self.packets, 'computer': sorted(self.own, key=lambda a: (':' in a, a)), 'join': self.join, 'domain': self.domain,
                    'domains': sorted(self.domains), 'npcap': N.npcap_installed(),
                    'dcs': [{'address': a, 'names': sorted(d['names'] or ({self.names[a].lower()} if a in self.names else set())), 'why': sorted(d['why'])} for a, d in self.dcs.items()],
                    'dns': [{'address': a, 'source': s, 'name': self.names.get(a, ''), 'dc': a in self.dcs} for a, s in self.dns_servers.items()],
                    'signin': self.signin, 'conversations': convs, 'calls': newer(self.calls), 'dnslog': newer(self.dns_log), 'live': newer(self.live)}


def library():
    return {'protocols': P.LIBRARY, 'groups': P.GROUPS, 'operations': A.OP_HELP, 'names': sorted(P.NAME_PROTOCOLS)}


# ---------------------------------------------------------------- facts about this computer (read locally)

def registry(path, name, root=winreg.HKEY_LOCAL_MACHINE):
    try:
        with winreg.OpenKey(root, path) as k:
            return winreg.QueryValueEx(k, name)[0]
    except OSError:
        return None


def subkeys(path):
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, path) as k:
            return [winreg.EnumKey(k, i) for i in range(winreg.QueryInfoKey(k)[0])]
    except OSError:
        return []


def local_addresses():
    """([(address, netmask, interface number)] for IPv4, {IPv6 addresses})."""
    data, v4 = N.api_table(N.iphlp.GetIpAddrTable, 0), []
    for i in range(struct.unpack_from('<I', data)[0]):
        address, index, mask = struct.unpack_from('<III', data, 4 + i * 24)
        ip = N.to_ip(address)
        if ip != '0.0.0.0' and not ip.startswith('127.'):
            v4.append((ip, N.to_ip(mask), index))
    try:
        v6 = {a[4][0].split('%')[0] for a in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET6)}
    except OSError:
        v6 = set()
    return v4, v6


def read_computer(monitor):
    """Addresses, gateways, DNS servers and domain membership. Reads Windows' own settings; only a configured DC name is looked up."""
    v4, v6 = local_addresses()
    own = {a for a, _m, _i in v4} | v6
    dns, gateways = {}, set()
    base = r'SYSTEM\CurrentControlSet\Services\%s\Parameters'
    for stack in ('Tcpip', 'Tcpip6'):
        for guid in subkeys(base % stack + r'\Interfaces'):
            path = base % stack + rf'\Interfaces\{guid}'
            addresses = [registry(path, 'DhcpIPAddress')] + list(registry(path, 'IPAddress') or [])
            if stack == 'Tcpip' and not any(a in own for a in addresses):
                continue
            manual = registry(path, 'NameServer')
            chosen = manual or registry(path, 'DhcpNameServer') or ''
            for server in re.split(r'[ ,]+', chosen if isinstance(chosen, str) else ''):
                if server:
                    dns[server] = 'Set by hand on this computer' if manual else 'Given by DHCP'
            for value in (registry(path, 'DhcpDefaultGateway'), registry(path, 'DefaultGateway')):
                gateways.update(g for g in value or [] if g)
    domain = str(registry(base % 'Tcpip', 'Domain') or '').strip().lower()
    name, status = ctypes.c_wchar_p(), ctypes.c_int()
    netapi = ctypes.WinDLL(os.path.join(N.WINDIR, 'System32', 'netapi32.dll'))
    join = 'Not joined to a domain'
    if netapi.NetGetJoinInformation(None, ctypes.byref(name), ctypes.byref(status)) == 0:
        if status.value == 3:
            join = f'Joined to the Active Directory domain {domain or name.value}'
        elif status.value == 2:
            join = f'Not joined to a domain (workgroup {name.value})'
        netapi.NetApiBufferFree(name)
    if subkeys(r'SYSTEM\CurrentControlSet\Control\CloudDomainJoin\JoinInfo'):
        join += '; joined to Microsoft Entra ID (cloud sign-in uses HTTPS)'
    with monitor.lock:
        monitor.own = own
        monitor.join, monitor.domain = join, domain
        if domain:
            monitor.domains.add(domain)
        monitor.gateways = gateways
        for server, source in dns.items():
            monitor.dns_servers[server] = source
        for ip, mask, _index in v4:
            if mask not in ('0.0.0.0', '255.255.255.255'):
                monitor.broadcasts.add(str(ipaddress.ip_network(f'{ip}/{mask}', strict=False).broadcast_address))
    dc = str(registry(r'SOFTWARE\Microsoft\Windows\CurrentVersion\Group Policy\History', 'DCName') or '').strip('\\').lower()
    if dc and domain and dc not in monitor.dc_hosts:
        with monitor.lock:
            monitor.dc_hosts.add(dc)
        try:
            for answer in socket.getaddrinfo(dc, None):
                with monitor.lock:
                    monitor.add_dc(answer[4][0].split('%')[0], 'Last used for Group Policy', dc)
        except OSError:
            pass
    return v4


def run_signin(monitor):
    while not monitor.stop.is_set():
        found = W.collect(monitor.domain, monitor.join.startswith('Joined'))
        with monitor.lock:
            monitor.signin = found
        monitor.stop.wait(30)


# ---------------------------------------------------------------- capture

def read_npcap(monitor, ip, stop):
    read, close = N.wpcap_reader(ip)
    monitor.engine, monitor.mode, monitor.note = 'npcap', 'capture', ''
    try:
        while not monitor.stop.is_set() and not stop.is_set():
            frame, ts = read()
            if frame:
                monitor.ingest_frame(frame, ts)
    finally:
        close()


def read_raw_socket(monitor, ip, stop):
    s = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_IP)
    try:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 16 * 1024 * 1024)
        s.bind((ip, 0))
        s.setsockopt(socket.IPPROTO_IP, socket.IP_HDRINCL, 1)
        s.ioctl(socket.SIO_RCVALL, socket.RCVALL_ON)
        monitor.engine, monitor.mode = 'raw', 'capture'
        monitor.note = 'IPv4 only. IPv6, ARP and switch protocols (LLDP, CDP, Spanning Tree, 802.1X) need Npcap. Windows Firewall may also hide some incoming packets.'
        s.settimeout(1)
        while not monitor.stop.is_set() and not stop.is_set():
            try:
                raw, _ = s.recvfrom(65535)
            except TimeoutError:
                continue
            except OSError:
                time.sleep(0.05)
                continue
            monitor.ingest_ip4(raw)
        s.ioctl(socket.SIO_RCVALL, socket.RCVALL_OFF)
    finally:
        s.close()


def run_capture(monitor):
    """One reader per network connection (LAN, Wi-Fi, VPN), started and stopped as addresses change."""
    readers = {}        # ip -> (thread, stop event)
    failed = {}

    def work(ip, stop):
        try:
            if N.npcap_installed():
                try:
                    return read_npcap(monitor, ip, stop)
                except Exception:   # a driver: whatever goes wrong, the raw socket is still there
                    if not N.is_admin():
                        raise
            read_raw_socket(monitor, ip, stop)
        except Exception as e:
            failed[ip] = time.time()
            if not monitor.engine:
                monitor.note = f'Packet capture could not start: {N.clean(e, 160)}'

    while not monitor.stop.is_set():
        try:
            v4 = read_computer(monitor)
        except OSError:
            v4 = []
        if N.is_admin() or N.npcap_installed():
            wanted = {}
            for ip, _mask, index in v4:
                if not ip.startswith('169.254.'):
                    wanted.setdefault(index, ip)
            for ip in [ip for ip, (thread, stop) in readers.items() if ip not in wanted.values() or not thread.is_alive()]:
                readers.pop(ip)[1].set()
            for ip in wanted.values():
                if ip not in readers and time.time() - failed.get(ip, 0) > 60:
                    stop = threading.Event()
                    thread = threading.Thread(target=work, args=(ip, stop), daemon=True, name='capture')
                    readers[ip] = (thread, stop)
                    thread.start()
        monitor.stop.wait(15)


def run_connections(monitor):
    while not monitor.stop.is_set():
        try:
            monitor.refresh_connections()
        except (OSError, struct.error):
            pass
        monitor.stop.wait(2)


# ---------------------------------------------------------------- the local page

CSP = "default-src 'none'; script-src 'nonce-{0}'; style-src 'nonce-{0}'; style-src-attr 'unsafe-inline'; img-src data:; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"


def make_handler(monitor, page, token, port, launch_key, nonce):
    csp = CSP.format(nonce)
    page_path = f'/?k={launch_key}'.encode()
    origins = (f'http://localhost:{port}', f'http://127.0.0.1:{port}')

    class Handler(http.server.BaseHTTPRequestHandler):
        server_version = 'My Active Directory Traffic'
        sys_version = ''
        timeout = 20

        def log_message(self, *args):
            pass

        def send(self, status, ctype, body, extra=None):
            self.send_response(status)
            for k, v in {'Content-Type': ctype, 'Content-Length': str(len(body)), 'Cache-Control': 'no-store', 'X-Content-Type-Options': 'nosniff',
                         'Content-Security-Policy': csp, 'Referrer-Policy': 'no-referrer', **(extra or {})}.items():
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(body)

        def send_json(self, status, obj, extra=None):
            self.send(status, 'application/json; charset=utf-8', json.dumps(obj).encode('utf-8'), extra)

        def site_headers(self):
            """Lets the Nesiam.com website, and only it, ask whether the app is running."""
            origin = self.headers.get('Origin')
            return {'Access-Control-Allow-Origin': origin, 'Vary': 'Origin'} if origin in SITE_ORIGINS else None

        def host_ok(self):
            return self.headers.get('Host') in (f'localhost:{port}', f'127.0.0.1:{port}')

        def token_ok(self):
            origin = self.headers.get('Origin')
            return secrets.compare_digest(self.headers.get('X-Net-Token', '').encode('utf-8', 'replace'), token.encode()) and (not origin or origin in origins)

        def do_OPTIONS(self):
            headers = self.site_headers()
            if not self.host_ok() or not headers or self.path not in ('/status', '/site-stop'):
                return self.send_json(403, {'ok': False})
            self.send(204, 'text/plain', b'', {**headers, 'Access-Control-Allow-Methods': 'GET, POST', 'Access-Control-Allow-Headers': 'Content-Type',
                                               'Access-Control-Allow-Private-Network': 'true', 'Access-Control-Max-Age': '600'})

        def do_GET(self):
            if not self.host_ok():
                return self.send_json(403, {'ok': False})
            url = urllib.parse.urlsplit(self.path)
            if url.path == '/':
                if secrets.compare_digest(self.path.encode('utf-8', 'replace'), page_path):
                    return self.send(200, 'text/html; charset=utf-8', page)
                return self.send(403, 'text/plain; charset=utf-8', b'This address has expired. Start My Active Directory Traffic again.')
            if url.path == '/status':
                headers = self.site_headers()
                if not headers:
                    return self.send_json(403, {'ok': False})
                return self.send_json(200, {'app': APP_NAME, 'version': APP_VERSION, 'stopping': monitor.stop.is_set()}, headers)
            if not self.token_ok():
                return self.send_json(403, {'ok': False})
            monitor.last_client = time.time()
            if url.path == '/state':
                try:
                    since = int(urllib.parse.parse_qs(url.query).get('since', ['0'])[0])
                except ValueError:
                    return self.send_json(400, {'ok': False})
                return self.send_json(200, monitor.state(since))
            if url.path == '/library':
                return self.send_json(200, library())
            self.send_json(404, {'ok': False})

        def do_POST(self):
            if self.path == '/tab-closed':   # a closing tab can't add the usual header, so the token is the body
                origin = self.headers.get('Origin')
                try:
                    length = int(self.headers.get('Content-Length') or 0)
                except ValueError:
                    length = 0
                body = self.rfile.read(length) if 0 < length <= 200 else b''
                if self.host_ok() and secrets.compare_digest(body, token.encode()) and (not origin or origin in origins):
                    monitor.tab_closed_at = time.time()
                    return self.send(204, 'text/plain', b'')
                return self.send_json(403, {'ok': False})
            if self.path == '/site-stop':
                headers = self.site_headers()
                if not self.host_ok() or not headers:
                    return self.send_json(403, {'ok': False})
                self.send_json(200, {'ok': True}, headers)
                monitor.stopping = True
                threading.Timer(4, monitor.stop.set).start()
                return
            if not (self.host_ok() and self.token_ok()):
                return self.send_json(403, {'ok': False})
            if self.path == '/quit':
                self.send_json(200, {'ok': True})
                monitor.stop.set()
            elif self.path == '/open-npcap-page' and monitor.mode != 'demo':
                self.send_json(200, {'ok': bool(open_view(N.NPCAP_PAGE))})
            else:
                self.send_json(404, {'ok': False})

    return Handler


def start_server(monitor, first_port):
    with open(os.path.join(RESOURCES, 'my_active_directory_traffic.html'), encoding='utf-8') as f:
        page = f.read()
    token, launch_key, nonce = secrets.token_hex(32), secrets.token_urlsafe(24), secrets.token_urlsafe(18)
    body = (page.replace('__NET_TOKEN__', token).replace('<script>', f'<script nonce="{nonce}">')
            .replace('<style>', f'<style nonce="{nonce}">')).encode('utf-8')
    for port in range(first_port, first_port + 3):   # the website looks for the app on these three
        try:
            server = N.LocalServer(('127.0.0.1', port), make_handler(monitor, body, token, port, launch_key, nonce))
        except OSError:
            continue
        threading.Thread(target=server.serve_forever, daemon=True).start()
        return server, f'http://localhost:{port}/?k={launch_key}'
    sys.exit(f"Couldn't open a local port for {APP_NAME} (tried {first_port} to {first_port + 2}). Close another program using them and try again.")


def open_view(url):
    """A browser started from an elevated app would be elevated too, so Explorer opens it as the signed-in user, via a short-lived forwarding page."""
    if not N.is_admin():
        return webbrowser.open(url)
    try:
        handle, path = tempfile.mkstemp(prefix='my_active_directory_traffic_', suffix='.html')
        with os.fdopen(handle, 'w', encoding='utf-8') as f:
            f.write(f'<!doctype html><meta charset=utf-8><script>location.replace({json.dumps(url)})</script>'
                    f'<meta http-equiv=refresh content="0;url={url}"><a href="{url}">Open My Active Directory Traffic</a>')
        subprocess.Popen([os.path.join(N.WINDIR, 'explorer.exe'), path])
    except OSError:
        return False

    def remove():
        try:
            os.remove(path)
        except OSError:
            pass
    threading.Timer(20, remove).start()
    return True


def relaunch_as_admin():
    args = subprocess.list2cmdline([os.path.abspath(__file__), *sys.argv[1:], '--no-elevate'])
    return (N.shell32.ShellExecuteW(None, 'runas', sys.executable, args, None, 1) or 0) > 32


def show_error(message):
    ctypes.windll.user32.MessageBoxW(None, message, APP_NAME, 0x10)


_instance_mutex = None


def another_copy_running():
    global _instance_mutex
    N.kernel32.CreateMutexW.restype = ctypes.c_void_p
    N.kernel32.CreateMutexW.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_wchar_p]
    _instance_mutex = N.kernel32.CreateMutexW(None, False, 'Local\\MyActiveDirectoryTraffic')
    return ctypes.get_last_error() == 183


def link_target():
    command = registry(rf'Software\Classes\{LINK_SCHEME}\shell\open\command', '', winreg.HKEY_CURRENT_USER)
    found = re.match(r'^"([^"]+)"', command or '')
    return found.group(1) if found else ''


def register_link(exe):
    """Lets a website's RUN button start this app, for this Windows user."""
    base = rf'Software\Classes\{LINK_SCHEME}'
    values = ((base, '', f'URL:{APP_NAME}'), (base, 'URL Protocol', ''), (base + r'\DefaultIcon', '', f'"{exe}",0'), (base + r'\shell\open\command', '', f'"{exe}" "%1"'))
    for path, name, value in values:
        with winreg.CreateKey(winreg.HKEY_CURRENT_USER, path) as k:
            winreg.SetValueEx(k, name, 0, winreg.REG_SZ, value)


def unregister_link():
    base = rf'Software\Classes\{LINK_SCHEME}'
    for sub in (r'\shell\open\command', r'\shell\open', r'\shell', r'\DefaultIcon', ''):
        try:
            winreg.DeleteKey(winreg.HKEY_CURRENT_USER, base + sub)
        except OSError:
            pass


def main():
    ap = argparse.ArgumentParser(description='What this computer says to domain controllers, DNS and the network.')
    ap.add_argument('--demo', action='store_true', help='made-up domain and traffic, to try the page')
    ap.add_argument('--no-elevate', action='store_true', help="don't ask for Administrator rights (no packet capture without them)")
    ap.add_argument('--no-browser', action='store_true', help="don't open the browser")
    ap.add_argument('--port', type=int, default=8821, help='local port (default 8821)')
    ap.add_argument('--idle-exit', type=int, default=3, help='minutes without an open page before stopping (0 = never)')
    ap.add_argument('--app', action='store_true', default=FROZEN, help='one copy only (default for the exe)')
    ap.add_argument('link', nargs='?', help=argparse.SUPPRESS)
    args = ap.parse_args()

    exe = sys.executable if FROZEN else os.path.abspath(__file__)
    if args.link:
        match = LINK_PATTERN.match(args.link)
        if not match:
            sys.exit('The app was started from an unsupported link. Links can only start the app or remove the link.')
        if (match.group(2) or '').lower() == 'unregister':
            unregister_link()
            if FROZEN:
                ctypes.windll.user32.MessageBoxW(None, 'The RUN button link was removed. Running MyActiveDirectoryTraffic.exe again sets it up again.', APP_NAME, 0x40)
            return
    # the copy you run takes over the RUN link
    if FROZEN and args.app and os.path.normcase(os.path.abspath(link_target() or '')) != os.path.normcase(os.path.abspath(exe)):
        try:
            register_link(exe)
        except OSError:
            pass
    url_file = os.path.join(APP_DIR, 'running.url')
    if args.app:
        os.makedirs(APP_DIR, exist_ok=True)
        if N.is_admin() and N.is_redirected(APP_DIR):
            sys.exit(f"The app's folder ({APP_DIR}) points somewhere else, so it won't write there with Administrator rights. Delete that folder and start the app again.")
        if another_copy_running():
            try:
                with open(url_file, encoding='utf-8') as f:
                    saved = f.read().strip()
                if not DASHBOARD_URL.match(saved) or not open_view(saved):
                    show_error(f'The saved address is not valid. Stop {APP_NAME} and start it again.')
            except OSError:
                show_error(f'{APP_NAME} is already running, but its address could not be found. Wait a minute and try again.')
            return

    if not args.demo and not args.no_elevate and not N.is_admin() and relaunch_as_admin():
        return

    if args.demo:
        import demo
        monitor = Monitor('demo', 'Demo: this domain, these computers and all the traffic are made up.')
        monitor.engine = 'demo'
        demo.setup(monitor)
        monitor.signin = W.demo()
        workers = [demo.run]
    else:
        note = '' if N.is_admin() or N.npcap_installed() else 'Not running as Administrator: only open connections are listed. Individual calls and DNS questions need packet capture.'
        monitor = Monitor('connections', note)
        read_computer(monitor)
        workers = [run_capture, run_connections, run_signin]
    for worker in workers:
        threading.Thread(target=worker, args=(monitor,), daemon=True, name=worker.__name__).start()

    server, url = start_server(monitor, args.port)
    if args.app:
        with open(url_file, 'w', encoding='utf-8') as f:
            f.write(url)
    print(f'{APP_NAME} is running: {url}', flush=True)
    print('Close with the Exit button on the page, or Ctrl+C here.')
    if not args.no_browser:
        open_view(url)
    monitor.last_client = time.time()
    try:
        while not monitor.stop.wait(1):
            if args.idle_exit and monitor.tab_closed_at > monitor.last_client and time.time() - monitor.tab_closed_at > CLOSED_GRACE_S:
                print('The page was closed, stopping.')
                break
            if args.idle_exit and time.time() - monitor.last_client > args.idle_exit * 60:
                print('The page has been closed for a while, stopping.')
                break
    except KeyboardInterrupt:
        pass
    monitor.stop.set()
    server.shutdown()
    if args.app:
        try:
            os.remove(url_file)
        except OSError:
            pass
    os._exit(0)


if __name__ == '__main__':
    try:
        main()
    except SystemExit as e:
        if FROZEN and isinstance(e.code, str):
            show_error(e.code)
        raise
    except Exception:
        if not FROZEN:
            raise
        import traceback
        os.makedirs(APP_DIR, exist_ok=True)
        with open(os.path.join(APP_DIR, 'error.log'), 'a', encoding='utf-8') as f:
            f.write(f'{time.ctime()}\n{traceback.format_exc()}\n')
