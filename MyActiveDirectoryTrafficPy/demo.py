r"""
A made-up domain (corp.example) and its traffic, for --demo and the tests. The frames are built byte by byte and go through
the same decoders as captured ones. Nothing here is sent on any network.
"""

import random
import socket
import struct
import time
import uuid

ME, ROUTER, DC1, DC2, FILES, NAS, PRINTER = '10.20.30.5', '10.20.30.1', '10.20.30.2', '10.20.30.3', '10.20.30.8', '10.20.30.31', '10.20.30.12'
ME6, PEER6 = 'fe80::5', 'fe80::99'
DOMAIN, DC1_NAME, DC2_NAME = 'corp.example', 'dc01.corp.example', 'dc02.corp.example'
MY_MAC, PEER_MAC = '02:00:00:00:00:05', '02:00:00:00:00:02'
SITE = 'Default-First-Site-Name'


def mac(text):
    return bytes.fromhex(text.replace(':', ''))


def ether(src, dst, kind, body):
    return mac(dst) + mac(src) + struct.pack('!H', kind) + body


def ip4(src, dst, proto, body):
    header = struct.pack('!BBHHHBBH4s4s', 0x45, 0, 20 + len(body), random.randrange(65536), 0x4000, 128, proto, 0, socket.inet_aton(src), socket.inet_aton(dst))
    return header + body


def udp(sport, dport, payload):
    return struct.pack('!HHHH', sport, dport, 8 + len(payload), 0) + payload


def tcp(sport, dport, payload=b'', flags=0x18):
    return struct.pack('!HHIIBBHHH', sport, dport, 1000, 2000, 5 << 4, flags, 64240, 0, 0) + payload


def ip6(src, dst, following, body):
    return struct.pack('!IHBB', 0x60000000, len(body), following, 255) + socket.inet_pton(socket.AF_INET6, src) + socket.inet_pton(socket.AF_INET6, dst) + body


# ---------------------------------------------------------------- DNS

def labels(name):
    return b''.join(bytes([len(p)]) + p.encode() for p in name.split('.') if p) + b'\0'


QTYPES = {'A': 1, 'PTR': 12, 'SRV': 33, 'SOA': 6, 'AAAA': 28}


def dns_query(name, qtype='A', opcode=0):
    return struct.pack('!6H', random.randrange(65536), 0x0100 | opcode << 11, 1, 0, 0, 0) + labels(name) + struct.pack('!HH', QTYPES[qtype], 1)


def dns_reply(name, qtype='A', answers=(), rcode=0, extra=()):
    """answers and extra: (owner, 'A', address) or (owner, 'SRV', (port, host))."""
    out = struct.pack('!6H', random.randrange(65536), 0x8180 | rcode, 1, len(answers), 0, len(extra)) + labels(name) + struct.pack('!HH', QTYPES[qtype], 1)
    for owner, rtype, value in list(answers) + list(extra):
        data = socket.inet_aton(value) if rtype == 'A' else struct.pack('!HHH', 0, 100, value[0]) + labels(value[1])
        out += labels(owner) + struct.pack('!HHIH', QTYPES[rtype], 1, 600, len(data)) + data
    return out


# ---------------------------------------------------------------- BER: LDAP and Kerberos

def ber(tag, body):
    n = len(body)
    if n < 128:
        return bytes([tag, n]) + body
    raw = n.to_bytes((n.bit_length() + 7) // 8, 'big')
    return bytes([tag, 0x80 | len(raw)]) + raw + body


def seq(*items):
    return ber(0x30, b''.join(items))


def octets(value):
    return ber(0x04, value.encode() if isinstance(value, str) else value)


def integer(value, tag=0x02):
    return ber(tag, value.to_bytes(value.bit_length() // 8 + 1, 'big', signed=True))


def ldap_message(op):
    return seq(integer(random.randrange(1, 100)), op)


def ldap_search(base, pairs, wanted=(), scope=2):
    equals = [ber(0xA3, octets(k) + octets(v)) for k, v in pairs]
    query = equals[0] if len(equals) == 1 else ber(0xA0, b''.join(equals))
    return ldap_message(ber(0x63, octets(base) + integer(scope, 0x0A) + integer(0, 0x0A) + integer(0) + integer(0) + ber(0x01, b'\0') + query + seq(*map(octets, wanted))))


def ldap_entry(name, attribute):
    return ldap_message(ber(0x64, octets(name) + seq(seq(octets(attribute), ber(0x31, octets(b'\x17\x00\x00\x00'))))))


def ldap_done(tag=0x65, code=0):
    return ldap_message(ber(tag, integer(code, 0x0A) + octets('') + octets('')))


def ldap_sasl_bind(mechanism='GSS-SPNEGO'):
    return ldap_message(ber(0x60, integer(3) + octets('') + ber(0xA3, octets(mechanism) + octets(b'\x60\x10' + bytes(16)))))


def ldap_simple_bind(who, password):
    return ldap_message(ber(0x60, integer(3) + octets(who) + ber(0x80, password.encode())))


def ctx(n, body):
    return ber(0xA0 | n, body)


def general(text):
    return ber(0x1B, text.encode())


def principal(*names):
    return seq(ctx(0, integer(1)), ctx(1, seq(*map(general, names))))


def krb_request(kind, user, service, etypes=(18, 17, 23)):
    body = [ctx(0, ber(0x03, bytes(5)))]
    if user:
        body.append(ctx(1, principal(user)))
    body += [ctx(2, general(DOMAIN.upper())), ctx(3, principal(*service)), ctx(8, seq(*map(integer, etypes)))]
    message = ber(0x60 | kind, seq(ctx(1, integer(5)), ctx(2, integer(kind)), ctx(4, seq(*body))))
    return struct.pack('!I', len(message)) + message


def krb_reply(kind, user, service, etype=18):
    cipher = seq(ctx(0, integer(etype)), ctx(2, octets(bytes(32))))
    ticket = ber(0x61, seq(ctx(0, integer(5)), ctx(1, general(DOMAIN.upper())), ctx(2, principal(*service)), ctx(3, cipher)))
    message = ber(0x60 | kind, seq(ctx(0, integer(5)), ctx(1, integer(kind)), ctx(3, general(DOMAIN.upper())), ctx(4, principal(user)), ctx(5, ticket), ctx(6, cipher)))
    return struct.pack('!I', len(message)) + message


def krb_error(code, service):
    message = ber(0x7E, seq(ctx(0, integer(5)), ctx(1, integer(30)), ctx(6, integer(code)), ctx(9, general(DOMAIN.upper())), ctx(10, principal(*service))))
    return struct.pack('!I', len(message)) + message


# ---------------------------------------------------------------- SMB and RPC

def smb2(command, body=b'', response=False, status=0):
    header = b'\xfeSMB' + struct.pack('<HHIHHII', 64, 0, status, command, 1, 1 if response else 0, 0) + bytes(40)
    packet = header + body
    return struct.pack('!I', len(packet)) + packet


def smb2_tree(path):
    raw = path.encode('utf-16-le')
    return smb2(3, struct.pack('<HHHH', 9, 0, 72, len(raw)) + raw)


def smb2_create(name):
    raw = name.encode('utf-16-le')
    fixed = bytearray(56)
    struct.pack_into('<H', fixed, 0, 57)
    struct.pack_into('<HH', fixed, 44, 120, len(raw))
    return smb2(5, bytes(fixed) + raw)


def smb1(command, response=False):
    packet = b'\xffSMB' + bytes([command]) + bytes(4) + bytes([0x80 if response else 0]) + bytes(40)
    return struct.pack('!I', len(packet)) + packet


def rpc(kind, body):
    return struct.pack('<BBBB4sHHI', 5, 0, kind, 3, b'\x10\0\0\0', 16 + len(body), 0, 1) + body


def rpc_bind(interface):
    item = struct.pack('<HBB', 0, 1, 0) + uuid.UUID(interface).bytes_le + struct.pack('<I', 1) + bytes(20)
    return rpc(11, struct.pack('<HHIB3x', 5840, 5840, 0, 1) + item)


def rpc_request(opnum):
    return rpc(0, struct.pack('<IHH', 32, 0, opnum) + bytes(32))


def netbios_query(name, suffix):
    raw = name.upper().ljust(15)[:15].encode() + bytes([suffix])
    encoded = bytes(c for b in raw for c in (65 + (b >> 4), 65 + (b & 15)))
    return struct.pack('!6H', 7, 0x0110, 1, 0, 0, 0) + b'\x20' + encoded + b'\0' + struct.pack('!HH', 32, 1)


# ---------------------------------------------------------------- the story

def setup(monitor):
    with monitor.lock:
        monitor.own = {ME, ME6}
        monitor.own_macs = {MY_MAC}
        monitor.broadcasts.add('10.20.30.255')
        monitor.gateways = {ROUTER}
        monitor.domain = DOMAIN
        monitor.domains = {DOMAIN}
        monitor.join = f'Joined to the Active Directory domain {DOMAIN} (made up)'
        monitor.dns_servers = {DC1: 'Given by DHCP', DC2: 'Given by DHCP'}
        monitor.owners = {(17, 55000): 'svchost.exe (PID 1204)', (6, 50088): 'lsass.exe (PID 812)', (6, 50389): 'svchost.exe (PID 1388)', (6, 50390): 'OldIntranetApp.exe (PID 6120)',
                          (6, 50445): 'Windows system', (6, 50135): 'lsass.exe (PID 812)', (6, 50999): 'lsass.exe (PID 812)', (6, 50443): 'msedge.exe (PID 7340)',
                          (6, 50080): 'msedge.exe (PID 7340)', (6, 50023): 'putty.exe (PID 4410)', (6, 50021): 'backup-tool.exe (PID 3920)', (17, 50161): 'spoolsv.exe (PID 2200)'}


def story(monitor):
    """Sends one round of every kind of traffic through the monitor. Yields between steps so the demo can pace itself."""
    def out(dst, proto, segment, dmac=PEER_MAC):
        monitor.ingest_frame(ether(MY_MAC, dmac, 0x0800, ip4(ME, dst, proto, segment)))

    def back(src, proto, segment):
        monitor.ingest_frame(ether(PEER_MAC, MY_MAC, 0x0800, ip4(src, ME, proto, segment)))

    def ask(server, sport, dport, request, reply, proto=17):
        wrap = udp if proto == 17 else tcp
        out(server, proto, wrap(sport, dport, request))
        if reply is not None:
            back(server, proto, wrap(dport, sport, reply))

    def connect(server, sport, dport):
        out(server, 6, tcp(sport, dport, flags=0x02))
        back(server, 6, tcp(dport, sport, flags=0x12))

    dcs = [(DC1_NAME, 'A', DC1), (DC2_NAME, 'A', DC2)]
    for name, port in ((f'_ldap._tcp.{SITE}._sites.dc._msdcs.{DOMAIN}', 389), (f'_ldap._tcp.dc._msdcs.{DOMAIN}', 389), (f'_kerberos._tcp.{SITE}._sites.dc._msdcs.{DOMAIN}', 88),
                       (f'_ldap._tcp.pdc._msdcs.{DOMAIN}', 389), (f'_ldap._tcp.gc._msdcs.{DOMAIN}', 3268), (f'_kpasswd._udp.{DOMAIN}', 464)):
        answers = [(name, 'SRV', (port, DC1_NAME))] + ([] if 'pdc' in name else [(name, 'SRV', (port, DC2_NAME))])
        ask(DC1, 55000, 53, dns_query(name, 'SRV'), dns_reply(name, 'SRV', answers, extra=dcs))
        yield
    ask(DC1, 55000, 53, dns_query(DC1_NAME), dns_reply(DC1_NAME, 'A', [dcs[0]]))
    missing = f'_ldap._tcp.dc._msdcs.oldcorp.example'
    ask(DC1, 55000, 53, dns_query(missing, 'SRV'), dns_reply(missing, 'SRV', rcode=3))
    out(DC1, 17, udp(55000, 53, dns_query(DOMAIN, 'SOA', opcode=5)))
    yield
    ping = ldap_search('', [('DnsDomain', DOMAIN), ('Host', 'TEMP-PC'), ('NtVer', '\x16')], ['Netlogon'], 0)
    ask(DC1, 55001, 389, ping, ldap_entry('', 'Netlogon') + ldap_done())
    yield
    connect(DC1, 50088, 88)
    ask(DC1, 50088, 88, krb_request(10, 'you', ('krbtgt', DOMAIN.upper())), krb_error(25, ('krbtgt', DOMAIN.upper())), 6)
    ask(DC1, 50088, 88, krb_request(10, 'you', ('krbtgt', DOMAIN.upper())), krb_reply(11, 'you', ('krbtgt', DOMAIN.upper())), 6)
    for service, etype in ((('ldap', DC1_NAME), 18), (('cifs', DC1_NAME), 18), (('host', 'temp-pc.corp.example'), 18), (('MSSQLSvc', 'db01.corp.example'), 23)):
        ask(DC1, 50088, 88, krb_request(12, '', service), krb_reply(13, 'you', service, etype), 6)
        yield
    ask(DC1, 50088, 88, krb_request(12, '', ('http', 'intranet')), krb_error(7, ('http', 'intranet')), 6)
    out(DC1, 6, tcp(50088, 88, flags=0x11))
    connect(DC1, 50389, 389)
    ask(DC1, 50389, 389, ldap_sasl_bind(), ldap_done(0x61), 6)
    ask(DC1, 50389, 389, ldap_search('DC=corp,DC=example', [('objectClass', 'user'), ('sAMAccountName', 'you')], ['memberOf', 'displayName']),
        ldap_entry('CN=You,CN=Users,DC=corp,DC=example', 'memberOf') + ldap_done(), 6)
    ask(DC1, 50389, 389, struct.pack('!I', 32) + b'\x05\x04\x06\xff' + bytes(28), None, 6)
    yield
    connect(DC2, 50390, 389)
    ask(DC2, 50390, 389, ldap_simple_bind('CORP\\svc-intranet', 'not-a-real-password'), ldap_done(0x61), 6)
    connect(DC1, 53269, 3269)
    yield
    connect(DC1, 50445, 445)
    ask(DC1, 50445, 445, smb2(0, bytes(36)), smb2(0, bytes(36), True), 6)
    ask(DC1, 50445, 445, smb2(1, bytes(24) + b'NTLMSSP\0\x01\0\0\0'), smb2(1, bytes(8), True), 6)
    ask(DC1, 50445, 445, smb2_tree(f'\\\\{DC1_NAME}\\SYSVOL'), smb2(3, bytes(16), True), 6)
    ask(DC1, 50445, 445, smb2_create(f'{DOMAIN}\\Policies\\{{31B2F340-016D-11D2-945F-00C04FB984F9}}\\gpt.ini'), smb2(5, bytes(80), True), 6)
    yield
    connect(DC1, 50135, 135)
    ask(DC1, 50135, 135, rpc_bind('e1af8308-5d1f-11c9-91a4-08002b14a0fa'), rpc(12, bytes(24)), 6)
    ask(DC1, 50135, 135, rpc_request(3), rpc(2, bytes(24)), 6)
    connect(DC1, 50999, 49668)
    ask(DC1, 50999, 49668, rpc_bind('12345678-1234-abcd-ef00-01234567cffb'), rpc(12, bytes(24)), 6)
    for opnum in (4, 26, 21, 29):
        ask(DC1, 50999, 49668, rpc_request(opnum), rpc(2, bytes(24)), 6)
    yield
    ask(DC1, 123, 123, b'\x1b' + bytes(47), b'\x1c\x03' + bytes(46))
    out(DC1, 1, struct.pack('!BBHHH', 8, 0, 0, 1, 1) + bytes(32))
    yield

    # DNS for ordinary names, and name protocols
    for name, address in (('www.example.com', '203.0.113.10'), ('updates.example.net', '198.51.100.20'), ('fileserver.corp.example', FILES)):
        ask(DC2, 55000, 53, dns_query(name), dns_reply(name, 'A', [(name, 'A', address)]))
    ask(DC2, 55000, 53, dns_query('wpad.corp.example'), dns_reply('wpad.corp.example', 'A', rcode=3))
    out('224.0.0.252', 17, udp(55355, 5355, dns_query('fileservr')), '01:00:5e:00:00:fc')
    out('10.20.30.255', 17, udp(137, 137, netbios_query('FILESERVR', 0x20)), 'ff:ff:ff:ff:ff:ff')
    out('10.20.30.255', 17, udp(137, 137, netbios_query('CORP', 0x1C)), 'ff:ff:ff:ff:ff:ff')
    out('10.20.30.255', 17, udp(138, 138, bytes(60) + b'\\MAILSLOT\\NET\\NETLOGON\0'), 'ff:ff:ff:ff:ff:ff')
    out('224.0.0.251', 17, udp(5353, 5353, dns_query('_ipp._tcp.local', 'PTR')), '01:00:5e:00:00:fb')
    yield

    # other protocols and broadcasts
    out('239.255.255.250', 17, udp(50190, 1900, b'M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nST: ssdp:all\r\n\r\n'), '01:00:5e:7f:ff:fa')
    out('239.255.255.250', 17, udp(50370, 3702, b'<soap:Envelope/>'), '01:00:5e:7f:ff:fa')
    out('255.255.255.255', 17, udp(68, 67, bytes(240)), 'ff:ff:ff:ff:ff:ff')
    back(ROUTER, 17, udp(67, 68, bytes(240)))
    monitor.ingest_frame(ether(MY_MAC, 'ff:ff:ff:ff:ff:ff', 0x0806, struct.pack('!HHBBH', 1, 0x0800, 6, 4, 1) + mac(MY_MAC) + socket.inet_aton(ME) + bytes(6) + socket.inet_aton(ROUTER)))
    monitor.ingest_frame(ether(PEER_MAC, 'ff:ff:ff:ff:ff:ff', 0x0806, struct.pack('!HHBBH', 1, 0x0800, 6, 4, 1) + mac(PEER_MAC) + socket.inet_aton(NAS) + bytes(6) + socket.inet_aton(ME)))
    out('224.0.0.22', 2, bytes([0x22]) + bytes(15), '01:00:5e:00:00:16')
    monitor.ingest_frame(ether(MY_MAC, '33:33:00:01:00:02', 0x86DD, ip6(ME6, 'ff02::1:2', 17, udp(546, 547, bytes(40)))))
    monitor.ingest_frame(ether(PEER_MAC, '33:33:00:00:00:01', 0x86DD, ip6(PEER6, 'ff02::1', 58, bytes([134]) + bytes(15))))
    monitor.ingest_frame(ether(PEER_MAC, '01:80:c2:00:00:0e', 0x88CC, bytes(40)))
    monitor.ingest_frame(mac('01:80:c2:00:00:00') + mac(PEER_MAC) + struct.pack('!H', 38) + b'\x42\x42\x03' + bytes(35))
    out('10.20.30.255', 17, udp(17500, 17500, b'{"host_int": 1}'), 'ff:ff:ff:ff:ff:ff')
    yield
    hello = b'\x16\x03\x01\x00\x30\x01\x00\x00\x2c\x03\x03' + bytes(42)
    ask('203.0.113.10', 50443, 443, hello, b'\x17\x03\x03\x05\xb4' + bytes(900), 6)
    ask('1.1.1.1', 50444, 443, b'\x17\x03\x03\x00\x20' + bytes(32), None, 6)
    ask(PRINTER, 50080, 80, b'GET /status HTTP/1.1\r\nHost: printer\r\nAuthorization: Basic ZGVtbzpkZW1v\r\n\r\n', b'HTTP/1.1 200 OK\r\n\r\n', 6)
    ask(NAS, 50139, 445, smb1(0x73), smb1(0x73, True), 6)
    ask(NAS, 50023, 23, b'login: ', b'Password: ', 6)
    ask(NAS, 50021, 21, b'USER demo\r\n', b'331 Password required\r\n', 6)
    ask(PRINTER, 50161, 161, seq(integer(1), octets('public'), ber(0xA0, bytes(8))), None)
    ask(FILES, 50999, 3389, b'\x03\x00\x00\x13' + bytes(15), None, 6)
    ask('198.51.100.7', 50445, 4444, bytes(40), None, 6)
    yield


def run(monitor):
    for _ in story(monitor):
        pass
    while not monitor.stop.is_set():
        for _ in story(monitor):
            if monitor.stop.wait(random.uniform(1.5, 4)):
                return
