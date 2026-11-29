r"""
Reads each Active Directory related message out of a packet: DNS questions for AD records, the DC locator (DNS SRV, CLDAP ping,
NetBIOS, mailslot), LDAP, Kerberos, SMB and Windows RPC. Everything here is untrusted network data: decoders may raise
IndexError / ValueError / struct.error on a damaged packet, and callers must expect that.

A decoder returns a list of calls: {'op': short name, 'detail': what was asked or answered, 'result': outcome or ''}.
Passwords and ticket contents are never read out.
"""

import re
import socket
import struct
import uuid

import My_network as N

ERRORS = (IndexError, ValueError, struct.error, OSError, OverflowError)
MAX_CALLS = 24      # calls read from one packet


def clean(text, limit=200):
    return N.clean(text, limit)


def call(op, detail='', result=''):
    return {'op': op, 'detail': clean(detail, 300), 'result': clean(result, 300)}


# ---------------------------------------------------------------- BER / DER (LDAP and Kerberos)

def tlv(d, o):
    """(tag, value start, value end) of the element at o. The end may be past the data when the packet is only the first part."""
    tag = d[o]
    length = d[o + 1]
    o += 2
    if length & 0x80:
        n = length & 0x7F
        if not 1 <= n <= 4 or o + n > len(d):
            raise ValueError('bad length')
        length = int.from_bytes(d[o:o + n], 'big')
        o += n
    return tag, o, o + length


def children(d, start, end, limit=64):
    """The elements inside a value, as (tag, start, end). Stops quietly where the data stops."""
    out, o, end = [], start, min(end, len(d))
    while o + 2 <= end and len(out) < limit:
        try:
            item = tlv(d, o)
        except (IndexError, ValueError):
            break
        out.append(item)
        o = item[2]
    return out


def text(d, item):
    return d[item[1]:item[2]].decode('utf-8', 'replace')


def number(d, item):
    return int.from_bytes(d[item[1]:item[2]], 'big', signed=True)


# ---------------------------------------------------------------- LDAP and CLDAP

LDAP_RESULTS = {0: 'Success', 1: 'Operations error', 2: 'Protocol error', 3: 'Time limit exceeded', 4: 'Size limit exceeded', 7: 'Sign-in method not supported',
                8: 'Stronger sign-in required (signing or TLS)', 10: 'Referral', 11: 'Admin limit exceeded', 13: 'TLS required', 14: 'Sign-in continues', 16: 'No such attribute',
                19: 'Constraint violation (often the password policy)', 20: 'Value already exists', 32: 'No such object', 34: 'Invalid DN', 49: 'Wrong user name or password',
                50: 'Not enough rights', 51: 'Server busy', 52: 'Server unavailable', 53: 'Server refused', 65: 'Object class violation', 68: 'Already exists'}
SCOPES = ('this object only', 'one level below', 'whole subtree')
EXTENDED = {'1.3.6.1.4.1.1466.20037': 'StartTLS (switch to encryption)', '1.3.6.1.4.1.4203.1.11.3': 'Who am I', '1.3.6.1.4.1.4203.1.11.1': 'Password change',
            '1.2.840.113556.1.4.1781': 'Fast bind'}


def ldap_filter(d, item, depth=0):
    tag, start, end = item
    if depth > 8:
        return '…'
    parts = children(d, start, end, 24)
    if tag in (0xA0, 0xA1):
        return '(' + ('&' if tag == 0xA0 else '|') + ''.join(ldap_filter(d, p, depth + 1) for p in parts) + ')'
    if tag == 0xA2:
        return '(!' + ''.join(ldap_filter(d, p, depth + 1) for p in parts) + ')'
    if tag in (0xA3, 0xA5, 0xA6, 0xA8) and len(parts) >= 2:
        raw = d[parts[1][1]:parts[1][2]]
        value = raw.decode('utf-8') if raw.isascii() and all(32 <= b < 127 for b in raw) else '\\' + raw[:16].hex()
        return f'({text(d, parts[0])}{ {0xA3: "=", 0xA5: ">=", 0xA6: "<=", 0xA8: "~="}[tag]}{value})'
    if tag == 0x87:
        return f'({text(d, item)}=*)'
    if tag == 0xA4 and parts:
        return f'({text(d, parts[0])}=*…*)'
    if tag == 0xA9:
        return '(' + ':'.join(text(d, p) for p in parts[:3]) + ')'
    return '(…)'


def ldap_message(d, item, connectionless):
    parts = children(d, item[1], item[2], 4)
    if len(parts) < 2 or parts[0][0] != 0x02:
        return None
    tag, start, end = parts[1]
    body = children(d, start, end, 16)

    def result():
        if not body or body[0][0] != 0x0A:
            return ''
        code = number(d, body[0])
        extra = text(d, body[2]) if len(body) > 2 else ''
        return LDAP_RESULTS.get(code, f'Result {code}') + (f' ({extra[:120]})' if extra and code else '')

    if tag == 0x60 and len(body) >= 3:
        who = text(d, body[1]) or '(no name)'
        auth = body[2]
        if auth[0] == 0x80:
            if auth[2] > auth[1]:
                return call('LDAP simple bind (clear-text password)', f'Signs in as {who}; the password is readable on the network (not shown here)')
            return call('LDAP anonymous bind', 'Connects without signing in')
        mech = children(d, auth[1], auth[2], 2)
        return call('LDAP bind (SASL)', f'Signs in using {text(d, mech[0]) if mech else "SASL"}' + (f' as {who}' if body[1][2] > body[1][1] else ''))
    if tag == 0x61:
        return call('LDAP bind response', 'Answer to the sign-in', result())
    if tag == 0x42:
        return call('LDAP unbind', 'Ends the directory session')
    if tag == 0x63 and len(body) >= 8:
        base = text(d, body[0]) or '(root)'
        scope = number(d, body[1])
        query = ldap_filter(d, body[6])
        wanted = ', '.join(text(d, a) for a in children(d, body[7][1], body[7][2], 12))
        detail = f'base "{base}", {SCOPES[scope] if 0 <= scope < 3 else scope}, filter {query}' + (f', asks for {wanted}' if wanted else '')
        if connectionless or 'netlogon' in wanted.lower():
            return call('DC locator ping (CLDAP Netlogon)', 'Asks "are you a domain controller for this domain?": ' + query)
        return call('LDAP search', detail)
    if tag == 0x64 and body:
        name = text(d, body[0])
        attrs = []
        if len(body) > 1:
            attrs = [text(d, children(d, a[1], a[2], 1)[0]) for a in children(d, body[1][1], body[1][2], 12) if children(d, a[1], a[2], 1)]
        if any(a.lower() == 'netlogon' for a in attrs):
            return call('DC locator reply (CLDAP Netlogon)', 'A domain controller answers with its name, domain and site', 'Domain controller found')
        return call('LDAP result entry', f'Returns "{name or "(root)"}"' + (f' with {", ".join(attrs)}' if attrs else ''))
    if tag == 0x73:
        return call('LDAP referral', 'Told to look on another server')
    if tag == 0x65:
        return call('LDAP search finished', 'End of the results', result())
    changes = {0x66: 'modify', 0x68: 'add', 0x6C: 'rename', 0x6E: 'compare'}
    if tag in changes and body:
        return call(f'LDAP {changes[tag]}', f'Object "{text(d, body[0])}"')
    if tag == 0x4A:
        return call('LDAP delete', f'Object "{d[start:end].decode("utf-8", "replace")}"')
    replies = {0x67: 'modify', 0x69: 'add', 0x6B: 'delete', 0x6D: 'rename', 0x6F: 'compare'}
    if tag in replies:
        return call(f'LDAP {replies[tag]} response', 'Answer to the change', result())
    if tag == 0x50:
        return call('LDAP abandon', 'Cancels an earlier request')
    if tag in (0x77, 0x78):
        oid = next((text(d, p) for p in body if p[0] in (0x80, 0x8A)), '')
        name = EXTENDED.get(oid, oid)
        return call('LDAP extended request' if tag == 0x77 else 'LDAP extended response', name or 'Extended operation', result() if tag == 0x78 else '')
    return call('LDAP message', f'Operation {tag:#x}')


def ldap(d, connectionless=False):
    out, o = [], 0
    while o + 2 <= len(d) and len(out) < MAX_CALLS:
        if d[o] != 0x30:
            break
        item = tlv(d, o)
        found = ldap_message(d, item, connectionless)
        if found is None:
            break
        out.append(found)
        o = item[2]
    if not out and len(d) >= 8:
        # after a SASL sign-in each block is a 4-byte length followed by a signed or encrypted token
        if int.from_bytes(d[:4], 'big') and (d[4:6] in (b'\x05\x04', b'\x60\x82') or d[4:8] == b'\x01\x00\x00\x00'):
            return [call('LDAP signed or encrypted data', 'Directory traffic protected by Kerberos or NTLM signing/sealing; the contents cannot be read')]
    return out


# ---------------------------------------------------------------- Kerberos

KRB_TYPES = {10: 'AS-REQ', 11: 'AS-REP', 12: 'TGS-REQ', 13: 'TGS-REP', 14: 'AP-REQ', 15: 'AP-REP', 30: 'KRB-ERROR'}
KRB_ERRORS = {6: 'User not found', 7: 'Service not found (missing SPN)', 12: 'Refused by policy (time, workstation or restriction)', 14: 'Encryption type not supported',
              18: 'Account disabled, expired or locked out', 23: 'Password expired', 24: 'Wrong password (pre-authentication failed)', 25: 'Pre-authentication required (normal first step)',
              29: 'Service unavailable', 31: 'Integrity check failed', 32: 'Ticket expired', 34: 'Replayed request', 37: 'Clock difference too large', 41: 'Message modified',
              52: 'Reply too big for UDP, retry over TCP (normal)', 60: 'Generic error', 68: 'Wrong domain (referral)'}
ETYPES = {1: 'DES', 3: 'DES', 17: 'AES128', 18: 'AES256', 19: 'AES128-SHA256', 20: 'AES256-SHA384', 23: 'RC4', 24: 'RC4-EXP'}
WEAK_ETYPES = {1, 3, 23, 24}


def _fields(d, item):
    """{context number: (tag, start, end) of the value inside [n]} for a Kerberos SEQUENCE."""
    inner = item
    if inner[0] != 0x30:
        inner = children(d, item[1], item[2], 1)[0]
    out = {}
    for tag, start, end in children(d, inner[1], inner[2], 24):
        if tag & 0xE0 == 0xA0:
            got = children(d, start, end, 1)
            if got:
                out[tag & 0x1F] = got[0]
    return out


def _principal(d, item):
    if not item:
        return ''
    names = _fields(d, item).get(1)
    return '/'.join(text(d, n) for n in children(d, names[1], names[2], 8)) if names else ''


def kerberos_message(d, o):
    tag, start, end = tlv(d, o)
    kind = tag & 0x1F
    if tag & 0xE0 != 0x60 or kind not in KRB_TYPES:
        return None
    f = _fields(d, (tag, start, end))
    name = KRB_TYPES[kind]
    if kind in (10, 12):
        body = _fields(d, f[4]) if 4 in f else {}
        user, realm, service = _principal(d, body.get(1)), text(d, body[2]) if 2 in body else '', _principal(d, body.get(3))
        types = ''
        if 8 in body:
            types = ', '.join(dict.fromkeys(ETYPES.get(number(d, e), str(number(d, e))) for e in children(d, body[8][1], body[8][2], 12)))
        if kind == 10:
            detail = f'Sign-in request (get a ticket-granting ticket) for {user or "?"} in {realm}'
        else:
            detail = f'Asks for a service ticket for {service or "?"} in {realm}'
        return call(f'Kerberos {name}', detail + (f'. Offers {types}' if types else ''))
    if kind in (11, 13):
        user = _principal(d, f.get(4))
        service, etype = '', None
        if 5 in f:
            ticket = _fields(d, f[5])
            service = _principal(d, ticket.get(2))
            if 3 in ticket:
                enc = _fields(d, ticket[3])
                etype = number(d, enc[0]) if 0 in enc else None
        out = call(f'Kerberos {name}', f'Ticket issued to {user or "?"} for {service or "?"}', f'Ticket encryption: {ETYPES.get(etype, etype)}' if etype is not None else 'Issued')
        out['weak'] = etype in WEAK_ETYPES
        return out
    if kind == 30:
        code = number(d, f[6]) if 6 in f else -1
        service = _principal(d, f.get(10))
        return call('Kerberos error', f'About {service}' if service else 'The domain controller refused or asks for more', KRB_ERRORS.get(code, f'Error {code}'))
    if kind == 14:
        return call('Kerberos AP-REQ', 'Shows a ticket to a service to sign in')
    return call('Kerberos AP-REP', 'The service proves its identity back')


def kerberos(d, tcp=False):
    if tcp:
        if len(d) < 6:
            return []
        d = d[4:]
    found = kerberos_message(d, 0)
    return [found] if found else []


# ---------------------------------------------------------------- DNS, LLMNR and the DNS side of the DC locator

_GUID = r'[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}'
AD_PATTERNS = (
    (r'^_ldap\._tcp\.pdc\._msdcs\.', 'DC locator: find the PDC emulator'),
    (r'^_ldap\._tcp\.(?:[^.]+\._sites\.)?gc\._msdcs\.', 'DC locator: find a Global Catalog server'),
    (r'^_ldap\._tcp\.' + _GUID + r'\.domains\._msdcs\.', 'DC locator: find a domain controller by domain GUID'),
    (r'^_ldap\._tcp\.[^.]+\._sites\.dc\._msdcs\.', 'DC locator: find a domain controller in this AD site'),
    (r'^_ldap\._tcp\.dc\._msdcs\.', 'DC locator: find any domain controller of the domain'),
    (r'^_kerberos\._(?:tcp|udp)\.[^.]+\._sites\.dc\._msdcs\.', 'DC locator: find a Kerberos server in this AD site'),
    (r'^_kerberos\._(?:tcp|udp)\.dc\._msdcs\.', 'DC locator: find any Kerberos server of the domain'),
    (r'^' + _GUID + r'\._msdcs\.', 'Finds a domain controller by its replication GUID'),
    (r'(^|\.)_msdcs\.', 'Other Active Directory locator record'),
    (r'^_gc\._tcp\.', 'Find a Global Catalog server'),
    (r'^_kerberos(-master)?\._(?:tcp|udp)\.', 'Find a Kerberos server (KDC)'),
    (r'^_kerberos\.', 'Find the Kerberos realm name'),
    (r'^_kpasswd\._(?:tcp|udp)\.', 'Find the password-change server'),
    (r'^_ldaps?\._tcp\.', 'Find a directory (LDAP) server'),
    (r'\._sites\.', 'Active Directory site record'),
    (r'^_vlmcs\._tcp\.', 'Find the Windows activation (KMS) server published in the domain'),
    (r'^(gc|domaindnszones|forestdnszones)\.', 'Active Directory DNS zone or Global Catalog name'),
)
AD_PATTERNS = tuple((re.compile(p, re.I), meaning) for p, meaning in AD_PATTERNS)


def ad_meaning(name, domains=(), hosts=()):
    """Why a DNS name concerns Active Directory, or ''. domains and hosts are the domain names and DC host names already known."""
    name = name.rstrip('.').lower()
    for pattern, meaning in AD_PATTERNS:
        if pattern.search(name):
            return meaning
    if name in hosts:
        return 'Looks up a domain controller by name'
    if name in domains:
        return 'Looks up the domain itself (answers with domain controller addresses)'
    if any(name.endswith('.' + d) for d in domains):
        return 'Looks up a name inside the AD domain'
    return ''


DNS_TYPES = N.DNS_TYPES


def dns(d):
    """{'response', 'rcode', 'update', 'name', 'type', 'answers': [(owner, type, text, address)], 'targets': [SRV host names]}"""
    flags, = struct.unpack_from('!H', d, 2)
    qd, = struct.unpack_from('!H', d, 4)
    name, qtype = '', ''
    if qd:
        name, o = N.dns_name(d, 12)
        qtype = struct.unpack_from('!H', d, o)[0]
        qtype = DNS_TYPES.get(qtype, str(qtype))
    answers, targets = [], []
    response = bool(flags & 0x8000)
    if response:
        count, = struct.unpack_from('!H', d, 6)
        for index, (owner, rtype, o, size) in enumerate(N._mdns_records(d)):
            value, address = '', ''
            if rtype == 1 and size == 4:
                value = address = socket.inet_ntoa(d[o:o + 4])
            elif rtype == 28 and size == 16:
                value = address = socket.inet_ntop(socket.AF_INET6, d[o:o + 16])
            elif rtype == 33 and size > 6:
                _priority, _weight, port = struct.unpack_from('!HHH', d, o)
                host = N.dns_name(d, o + 6)[0].rstrip('.')
                value = f'{host} port {port}'
                if index < count:
                    targets.append(host)
            elif rtype in (2, 5, 12):
                value = N.dns_name(d, o)[0].rstrip('.')
            else:
                continue
            answers.append((owner.rstrip('.'), DNS_TYPES.get(rtype, str(rtype)), value, address, index < count))
    return {'response': response, 'rcode': flags & 15, 'update': (flags >> 11) & 15 == 5, 'name': name.rstrip('.'), 'type': qtype,
            'answers': answers[:24], 'targets': targets[:24]}


def dns_result(info):
    if not info['response']:
        return ''
    if info['rcode']:
        return N.DNS_RCODES.get(info['rcode'], f'Error {info["rcode"]}')
    shown = [value for _o, _t, value, _a, direct in info['answers'] if direct]
    if not shown:
        return 'No records'
    return ', '.join(shown[:5]) + (f' and {len(shown) - 5} more' if len(shown) > 5 else '')


# ---------------------------------------------------------------- NetBIOS name service and the old mailslot DC locator

NB_SUFFIX = {0x00: 'computer or workgroup name', 0x03: 'messenger name', 0x1B: 'domain master browser (the PDC emulator)', 0x1C: 'domain controllers of the domain',
             0x1D: 'master browser', 0x1E: 'browser election', 0x20: 'file server'}


def netbios_name_service(d):
    flags, qd = struct.unpack_from('!HH', d, 2)
    if not qd or len(d) < 46 or d[12] != 32:
        return []
    raw = bytes(((d[13 + i * 2] - 65) << 4 | (d[14 + i * 2] - 65)) & 0xFF for i in range(16))
    name, suffix = clean(raw[:15].decode('latin-1').strip()), raw[15]
    opcode = (flags >> 11) & 15
    verb = {0: 'query', 5: 'registration', 6: 'release', 7: 'wait', 8: 'refresh'}.get(opcode, 'message')
    response = bool(flags & 0x8000)
    locator = suffix in (0x1B, 0x1C)
    op = ('DC locator (NetBIOS) ' if locator else 'NetBIOS name ') + ('reply' if response else verb)
    found = call(op, f'{name}<{suffix:02X}>: {NB_SUFFIX.get(suffix, "NetBIOS name")}')
    found['ad'] = locator
    return [found]


def mailslot(d):
    if b'\\MAILSLOT\\NET\\NETLOGON' in d or b'\\MAILSLOT\\NET\\NTLOGON' in d or b'\\MAILSLOT\\NET\\GETDC' in d:
        found = call('DC locator (Netlogon mailslot)', 'The old broadcast way of asking for a domain controller, over NetBIOS datagrams')
        found['ad'] = True
        return [found]
    return []


# ---------------------------------------------------------------- SMB

SMB2_COMMANDS = ('Negotiate', 'Session setup (sign-in)', 'Logoff', 'Tree connect (open share)', 'Tree disconnect', 'Open file', 'Close file', 'Flush', 'Read', 'Write', 'Lock',
                 'IOCTL', 'Cancel', 'Echo', 'List folder', 'Watch folder', 'Query info', 'Set info', 'Oplock break')
SMB_STATUS = {0: 'Success', 0xC0000022: 'Access denied', 0xC000006D: 'Sign-in failed', 0xC0000234: 'Account locked out', 0xC0000072: 'Account disabled', 0xC0000071: 'Password expired',
              0xC0000016: 'Sign-in continues', 0xC0000034: 'File not found', 0xC000003A: 'Path not found', 0xC00000CC: 'Share not found', 0x80000006: 'No more files', 0x00000103: 'Pending'}


def smb(d):
    out = []
    if len(d) < 8:
        return out
    d = d[4:]   # the NetBIOS session header
    if d[:4] == b'\xfdSMB':
        return [call('SMB 3 encrypted data', 'Encrypted file sharing traffic; the contents cannot be read')]
    if d[:4] == b'\xffSMB':
        command, response = d[4], len(d) > 9 and bool(d[9] & 0x80)
        if command == 0x72 and not response:
            return [call('SMB negotiate (SMB1 style)', 'Opening question that also offers newer SMB versions')]
        found = call('SMB1 ' + ('response' if response else 'request'), f'SMB version 1 command {command:#04x}')
        found['smb1'] = True
        return [found]
    o = 0
    while d[o:o + 4] == b'\xfeSMB' and len(d) >= o + 64 and len(out) < MAX_CALLS:
        status, command = struct.unpack_from('<IH', d, o + 8)
        flags, following = struct.unpack_from('<II', d, o + 16)
        response = flags & 1
        name = SMB2_COMMANDS[command] if command < len(SMB2_COMMANDS) else f'command {command}'
        detail = ''
        if not response and command == 3 and len(d) >= o + 72:
            offset, size = struct.unpack_from('<HH', d, o + 68)
            detail = d[o + offset:o + offset + size].decode('utf-16-le', 'replace')
        elif not response and command == 5 and len(d) >= o + 112:
            offset, size = struct.unpack_from('<HH', d, o + 108)
            detail = d[o + offset:o + offset + size].decode('utf-16-le', 'replace') or '(share root)'
        out.append(call(f'SMB {name}' + (' response' if response else ''), detail, SMB_STATUS.get(status, f'{status:#010x}') if response else ''))
        if not following:
            break
        o += following
    return out


# ---------------------------------------------------------------- Windows RPC

INTERFACES = {'12345678-1234-abcd-ef00-01234567cffb': 'Netlogon', '12345778-1234-abcd-ef00-0123456789ab': 'LSA (security policy and name lookups)',
              '12345778-1234-abcd-ef00-0123456789ac': 'SAMR (accounts and groups)', 'e3514235-4b06-11d1-ab04-00c04fc2dcd2': 'Directory replication (DRSUAPI)',
              'e1af8308-5d1f-11c9-91a4-08002b14a0fa': 'Endpoint mapper', '4b324fc8-1670-01d3-1278-5a47bf6ee188': 'Server service (shares and sessions)',
              '6bffd098-a112-3610-9833-46c3f87e345a': 'Workstation service', 'f5cc5a18-4264-101a-8c59-08002b2f8426': 'Address book (NSPI)',
              '367abb81-9844-35f1-ad32-98f038001003': 'Service control (remote services)', '338cd001-2244-31f1-aaaa-900038001003': 'Remote registry',
              '86d35949-83c9-4044-b424-db363231fd0c': 'Task Scheduler (remote tasks)', '91ae6020-9e3c-11cf-8d7c-00aa00c091be': 'Certificate enrolment',
              'd99e6e70-fc88-11d0-b498-00a0c90312f3': 'Certificate request', '3919286a-b10c-11d0-9ba8-00c04fd92ef5': 'Directory setup (DSSETUP)',
              'f309ad18-d86a-11d0-a075-00c04fb68820': 'WMI remote sign-in', '000001a0-0000-0000-c000-000000000046': 'DCOM remote activation',
              '99fcfec4-5260-101b-bbcb-00aa0021347a': 'DCOM object resolver', '12345678-1234-abcd-ef00-0123456789ab': 'Print Spooler'}
NETLOGON_OPS = dict(enumerate('''NetrLogonUasLogon NetrLogonUasLogoff NetrLogonSamLogon NetrLogonSamLogoff NetrServerReqChallenge
    NetrServerAuthenticate NetrServerPasswordSet NetrDatabaseDeltas NetrDatabaseSync NetrAccountDeltas
    NetrAccountSync NetrGetDCName NetrLogonControl NetrGetAnyDCName NetrLogonControl2
    NetrServerAuthenticate2 NetrDatabaseSync2 NetrDatabaseRedo NetrLogonControl2Ex NetrEnumerateTrustedDomains
    DsrGetDcName NetrLogonGetCapabilities NetrLogonSetServiceBits NetrLogonGetTrustRid NetrLogonComputeServerDigest
    NetrLogonComputeClientDigest NetrServerAuthenticate3 DsrGetDcNameEx DsrGetSiteName NetrLogonGetDomainInfo
    NetrServerPasswordSet2 NetrServerPasswordGet NetrLogonSendToSam DsrAddressToSiteNamesW DsrGetDcNameEx2
    NetrLogonGetTimeServiceParentDomain NetrEnumerateTrustedDomainsEx DsrAddressToSiteNamesExW DsrGetDcSiteCoverageW NetrLogonSamLogonEx
    DsrEnumerateDomainTrusts DsrDeregisterDnsHostRecords NetrServerTrustPasswordsGet DsrGetForestTrustInformation NetrGetForestTrustInformation
    NetrLogonSamLogonWithFlags NetrServerGetTrustInfo'''.split()))
NETLOGON_NOTES = {2: 'checks a sign-in', 4: 'secure channel start', 5: 'secure channel sign-in, old form', 15: 'secure channel sign-in', 26: 'secure channel sign-in', 6: 'machine password change',
                  30: 'machine password change', 20: 'DC locator', 27: 'DC locator', 34: 'DC locator', 28: 'asks the AD site', 29: 'reads domain information', 21: 'confirms secure channel security',
                  39: 'checks a sign-in', 45: 'checks a sign-in', 40: 'lists domain trusts', 42: 'reads trust passwords'}


def rpc(d, contexts):
    """contexts is a per-connection dict {context id: interface name}, filled from bind messages."""
    out, o = [], 0
    while o + 16 <= len(d) and d[o] == 5 and d[o + 1] in (0, 1) and len(out) < MAX_CALLS:
        kind, order = d[o + 2], '<' if d[o + 4] & 0x10 else '>'
        size, = struct.unpack_from(order + 'H', d, o + 8)
        if size < 16 or kind > 19:
            break
        if kind in (11, 14) and o + 28 <= len(d):
            p = o + 28
            for _ in range(min(d[o + 24], 8)):
                context, = struct.unpack_from(order + 'H', d, p)
                count = d[p + 2]
                raw = d[p + 4:p + 20]
                ident = str(uuid.UUID(bytes_le=raw) if order == '<' else uuid.UUID(bytes=raw))
                interface = INTERFACES.get(ident, ident)
                if len(contexts) < 32:
                    contexts[context] = interface
                out.append(call('RPC bind', f'Opens the Windows service interface: {interface}'))
                p += 24 + count * 20
        elif kind == 0 and o + 24 <= len(d):
            context, opnum = struct.unpack_from(order + 'HH', d, o + 20)
            interface = contexts.get(context, 'unknown interface')
            op = NETLOGON_OPS.get(opnum, f'operation {opnum}') + (f' ({NETLOGON_NOTES[opnum]})' if opnum in NETLOGON_NOTES else '') if interface == 'Netlogon' else 'map (where is a service listening?)' if interface == 'Endpoint mapper' and opnum == 3 else f'operation {opnum}'
            found = call('RPC request', f'{interface}: {op}')
            found['replication'] = interface.startswith('Directory replication')
            out.append(found)
        elif kind in (2, 3, 12, 15):
            out.append(call({2: 'RPC response', 3: 'RPC fault', 12: 'RPC bind accepted', 15: 'RPC bind accepted'}[kind], 'Answer from the Windows service', 'Failed' if kind == 3 else ''))
        o += size
    return out


# ---------------------------------------------------------------- what each kind of call is, for the hover text

OP_HELP = (
    ('DNS AD query', 'A DNS question for a record that only exists for Active Directory. This is how Windows (and attack tools) locate domain controllers. Normal on a domain PC. On a PC that is not joined to a domain it usually means a work account, VPN, mapped drive or software is looking for one, or something is scanning for domains.'),
    ('DNS AD reply', 'The DNS server\'s answer: the domain controllers or addresses it knows, or "No such name" when there is no such domain.'),
    ('DNS dynamic update', 'This PC (or another) writes its own name and address into DNS. Domain PCs do this with their domain DNS server.'),
    ('DC locator ping', 'The second half of the DC locator: a single LDAP question over UDP asking a candidate server whether it is a domain controller for the domain and which site you are in.'),
    ('DC locator reply', 'A domain controller confirming itself, with its name, domain and site.'),
    ('DC locator (NetBIOS)', 'The pre-DNS way of locating a domain controller, by NetBIOS name. Legacy: it can be answered by anyone.'),
    ('DC locator (Netlogon mailslot)', 'The oldest DC locator, a broadcast datagram. Legacy.'),
    ('LDAP simple bind', 'Signs in to the directory with the password in clear text. Not safe: fix the program and change the password.'),
    ('LDAP bind', 'Signs in to the directory, usually with Kerberos (GSS-SPNEGO or GSSAPI).'),
    ('LDAP anonymous bind', 'Connects to the directory without signing in.'),
    ('LDAP search', 'Reads objects from Active Directory. The filter shows what was searched for. Large numbers of broad searches can mean someone is mapping the domain.'),
    ('LDAP signed', 'LDAP protected by signing or encryption after sign-in. This is the good case; contents are not readable.'),
    ('LDAP', 'A directory operation between this PC and a domain controller or directory server.'),
    ('Kerberos AS-REQ', 'Step 1 of domain sign-in: asks the domain controller for a ticket-granting ticket.'),
    ('Kerberos AS-REP', 'The domain controller issues the ticket-granting ticket: the sign-in worked.'),
    ('Kerberos TGS-REQ', 'Asks for a ticket to one service (file share, web site, LDAP, ...). The name before the slash is the service type, after it the server.'),
    ('Kerberos TGS-REP', 'The service ticket is issued. If its encryption is RC4 or DES it is weak.'),
    ('Kerberos error', 'The domain controller said no, or asks for another step. "Pre-authentication required" and "Reply too big for UDP" are normal.'),
    ('Kerberos', 'A Kerberos sign-in message.'),
    ('SMB1', 'File sharing with the obsolete SMB version 1. Not safe.'),
    ('SMB Tree connect', 'Opens a shared folder. SYSVOL and NETLOGON on a domain controller hold Group Policy and logon scripts; IPC$ carries remote service calls.'),
    ('SMB', 'A Windows file sharing message. To a domain controller this is mostly Group Policy and logon scripts.'),
    ('RPC bind', 'Chooses which Windows service on the server to talk to.'),
    ('RPC request', 'Calls a function of a Windows service. Netlogon maintains the PC\'s secure channel with the domain; Directory replication from an ordinary PC is a serious warning (DCSync).'),
    ('RPC', 'A Windows remote procedure call message.'),
    ('NTLM', 'A legacy NTLM sign-in carried inside another protocol.'),
    ('NetBIOS', 'An old Windows name message.'),
    ('Connection opened', 'A new connection to a directory or domain controller service started.'),
    ('Connection accepted', 'The server accepted the connection.'),
    ('Connection closed', 'The connection ended normally.'),
    ('Connection reset', 'The connection was refused or torn down abruptly. Repeated resets right after opening mean the port is closed or a firewall blocks it.'),
    ('Existing connection', 'A connection found in Windows\' connection table. Without packet capture the individual calls inside it cannot be listed.'),
    ('Encrypted connection', 'A TLS encrypted session. Only the server name, if sent, can be seen.'),
    ('NTP', 'A time check. Kerberos needs the clock within 5 minutes of the domain controller.'),
    ('Data', 'Data on this connection that could not be read: encrypted, or the middle part of a larger message.'),
)
