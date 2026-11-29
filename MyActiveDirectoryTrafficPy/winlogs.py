r"""
Netlogon and Kerberos activity that Windows records on this computer, which packets alone don't show: Kerberos tickets held,
the secure channel to the domain, Netlogon and Kerberos events, and netlogon.log. Read-only; every program is run by its
full System32 path with fixed arguments.
"""

import ctypes
import os
import re
import subprocess
import xml.etree.ElementTree as ET

import My_network as N

SYSTEM32 = os.path.join(N.WINDIR, 'System32')
NETLOGON_LOG = os.path.join(N.WINDIR, 'debug', 'netlogon.log')
PROVIDERS = ('NETLOGON', 'Microsoft-Windows-Security-Netlogon', 'Microsoft-Windows-Security-Kerberos', 'Kerberos', 'Microsoft-Windows-Kerberos-Key-Distribution-Center', 'KDC')

# event id -> (what it means, what to do)
NETLOGON_EVENTS = {
    3096: ('The primary domain controller for this domain could not be located.', 'Check DNS and the PDC emulator role holder.'),
    3210: ('This computer could not authenticate with the domain controller: the secure channel (machine password) is broken.', 'Repair it: Test-ComputerSecureChannel -Repair -Credential (Get-Credential), or rejoin the domain.'),
    5513: ('A computer tried to connect but its account has no trust relationship.', 'Reset the computer account or rejoin that computer.'),
    5516: ('Netlogon rejected a connection because of a security setting.', 'Read the message for the computer and setting.'),
    5719: ('No domain controller could be reached to set up a secure session. Sign-ins use cached credentials.', 'Check the network, DNS servers, VPN and firewall. Common once at start-up before the network is ready.'),
    5722: ('A computer failed to authenticate: its machine password does not match.', 'Reset that computer account.'),
    5723: ('A session setup failed because there is no computer account.', 'Join or recreate the account.'),
    5774: ('Registering the domain controller\'s DNS records failed.', 'Check the DNS server allows dynamic updates.'),
    5781: ('Registering or removing DNS records failed.', 'Check DNS servers and dynamic updates.'),
    5783: ('The session to the domain controller stopped responding.', 'Check the network path to that domain controller.'),
    5805: ('The domain controller refused a computer\'s secure channel sign-in.', 'Reset that computer account.'),
    5807: ('Computers are connecting from subnets that belong to no AD site.', 'Add the subnets in Active Directory Sites and Services.'),
    5827: ('A vulnerable (unsigned) Netlogon secure channel connection was DENIED (Zerologon protection).', 'Update or replace the device that tried it.'),
    5828: ('A vulnerable Netlogon connection from a trust account was DENIED.', 'Update the other side of the trust.'),
    5829: ('A vulnerable Netlogon secure channel connection was ALLOWED.', 'Update that device, then enforce secure RPC.'),
    5830: ('A vulnerable Netlogon connection was allowed by policy.', 'Remove the exception once the device is updated.'),
    5831: ('A vulnerable Netlogon trust connection was allowed by policy.', 'Remove the exception once the trust is updated.'),
}
KERBEROS_EVENTS = {
    3: ('A Kerberos error was received (logged when Kerberos logging is on). Many are normal steps.', 'Look at the error code in the details.'),
    4: ('The server could not decrypt the ticket (KRB_AP_ERR_MODIFIED): wrong or duplicate service principal name, or an old password.', 'Run setspn -X to find duplicates; check the server\'s DNS name and account.'),
    9: ('The domain controller\'s certificate could not be validated during smart card or certificate sign-in.', 'Check the certificate chain and revocation.'),
    11: ('Duplicate service principal names exist.', 'setspn -X'),
    14: ('A password stored for a service or drive is out of date, so Kerberos sign-in failed.', 'Update or remove the saved credential in Credential Manager.'),
    16: ('The domain controller could not issue a ticket because of encryption types.', 'Enable AES on the account and reset its password.'),
    27: ('A ticket request failed because the requested encryption type is not allowed.', 'Align the encryption type policy and account settings.'),
    42: ('RC4 / weak encryption problem on the domain controller.', 'Enable AES and reset the account password.'),
}


def run(program, *args, timeout=20):
    try:
        done = subprocess.run([os.path.join(SYSTEM32, program), *args], capture_output=True, timeout=timeout, creationflags=subprocess.CREATE_NO_WINDOW)
    except (OSError, subprocess.SubprocessError):
        return None, ''
    return done.returncode, done.stdout.decode(f'cp{ctypes.windll.kernel32.GetOEMCP()}', 'replace')


def parse_klist(output):
    """Tickets from klist's text. Only names, times and encryption types; the tickets themselves are never read."""
    tickets = []
    for block in re.split(r'(?m)^#\d+>', output)[1:]:
        found = {}
        for line in block.replace('\t', '\n').splitlines():
            key, separator, value = line.partition(':')
            if separator:
                found.setdefault(key.strip().lower(), value.strip())
        etype = found.get('kerbticket encryption type', '')
        tickets.append({'client': N.clean(found.get('client', ''), 200), 'server': N.clean(found.get('server', ''), 200), 'etype': N.clean(etype, 80),
                        'weak': bool(re.search(r'RC4|DES', etype, re.I)), 'start': N.clean(found.get('start time', ''), 60), 'end': N.clean(found.get('end time', ''), 60),
                        'kdc': N.clean(found.get('kdc called', ''), 120)})
    return tickets[:200]


def tickets():
    out = []
    for owner, args in (('You', ()), ('This computer', ('-li', '0x3e7'))):
        if args and not N.is_admin():
            continue
        code, output = run('klist.exe', *args)
        if code == 0:
            out += [dict(t, owner=owner) for t in parse_klist(output)]
    return out


def parse_events(xml):
    """Events from wevtutil's XML output."""
    out = []
    space = '{http://schemas.microsoft.com/win/2004/08/events/event}'
    try:
        root = ET.fromstring(f'<all>{xml}</all>')
    except ET.ParseError:
        return out
    for event in root:
        system = event.find(space + 'System')
        if system is None:
            continue
        provider = system.find(space + 'Provider').get('Name', '')
        ident = int(system.findtext(space + 'EventID') or 0)
        netlogon = 'netlogon' in provider.lower()
        meaning, fix = (NETLOGON_EVENTS if netlogon else KERBEROS_EVENTS).get(ident, ('See the message details.', 'Search Microsoft Learn for this event ID.'))
        data = [(d.text or '').strip() for d in event.iter(space + 'Data')]
        level = int(system.findtext(space + 'Level') or 4)
        out.append({'time': system.find(space + 'TimeCreated').get('SystemTime', ''), 'source': 'Netlogon' if netlogon else 'Kerberos', 'id': ident,
                    'level': {1: 'Critical', 2: 'Error', 3: 'Warning'}.get(level, 'Information'), 'meaning': meaning, 'fix': fix,
                    'details': N.clean(' | '.join(x for x in data if x), 600)})
    return out


def events(limit=200):
    names = ' or '.join(f"@Name='{p}'" for p in PROVIDERS)
    out = []
    for log, query in (('System', f'*[System[Provider[{names}]]]'), ('Microsoft-Windows-Kerberos/Operational', '*')):
        code, output = run('wevtutil.exe', 'qe', log, f'/q:{query}', f'/c:{limit}', '/rd:true', '/f:xml')
        if code == 0:
            out += parse_events(output)
    return sorted(out, key=lambda e: e['time'], reverse=True)[:limit]


def netlogon_log(lines=300):
    """The end of netlogon.log, which exists only when Netlogon debug logging has been switched on."""
    try:
        with open(NETLOGON_LOG, 'rb') as f:
            f.seek(0, os.SEEK_END)
            f.seek(max(0, f.tell() - 65536))
            text = f.read().decode('mbcs', 'replace')
    except OSError:
        return []
    return [N.clean(line, 400) for line in text.splitlines()[-lines:] if line.strip()]


def secure_channel(domain, joined):
    if not joined or not re.fullmatch(r'[A-Za-z0-9._-]{1,255}', domain or ''):
        return 'No secure channel: this computer is not joined to an Active Directory domain.'
    code, output = run('nltest.exe', f'/sc_query:{domain}')
    text = ' '.join(line.strip() for line in output.splitlines() if line.strip())
    if code == 0:
        return N.clean(text, 600)
    return 'Could not read the secure channel status' + ('' if N.is_admin() else ' (needs Administrator)') + (f': {N.clean(text, 300)}' if text else '.')


def collect(domain, joined):
    return {'channel': secure_channel(domain, joined), 'tickets': tickets(), 'events': events(), 'netlogon': netlogon_log(), 'admin': N.is_admin(), 'checked': True}


def demo():
    day = '2026-01-15T'
    ticket = {'client': 'you @ CORP.EXAMPLE', 'start': '1/15/2026 8:02:11', 'end': '1/15/2026 18:02:11', 'kdc': 'dc01.corp.example', 'owner': 'You', 'weak': False,
              'etype': 'AES-256-CTS-HMAC-SHA1-96'}

    def event(clock, source, ident, level, details):
        meaning, fix = (NETLOGON_EVENTS if source == 'Netlogon' else KERBEROS_EVENTS)[ident]
        return {'time': day + clock, 'source': source, 'id': ident, 'level': level, 'meaning': meaning, 'fix': fix, 'details': details}

    return {'channel': r'Trusted DC Name \\dc01.corp.example, Trusted DC Connection Status: 0 (success). (made up)', 'admin': True, 'checked': True,
            'tickets': [dict(ticket, server=f'{s} @ CORP.EXAMPLE') for s in ('krbtgt/CORP.EXAMPLE', 'ldap/dc01.corp.example', 'cifs/dc01.corp.example')]
            + [dict(ticket, server='MSSQLSvc/db01.corp.example @ CORP.EXAMPLE', etype='RSADSI RC4-HMAC(NT)', weak=True),
               dict(ticket, client='temp-pc$ @ CORP.EXAMPLE', server='ldap/dc01.corp.example @ CORP.EXAMPLE', owner='This computer')],
            'events': [event('08:01:40', 'Netlogon', 5719, 'Error', 'CORP: no logon server available'), event('09:14:02', 'Kerberos', 4, 'Error', 'cifs/nas.corp.example'),
                       event('10:30:55', 'Kerberos', 14, 'Warning', 'Saved credential for fileserver is out of date')],
            'netlogon': ['01/15 08:02:09 [SESSION] CORP: NlSessionSetup: Try Session setup', '01/15 08:02:09 [MISC] CORP: NlDiscoverDc: Found DC \\\\dc01.corp.example',
                         '01/15 08:02:10 [SESSION] CORP: NlSetStatusClientSession: Set connection status to 0', '01/15 08:02:11 [LOGON] CORP: SamLogon: Interactive logon of CORP\\you Returns 0x0']}
