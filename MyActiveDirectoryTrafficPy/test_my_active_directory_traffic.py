r"""
Tests for My Active Directory Traffic. Run from this folder:  py test_my_active_directory_traffic.py
All traffic is made up (demo.py); nothing is captured or sent.
"""

import random
import struct
import unittest

import MyActiveDirectoryTraffic as M
import adcalls as A
import demo as D
import protocols as P


def played():
    monitor = M.Monitor('demo')
    D.setup(monitor)
    for _ in D.story(monitor):
        pass
    return monitor


class Library(unittest.TestCase):
    def test_every_entry_is_complete(self):
        for key, entry in P.LIBRARY.items():
            self.assertIn(entry['rating'], ('bad', 'warn', 'ok', 'unknown'), key)
            self.assertIn(entry['group'], P.GROUPS, key)
            for field in ('name', 'ports', 'what', 'here', 'risk', 'fix', 'breaks'):
                self.assertTrue(entry[field], f'{key}: {field}')

    def test_every_port_has_an_entry(self):
        for table in (P.TCP_PORTS, P.UDP_PORTS, P.IP_PROTOCOLS):
            self.assertLessEqual(set(table.values()), set(P.LIBRARY))

    def test_legacy_protocols_are_red(self):
        for key in ('smb1', 'ntlm', 'llmnr', 'netbios-ns', 'telnet', 'ftp', 'tls-old', 'ldap-simple', 'kerberos-weak', 'wpad', 'snmp-old', 'pptp', 'dcsync'):
            self.assertEqual(P.LIBRARY[key]['rating'], 'bad', key)


class Calls(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.state = played().state(0)
        cls.calls = cls.state['calls']

    def find(self, op, text=''):
        return [c for c in self.calls if c['op'].startswith(op) and text in c['detail'] + c['result']]

    def test_dc_locator(self):
        self.assertTrue(self.find('DNS AD query', '_ldap._tcp.dc._msdcs.corp.example'))
        self.assertTrue(self.find('DNS AD reply', 'dc01.corp.example port 389'))
        self.assertTrue(self.find('DNS AD reply', 'No such name'))
        self.assertTrue(self.find('DNS dynamic update'))
        self.assertTrue(self.find('DC locator ping', 'DnsDomain=corp.example'))
        self.assertTrue(self.find('DC locator reply'))
        self.assertTrue(self.find('DC locator (NetBIOS)', 'CORP<1C>'))
        self.assertTrue(self.find('DC locator (Netlogon mailslot)'))

    def test_kerberos(self):
        self.assertTrue(self.find('Kerberos AS-REQ', 'for you in CORP.EXAMPLE'))
        self.assertTrue(self.find('Kerberos AS-REP', 'AES256'))
        self.assertTrue(self.find('Kerberos TGS-REQ', 'cifs/dc01.corp.example'))
        self.assertTrue(self.find('Kerberos error', 'Pre-authentication required'))
        self.assertTrue(self.find('Kerberos error', 'missing SPN'))
        self.assertEqual([c['proto'] for c in self.find('Kerberos TGS-REP', 'RC4')], ['kerberos-weak'])

    def test_netlogon_and_rpc(self):
        for name in ('NetrServerReqChallenge', 'NetrServerAuthenticate3', 'NetrLogonGetCapabilities', 'NetrLogonGetDomainInfo'):
            self.assertTrue(self.find('RPC request', f'Netlogon: {name}'), name)
        self.assertTrue(self.find('RPC bind', 'Endpoint mapper'))

    def test_ldap_smb_ntlm(self):
        self.assertTrue(self.find('LDAP search', '(&(objectClass=user)(sAMAccountName=you))'))
        self.assertTrue(self.find('LDAP simple bind', 'svc-intranet'))
        self.assertTrue(self.find('LDAP signed or encrypted data'))
        self.assertTrue(self.find('SMB Tree connect', 'SYSVOL'))
        self.assertTrue(self.find('SMB Open file', 'gpt.ini'))
        self.assertTrue(self.find('NTLM Negotiate'))
        self.assertTrue(self.find('SMB1'))

    def test_passwords_are_never_shown(self):
        self.assertNotIn('not-a-real-password', repr(self.state))
        self.assertNotIn('ZGVtbzpkZW1v', repr(self.state))

    def test_domain_controllers_are_found_without_configuration(self):
        monitor = M.Monitor()                       # a computer that is not joined: it knows only its own address
        monitor.own, monitor.own_macs = {D.ME, D.ME6}, {D.MY_MAC}
        for _ in D.story(monitor):
            pass
        state = monitor.state(0)
        self.assertIn(D.DC1, [d['address'] for d in state['dcs']])
        self.assertIn('corp.example', state['domains'])
        self.assertTrue([c for c in state['calls'] if c['op'] == 'DNS AD query'])
        self.assertTrue([c for c in state['calls'] if c['op'].startswith('Kerberos')])

    def test_protocols_seen(self):
        seen = {c['proto'] for c in self.state['conversations']}
        wanted = {'dns', 'cldap', 'kerberos', 'ldap', 'smb', 'smb1', 'rpc', 'rpc-dynamic', 'ntp', 'llmnr', 'netbios-ns', 'mdns', 'ssdp', 'wsd', 'dhcp', 'dhcpv6', 'arp',
                  'igmp', 'icmpv6', 'lldp', 'stp', 'https', 'doh', 'http', 'http-basic', 'telnet', 'ftp', 'snmp-old', 'rdp', 'bad-port', 'wpad'}
        self.assertFalse(wanted - seen)

    def test_only_new_rows_after_since(self):
        monitor = played()
        self.assertEqual(monitor.state(monitor.seq)['calls'], [])

    def test_traffic_between_other_devices_is_ignored(self):
        monitor = M.Monitor()
        monitor.own = {D.ME}
        monitor.ingest_frame(D.ether(D.PEER_MAC, '02:00:00:00:00:09', 0x0800, D.ip4('10.20.30.40', '10.20.30.41', 6, D.tcp(5000, 445))))
        self.assertEqual(monitor.state(0)['conversations'], [])

    def test_reply_from_an_ephemeral_port_is_not_mistaken(self):
        monitor = M.Monitor()
        self.assertEqual(monitor.classify(6, 51820, 443, b'', 'out', '203.0.113.1', '')[0], 'https')
        self.assertEqual(monitor.classify(17, 55000, 51820, b'', 'out', '203.0.113.1', '')[0], 'wireguard')


class Damaged(unittest.TestCase):
    """Packets come from strangers: nothing they contain may stop the capture."""

    def test_cut_and_scrambled_frames(self):
        frames = []

        class Recorder(M.Monitor):
            def ingest_frame(self, frame, ts=None):
                frames.append(frame)
                super().ingest_frame(frame, ts)

        monitor = Recorder()
        D.setup(monitor)
        for _ in D.story(monitor):
            pass
        rng = random.Random(7)
        target = M.Monitor()
        D.setup(target)
        for frame in list(frames):
            for cut in range(14, len(frame), 3):
                target.ingest_frame(frame[:cut])
            for _ in range(150):
                damaged = bytearray(frame)
                for _ in range(rng.randint(1, 8)):
                    damaged[rng.randrange(14, len(damaged))] = rng.choice((0, 1, 0x7F, 0x80, 0x84, 0xC0, 0xFF, rng.randrange(256)))
                target.ingest_frame(bytes(damaged))
        target.state(0)

    def test_random_payloads(self):
        rng = random.Random(11)
        decoders = (A.ldap, A.kerberos, A.smb, A.netbios_name_service, A.mailslot, A.dns, lambda d: A.rpc(d, {}), lambda d: A.kerberos(d, True))
        starts = (b'', b'\x30\x84', b'\x6a\x82', b'\x00\x00\x00\x40\xfeSMB', b'\x05\x00\x0b\x03\x10\0\0\0', struct.pack('!6H', 1, 0x8180, 1, 3, 0, 0))
        for _ in range(6000):
            data = rng.choice(starts) + rng.randbytes(rng.randrange(0, 160))
            for decode in decoders:
                try:
                    decode(data)
                except A.ERRORS:
                    pass


class Logs(unittest.TestCase):
    def test_klist(self):
        text = ('Cached Tickets: (1)\n\n#0>\tClient: you @ CORP.EXAMPLE\n\tServer: krbtgt/CORP.EXAMPLE @ CORP.EXAMPLE\n\tKerbTicket Encryption Type: RSADSI RC4-HMAC(NT)\n'
                '\tStart Time: 1/15/2026 8:02:11 (local)\n\tEnd Time:   1/15/2026 18:02:11 (local)\n\tKdc Called: dc01.corp.example\n')
        ticket = M.W.parse_klist(text)[0]
        self.assertEqual((ticket['server'], ticket['weak'], ticket['kdc']), ('krbtgt/CORP.EXAMPLE @ CORP.EXAMPLE', True, 'dc01.corp.example'))

    def test_events(self):
        xml = ("<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='NETLOGON'/><EventID>5719</EventID><Level>2</Level>"
               "<TimeCreated SystemTime='2026-01-15T08:00:00Z'/></System><EventData><Data>CORP</Data></EventData></Event>")
        event = M.W.parse_events(xml)[0]
        self.assertEqual((event['source'], event['id'], event['level'], event['details']), ('Netlogon', 5719, 'Error', 'CORP'))
        self.assertEqual(M.W.parse_events('<broken'), [])


if __name__ == '__main__':
    unittest.main()
