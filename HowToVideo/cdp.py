"""A tiny driver for headless Edge (its debugging protocol over a WebSocket), standard library only."""
import base64
import json
import os
import shutil
import socket
import struct
import subprocess
import time
import urllib.request

EDGE = r'C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe'


class Tab:
    def __init__(self, url):
        host, path = url[5:].split('/', 1)
        name, port = host.split(':')
        self.s = socket.create_connection((name, int(port)), timeout=120)
        self.f = self.s.makefile('rb')
        self.s.sendall(f'GET /{path} HTTP/1.1\r\nHost: {host}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {base64.b64encode(os.urandom(16)).decode()}\r\nSec-WebSocket-Version: 13\r\n\r\n'.encode())
        while self.f.readline() not in (b'\r\n', b''):
            pass
        self.n = 0

    def send(self, text):
        data, mask, n = text.encode(), os.urandom(4), 0
        n = len(data)
        if n < 126:
            head = bytes([0x81, 0x80 | n])
        elif n < 65536:
            head = bytes([0x81, 0x80 | 126]) + struct.pack('>H', n)
        else:
            head = bytes([0x81, 0x80 | 127]) + struct.pack('>Q', n)
        key = int.from_bytes((mask * (n // 4 + 1))[:n], 'big')
        self.s.sendall(head + mask + (int.from_bytes(data, 'big') ^ key).to_bytes(n, 'big'))

    def read(self):
        message = b''
        while True:
            a, b = self.f.read(2)
            n = b & 127
            if n == 126:
                n = struct.unpack('>H', self.f.read(2))[0]
            elif n == 127:
                n = struct.unpack('>Q', self.f.read(8))[0]
            message += self.f.read(n)
            if a & 0x80:
                return json.loads(message)

    def call(self, method, **params):
        self.n += 1
        self.send(json.dumps({'id': self.n, 'method': method, 'params': params}))
        while True:
            m = self.read()
            if m.get('id') == self.n:
                assert 'error' not in m, m
                return m['result']

    def js(self, expression):
        r = self.call('Runtime.evaluate', expression=expression, returnByValue=True, awaitPromise=True)
        assert 'exceptionDetails' not in r, r['exceptionDetails']
        return r['result'].get('value')

    def shot(self, **kw):
        return base64.b64decode(self.call('Page.captureScreenshot', **kw)['data'])


class Browser:
    def __init__(self, profile, port=9344):
        shutil.rmtree(profile, ignore_errors=True)
        self.port = port
        self.process = subprocess.Popen([EDGE, '--headless=new', '--hide-scrollbars', '--no-first-run', '--force-device-scale-factor=1', f'--user-data-dir={profile}',
                                         f'--remote-debugging-port={port}', '--allow-file-access-from-files', 'about:blank'], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        for _ in range(60):
            try:
                urllib.request.urlopen(f'http://127.0.0.1:{port}/json/version', timeout=2)
                return
            except OSError:
                time.sleep(.5)
        raise RuntimeError('Edge did not start')

    def tab(self, url, width, height, scale=1):
        info = json.load(urllib.request.urlopen(urllib.request.Request(f'http://127.0.0.1:{self.port}/json/new?about:blank', method='PUT'), timeout=20))
        t = Tab(info['webSocketDebuggerUrl'])
        t.call('Page.enable')
        t.call('Emulation.setDeviceMetricsOverride', width=width, height=height, deviceScaleFactor=scale, mobile=False)
        t.call('Page.navigate', url=url)
        time.sleep(2.5)
        return t

    def close(self):
        subprocess.run(['taskkill', '/F', '/T', '/PID', str(self.process.pid)], capture_output=True)
