r"""
My DHCP: starts the app (src/MyDhcp.Server.psm1, PowerShell) and opens its page. This file is what MyDHCP.exe runs.

    py MyDHCP.py                 asks for Administrator rights (renew, discovery and capture need them)
    py MyDHCP.py --no-elevate    no prompt; reading only

The exe always runs as Administrator, so nothing it runs comes from a folder an ordinary program could change: the PowerShell
module and the page are handed to Windows PowerShell in memory (never written to disk), PowerShell is run by its full
System32 path, and only the settings that name DHCP servers are taken from the user's settings file.
"""

import argparse
import base64
import collections
import ctypes
import json
import os
import re
import secrets
import socket
import subprocess
import sys
import tempfile
import threading
import time
import webbrowser
import winreg

HERE = os.path.dirname(os.path.abspath(__file__))
FROZEN = getattr(sys, 'frozen', False)       # running as MyDHCP.exe
APP_NAME = 'My DHCP'
APP_VERSION = '1.4.11'                        # the same as $script:Version in the module
WINDIR = os.environ.get('SystemRoot', r'C:\Windows')
SYSTEM32 = os.path.join(WINDIR, 'System32')
POWERSHELL = os.path.join(SYSTEM32, 'WindowsPowerShell', 'v1.0', 'powershell.exe')
APP_DIR = os.path.join(os.environ.get('LOCALAPPDATA', HERE), 'MyDHCP')
CONFIG_FILE = os.path.join(APP_DIR, 'mydhcp.config.json')
PORTS = (8787, 8788, 8789)                   # the website looks for the app on these
LINK_SCHEME = 'mydhcp'
LINK_PATTERN = re.compile(r'^mydhcp:(//)?(run|unregister)?/?$', re.I)
DASHBOARD_URL = re.compile(r'^http://127\.0\.0\.1:\d{1,5}/#token=[0-9a-f]{64}$')
SERVER_NAME = re.compile(r'^[A-Za-z0-9]([A-Za-z0-9\-.]{0,251}[A-Za-z0-9])?\Z')

# reads the whole app from standard input and runs it, so no script file exists for anything to alter
BOOTSTRAP = r"""
$ErrorActionPreference = 'Stop'; $ProgressPreference = 'SilentlyContinue'
try {
    $p = [Console]::In.ReadToEnd() | ConvertFrom-Json
    $code = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($p.module))
    Import-Module (New-Module -Name MyDhcp -ScriptBlock ([scriptblock]::Create($code)))
    $assets = @{}
    foreach ($a in $p.assets.PSObject.Properties) { $assets[$a.Name] = [Convert]::FromBase64String($a.Value) }
    Start-MyDhcpServer -Assets $assets -Config $p.config -Token $p.token -ParentId $p.parent -DataDir $p.data -NoBrowser -AppMode
} catch {
    [Console]::Out.WriteLine('MYDHCP-ERROR ' + ($_.Exception.Message -replace '\s+', ' ')); exit 1
}
"""


def source_files():
    """(module, {page path: bytes}) read from the source folders."""
    with open(os.path.join(HERE, 'src', 'MyDhcp.Server.psm1'), 'rb') as f:
        module = f.read()
    web, assets = os.path.join(HERE, 'src', 'web'), {}
    for folder, _dirs, names in os.walk(web):
        for name in names:
            path = os.path.join(folder, name)
            with open(path, 'rb') as f:
                assets[os.path.relpath(path, web).replace('/', '\\')] = f.read()
    return module, assets


def payload():
    """The module and page as base64 text. The exe carries them inside itself (mydhcp_payload, written by build_exe.py)."""
    if FROZEN:
        import mydhcp_payload
        return mydhcp_payload.MODULE, mydhcp_payload.ASSETS
    module, assets = source_files()
    return base64.b64encode(module).decode(), {name: base64.b64encode(data).decode() for name, data in assets.items()}


def settings(raw, port):
    """The configuration handed to the app. From the user's file only server names and two harmless options are taken:
    that file can be changed without Administrator rights, so it may never choose a program or a folder to read."""
    raw = raw if isinstance(raw, dict) else {}

    def server(value):
        return value if isinstance(value, str) and SERVER_NAME.match(value) else ''

    listed = raw.get('servers')
    servers = [s for s in (listed if isinstance(listed, list) else [])[:32] if server(s)]
    rows = raw.get('maxActivityRows')
    return {'port': port, 'servers': servers, 'defaultServer': server(raw.get('defaultServer')), 'npsServer': server(raw.get('npsServer')),
            'maxActivityRows': min(max(rows, 100), 10000) if type(rows) is int else 2000, 'autoCapture': raw.get('autoCapture') is not False,
            'nmapPath': os.path.join(os.environ.get('ProgramFiles(x86)', r'C:\Program Files (x86)'), 'Nmap', 'nmap.exe'),
            'auditLogPath': os.path.join(SYSTEM32, 'dhcp'), 'logoFile': 'logo.svg'}


def read_settings():
    try:
        with open(CONFIG_FILE, encoding='utf-8-sig') as f:
            return json.load(f)
    except FileNotFoundError:
        try:
            with open(CONFIG_FILE, 'x', encoding='utf-8') as f:
                json.dump({'servers': [], 'defaultServer': '', 'npsServer': '', 'maxActivityRows': 2000, 'autoCapture': True}, f, indent=2)
        except OSError:
            pass
    except (OSError, ValueError) as e:
        show_error(f'The settings file could not be read, so no DHCP servers are listed:\n{CONFIG_FILE}\n{e}')
    return {}


def environment():
    """PowerShell looks for modules only in Windows' own folders, never in the user's."""
    env = dict(os.environ)
    env['PSModulePath'] = ';'.join((os.path.join(SYSTEM32, 'WindowsPowerShell', 'v1.0', 'Modules'),
                                    os.path.join(os.environ.get('ProgramFiles', r'C:\Program Files'), 'WindowsPowerShell', 'Modules')))
    return env


def start_app(config, token):
    """Starts the PowerShell app. Returns (process, '') once it is listening, or (None, why not)."""
    module, assets = payload()
    process = subprocess.Popen([POWERSHELL, '-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-EncodedCommand',
                                base64.b64encode(BOOTSTRAP.encode('utf-16-le')).decode()], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                               stderr=subprocess.STDOUT, env=environment(), cwd=SYSTEM32, creationflags=subprocess.CREATE_NO_WINDOW)
    process.stdin.write(json.dumps({'module': module, 'assets': assets, 'config': config, 'token': token, 'parent': os.getpid(), 'data': APP_DIR}).encode('ascii'))
    process.stdin.close()
    said = collections.deque(maxlen=30)
    ready = threading.Event()

    def listen():      # keeps reading, so PowerShell never blocks on a full pipe
        for line in process.stdout:
            text = line.decode('utf-8', 'replace').strip()
            if text:
                said.append(text)
                print(text, flush=True) if sys.stdout else None
            if text == 'MYDHCP-READY':
                ready.set()
        ready.set()
    threading.Thread(target=listen, daemon=True).start()
    ready.wait(60)
    if 'MYDHCP-READY' in said:
        return process, ''
    process.kill()
    error = next((s[len('MYDHCP-ERROR '):] for s in said if s.startswith('MYDHCP-ERROR ')), '')
    return None, error or (said[-1] if said else 'Windows PowerShell did not answer.')


def port_free(port):
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.settimeout(0.3)
        return s.connect_ex(('127.0.0.1', port)) != 0


# ---------------------------------------------------------------- Windows

def is_admin():
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except (AttributeError, OSError):
        return False


def show_error(message):
    ctypes.windll.user32.MessageBoxW(None, message, APP_NAME, 0x10)


def open_view(url):
    """A browser started from an elevated app would be elevated too, so Explorer opens it as the signed-in user, via a short-lived
    forwarding page. That also keeps the page's token off the browser's command line."""
    if not is_admin():
        return webbrowser.open(url)
    try:
        handle, path = tempfile.mkstemp(prefix='my_dhcp_', suffix='.html')
        with os.fdopen(handle, 'w', encoding='utf-8') as f:
            f.write(f'<!doctype html><meta charset=utf-8><script>location.replace({json.dumps(url)})</script><a href="{url}">Open My DHCP</a>')
        subprocess.Popen([os.path.join(WINDIR, 'explorer.exe'), path])
    except OSError:
        return False

    def remove():
        try:
            os.remove(path)
        except OSError:
            pass
    threading.Timer(20, remove).start()
    return True


def is_redirected(path):
    """True if this folder is a junction or symbolic link, which could send the app's files somewhere else."""
    try:
        return os.lstat(path).st_reparse_tag in (0xA0000003, 0xA000000C)
    except OSError:
        return False


_instance_mutex = None


def another_copy_running():
    global _instance_mutex
    kernel32 = ctypes.WinDLL(os.path.join(SYSTEM32, 'kernel32.dll'), use_last_error=True)
    kernel32.CreateMutexW.restype = ctypes.c_void_p
    kernel32.CreateMutexW.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_wchar_p]
    _instance_mutex = kernel32.CreateMutexW(None, False, 'Local\\MyDHCP')
    return ctypes.get_last_error() == 183


def link_target():
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, rf'Software\Classes\{LINK_SCHEME}\shell\open\command') as k:
            found = re.match(r'^"([^"]+)"', winreg.QueryValueEx(k, '')[0])
            return found.group(1) if found else ''
    except OSError:
        return ''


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
    ap = argparse.ArgumentParser(description='DHCP servers, offers and all DHCP activity, in your browser.')
    ap.add_argument('--no-elevate', action='store_true', help="don't ask for Administrator rights (reading only)")
    ap.add_argument('--no-browser', action='store_true', help="don't open the browser")
    ap.add_argument('link', nargs='?', help=argparse.SUPPRESS)     # mydhcp://run, passed by Windows
    args = ap.parse_args()

    exe = sys.executable if FROZEN else os.path.abspath(__file__)
    if args.link:
        match = LINK_PATTERN.match(args.link)
        if not match:
            sys.exit('The app was started from an unsupported link. Links can only start the app or remove the link.')
        if (match.group(2) or '').lower() == 'unregister':
            unregister_link()
            if FROZEN:
                ctypes.windll.user32.MessageBoxW(None, 'The RUN button link was removed. Running MyDHCP.exe again sets it up again.', APP_NAME, 0x40)
            return
    if not FROZEN and not args.no_elevate and not is_admin():
        params = subprocess.list2cmdline([os.path.abspath(__file__), *sys.argv[1:], '--no-elevate'])
        if (ctypes.windll.shell32.ShellExecuteW(None, 'runas', sys.executable, params, None, 1) or 0) > 32:
            return
    # the copy you run takes over the RUN link
    if FROZEN and os.path.normcase(os.path.abspath(link_target() or '')) != os.path.normcase(os.path.abspath(exe)):
        try:
            register_link(exe)
        except OSError:
            pass

    os.makedirs(APP_DIR, exist_ok=True)
    if is_admin() and is_redirected(APP_DIR):
        sys.exit(f"The app's folder ({APP_DIR}) points somewhere else, so it won't write there with Administrator rights. Delete that folder and start the app again.")
    url_file = os.path.join(APP_DIR, 'running.url')
    if another_copy_running():
        try:
            with open(url_file, encoding='utf-8') as f:
                saved = f.read().strip()
            if not DASHBOARD_URL.match(saved) or not open_view(saved):
                show_error('The saved address is not valid. Stop My DHCP and start it again.')
        except OSError:
            show_error('My DHCP is already running, but its address could not be found. Wait a minute and try again.')
        return

    raw, token = read_settings(), secrets.token_hex(32)
    process, why = None, f'Ports {PORTS[0]} to {PORTS[-1]} are all in use. Close the other program and try again.'
    for port in PORTS:
        if port_free(port):
            process, why = start_app(settings(raw, port), token)
            if process:
                break
    if not process:
        sys.exit(f'My DHCP could not start. {why}')
    url = f'http://127.0.0.1:{port}/#token={token}'
    with open(url_file, 'w', encoding='utf-8') as f:
        f.write(url)
    if sys.stdout:
        print(f'{APP_NAME} is running: {url}', flush=True)
    if not args.no_browser:
        open_view(url)
    try:
        while process.poll() is None:
            time.sleep(0.5)
    except KeyboardInterrupt:
        process.terminate()
    try:
        os.remove(url_file)
    except OSError:
        pass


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
        show_error('My DHCP stopped because of an error. Details are in error.log in %LOCALAPPDATA%\\MyDHCP.')
