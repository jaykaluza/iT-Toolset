r"""
Builds MyDHCP.exe. Needs PyInstaller on the build PC only (pip install pyinstaller).
Run from this folder:  py build_exe.py     Output: dist\MyDHCP.exe, plus its SHA-256 fingerprint.

The PowerShell module and the page are packed into the exe as Python text (mydhcp_payload), which PyInstaller keeps inside
the exe: nothing is unpacked to a folder that another program could change before the elevated app runs it.
"""

import hashlib
import os
import re
import shutil
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
BUILD, DIST = os.path.join(HERE, 'build'), os.path.join(HERE, 'dist')
EXE = 'MyDHCP'

sys.path.insert(0, HERE)
sys.path.insert(1, os.path.dirname(HERE))
from nesiam_icon import write_icon  # noqa: E402
import MyDHCP  # noqa: E402


def write_version_file(path, name, version):
    parts = (list(map(int, re.findall(r'\d+', version))) + [0, 0, 0, 0])[:4]
    strings = {'CompanyName': 'Nesiam.com', 'FileDescription': name, 'FileVersion': '.'.join(map(str, parts)), 'InternalName': EXE, 'OriginalFilename': EXE + '.exe', 'ProductName': name, 'ProductVersion': version, 'LegalCopyright': 'jaykaluza'}
    table = ', '.join(f'StringStruct({k!r}, {v!r})' for k, v in strings.items())
    with open(path, 'w', encoding='utf-8') as f:
        f.write(f"""VSVersionInfo(
  ffi=FixedFileInfo(filevers={tuple(parts)}, prodvers={tuple(parts)}, mask=0x3f, flags=0x0, OS=0x40004, fileType=0x1, subtype=0x0, date=(0, 0)),
  kids=[StringFileInfo([StringTable('040904B0', [{table}])]), VarFileInfo([VarStruct('Translation', [1033, 1200])])])
""")


def main():
    with open(os.path.join(HERE, 'src', 'MyDhcp.Server.psm1'), encoding='utf-8') as f:
        module_version = re.search(r"^\$script:Version = '(.+)'", f.read(), re.M).group(1)
    assert module_version == MyDHCP.APP_VERSION, f'Version mismatch: module {module_version}, launcher {MyDHCP.APP_VERSION}'
    shutil.rmtree(BUILD, ignore_errors=True)
    os.makedirs(BUILD)
    icon, vf = os.path.join(BUILD, 'MyDHCP.ico'), os.path.join(BUILD, 'version_info.txt')
    write_icon(icon)
    write_version_file(vf, MyDHCP.APP_NAME, MyDHCP.APP_VERSION)
    module, assets = MyDHCP.payload()
    with open(os.path.join(BUILD, 'mydhcp_payload.py'), 'w', encoding='ascii') as f:
        f.write(f'MODULE = {module!r}\nASSETS = {assets!r}\n')
    subprocess.run([sys.executable, '-m', 'PyInstaller', '--noconfirm', '--clean', '--onefile', '--noconsole', '--uac-admin', '--exclude-module', 'multiprocessing', '--name', EXE, '--icon', icon, '--version-file', vf,
                    '--paths', BUILD, '--hidden-import', 'mydhcp_payload', '--distpath', DIST, '--workpath', BUILD, '--specpath', BUILD, os.path.join(HERE, 'MyDHCP.py')], check=True)
    exe = os.path.join(DIST, EXE + '.exe')
    print(f'\nBuilt {exe} (version {MyDHCP.APP_VERSION}, {os.path.getsize(exe) // 1024} KB)')
    print('SHA-256:', hashlib.sha256(open(exe, 'rb').read()).hexdigest().upper())


if __name__ == '__main__':
    main()
