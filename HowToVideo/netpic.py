"""The My Network demo (made-up devices) at the size of the video's browser window, twice as sharp."""
import os, re, subprocess, sys, time
from cdp import Browser
HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
WORK = os.path.join(HERE, 'work')   # everything generated; not kept in git
os.makedirs(WORK, exist_ok=True)
log = os.path.join(WORK, 'net.log')
app = subprocess.Popen([sys.executable, '-u', os.path.join(ROOT, 'MyNetworkPy', 'My_network.py'), '--demo', '--no-browser', '--port', '8896'],
                       stdout=open(log, 'w'), stderr=subprocess.STDOUT, env={**os.environ, 'LOCALAPPDATA': os.path.join(WORK, 'net-data')})
b = None
try:
    for _ in range(40):
        time.sleep(.5)
        found = re.search(r'is running: (\S+)', open(log).read())
        if found:
            break
    b = Browser(os.path.join(WORK, 'profile-net'), 9348)
    t = b.tab(found.group(1), 1100, 566, 2)
    for _ in range(8):
        time.sleep(1.5)
        t.shot(format='jpeg', quality=10)   # headless Edge draws when asked
    open(os.path.join(WORK, 'app.png'), 'wb').write(t.shot(format='png'))
finally:
    if b:
        b.close()
    app.kill()
