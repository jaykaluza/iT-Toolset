"""Pictures of the real website (from the repo's files) for the video: the tools, the first-time popup and the 'starting' popup."""
import functools
import http.server
import json
import os
import threading
import time

from cdp import Browser

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
WORK = os.path.join(HERE, 'work')   # everything generated; not kept in git
os.makedirs(WORK, exist_ok=True)
handler = functools.partial(type('Quiet', (http.server.SimpleHTTPRequestHandler,), {'log_message': lambda *a: None}), directory=os.path.join(ROOT, 'docs'))
server = http.server.ThreadingHTTPServer(('127.0.0.1', 8857), handler)
threading.Thread(target=server.serve_forever, daemon=True).start()
b = Browser(os.path.join(WORK, 'profile-site'))
try:
    t = b.tab('http://127.0.0.1:8857/index.html', 1100, 566, 2)
    boxes = {}

    def box(name, selector):
        boxes[name] = t.js(f'(() => {{ const r = document.querySelector({json.dumps(selector)}).getBoundingClientRect(); return [r.x, r.y, r.width, r.height] }})()')

    def pic(name):
        time.sleep(.6)
        open(os.path.join(WORK, name + '.png'), 'wb').write(t.shot(format='png'))

    t.js("show('you@example.com'); 1")
    box('run', '#runNetwork')
    pic('site')
    t.js("showSetup(TOOLS[2]); 1")
    box('download', '#dlLink')
    box('dialog', '#launch')
    pic('setup')
    # RUN turned into STOP once the app is seen running
    t.js("document.querySelector('#launch').close(); const b = document.querySelector('#runNetwork'); b.classList.add('stop'); b.textContent = 'STOP'; b.blur(); 1")
    pic('running')
    # the next time: the popup counts down, then the browser asks
    t.js("""const r2 = document.querySelector('#runNetwork'); r2.classList.remove('stop'); r2.textContent = 'RUN'; useTool(TOOLS[2]);
openLaunch(`Waiting for My Network to start. If your browser asks, choose <b>Open</b>.<span class="muted launch-note">Not set up on this PC yet? <a href="#">Run the first-time setup</a>.</span>`);
document.activeElement.blur(); 1""")
    box('dialog2', '#launch')
    pic('waiting')
    print('click targets in the website pictures (x, y, width, height):', boxes)
finally:
    b.close()
    server.shutdown()
