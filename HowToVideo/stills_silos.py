import os, pathlib, sys
from cdp import Browser
b = Browser(os.path.abspath('work/profile-stills'), 9352)
try:
    t = b.tab(pathlib.Path('silos_anim.html').resolve().as_uri(), 1280, 720)
    t.js('ready.then(() => 1)')
    times = t.js('SCENES.map(s => s.start + s[0] - .8)') 
    cells = []
    for i, at in enumerate(times):
        t.js(f'frame({at})')
        open(f'work/silos/still{i}.jpg', 'wb').write(t.shot(format='jpeg', quality=85))
    html = '<body style="margin:0;background:#f0f;display:grid;grid-template-columns:repeat(3,426px);gap:4px">' + ''.join(f'<img src="still{i}.jpg" width="426">' for i in range(len(times))) + '</body>'
    pathlib.Path('work/silos/stills.html').write_text(html)
    s = b.tab(pathlib.Path('work/silos/stills.html').resolve().as_uri(), 1286, ((len(times) + 2) // 3) * 244)
    open('work/silos/stills.png', 'wb').write(s.shot(format='png'))
    print(t.js('LENGTH'))
finally:
    b.close()
