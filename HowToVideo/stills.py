"""Pictures of single moments of the animation, to check a change without rendering the video:
py stills.py 1 5.4 21.3   ->  work/still-<seconds>.png   (run sitepics.py and netpic.py first)"""
import os
import pathlib
import sys
import time

from cdp import Browser

HERE = os.path.dirname(os.path.abspath(__file__))
WORK = os.path.join(HERE, 'work')
b = Browser(os.path.join(WORK, 'profile-still'))
try:
    t = b.tab(pathlib.Path(HERE, 'anim.html').as_uri(), 1280, 720)
    for at in sys.argv[1:]:
        t.js(f'frame({float(at)})')
        time.sleep(.4)
        open(os.path.join(WORK, f'still-{at}.png'), 'wb').write(t.shot(format='png'))
        print('work/still-' + at + '.png')
finally:
    b.close()
