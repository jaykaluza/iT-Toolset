"""Makes the Silos browser's "How it works" video (docs/browser/how-it-works.mp4).
Needs "npm ci" and "npm install --no-save playwright" in SilosBrowser/ once.
py build_silos.py             pictures of the real browser, then the video and its cover into work/
py build_silos.py --publish   the same, then copies them into docs/browser/"""
import os
import shutil
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
subprocess.run(['node', os.path.join(HERE, 'silos_capture.js')], cwd=HERE, check=True)
subprocess.run([sys.executable, '-u', os.path.join(HERE, 'render.py'), 'silos_anim.html', 'how-it-works'], cwd=HERE, check=True)
if '--publish' in sys.argv:
    for name in ('how-it-works.mp4', 'how-it-works.jpg'):
        shutil.copyfile(os.path.join(HERE, 'work', name), os.path.join(HERE, '..', 'docs', 'browser', name))
        print('copied to docs/browser/' + name)
