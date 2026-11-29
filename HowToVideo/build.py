"""Makes the website's "How to run it" video again.
py build.py             pictures, then the video and its cover into work/ (about 6 minutes)
py build.py --publish   the same, then copies them over docs/how-to-run.mp4 and docs/how-to-run.jpg"""
import os
import shutil
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
for step in ('sitepics.py', 'netpic.py', 'render.py'):
    print('==', step, flush=True)
    subprocess.run([sys.executable, '-u', os.path.join(HERE, step)], cwd=HERE, check=True)
if '--publish' in sys.argv:
    for name in ('how-to-run.mp4', 'how-to-run.jpg'):
        shutil.copyfile(os.path.join(HERE, 'work', name), os.path.join(HERE, '..', 'docs', name))
        print('copied to docs/' + name)
