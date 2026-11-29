# How to run it: the website's video

Sources of `docs/how-to-run.mp4` (1920 x 1080, 60 frames a second, no sound) and its cover `docs/how-to-run.jpg`.

Needs Windows, Python and Microsoft Edge. Nothing else to install.

```powershell
py build.py
```

Watch `work/how-to-run.mp4`. When it is right:

```powershell
py build.py --publish
```

| File | What it does |
|---|---|
| `anim.html` | The animation: scenes, captions, timing (`CAPTIONS`), pointer path (`PATH`) and clicks (`CLICKS`) |
| `sitepics.py` | Pictures of the real website and its RUN popups, from `docs/` |
| `netpic.py` | Picture of My Network with its made-up `--demo` data |
| `render.py` | Photographs every frame in headless Edge, encodes H.264 and writes the MP4 |
| `stills.py` | Single moments as pictures, to check a change quickly |
| `cdp.py` | Drives headless Edge |

- After the website's layout changes, check with `stills.py` that the pointer and red rings still sit on the buttons. Their positions are in `AT` and `SIZE` in `anim.html`; `sitepics.py` prints where the website's buttons are.
- The download box, folder window, Windows warnings and browser question are drawn in `anim.html`.
- Only made-up data may appear: user "you", demo devices.
