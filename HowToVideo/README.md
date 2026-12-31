# How to run it: the website's video

Sources of `docs/how-to-run.mp4` (1280 x 720, 30 frames a second, no sound) and its cover `docs/how-to-run.jpg`.

Keep it this way: a 1080p, 60 frames a second file from the graphics chip's encoder froze in Chrome and Edge on Intel graphics. The file is made by the
software encoder (H.264 Baseline, one reference frame), which played in every stress test.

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

- The video opens on the apps page: Hardware is opened in the sidebar and My Network clicked (`INTRO_*` in `anim.html`, pictures `home`, `home-cat`, `site-flash`), then the run-it steps follow, timed as if the opening weren't there (`IN`, `D`).
- After the website's layout changes, check with `stills.py` that the pointer and red rings still sit on the buttons. Their positions are in `AT` and `SIZE` in `anim.html`; `sitepics.py` prints where the website's buttons are.
- The download box, folder window, Windows warnings and browser question are drawn in `anim.html`.
- Only made-up data may appear: user "you", demo devices.

## Silos browser: "How it works"

`docs/browser/how-it-works.mp4` (1280 x 720, about 4 minutes, no sound) is the video behind the **How it works** button on `/browser`. It shows the real browser with made-up pages and a throwaway profile.

Once: `npm ci`, `npm install --no-save playwright` and `node node_modules/electron/install.js` in `../SilosBrowser`. Then:

```powershell
py build_silos.py
```

Watch `work/how-it-works.mp4`. When it is right:

```powershell
py build_silos.py --publish
```

| File | What it does |
|---|---|
| `silos_capture.js` | Drives the browser and photographs each screen into `work/silos/`. `--slides` retakes the three Silos pictures of the landing page carousel (`docs/shots/silos-*.jpg`) |
| `silos_anim.html` | The scenes (`SCENES`): picture, caption, pointer, clicks, menus and highlights |
| `stills_silos.py` | One picture per scene (`work/silos/stills.png`), to check positions after the browser changes |

- The capture opens real Silos windows for a few minutes; leave the mouse alone while it runs.
- Menus are native, so the video draws them, with the browser's own wording.
- When the video file changes, raise `?v=` in `docs/browser/index.html`.
