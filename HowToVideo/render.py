"""Renders anim.html to work/how-to-run.mp4: each frame is photographed in headless Edge, encoded as H.264 by Edge's own video
encoder (WebCodecs), and wrapped into an MP4 file here. Also saves the poster picture (the title card)."""
import base64
import json
import os
import pathlib
import shutil
import struct
import sys
import time

from cdp import Browser

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
WORK = os.path.join(HERE, 'work')   # everything generated; not kept in git
os.makedirs(WORK, exist_ok=True)
FPS, W, H = 30, 1280, 720
# "py render.py" makes the website's video; "py render.py silos_anim.html how-it-works" makes the Silos browser's
ANIM, NAME = (sys.argv[1], sys.argv[2]) if len(sys.argv) > 2 else ('anim.html', 'how-to-run')
OUT = os.path.join(WORK, NAME + '.mp4')


# ---------------------------------------------------------------- MP4 (one H.264 video track, index at the front)
def box(kind, *parts):
    data = b''.join(parts)
    return struct.pack('>I', 8 + len(data)) + kind.encode() + data


def full(kind, flags, *parts):
    return box(kind, struct.pack('>I', flags), *parts)


def mp4(samples, keys, avcc):
    n, scale, tick = len(samples), FPS * 1000, 1000
    duration = n * tick
    matrix = struct.pack('>9I', 0x10000, 0, 0, 0, 0x10000, 0, 0, 0, 0x40000000)
    ftyp = box('ftyp', b'isom', struct.pack('>I', 512), b'isomiso2avc1mp41')

    def moov(data_start):
        entry = box('avc1', bytes(6), struct.pack('>H', 1), bytes(16), struct.pack('>HH', W, H), struct.pack('>II', 0x480000, 0x480000), bytes(4),
                    struct.pack('>H', 1), bytes(32), struct.pack('>Hh', 24, -1), box('avcC', avcc))
        stbl = box('stbl',
                   full('stsd', 0, struct.pack('>I', 1), entry),
                   full('stts', 0, struct.pack('>III', 1, n, tick)),
                   full('stss', 0, struct.pack('>I', len(keys)), *[struct.pack('>I', k + 1) for k in keys]),
                   full('stsc', 0, struct.pack('>IIII', 1, 1, n, 1)),
                   full('stsz', 0, struct.pack('>II', 0, n), *[struct.pack('>I', len(s)) for s in samples]),
                   full('stco', 0, struct.pack('>II', 1, data_start)))
        minf = box('minf', full('vmhd', 1, bytes(8)), box('dinf', full('dref', 0, struct.pack('>I', 1), full('url ', 1))), stbl)
        mdia = box('mdia', full('mdhd', 0, struct.pack('>IIIIHH', 0, 0, scale, duration, 0x55c4, 0)),
                   full('hdlr', 0, bytes(4), b'vide', bytes(12), b'Video\0'), minf)
        tkhd = full('tkhd', 3, struct.pack('>IIIII', 0, 0, 1, 0, duration * 1000 // scale), bytes(8), struct.pack('>HHHH', 0, 0, 0, 0), matrix, struct.pack('>II', W << 16, H << 16))
        mvhd = full('mvhd', 0, struct.pack('>IIII', 0, 0, 1000, duration * 1000 // scale), struct.pack('>IH', 0x10000, 0x100), bytes(10), matrix, bytes(24), struct.pack('>I', 2))
        return box('moov', mvhd, box('trak', tkhd, mdia))

    start = len(ftyp) + len(moov(0)) + 8
    return ftyp + moov(start) + box('mdat', *samples)


b = Browser(os.path.join(WORK, 'profile-render'))
second = Browser(os.path.join(WORK, 'profile-encode'), 9346)   # its own browser: a page in a background tab is photographed very slowly
try:
    stage = b.tab(pathlib.Path(HERE, ANIM).as_uri(), W, H, 1)
    length = stage.js('LENGTH')
    pathlib.Path(WORK, 'enc.html').write_text('<!doctype html><title>encoder</title>', encoding='utf-8')
    enc = second.tab(pathlib.Path(WORK, 'enc.html').as_uri(), 320, 200)
    setup = '''(async () => {
      window.out = []; window.keys = []; window.err = ''; window.desc = null;
      const b64 = u => { let s = ''; for (let i = 0; i < u.length; i += 32768) s += String.fromCharCode.apply(null, u.subarray(i, i + 32768)); return btoa(s) };
      const config = { codec: 'avc1.42001f', hardwareAcceleration: 'prefer-software', width: %d, height: %d, framerate: %d, bitrate: 2500000, bitrateMode: 'variable', avc: { format: 'avc' }, latencyMode: 'quality' };
      const ok = await VideoEncoder.isConfigSupported(config);
      if (!ok.supported) return 'not supported';
      let last = -1;
      window.encoder = new VideoEncoder({ error: e => { window.err = String(e) }, output: (chunk, meta) => {
        if (chunk.timestamp <= last) window.err = 'frames out of order'; last = chunk.timestamp;
        const d = meta && meta.decoderConfig && meta.decoderConfig.description;
        if (d) window.desc = b64(new Uint8Array(d.buffer || d, d.byteOffset || 0, d.byteLength));
        const u = new Uint8Array(chunk.byteLength); chunk.copyTo(u);
        if (chunk.type === 'key') window.keys.push(window.out.length);
        window.out.push(b64(u)) } });
      encoder.configure(config);
      window.add = async (jpeg, i) => {
        const bitmap = await createImageBitmap(await (await fetch('data:image/jpeg;base64,' + jpeg)).blob());
        const frame = new VideoFrame(bitmap, { timestamp: Math.round(i * 1e6 / %d), duration: Math.round(1e6 / %d) });
        encoder.encode(frame, { keyFrame: i %% 60 === 0 }); frame.close(); bitmap.close();
        while (encoder.encodeQueueSize > 4) await new Promise(r => setTimeout(r, 5));
        return window.err };
      return 'ok' })()''' % (W, H, FPS, FPS, FPS)
    answer = enc.js(setup)
    assert answer == 'ok', answer
    count, started = int(round(length * FPS)), time.time()
    for i in range(count):
        stage.js(f'frame({i / FPS})')   # (may be async: the answer is waited for)
        picture = stage.call('Page.captureScreenshot', format='jpeg', quality=97)['data']
        error = enc.js(f'add("{picture}", {i})')
        assert not error, error
        if i % 500 == 0:
            print(f'frame {i}/{count}  {time.time() - started:.0f}s', flush=True)
    enc.js('encoder.flush().then(() => true)')
    total = enc.js('out.length')
    assert total == count, (total, count)
    samples = []
    for at in range(0, total, 100):
        samples += [base64.b64decode(x) for x in enc.js(f'out.slice({at}, {at + 100})')]
    data = mp4(samples, enc.js('keys'), base64.b64decode(enc.js('desc')))
    open(OUT, 'wb').write(data)
    stage.call('Page.bringToFront')
    stage.js('frame(1)')
    time.sleep(.5)
    open(os.path.join(WORK, NAME + '.jpg'), 'wb').write(stage.shot(format='jpeg', quality=88))
    print('saved', OUT, f'{len(data) / 1e6:.1f} MB', f'{count / FPS:.1f} s')
finally:
    b.close()
    second.close()
