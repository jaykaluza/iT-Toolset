'use strict';
/* Runs in a hidden window of the browser. It captures the tab or the screen, cuts out the chosen area when there is one, and hands
   the encoded pieces to the main process. It lives in its own window so the timers that copy the area keep running at full speed
   while you work in other programs. Nothing leaves the computer. */
let mr = null, stream = null, timer = null, cfgId = 0, ended = false;
const api = window.recApi;
const finish = (ok, msg) => { if (ended) return; ended = true; clearInterval(timer); if (stream) stream.getTracks().forEach(t => t.stop()); api.end(cfgId, ok, msg); };
api.onGo(async cfg => {
  cfgId = cfg.id;
  try { stream = await navigator.mediaDevices.getDisplayMedia({ video: { frameRate: { max: 30 } }, audio: true }); }
  catch (e) { finish(false, 'Could not capture (' + (e && e.name || 'error') + ').'); return; }
  try {
    let out = stream;
    if (cfg.crop) {   // cut the area out of every frame as it arrives (no canvas and no timers, so nothing can fall behind)
      if (typeof MediaStreamTrackProcessor === 'undefined' || typeof MediaStreamTrackGenerator === 'undefined') throw new Error('This version cannot record an area.');
      const proc = new MediaStreamTrackProcessor({ track: stream.getVideoTracks()[0] }), gen = new MediaStreamTrackGenerator({ kind: 'video' }); let rect = null;
      const cut = new TransformStream({ transform(frame, ctl) {
        try {
          if (!rect) {
            const k = frame.displayWidth / cfg.srcW, ev = n => Math.max(0, Math.round(n) & ~1);
            const x = ev(cfg.crop.x * k), y = ev(cfg.crop.y * k); rect = { x, y, width: Math.max(16, Math.min(frame.displayWidth - x, ev(cfg.crop.w * k))) & ~1, height: Math.max(16, Math.min(frame.displayHeight - y, ev(cfg.crop.h * k))) & ~1 };
          }
          ctl.enqueue(new VideoFrame(frame, { visibleRect: rect, displayWidth: rect.width, displayHeight: rect.height }));
        } catch (e) { /* skip a frame that cannot be cut */ } finally { frame.close(); }
      } });
      proc.readable.pipeThrough(cut).pipeTo(gen.writable).catch(() => {});
      out = new MediaStream([gen, ...stream.getAudioTracks()]);
    }
    const mime = ['video/webm;codecs=vp9,opus', 'video/webm;codecs=vp8,opus', 'video/webm'].find(m => MediaRecorder.isTypeSupported(m));
    mr = new MediaRecorder(out, mime ? { mimeType: mime, videoBitsPerSecond: 6000000 } : {}); let chain = Promise.resolve();
    mr.ondataavailable = e => { if (e.data && e.data.size) chain = chain.then(async () => { await api.chunk(cfg.id, await e.data.arrayBuffer()); }).catch(() => {}); };
    mr.onstop = () => { clearInterval(timer); stream.getTracks().forEach(t => t.stop()); chain.then(() => finish(true)); };
    stream.getTracks().forEach(t => t.addEventListener('ended', () => { if (mr && mr.state !== 'inactive') mr.stop(); }));
    mr.start(1000);
  } catch (e) { finish(false, String(e && e.message || e).slice(0, 160)); }
});
api.onStop(() => { if (mr && mr.state !== 'inactive') mr.stop(); else finish(false, 'Nothing was recorded.'); });
