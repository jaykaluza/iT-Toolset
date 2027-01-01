'use strict';
/* Runs in a hidden window of the browser. It captures the tab or the screen, cuts out the chosen area when there is one, and hands
   the encoded pieces to the main process. It lives in its own window so the timers that copy the area keep running at full speed
   while you work in other programs. Nothing leaves the computer. */
let mr = null, stream = null, timer = null, cfgId = 0, ended = false;
const api = window.recApi;
const finish = (ok, msg) => { if (ended) return; ended = true; clearInterval(timer); if (stream) stream.getTracks().forEach(t => t.stop()); api.end(cfgId, ok, msg); };
api.onGo(async cfg => {
  cfgId = cfg.id;
  /* the sound as it is, in stereo: the engine's default filters are made for voice calls and spoil music */
  try { stream = await navigator.mediaDevices.getDisplayMedia({ video: { frameRate: { max: 30 } }, audio: { echoCancellation: false, noiseSuppression: false, autoGainControl: false, channelCount: 2 } }); }
  catch (e) { finish(false, 'Could not capture (' + (e && e.name || 'error') + ').'); return; }
  try {
    let out = stream;
    if (cfg.crop) {   // cut the area out of every frame as it arrives (no canvas and no timers, so nothing can fall behind)
      if (typeof MediaStreamTrackProcessor === 'undefined' || typeof MediaStreamTrackGenerator === 'undefined') throw new Error('This version cannot record an area.');
      const proc = new MediaStreamTrackProcessor({ track: stream.getVideoTracks()[0] }), gen = new MediaStreamTrackGenerator({ kind: 'video' }); let rect = null;
      /* The box is kept as fractions of the whole picture, and worked out again for every frame, so it stays on the same spot even if the capture changes its
         resolution while recording. The saved size is fixed by the first frame; a frame that arrives at another resolution is scaled to it. */
      const fx = cfg.crop.x / cfg.srcW, fy = cfg.crop.y / cfg.srcH, fw = cfg.crop.w / cfg.srcW, fh = cfg.crop.h / cfg.srcH, ev = n => Math.max(0, Math.round(n) & ~1);
      const boxOf = f => { const x = ev(fx * f.displayWidth), y = ev(fy * f.displayHeight); return { x, y, width: Math.max(16, Math.min(f.displayWidth - x, ev(fw * f.displayWidth)) & ~1), height: Math.max(16, Math.min(f.displayHeight - y, ev(fh * f.displayHeight)) & ~1) }; };
      let outW = 0, outH = 0, cv = null, cx = null;
      const cut = new TransformStream({ transform(frame, ctl) {
        try {
          const rc = boxOf(frame); if (!outW) { outW = rc.width; outH = rc.height; }
          if (rc.width === outW && rc.height === outH && !cfg.forceScale) ctl.enqueue(new VideoFrame(frame, { visibleRect: rc, displayWidth: outW, displayHeight: outH }));
          else {
            if (!cv) { cv = new OffscreenCanvas(outW, outH); cx = cv.getContext('2d'); }
            cx.drawImage(frame, rc.x, rc.y, rc.width, rc.height, 0, 0, outW, outH); ctl.enqueue(new VideoFrame(cv, { timestamp: frame.timestamp }));
          }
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
