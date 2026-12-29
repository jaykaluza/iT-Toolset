'use strict';
/* Is there a newer engine (Electron, with its Chromium) than the one this copy runs? Only stable releases count.
   It cannot be installed on its own: the app is sealed against changes, so it arrives with a Silos release. */
const nums = v => String(v).split('.').map(n => parseInt(n, 10) || 0);
const newer = (a, b) => { const x = nums(a), y = nums(b); for (let i = 0; i < 3; i++) if ((x[i] || 0) !== (y[i] || 0)) return (x[i] || 0) > (y[i] || 0); return false; };
/* Electron's own list has {version, chrome}; castLabs' (the DRM edition) is GitHub's list with tags like v45.5.0+wvcus. */
function newestEngine(have, list) {
  let best = null;
  for (const r of Array.isArray(list) ? list : []) {
    const m = /^v?(\d+\.\d+\.\d+)(\+wvcus)?$/.exec(String((r && (r.tag_name || r.version)) || ''));
    if (!m || r.draft || (r.tag_name && !m[2])) continue;
    if (newer(m[1], best ? best.latest : have)) best = { have, latest: m[1], chromium: String(r.chrome || '') };
  }
  return best;
}
module.exports = { newestEngine };
