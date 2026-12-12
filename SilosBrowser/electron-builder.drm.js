// Build config for "Silos with DRM Enabled". Same code as the standard build, different runtime (castLabs ECS, which can install Widevine),
// different app id / name / files so both editions install side by side. ECS_DIST must point at an installed ECS "dist" folder.
const base = require('./package.json').build;
if (!process.env.ECS_DIST) throw new Error('Set ECS_DIST to the castLabs Electron dist folder (node_modules/electron/dist of an ECS install).');
module.exports = Object.assign({}, base, {
  appId: 'com.nesiam.silobrowser.drm',
  productName: 'Silos with DRM Enabled',
  win: Object.assign({}, base.win, { icon: 'build/icon-drm.ico' }),
  electronDist: process.env.ECS_DIST,
  electronVersion: process.env.ECS_VERSION || '45.5.0',
  nsis: Object.assign({}, base.nsis, { artifactName: 'Silos-DRM-Setup.exe', installerIcon: 'build/icon-drm.ico', uninstallerIcon: 'build/icon-drm.ico', installerHeaderIcon: 'build/icon-drm.ico' }),
  portable: { artifactName: 'Silos-DRM-Portable.exe' }
});
