#!/usr/bin/env node
'use strict';
/*
 * Turn off the Electron "fuses" that let a packaged, trusted browser binary be
 * abused as a general-purpose Node interpreter or debugger, and turn on cookie
 * encryption and asar-only loading.
 *
 * Why this exists: electron-packager ships the Electron binary with default
 * fuses, which leave RunAsNode, NODE_OPTIONS and --inspect ENABLED. That lets
 * any local program run its own code *through* the signed browser exe
 * (ELECTRON_RUN_AS_NODE=1 "Silos Browser.exe" -e "..."), bypassing allow-lists
 * and EDR. This neutralises that.
 *
 * Run it after electron-packager, once per packaged main binary:
 *   node scripts/harden-fuses.js "dist/Silos Browser-win32-x64/Silos Browser.exe" ...
 *
 * The Windows installer (electron-builder, npm run dist:win) gets the same
 * treatment from the "electronFuses" field in package.json, which additionally
 * embeds asar integrity, so it is not listed here.
 *
 * Two fuses are deliberately left at their defaults:
 *   - GrantFileProtocolExtraPrivileges stays ON: the app loads its own UI from
 *     inside app.asar over file://, and disabling this fuse breaks that load.
 *   - EnableEmbeddedAsarIntegrityValidation stays OFF: it needs an integrity
 *     header written into the binary, which electron-packager does not do, so
 *     enabling it would stop the app from starting. Enable it via the
 *     integrity-aware electron-builder path once that build is tested.
 */
const { flipFuses, FuseVersion, FuseV1Options } = require('@electron/fuses');

async function harden(binaryPath) {
  await flipFuses(binaryPath, {
    version: FuseVersion.V1,
    // Builds are unsigned / ad-hoc, so there is no real signature to reset, and
    // codesign is not available on the Linux build runner.
    resetAdHocDarwinSignature: false,
    [FuseV1Options.RunAsNode]: false,
    [FuseV1Options.EnableCookieEncryption]: true,
    [FuseV1Options.EnableNodeOptionsEnvironmentVariable]: false,
    [FuseV1Options.EnableNodeCliInspectArguments]: false,
    [FuseV1Options.OnlyLoadAppFromAsar]: true
  });
  console.log('hardened fuses: ' + binaryPath);
}

async function main() {
  const targets = process.argv.slice(2);
  if (!targets.length) { console.error('usage: node scripts/harden-fuses.js <electron-binary> [...]'); process.exit(2); }
  for (const t of targets) await harden(t);
}
main().catch(err => { console.error('harden-fuses failed:', err && err.message || err); process.exit(1); });
