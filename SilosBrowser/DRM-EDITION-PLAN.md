# Plan: an opt-in DRM edition of Silos Browser

Status: building (2026-12-11). Phase 1 spike passed: ECS 45.5.0 installs Widevine 4.10.3112.0 and creates a license request; our fuse set applies and the build boots. Not yet verified: VMP signing (needs the EVS account), real Netflix-style playback, side-by-side install.

## Why a separate edition, not a download button
Silos is built on stock Electron, which does not ship the Widevine DRM component, so Netflix-style streams cannot play. There is no supported way for the stock runtime to fetch and enable Widevine at run time. The supported route is castLabs' fork, **Electron for Content Security (ECS)**, which installs the component itself. Switching the one shipped build to that fork would change the security and privacy story for everyone, so the plan keeps the standard build exactly as it is and adds a second, opt-in build.

## Goals
- A Windows build, "Silos Browser (DRM)", that plays Widevine-protected video, for people who choose it.
- The standard build is unchanged: stock Electron, no Google component downloads, same hardening.
- The DRM edition keeps every protection that still makes sense (fuses, sandbox, isolation, the F1/F2 fixes) and passes the pentest suite.

## Non-goals
- No in-app "download Widevine" button in the standard build (it cannot work, see above).
- No attempt to record or download DRM streams. The tab recorder records DRM video black or silent, and that stays.
- No macOS or Linux in the first version (see Risks).

## What changes in the DRM edition
| Area | Standard build | DRM edition |
|---|---|---|
| Runtime | stock Electron 45 | castLabs ECS 45.x (`+wvcus`), same Chromium 156 |
| Widevine component | none | installed on first start by Chromium's component updater, from Google's servers |
| Background component updates | disabled (`disable-component-update`) | enabled for Widevine only (**verify** it can be limited to that) |
| App id, name, profile folder | `com.nesiam.silobrowser`, "Silos Browser" | separate id, name and profile, so both can be installed side by side and data never mixes |
| Signing | none | VMP-signed with castLabs' free EVS service (production sites require it) |
| Permissions | all denied except fullscreen | adds the media-identifier permission, only for sites the user allows |

## Phases

### Phase 0: decisions and gates (no code)
1. Read the Widevine and EVS terms. The FAQ says bundling the component is "not recommended because of both legal and technical implications", so we never bundle it; users fetch it from Google on first start.
2. Create an EVS account (needs you; I must not create accounts). Secrets go only into GitHub repository secrets, never the repo or chat.
3. Accept the maintenance cost below. Go or no-go.

### Phase 1: spike on Windows (about 1 to 2 days, scratch folder only)
- Install the ECS 45.x build as the runtime in a copy of the app (castLabs releases tag, `electron` pointed at it).
- Add the start-up change ECS requires: wait for its Widevine-ready event instead of the normal ready event before opening the window. The standard build must not contain this path (gate it on a build flag, `siloEdition: "drm"` in `package.json`, like the existing `siloPentest` marker).
- Play a Widevine test stream (a public DRM demo player) and confirm the component installs and plays.
- **Fuses (the gate):** flip our set (RunAsNode off, NodeOptions off, NodeCliInspect off, CookieEncryption on, OnlyLoadAppFromAsar on), then run EVS signing. The FAQ says the free EVS accepts only a fixed set of fuses from v35 on and otherwise fails with "Binary signature denied". If our set is rejected we either drop that fuse in the DRM edition or stop here.
- Run `host-checks.ps1` and `installed-blackbox.js` on the result and list every difference.
- Output: a short report with go or no-go.

### Phase 2: product work (about 3 to 5 days)
- `package.json` edition flag, separate `appId`, `productName`, artifact names (`Silos-Browser-DRM-Setup.exe`, `Silos-Browser-DRM-Portable.exe`), separate user-data folder.
- Main process: ready-gate for the DRM edition only; leave `disable-component-update` on in the standard build; permission handler allows the media-identifier permission only for sites the user has allowed (new "Allow protected video on this site" switch in the site panel, off by default).
- UI: a first-run consent screen in the DRM edition explaining what it does (downloads a Google component, gives sites a per-site device identifier, runs closed-source code); Settings shows DRM status; the standard build shows a "Get the DRM edition" link in the media panel instead of a download.
- Docs: README section, privacy wording ("scan results stay on your PC" stays true; add that the DRM edition contacts Google's component servers).

### Phase 3: security and privacy review (about 1 to 2 days)
- Run the whole `PENTEST.md` procedure on the DRM edition, using the pentest-variant approach. Update `host-checks.ps1` expected outbound hosts for the DRM edition.
- Re-check F1 (rebinding block) and F2 (launch flags) on ECS, since both live in our code but the runtime differs.
- Confirm the component's sandbox and what it can reach; list its network endpoints.

### Phase 4: build and release (about 1 to 2 days)
- Separate workflow (`silos-browser-drm.yml`), Windows only: install ECS, package with electron-builder pointed at the ECS distribution (`electronDist`/`electronDownload`, per the FAQ), flip fuses, EVS-sign with the secrets, produce installer, portable and checksums.
- Separate tag series (for example `browser-drm-v0.1.3`) so the standard release process and download links never change. Release notes carry the fingerprints, as for the standard release.
- Website: a second, clearly labelled download button with a short plain-language warning.

### Phase 5: keeping it current
- ECS builds only monthly per release series now (announced 2025-07-15), and not every Electron release gets one. The DRM edition therefore gets Chromium security fixes later than the standard build. Plan: a scheduled check that compares ECS latest with our pinned version, a monthly update-and-retest routine, and a visible "DRM edition lags the standard build" note.
- Google keeps a Widevine component available for roughly a year of Chromium releases, so an old DRM build eventually stops playing. Pin to the current series and move forward.

## Risks and mitigations
| Risk | Mitigation |
|---|---|
| Security patch lag on the DRM edition | Separate opt-in edition, monthly update routine, clear labelling, standard build stays the default |
| Free EVS rejects our fuse set | Phase 1 gate; fall back to the supported set and document the weaker hardening |
| EVS or Widevine terms or availability change (EVS has been paused before) | Phase 0 read; keep the standard build independent; no hard dependency |
| Privacy: closed-source component, Google downloads, per-site device identifier | Opt-in edition, consent screen, per-site switch off by default, documented endpoints |
| Rights: DRM-protected content and terms of service | Standard disclaimers stay; no recording or downloading of DRM streams |
| macOS needs library validation disabled for the component (weakens hardening); Linux lacks persistent licences; Store packaging breaks it | Windows only first; revisit macOS later with a real Mac |
| Two editions double the test and release work | Shared code, one flag, scripted pentest, separate workflow |

## Rough effort
Spike 1 to 2 days, product work 3 to 5, review 1 to 2, release pipeline 1 to 2: about 1.5 to 2 weeks of focused work, then a recurring monthly update. These are estimates, not commitments.

## Decisions needed from you
1. Approve the Phase 1 spike (it downloads the castLabs Electron build into a scratch folder).
2. Accept that the DRM edition will trail the standard build on security fixes.
3. Name for the edition (working name: "Silos Browser (DRM)").
4. Whether you will create the EVS account yourself when we reach signing.

## Sources
- castLabs ECS wiki: [home, supported versions and news](https://github.com/castlabs/electron-releases/wiki), [FAQ (fuses, packaging, bundling)](https://github.com/castlabs/electron-releases/wiki/FAQ)
- [castLabs ECS discussion of CDM availability](https://github.com/castlabs/electron-releases/issues/179)
