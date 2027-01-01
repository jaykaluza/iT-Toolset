# Silos by nesiam.com

A simple desktop browser (Electron) where every tab is its own sealed silo.

## Run
    npm install
    npm start          # Linux may need: npm start -- --no-sandbox   (only if the OS blocks the sandbox)
    npm test           # unit tests
    NODE_PATH=$(npm root -g) xvfb-run -a node e2e/smoke.js   # end-to-end (needs playwright)

Security testing: see [PENTEST.md](PENTEST.md) for the attack tools, the procedure and the findings log.

## What it does
- **Anonymous tabs** (Ctrl+Shift+N, Tab > New Anonymous tab, or the small arrow next to +): a container that keeps nothing. Each tab is sealed off from every other tab, and its data is erased when you close the tab or the window.
  - **Not saved:** history, the daily privacy report, saved tab groups and site icons. The activity log leaves the site out.
  - **Cookies are refused.** If a site needs them, right-click the page and choose **Allow cookies for this site**. Cookies of other sites on the page stay blocked.
  - **No installs:** programs, scripts, shortcuts, archives, disk images, documents with macros and the background helpers of sites are refused. A program that pretends to be a video is deleted.
  - **Still works:** saving videos (not in the DRM edition, which is for watching only), pictures and documents, the page-safety panel, live connections and the site test.
  - **Locked in:** the tab is built as if the page in it had already been taken over. It cannot reach other tabs, your programs, files, clipboard, camera, microphone or devices, or anything on your computer or your own network. It cannot be moved to another container, and it cannot save a file unless you clicked.
  - **Made-up system details:** every site gets the same answers about the processor, memory, screen size, time zone (UTC) and language (English). 3D graphics are off.
  - **Good to know:** because of the lock, you cannot upload files, print from a page's own button, use video calls or open your router's page there. Use another tab for those.
  - **What it cannot hide:** sites still see your IP address, your network or internet provider can see which sites you open, and sites may still recognise your computer by its settings (fingerprinting). Files you save and bookmarks you add stay. Protected (DRM) video does not play there.
- **Isolation:** every new tab is *Isolated* unless you choose a container. Containers (Work, Personal, your own) are always available and keep sign-ins for the tabs you open in them; Microsoft 365 and Google sign-ins get their own container automatically. Details: each new tab is *Isolated* (in-memory storage, erased when the tab closes). Optional named containers (Work, Personal, your own) share sign-ins only among tabs you open in them. A hostile tab cannot read the cookies, storage or tokens of another tab, e.g. your Office 365 tab in Work.
- **Walled off from your machine and network:** a page from the internet cannot make requests to your computer (localhost) or local network (192.168.x, 10.x, router, printers, cloud-metadata addresses). Popups open as their own new silo. Clipboard reading, USB/serial/Bluetooth and similar device access are denied.
- **Cookies:** allow all / block third-party / block all, plus per-site Allow or Block.
- **Security:** HTTPS-only upgrade, tracker blocking, risky-link warning page, denied camera/mic/location/notifications, no certificate-error bypass, trimmed Referer, Global Privacy Control, blocked file:/data: navigation, confirmation before risky downloads.
- **Privacy report (◎ button):** a live, measured list of every host a page sent data to, how much was sent, which requests carried cookies or told the site where you came from, what was blocked, and what is not encrypted. Save it as a text file. Only host names and sizes are kept, never page addresses or cookie values. It also states what the browser itself does (no account, telemetry or sync; Chromium background services disabled) and what it cannot see (DNS, your proxy/VPN operator, other programs).
- **Video with sound in one click:** "Download video with sound" (whole page, via yt-dlp) joins the best picture and sound automatically. When a page serves picture and sound as separate files, the panel offers one button that downloads both and joins them for you. No manual mixing needed.
- **Mix audio and video (manual):** in the Downloads panel, pick a video file and an audio file (from your downloads or any file on your computer) and combine them into one new file, either replacing the sound or blending it with the original. The picture is copied without re-encoding. Needs ffmpeg (the Install video tools button).
- **Download progress:** shown where you pressed Save (a strip at the top of the audio/video panel), and on the toolbar download button (progress bar, count badge, pulse when finished).
- **Address bar:** Enter or the Go arrow opens it; right-click gives Cut / Copy / Paste / **Paste and go**. Pasted links are tidied (wrapping <>, quotes, trailing punctuation, defanged hxxps:// and [.]).
- **Where files are saved:** every Save window starts in Downloads, then in the folder you used last, until Silos is closed or restarted. If a folder does not exist, Silos asks whether to create it. If it cannot save where you asked, it says why and lets you choose another folder.
- **Cancel:** stops a download at once, including everything it started, and deletes the partial files (page saves work in a private temp folder that is removed).
- **History:** basic history (address, title, time) grouped by day, each day collapsible, with search, per-entry remove, clear a day, clear all, a Keep-history switch and a 7 day / 30 day / 90 day / 1 year retention. Stored only in a private file on this computer.
- **Privacy report by day:** the privacy report also keeps a per-day record (host names and sizes only), collapsible by day, clearable per day or entirely.
- **PDF tools:** Ctrl+O opens a PDF file in the built-in viewer (annotate, print, save). The PDF button (shown on PDF tabs) and Tab > Page, PDF and screenshots open PDF tools: organize pages (merge several PDFs, split every N pages, delete, reorder by drag, rotate, insert blank pages, save as a new PDF), convert to Word (.docx: text, headings, bold/italic, bullets, simple tables; pictures and exact layout are not kept) or to text, with English OCR for scanned pages. Everything runs on your PC; nothing is uploaded. Annotations made in the viewer are not included in conversions.
- **Whole-page screenshot (camera button, Ctrl+Shift+S):** a small window explains each choice: everything on screen now, the entire page from top to bottom, the first screens of a long page, an area you draw, or the panel you clicked in. Long pages are scrolled and joined into one picture. The viewer has crop and copy, asks where to save, saves as PDF, PNG, JPG or GIF. **Print** (Ctrl+P) and **Save page as PDF** (Ctrl+Shift+P) are in the Tab menu and right-click menu.
- **Full screen:** the ⤢ button or F11 (Esc to leave). Video players' own full-screen button also works and hides the toolbar until you leave.
- **Bookmarks, search engine choice, downloads list.**
- **VPN option:** a SOCKS5/HTTPS proxy for browser traffic, with kill switch, WebRTC leak restriction and encrypted DNS. It is NOT a device-wide VPN; use your VPN app for that.
- **Audio/video:** detects media on the page and saves direct files. For streams and whole pages (most video sites) press **Install video tools** in the audio/video panel: it downloads yt-dlp and ffmpeg from their official GitHub releases into the app's own folder and verifies their checksums. Save only media you have the right to keep; DRM streams are not supported.

## Known limits
Not security-audited; Electron must be kept updated. Isolation is per-tab storage and process, not a hardware VM.

## What am I sending? (inspector)
Toolbar magnifier (Ctrl+Shift+E). Turn it on, then click links and buttons. Every click becomes a group listing the requests it caused:
destination, server IP (optional location lookup, which sends only that IP to ipwho.is), cookies, headers, values in the address and uploaded fields.
Passwords, tokens and cookie values are masked unless you tick "Show hidden values". Recorded in memory only; erased when turned off or on quit.

The privacy report names the owner of each address where it can: from built-in notes and from the company named in the site's own certificate. **Look up unknown owners** sends the site names (such as example.com, nothing else) to the public registry at rdap.org. Many owners are hidden there. "Hosted by" names the hosting company, not its customer.

It also warns about: cross-site requests that change data with your cookies (acting on your behalf), data sent without a click,
secrets in addresses/Referer, unencrypted sends, pages reaching your local network, and pages containing hidden text aimed at AI assistants
(prompt injection) or fake "press Win+R and paste this" prompts. Warnings are heuristics, not proof.

## Link, QR and page safety (toolbar QR-style button)
- Reads QR codes on the page (screenshot scan), in an image file, or on the clipboard, and shows exactly what is inside, including links hidden in `?url=`/base64 values. "Follow redirects" reveals the final destination.
- Right-click an image: "Analyze image" (format, tracking pixels, GPS/EXIF, data hidden after the picture, scripts in SVG, QR codes). Right-click a link: "Check this link's safety".
- Checks addresses for look-alike brands, `@` tricks, punycode, shorteners, free-hosting abuse, and published phishing and malware lists from OpenPhish, URLhaus and the [malware-filter](https://gitlab.com/malware-filter) project (downloaded and checked locally). Servers inside networks published as run by criminals are blocked; behind a VPN or proxy only numeric addresses can be checked. If you have your own abuse.ch Auth-Key, you can save it (encrypted) in the Link, QR & page safety panel to add URLhaus straight from the source.
- Detects fake Microsoft 365, Google, DocuSign, Apple, PayPal etc. sign-ins from the page title, metadata, hot-linked logos, where the password form posts, hidden frames and scrambled scripts. A suspicious page opens the panel by itself.
- "Hide empty ad boxes" (Settings) removes the blank Advertisement spaces left by blocked ads.
Heuristics, not a guarantee. The threat lists could not be downloaded in the build sandbox, so that part is untested against live data.

## Passwords on new sites and fake checks
- **Email security links:** links rewritten by Sophos, Microsoft Safe Links, Proofpoint or Barracuda are judged by the real address inside them. Mimecast and some others do not always show it.
- **Trusted sites and links** (Tab > Safety and sign-ins): right-click a flagged link and choose **Trust** to stop the warning. Remove it from the list to be warned again. Shared services such as bit.ly can only be trusted one link at a time.
- **First password on a site:** the first time you type a password on a site, Silos shows the real address before anything new is sent. Choose Leave, Yes and remember this site, or Just this once. Big well-known sign-in sites and your trusted sites are not asked about. Only a scrambled fingerprint of a remembered site is saved; Settings can forget them all or turn the question off. Password boxes inside embedded frames and small pop-up windows are not covered.
- **Shared hosting:** pages on places where anyone can publish (Google and Amazon storage, Google Sites, github.io and similar) are not treated as that company's own.
- **Fake human checks:** a "verify you are human" box that is a copy (for example a Cloudflare slider) is marked dangerous. A copy on its own domain that does not name Cloudflare is not recognised.

## Link scanner
Silos looks at every link on the open page and outlines risky (amber) and dangerous (red) ones; dangerous ones are stopped when clicked. Nothing pops up when you only point at a link: to check one, press and hold it, or right-click it. Right-click a link and choose **Where does this link go?** to see every redirect on the way, or right-click the page for **Links on this page**. The check opens links without your cookies. It never follows links by itself in webmail, or links that look like one-time or action links (sign in, confirm, unsubscribe), because opening those can use them up.
Some sites show a clean page to checkers and a bad one to you. So Silos also compares where your real click lands with what the check saw, checks a flagged link again at the moment you click, and, when a page you reached that way asks for a password, holds what the page sends until you decide. Both switches are in Settings (scan links; follow links to see where they go).
Not covered: a brand-new fake page with no warning signs, pop-out windows (password question), and live connections that were already open. Adverts and regional sites can cause a false alarm.

## Live connections and site test
View menu > **Live connections**, or right-click a page. The panel lists what is open right now, every server the page used, and what the page hides: invisible layers over the page, hidden fields that ask for card or personal details, hidden players and frames.
**Details** under a connection shows the full address and which script, line and function opened it; **Show the code** shows that piece of the site's own code. Silos can only tell this for connections made while the panel is open, so use **Reload and record from the start** for the earlier ones. Addresses can contain session keys: look before you share one.
**Test this site** opens the address in a hidden, empty silo where you are not signed in, for about 15 seconds. It types a made-up name and password, presses nothing, and reports in plain words what the site did (sent the password early, put a command on the clipboard, started a download, and so on). The site sees one more visitor from your connection. A clean result is not proof that a site is safe. Silos asks first when the address looks like a one-time link (it carries a code, or starts an action such as verify or unsubscribe); a one-time link with a plain-looking address is not recognised.
**Block** next to a server stops every new connection to it, in every tab, until you press Unblock. A live channel that was already open keeps running until you reload the page; the panel says so and offers **Reload**.
Heavy processor use for about 8 seconds, done out of sight, is reported as a possible coin miner. Games and online editors can trigger it too, and a miner that uses little of the processor is not noticed.
WebRTC (calls) is not listed. The lists are kept in memory only.

## Containers, labels, vault and guard (layers button)
- Sensitivity labels per container: Public, Internal, Confidential, Restricted. They set how long shared items live, whether they are wiped when the last tab closes, and (Restricted) force third-party cookies off and forbid page-opened tabs.
- Encrypted vault per container (AES-256-GCM, memory only). Right-click: "Send selection to <container> vault" / "Paste from vault". Only tabs in the same container can read items; isolated silos and other containers cannot. It protects against other tabs and pages, not against malware already on your computer.
- Only you can put a tab in a container (Containers panel). A page-opened tab without your click is blocked and logged; BroadcastChannel, SharedWorker, clipboard reads and screen capture attempts are logged as suspicious.

## Microsoft 365 protection (key button, appears when relevant)
- Any Office 365 / Outlook / SharePoint / Entra sign-in is moved into a "Microsoft 365" container before you sign in. Tabs get a 365 chip.
- Session cookies (ESTSAUTH etc.), access/ID tokens and sign-in codes are recognised, decoded (user, service, app, scopes, expiry, MFA) and explained. Token values are never stored or shown, only a fingerprint.
- **Sign-ins and tokens** (Tab > Safety and sign-ins): one section for each active sign-in Silos can see, in every silo. It says who issued it, what type it is, which tabs can use it, whether it is saved on this computer, whether it can be stolen and whether it is phishing-resistant. Only sign-ins inside Silos are listed, and a token that a site keeps hidden in the page cannot be seen. **How to protect it** gives advice for that sign-in and the steps to take if it was stolen.
- Any request carrying one of those tokens to a non-Microsoft address is cancelled and logged. A password typed into a fake Microsoft page is blocked. Consent-phishing permission requests and device-code pages are flagged.

## Apps that want your Microsoft 365 sign-in
**From a tab outside the Microsoft 365 silo**, a "Sign in with Microsoft" request brings up three choices: **Add to Microsoft 365** (the app restarts in that silo and has single sign-on, now and next time), **Sign in here instead** (the tab stays apart from your session and you type your password), or **Cancel**. A page Silos judges dangerous is stopped and not offered. Settings in the key panel can forget all added apps.

**Inside the silo**, an app you have not added is asked about before your session signs you in to it: **Don't allow** or **Allow until I close Silos**. The sign-in may go back to that app's address. Codes that other sites issue themselves are left alone. This applies while "Protect Microsoft 365 sign-ins" is on; Google sign-ins are not covered.

When Silos stops something from sending your sign-in elsewhere, the warning in the key panel has a collapsed **Details** section: what tried it, where it was going, what it was after, and the code in the page that names that address. Token values are hidden there. Script files loaded by the page are not read, and on a page that is leaving, the code is as that page reports it.

## Speed dial
The new-tab page is a speed dial: a search box and a grid of large tiles (about six per row) with only the sites you pinned yourself (drag a tile to rearrange them, click the + tile to add a site by name and address; its own icon is fetched for you). Most visited sites from local history are added only if you switch that on in Settings ("Speed dial: also add most visited sites", off by default). Site icons are fetched once per site, stored locally as small images, and fall back to a coloured letter. Hover a tile and press × to unpin it or hide it from the page.

## Pins
Pin button next to the star: pinned sites appear as gently animated tiles on the new-tab page (respects reduced-motion).

## Site notes
Hover a host in the privacy report for a plain-English note on who it is and the risk. Unknown hosts are labelled as unknown rather than guessed.

## Tabs
Click the container label in the address bar (for example *Isolated*) to move the tab to another container or open a new tab in one. The **Bookmarks:** button offers export, import and your pinned bookmarks. Right-click a bookmark and choose **Open in new tab** to open it behind the page you are on (in the **Bookmarks:** menu, Ctrl-click it).

Right-click any tab: Move to container (Isolated, Anonymous or any container, current one ticked), Reload, **Stop loading other tabs**, Close, Close other tabs. Stop loading other tabs helps when many tabs load at once and slow each other down; it is also in the Tab menu. A stopped tab that had not shown its page yet loads it when you click it.

## New tab button
The small arrow next to + opens a menu: new tab in Isolated, Anonymous or any container (right-click + does the same).

## Blocking and redirecting hosts, invisible frames
Privacy report: each third-party host has Block (cancel future requests from every tab) and Redirect to empty (a harmless empty reply, so the page keeps working), with Allow again. Rules never affect pages you navigate to yourself.
Link & page safety panel: lists the page's invisible frames by host, can outline them in red on the page, remove them now, or block all of those hosts.

## Certificates
The page-safety panel shows the site's TLS certificate: who it was issued to, by whom, validity, fingerprint. For known brands (DocuSign, Microsoft, PayPal, ...) it checks that the certificate names the same company ("Identity verified"), flags a brand address whose certificate names someone else, and notes brand-new or free domain-only certificates on look-alike pages. A padlock alone proves nothing about the company; many real sites (Google) use domain-only certificates, which is shown as normal for them.

## Record what is playing in a tab
In the audio/video panel, "Record video and sound" (or "Record sound only") records what the tab in front shows and plays, as you see and hear it, and puts it in Downloads as WebM. With ffmpeg installed you can choose MKV, MP4 or MOV for video, and MP3 or M4A for sound only, in the same panel. It works where the other save options cannot (embedded players, canvas players). Nothing leaves your computer. Protected (DRM) video records black or silent. Keep the tab in front while recording. Only record what you have the right to keep. If ffmpeg is installed, the file is tidied afterwards so players can show its length and seek.

## Silos with DRM Enabled (separate Windows edition)
The standard build cannot play protected (Widevine) video such as Netflix. A second, Windows-only edition, "Silos with DRM Enabled", is built from the same code on castLabs' Electron, which installs Google's Widevine module on first start. It has its own app id, name and data folder, so both can be installed side by side. Protected video is off for every site until you allow it in the shield panel. This edition is for watching only: it does not download or record video, sound or the screen (screenshots still work). Build it with `ECS_DIST=<castLabs electron dist> npx electron-builder --win nsis portable --x64 --config electron-builder.drm.js --config.extraMetadata.siloEdition=drm`; CI does this for tags `browser-drm-v*` (`.github/workflows/silos-browser-drm.yml`). Plan and trade-offs: [DRM-EDITION-PLAN.md](DRM-EDITION-PLAN.md).

## Theme colors
The Theme button (and View > Theme) switches between light, dark and match-my-PC, and offers 11 accent colors. The colors and their names are original. They are inspired by the translucent, candy-colored look of late-1990s consumer electronics, and are not copies of any company's palette, product names, logos or patterned designs. Silos by nesiam.com is not affiliated with or endorsed by any manufacturer.

## Your own abuse.ch key (optional)

1. Open https://auth.abuse.ch/ and sign in.
2. Create an Auth-Key and copy it. Keep it private.
3. In Silos, open **Link, QR & page safety**, unfold **Settings and threat lists**, paste the key and click **Save key**.

The lists then download (they are large, so pages may load slowly meanwhile). After that they update daily, only while the computer is not in use; **Update lists now** fetches them at once. abuse.ch gives free access under its fair use policy; commercial use may need a paid plan.

## Your PC, and "Is this you?"

**Tab > Safety and sign-ins > Check this PC** (or "Your PC" in the page-safety panel) looks for drivers between your keyboard and Windows, known keylogger names, remote control programs, weak virus protection, unsigned programs, and anything unusual about Silos itself. Installed releases are also compared, file by file, with the fingerprints published on GitHub for that version. It runs 20 seconds after Silos starts (you can switch that off) and whenever you press Check now. It only reads, and the results stay on your PC. A clean result means nothing known was found: a well-hidden keylogger can escape any check like this. Windows only.

**Is this you?** A program or an AI assistant can click and type as if it were you. Before something risky, Silos shows a five-digit code in a window that ordinary screenshots and screen sharing do not show, so it takes a person at the screen to answer. It asks when a message holds text you did not type or paste, when a send or sign-in button is pressed without your mouse or keyboard, when a protection is turned off, when Silos data is saved to a file, and before signing in on sites you choose. It confirms that moment, not every click: simulated mouse and keyboard input otherwise looks like yours. Pop-out windows are not covered, and screen readers cannot read the code; the page-safety panel has a switch to turn it off.

## Activity log

Settings > Activity log records who did what and when, with the result: your actions, your answers to Silos's questions and what it stopped. It stays on this computer, keeps site names rather than full addresses, and never holds passwords or keys. **Check the log** shows whether an entry was changed or removed, and **Export a copy** saves it elsewhere. It is evidence of tampering, not protection against it: whoever controls the Windows account can delete or rebuild it, so export copies if you need them as proof.

## Patches for parts inside Silos

At start (and with **Check for updates**) Silos also looks for a newer browser engine and, if it installed yt-dlp, a newer yt-dlp. yt-dlp can be updated with one button in Settings > Updates. A newer engine is only reported: it cannot be swapped into a sealed app, so it arrives with a Silos update.
