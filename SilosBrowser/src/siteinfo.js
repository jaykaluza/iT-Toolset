'use strict';
/* Plain-English notes about well-known third-party hosts. Built-in, offline. Where a host is not in the table the text says so honestly. */
const policy = require('./policy');
const T = (name, cat, what, risk, why) => ({ name, cat, what, risk, why });
const DB = {
  'datadoghq.com': T('Datadog', 'Site monitoring', 'The site uses Datadog to watch how its pages perform and where errors happen.', 'low', 'Receives the page address, your browser and device type, and error details. Some sites also turn on session replay, which records clicks and scrolling.'),
  'browser-intake-datadoghq.com': T('Datadog', 'Site monitoring', 'Datadog\u2019s collection server. The site uses it to watch performance and errors.', 'low', 'Receives the page address, your browser and device type, and error details. Some sites also turn on session replay, which records clicks and scrolling.'),
  'ringieraxelspringer.tech': T('Ringier Axel Springer', 'Advertising (the publisher\u2019s own ad platform)', 'The ad platform of Ringier Axel Springer, the media group that owns Onet and other news sites. "SSP" (supply-side platform) is the system that auctions the page\u2019s ad space.', 'med', 'A real, well-known company, not a stranger. It is still advertising technology: each request carries cookies and the page you are on so ads can be chosen and measured. Normal for the site, but it is tracking you for ads.'),
  'ringieraxelspringer.pl': T('Ringier Axel Springer Polska', 'The publisher\u2019s own services', 'The company that publishes Onet and other Polish news sites.', 'low', 'The same company as the site you are reading, so nothing is going to a stranger.'),
  'ringieraxelspringer.com': T('Ringier Axel Springer', 'The publisher\u2019s own services', 'The media group that owns Onet.', 'low', 'The same company as the site you are reading.'),
  'onet.pl': T('Onet (Ringier Axel Springer)', 'The site itself', 'Onet\u2019s own servers.', 'low', 'The site you chose to open.'),
  'onet.com': T('Onet (Ringier Axel Springer)', 'The site itself', 'Onet\u2019s own servers.', 'low', 'The site you chose to open.'),
  'ocdn.eu': T('Onet (Ringier Axel Springer)', 'Content delivery', 'Onet\u2019s image and file servers.', 'low', 'Delivers pictures and scripts for Onet pages.'),
  'onetcdn.pl': T('Onet (Ringier Axel Springer)', 'Content delivery', 'Onet\u2019s image and file servers.', 'low', 'Delivers pictures and scripts for Onet pages.'),
  'yimg.com': T('Yahoo', 'Content delivery', 'Yahoo’s own servers for images, scripts and styles.', 'low', 'Needed for the page to look right. Each request tells Yahoo which page you are on and carries Yahoo cookies.'),
  'yahoo.com': T('Yahoo', 'The site itself', 'Yahoo’s own services.', 'low', 'Yahoo can link requests to your Yahoo account if you are signed in.'),
  'chartbeat.net': T('Chartbeat', 'Analytics', 'Measures how long you read each article, how far you scroll and which stories get attention.', 'med', 'Sends a ping every few seconds with the page, time on page and scroll position, and sets a cookie that follows you across sites that use Chartbeat.'),
  'chartbeat.com': T('Chartbeat', 'Analytics', 'Measures reading time and scrolling on news sites.', 'med', 'Follows you across all sites that use it.'),
  'trueanthem.com': T('True Anthem', 'Advertising and audience tech', 'Appears to be a publisher audience and advertising service.', 'med', 'Ad and audience services build interest profiles from the pages you read. Treat it as a tracker until you have checked it.'),
  'google-analytics.com': T('Google Analytics', 'Analytics', 'Counts visitors and records which pages they view.', 'med', 'Sends page, referrer, device details and an ID that links your visits over time.'),
  'googletagmanager.com': T('Google Tag Manager', 'Tag loader', 'Loads other tracking and marketing scripts for the site.', 'med', 'It decides which other trackers run, and the list can change without you knowing.'),
  'doubleclick.net': T('Google Ads (DoubleClick)', 'Advertising', 'Google’s ad network: shows ads and measures them.', 'high', 'Builds a profile of your interests across a large share of the web.'),
  'googlesyndication.com': T('Google AdSense', 'Advertising', 'Serves Google ads.', 'high', 'Tracks which ads you see and click and which pages you read.'),
  'googleadservices.com': T('Google Ads', 'Advertising', 'Tracks clicks on Google ads and sales that follow them.', 'high', 'Links an ad click to what you do on the advertiser’s site.'),
  'gstatic.com': T('Google', 'Content delivery', 'Google’s servers for fonts, scripts and images.', 'low', 'Mostly harmless, but Google sees which sites load its files.'),
  'googleapis.com': T('Google', 'Content delivery', 'Google’s servers for fonts, maps and code libraries.', 'low', 'Google sees which sites load its files.'),
  'recaptcha.net': T('reCAPTCHA', 'Bot check', 'Google’s "are you human" check.', 'low', 'Reads signals about your browser and mouse movement.'),
  'hcaptcha.com': T('hCaptcha', 'Bot check', 'A "are you human" check.', 'low', 'Reads signals about your browser to tell people from bots.'),
  'facebook.net': T('Meta (Facebook)', 'Social tracking', 'The Facebook pixel and share buttons.', 'high', 'Tells Facebook which pages you visit, even if you do not have an account.'),
  'facebook.com': T('Meta (Facebook)', 'Social', 'Facebook’s servers.', 'high', 'Links activity to your Facebook account if you are signed in.'),
  'fbcdn.net': T('Meta (Facebook)', 'Content delivery', 'Facebook’s image and video servers.', 'low', 'Mostly delivery of pictures.'),
  'twitter.com': T('X (Twitter)', 'Social', 'X embeds and buttons.', 'med', 'Tells X which pages carry its buttons.'),
  't.co': T('X (Twitter)', 'Link shortener', 'X’s link wrapper.', 'med', 'Counts the click before sending you on.'),
  'linkedin.com': T('LinkedIn', 'Social', 'LinkedIn embeds and insight tag.', 'med', 'Tells LinkedIn which business pages you read.'),
  'licdn.com': T('LinkedIn', 'Content delivery', 'LinkedIn’s image and script servers.', 'low', 'Mostly delivery.'),
  'hotjar.com': T('Hotjar', 'Session recording', 'Records how visitors click, scroll and move the mouse.', 'high', 'Can replay your session, which may include what you type if the site does not mask it.'),
  'clarity.ms': T('Microsoft Clarity', 'Session recording', 'Records sessions and heatmaps for the site owner.', 'high', 'Can replay your visit including mouse and scrolling.'),
  'fullstory.com': T('FullStory', 'Session recording', 'Records and replays everything you do on the page.', 'high', 'Can capture text on screen; it is a common source of leaked personal data.'),
  'segment.io': T('Segment', 'Data pipeline', 'Collects events from the site and forwards them to many other services.', 'med', 'One request here can fan out to dozens of trackers.'),
  'segment.com': T('Segment', 'Data pipeline', 'Forwards site events to other services.', 'med', 'Fans out to other trackers.'),
  'mixpanel.com': T('Mixpanel', 'Analytics', 'Tracks what signed-in and anonymous users do in the product.', 'med', 'Ties actions to an ID.'),
  'amplitude.com': T('Amplitude', 'Analytics', 'Product analytics.', 'med', 'Ties actions to an ID.'),
  'newrelic.com': T('New Relic', 'Site monitoring', 'Performance and error monitoring.', 'low', 'Receives page address and technical details.'),
  'nr-data.net': T('New Relic', 'Site monitoring', 'Performance and error reports.', 'low', 'Receives page address and technical details.'),
  'sentry.io': T('Sentry', 'Error reporting', 'Receives crash and error reports.', 'low', 'Reports can include page address and user IDs.'),
  'criteo.com': T('Criteo', 'Advertising', 'Retargeting ads: follows you after you look at a product.', 'high', 'Builds a shopping profile across sites.'),
  'criteo.net': T('Criteo', 'Advertising', 'Retargeting ads.', 'high', 'Builds a shopping profile across sites.'),
  'taboola.com': T('Taboola', 'Advertising', '"Recommended for you" ad boxes.', 'high', 'Tracks reading habits to choose ads.'),
  'outbrain.com': T('Outbrain', 'Advertising', '"Around the web" ad boxes.', 'high', 'Tracks reading habits to choose ads.'),
  'adsrvr.org': T('The Trade Desk', 'Advertising', 'Ad buying platform.', 'high', 'Matches you across sites to bid on ads.'),
  'amazon-adsystem.com': T('Amazon Ads', 'Advertising', 'Amazon’s ad network.', 'high', 'Tracks ad views and clicks.'),
  'scorecardresearch.com': T('Comscore', 'Audience measurement', 'Measures which sites people visit.', 'med', 'A panel-style tracker that follows you across sites.'),
  'quantserve.com': T('Quantcast', 'Advertising', 'Audience measurement and ad targeting.', 'high', 'Follows you across sites.'),
  'demdex.net': T('Adobe Audience Manager', 'Advertising', 'Matches your browser across sites for ad targeting.', 'high', 'Cross-site identifier.'),
  'omtrdc.net': T('Adobe Analytics', 'Analytics', 'Site analytics.', 'med', 'Counts and describes visits.'),
  'adobedtm.com': T('Adobe Tags', 'Tag loader', 'Loads marketing scripts.', 'med', 'Decides which other trackers run.'),
  'bing.com': T('Microsoft Bing', 'Search and ads', 'Bing services and ad conversion tracking.', 'med', 'May record visits for ad measurement.'),
  'tiktok.com': T('TikTok', 'Social tracking', 'TikTok pixel and embeds.', 'high', 'Tells TikTok which pages you visit.'),
  'pinterest.com': T('Pinterest', 'Social tracking', 'Pinterest tag and save buttons.', 'med', 'Tells Pinterest which pages you view.'),
  'cloudflare.com': T('Cloudflare', 'Content delivery', 'Speeds up and protects sites.', 'low', 'Sees requests to the sites it serves; usually benign.'),
  'cloudflareinsights.com': T('Cloudflare Web Analytics', 'Analytics', 'Anonymous site statistics.', 'low', 'Counts visits without cookies.'),
  'cloudfront.net': T('Amazon CloudFront', 'Content delivery', 'Amazon’s delivery network.', 'low', 'Hosts files for many sites; usually benign.'),
  'akamaihd.net': T('Akamai', 'Content delivery', 'Delivery network.', 'low', 'Hosts files for many sites.'),
  'fastly.net': T('Fastly', 'Content delivery', 'Delivery network.', 'low', 'Hosts files for many sites.'),
  'jsdelivr.net': T('jsDelivr', 'Code libraries', 'Free host for open-source code.', 'low', 'If compromised, it can run code on every site that uses it.'),
  'cdnjs.com': T('cdnjs', 'Code libraries', 'Free host for open-source code.', 'low', 'Same risk as other shared code hosts.'),
  'unpkg.com': T('unpkg', 'Code libraries', 'Free host for open-source code.', 'low', 'Same risk as other shared code hosts.'),
  'youtube.com': T('YouTube', 'Video', 'Embedded videos.', 'med', 'Google can see which pages embed its videos.'),
  'vimeo.com': T('Vimeo', 'Video', 'Embedded videos.', 'low', 'Sees which pages embed its player.'),
  'stripe.com': T('Stripe', 'Payments', 'Payment processing and fraud checks.', 'low', 'Reads device signals to detect fraud. Normal on shops.'),
  'paypal.com': T('PayPal', 'Payments', 'PayPal buttons and fraud checks.', 'low', 'Normal on shops.'),
  'hubspot.com': T('HubSpot', 'Marketing', 'Forms, chat and visitor tracking.', 'med', 'Links your visits to your email if you fill any form.'),
  'hs-scripts.com': T('HubSpot', 'Marketing', 'Marketing tracking script.', 'med', 'Links visits to forms you submit.'),
  'intercom.io': T('Intercom', 'Chat', 'Customer chat widget.', 'low', 'Knows who you are if you are signed in.'),
  'zendesk.com': T('Zendesk', 'Support', 'Help desk widget.', 'low', 'Normal on support pages.'),
  'onetrust.com': T('OneTrust', 'Cookie consent', 'The cookie banner.', 'low', 'Stores your cookie choices.'),
  'cookielaw.org': T('OneTrust', 'Cookie consent', 'The cookie banner.', 'low', 'Stores your cookie choices.'),
  'tiqcdn.com': T('Tealium', 'Tag loader', 'Loads marketing scripts.', 'med', 'Decides which other trackers run.'),
  'optimizely.com': T('Optimizely', 'Testing', 'Shows different versions of pages to different visitors.', 'low', 'Assigns you to a test group.'),
  'appsflyer.com': T('AppsFlyer', 'Advertising', 'Ad attribution.', 'high', 'Links ad clicks to what you do afterwards.'),
  'msauth.net': T('Microsoft sign-in', 'Sign-in', 'Files for Microsoft sign-in pages.', 'low', 'Only used by Microsoft-style login pages. Seeing it on a non-Microsoft site is suspicious.'),
  'microsoftonline.com': T('Microsoft sign-in', 'Sign-in', 'Microsoft account login.', 'low', 'Normal when you sign in to Microsoft 365.'),
  /* Microsoft's own names. An exact name is looked for first, then the wider one. */
  'accounts.google.com': T('Google sign-in', 'Sign-in', 'Google account login.', 'low', 'Used by "Sign in with Google" buttons. Google can see which site shows the button.'),
  'google.com': T('Google', 'Google\u2019s own services', 'A server of Google.', 'med', 'Google can link requests to your Google account if you are signed in.'),
  'graph.microsoft.com': T('Microsoft Graph', 'Microsoft 365 data', 'The service Microsoft 365 apps use to read your mail, calendar, files and contacts.', 'low', 'Normal in Outlook, Teams and Office. On a site outside Microsoft it means that site is using your Microsoft 365 data.'),
  'events.data.microsoft.com': T('Microsoft', 'Usage statistics', 'Collects how Microsoft apps are used and what errors happen.', 'med', 'Microsoft\u2019s own usage tracking. Blocking it does not normally stop the app from working.'),
  'safelinks.protection.outlook.com': T('Microsoft Safe Links', 'Email security', 'Checks links in your email before they open.', 'low', 'Microsoft sees which links are checked or opened. Blocking it stops those links from opening.'),
  'protection.sophos.com': T('Sophos', 'Email security', 'Checks links in your email before they open.', 'low', 'Your email security service sees which links you open. Blocking it stops those links from opening.'),
  'arc.msn.com': T('Microsoft (MSN)', 'Suggestions and promotions', 'A Microsoft server that supplies suggested content and promotions to Microsoft products.', 'med', 'Not needed to read or send mail.'),
  'delve.office.com': T('Microsoft 365', 'People and profile cards', 'Supplies the profile details shown about people in Microsoft 365.', 'low', 'Blocking it can leave contact cards empty.'),
  'mos.microsoft.com': T('Microsoft 365', 'Apps and add-ins', 'Supplies the list of apps and add-ins shown inside Microsoft 365.', 'low', 'Blocking it can hide add-ins.'),
  'microsoft.com': T('Microsoft', 'Microsoft\u2019s own services', 'A server of Microsoft.', 'low', 'Normal in Microsoft apps and Windows.'),
  'cloud.microsoft': T('Microsoft 365', 'Microsoft\u2019s own services', 'The address Microsoft now uses for its 365 apps.', 'low', 'Only Microsoft can use names that end in ".microsoft".'),
  'office.com': T('Microsoft 365', 'Microsoft\u2019s own services', 'Servers of Microsoft 365.', 'low', 'Normal in Outlook, Teams and Office.'),
  'office.net': T('Microsoft 365', 'Content delivery', 'Files and scripts for Microsoft 365 apps.', 'low', 'Needed for the apps to load.'),
  'office365.com': T('Microsoft 365', 'Microsoft\u2019s own services', 'Servers of Microsoft 365 and Exchange mail.', 'low', 'Normal in Outlook.'),
  'outlook.com': T('Microsoft Outlook', 'Microsoft\u2019s own services', 'Outlook mail servers.', 'low', 'Normal in Outlook.'),
  'live.com': T('Microsoft account', 'Microsoft\u2019s own services', 'Personal Microsoft accounts and Outlook.com.', 'low', 'Normal when you use a Microsoft account.'),
  'msn.com': T('Microsoft (MSN)', 'News and promotions', 'Microsoft\u2019s news and content service.', 'med', 'Shows news, suggestions and ads.'),
  'skype.com': T('Microsoft', 'Calls and chat', 'Servers behind Teams and Skype calls and chat.', 'low', 'Used by Teams and Outlook.'),
  'sharepointonline.com': T('Microsoft SharePoint', 'Content delivery', 'Files and scripts for SharePoint and OneDrive.', 'low', 'Needed for the pages to load.'),
  'msftauth.net': T('Microsoft sign-in', 'Sign-in', 'Files for Microsoft sign-in pages.', 'low', 'Only used by Microsoft-style login pages. Seeing it on a non-Microsoft site is suspicious.')
};
/* Names under which customers publish their own things: the certificate and the registration name the hosting company, not the customer. */
const HOSTING = /(^|\.)(azurewebsites\.net|azureedge\.net|azurefd\.net|windows\.net|cloudapp\.(net|azure\.com)|trafficmanager\.net|sharepoint\.com|cloudfront\.net|amazonaws\.com|googleusercontent\.com|appspot\.com|run\.app|web\.app|firebaseapp\.com|workers\.dev|pages\.dev|akamaized\.net|akamaihd\.net|edgekey\.net|edgesuite\.net|fastly\.net|b-cdn\.net)$/i;
const CDN_ORG = /akamai|cloudflare|fastly|edgio|limelight|bunny|imperva|incapsula|stackpath/i;
function entropy(s) { const m = {}; for (const c of s) m[c] = (m[c] || 0) + 1; return -Object.values(m).reduce((e, n) => e + (n / s.length) * Math.log2(n / s.length), 0); }
function looksGenerated(label) {
  if (label.length < 9) return false; const v = (label.match(/[aeiou]/g) || []).length / label.length; const runs = /[^aeiou0-9]{5,}/.test(label);
  return runs || v < 0.22 || (label.length >= 14 && entropy(label) > 3.5) || /\d{3,}/.test(label);
}
function lookup(host) { host = String(host).toLowerCase(); for (let h = host; h.includes('.'); h = h.slice(h.indexOf('.') + 1)) if (Object.prototype.hasOwnProperty.call(DB, h)) return DB[h]; return null; }
/* x is a report row: {host, party, tracker, local, requests, sent, cookies, referer, blocked, insecure} */
/* own (optional): { cert: { org, issuer }, reg: { owner, registered, registrar } } = what the site's checked certificate and the public registration record say about the owner */
function describeHost(x, own) {
  const host = x.host; const reg = policy.registrable(host); const k = lookup(host); const lines = []; let risk = 'low'; let name, cat, what, pill = ''; own = own || {}; const cert = own.cert && own.cert.org ? own.cert : null, rec = own.reg || null;
  if (x.local) return { name: host, cat: 'Your own network', what: 'An address on your own computer or network.', risk: 'low', lines: ['Not on the internet.'] };
  if (k) { name = k.name; cat = k.cat; what = k.what; risk = k.risk; lines.push(k.why); }
  else {
    name = reg; cat = x.party === 'first' ? 'The site you are on' : 'Unknown third party';
    if (x.party === 'first') { what = 'The site you chose to open.'; risk = 'low'; }
    else {
      what = 'Silos has no built-in note on this company. That does not mean it is bad; look it up before judging.'; const label = reg.split('.')[0]; const tld = reg.split('.').pop();
      if (x.tracker) { cat = 'Known tracker'; what = 'On the browser’s tracker list.'; risk = 'high'; lines.push('Companies on this list exist to follow people across sites.'); }
      else if (looksGenerated(label)) { cat = 'Unknown, suspicious name'; what = 'The name looks machine-generated.'; risk = 'high'; lines.push('Random-looking names are typical of ad delivery and redirect networks that rotate domains to avoid blocking. Nobody here is a household name, so treat it as untrusted.'); }
      else if ((x.cookies || 0) >= 5 && (x.referer || 0) >= 5) { cat = 'Unknown, busy tracker-like'; risk = 'high'; lines.push('Nothing is known about this company, yet it was sent your cookies and your reading trail ' + x.cookies + ' times. That is how trackers behave. Treat it as untrusted.'); }
      else { risk = 'med'; lines.push('Not in Silos\u2019 built-in list, so it is unverified. Companies receiving your cookies and reading trail from a site deserve a quick search before you trust them.'); }
      if (/^(xyz|top|click|link|work|icu|cyou|buzz|monster|quest|sbs|cfd|gq|ml|tk|cf|ga)$/.test(tld)) { lines.push('Ends in ".' + tld + '", a cheap ending popular with throw-away sites.'); if (risk === 'low' || risk === 'med') risk = 'high'; }
    }
  }
  const shared = HOSTING.test(host) || policy.sharedHost(host), cdn = cert && CDN_ORG.test(cert.org);
  if (!k && x.party !== 'first' && !x.tracker) {
    const who = cert ? cert.org : (rec && rec.owner) || '';
    if (who && (shared || cdn)) { name = who; cat = 'Hosted by ' + who; what = 'This runs at a hosting or delivery company. Its customers use the same servers, so this does not tell you who the customer is.'; pill = 'hosted by ' + who; if (risk === 'low') risk = 'med'; }
    else if (cert) { name = cert.org; cat = 'Owner known from the certificate'; what = 'This server belongs to ' + cert.org + '.'; pill = 'owner: ' + cert.org; if (risk === 'med') { risk = 'low'; lines.length = 0; } lines.push('Knowing who owns it does not tell you what it collects.'); }
    else if (who) { name = who; cat = 'Owner known from the public registration'; what = 'The name is registered to ' + who + '.'; pill = 'registered to ' + who; lines.push('The owner typed this in when registering the name. It is usually right, but it is not proof.'); }
    else if (rec) { pill = 'owner is hidden'; lines.push('The public registration record does not name the owner. That is common, also for honest companies.'); }
    const age = rec && Date.parse(rec.registered) ? Math.floor((Date.now() - Date.parse(rec.registered)) / 86400e3) : null;
    if (age !== null && age >= 0) { lines.push('The name was registered ' + (age < 60 ? age + ' days' : age < 730 ? Math.floor(age / 30) + ' months' : Math.floor(age / 365) + ' years') + ' ago' + (rec.registrar ? ' through ' + rec.registrar : '') + '.'); if (age < 30 && !cert) { risk = 'high'; lines.push('Such a new name is a warning sign.'); } }
  }
  if (cert && !cdn) lines.push('Certificate issued to ' + cert.org + (cert.issuer ? ', checked by ' + cert.issuer : '') + '.');
  if (x.referer) lines.push('Was told the page you came from (' + x.referer + ' time' + (x.referer > 1 ? 's' : '') + '), so it learns your reading trail.');
  if (x.cookies && x.party !== 'first') lines.push('Cookies were sent ' + x.cookies + ' time' + (x.cookies > 1 ? 's' : '') + ', which lets it recognise you on other sites that use it.');
  if (x.insecure) lines.push('Some requests were NOT encrypted.');
  if (x.blocked) lines.push('Silos blocked ' + x.blocked + ' request' + (x.blocked > 1 ? 's' : '') + ' to it.');
  return { name, cat, what, risk, lines, known: !!k, canLookup: !k && !cert && !rec && x.party !== 'first' && !shared && host.includes('.') && !/^[\d.]+$|:/.test(host), owner: k ? k.name : pill ? name : '', pill: risk === 'high' ? 'higher risk' : k ? (/advertis/i.test(cat) ? 'ad platform' : /track|analytic|recording|measure|tag loader|marketing|pipeline|social|statistics/i.test(cat) ? 'tracking' : cat.toLowerCase()) : pill || 'owner not known' };
}
module.exports = { describeHost, lookup, looksGenerated, DB };
