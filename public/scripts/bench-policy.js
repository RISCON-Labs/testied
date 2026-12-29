// Decides, before anything heavy is requested, whether the bench fetches its scanned textures by itself
// or waits for the visitor.
//   desktop                                          always, in the background
//   phone or tablet, connection.type wifi/ethernet   in the background, unless Save-Data is on
//   phone or tablet, any other type or Save-Data     when the button is pressed
//   phone or tablet without connection.type (iOS)    when the button is pressed
//
// What counts as a phone or tablet, first match wins:
//   1. userAgentData.mobile is true, or userAgentData.platform is "Android" (tablets report mobile: false)
//   2. the user agent names Android, iPhone, iPad, iPod or Mobile
//   3. it says Macintosh but has more than one touch point: an iPad asking for desktop pages (Macs have 0)
//   4. it says Linux or X11, not ChromeOS, and the main pointer is a finger: Android with "Desktop site" on
// Windows and ChromeOS devices with a touch screen count as desktops.
export function isMobile(nav, coarse = false) {
  const ua = nav.userAgent || "";
  const hints = nav.userAgentData;
  if (hints?.mobile === true || hints?.platform === "Android") return true;
  if (/Android|iPhone|iPad|iPod|Mobile/i.test(ua)) return true;
  const touch = nav.maxTouchPoints || 0;
  if (/Macintosh/.test(ua) && touch > 1) return true;
  return /Linux|X11/.test(ua) && !/CrOS/.test(ua) && touch > 1 && coarse;
}

export function loadPolicy(nav, coarse = false) {
  if (!isMobile(nav, coarse)) return { device: "desktop", auto: true, reason: "desktop" };
  const c = nav.connection;
  if (!c?.type) return { device: "mobile", auto: false, reason: "connection type unknown" };
  if (c.saveData === true) return { device: "mobile", auto: false, reason: "save-data" };
  return { device: "mobile", auto: c.type === "wifi" || c.type === "ethernet", reason: c.type };
}

// Every file the scanned look downloads, as listed in /assets/pbr/manifest.json.
export const scanFiles = (manifest) => [
  ...[...Object.values(manifest.slots), manifest.environment].flatMap((s) => Object.values(s.files)), manifest.hardware,
];
export const scanBytes = (manifest) => scanFiles(manifest).reduce((sum, f) => sum + f.bytes, 0);
// One decimal, rounded up, so the label never promises less than what is downloaded. 1 MB = 1,048,576 bytes.
export const megabytes = (bytes) => `${(Math.ceil((bytes / 1048576) * 10 - 1e-9) / 10).toFixed(1)} MB`;
// Puts the size into a label, or drops the brackets while the size is not known.
export const withSize = (text, size) => (size ? text.replace("{size}", size) : text.replace(/\s*[(（]\{size\}[)）]/, ""));
