// Lets the page draw one frame, then goes on in a task of its own. Work that follows a bare
// requestAnimationFrame() would still run before that frame is painted. A hidden tab draws no frames, so
// a timer takes over there, also when the tab is hidden while waiting.
export const yieldFrame = () => new Promise((done) => {
  if (document.hidden) { setTimeout(done, 0); return; }
  requestAnimationFrame(() => setTimeout(done, 0));
  setTimeout(done, 100);
});

// Fetches and decodes the scans one file at a time: slot by slot in the manifest's order, then the
// studio, then the metal parts. The page draws a frame between any two of them.
export async function inTurn(manifest, { map, hardware, pause = yieldFrame }) {
  const textures = {};
  for (const [id, { files }] of Object.entries(manifest.slots)) {
    textures[id] = {};
    for (const kind of ["albedo", "normal", "orm"]) {
      textures[id][kind] = await map(files[kind], true);
      await pause();
    }
  }
  const sky = await map(manifest.environment.files.map, false);
  await pause();
  const parts = await hardware(manifest.hardware.url);
  return { textures, sky, parts };
}
