import { copyFile, writeFile } from "node:fs/promises";

await copyFile("examples/local-keychain/app.js", "dist/app.js");
await copyFile("examples/local-keychain/index.html", "dist/index.html");
for (const file of ["LICENSE", "NOTICE", "LICENSE.noble-hashes"]) {
  await copyFile(file, "dist/" + file);
}
// Keep the old URL available so installed workers can retire.
await writeFile("dist/sw.js", `
const prefix = "local-keychain:" + self.registration.scope + ":";
self.oninstall = event => event.waitUntil(self.skipWaiting());
self.onactivate = event => event.waitUntil((async () => {
  try {
    const names = await caches.keys();
    await Promise.all(names.filter(name => name.startsWith(prefix)).map(name => caches.delete(name)));
  } finally {
    await self.registration.unregister();
  }
})());
`);
