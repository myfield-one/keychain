import { test } from "node:test";
import assert from "node:assert/strict";
import { createServer } from "node:http";
import { readFile } from "node:fs/promises";
import { chromium } from "playwright-core";

test("offline Owner Key lifecycle and format preservation", async t => {
  let serveLegacyWorker = false;
  const server = createServer(async (req, res) => {
    if (req.url === "/index.html") return res.writeHead(308, { Location: "/" }).end();
    const path = new URL(req.url, "http://localhost").pathname;
    const name = path === "/" ? "index.html" : path.slice(1);
    if (["src/store.js", "src/errors.js"].includes(name)) {
      res.setHeader("Content-Type", "text/javascript");
      return res.end(await readFile(new URL("../" + name, import.meta.url)));
    }
    if (!["index.html", "app.js", "local-keychain.js", "sw.js"].includes(name)) return res.writeHead(404).end();
    res.setHeader("Content-Type", name.endsWith(".js") ? "text/javascript" : "text/html");
    if (name === "sw.js" && serveLegacyWorker) return res.end(`
      const scope = self.registration.scope;
      const cacheName = "local-keychain:" + scope + ":legacy";
      const index = new URL("index.html", scope).href;
      const assets = [index, new URL("app.js", scope).href, new URL("local-keychain.js", scope).href];
      self.oninstall = event => event.waitUntil(caches.open(cacheName).then(cache => cache.addAll(assets)));
      self.onactivate = event => event.waitUntil(self.clients.claim());
      self.onfetch = event => {
        const url = event.request.url;
        if (url === scope || assets.includes(url)) {
          event.respondWith(caches.open(cacheName).then(cache => cache.match(url === scope ? index : url)));
        }
      };
    `);
    res.end(await readFile(new URL("../dist/" + name, import.meta.url)));
  });
  await new Promise(resolve => server.listen(0, "127.0.0.1", resolve));
  t.after(() => server.close());
  const browser = await chromium.launch({ executablePath: process.env.CHROME_BIN, channel: process.env.CHROME_BIN ? undefined : "chrome" });
  t.after(() => browser.close());
  const context = await browser.newContext();
  const page = await context.newPage();
  page.setDefaultTimeout(10000);
  const cdp = await context.newCDPSession(page);
  await cdp.send("WebAuthn.enable");
  const authenticator = await cdp.send("WebAuthn.addVirtualAuthenticator", { options: {
    protocol: "ctap2", ctap2Version: "ctap2_1", transport: "internal", hasResidentKey: true,
    hasUserVerification: true, isUserVerified: true, hasPrf: true, automaticPresenceSimulation: true
  } });
  const demoUrl = "http://localhost:" + server.address().port + "/";
  await page.goto(demoUrl);
  assert.equal((await page.reload()).status(), 200);
  await page.getByRole("button", { name: "Create new Keychain" }).waitFor();
  assert.equal(await page.evaluate(async () => (await navigator.serviceWorker.getRegistrations()).length), 0);
  await context.setOffline(true);
  const notice = page.getByRole("region", { name: "MyField Keychain Demo" });
  const card = page.locator("#card");
  const noticeBox = await notice.boundingBox();
  const cardBox = await card.boundingBox();
  assert.ok(noticeBox && cardBox && noticeBox.y + noticeBox.height <= cardBox.y);
  assert.equal(await notice.getByRole("link", { name: "View source on GitHub" }).getAttribute("href"),
    "https://github.com/myfield-one/keychain");
  assert.equal(await notice.getByRole("link", { name: "Go to myfield.one" }).getAttribute("href"),
    "https://myfield.one/");
  assert.equal(await page.locator('head meta[name="robots"]').getAttribute("content"), "noindex");
  await page.getByRole("button", { name: "Create new Keychain" }).click();
  await page.fill("#label", "First");
  await page.getByRole("button", { name: "Create with Passkey" }).click();
  await page.getByRole("heading", { name: "First" }).waitFor();
  const firstMfid = await page.evaluate(() => JSON.parse(localStorage.getItem("keychain-demo:recent")).mfid);
  for (const width of [390, 400, 1200]) {
    await page.setViewportSize({ width, height: 800 });
    const passphrase = await page.locator("#addPhrase").boundingBox();
    const passkey = await page.locator("#add").boundingBox();
    assert.equal(passphrase.y === passkey.y, width >= 400);
    assert.equal(await page.locator("aside").isVisible(), width >= 768);
  }
  await page.locator("#add").click();
  await page.fill("#draft", "Second");
  await page.getByRole("button", { name: "Confirm" }).click();
  await page.getByRole("button", { name: "Second Passkey" }).waitFor();
  await context.setOffline(false);
  assert.equal((await page.reload()).status(), 200);
  await page.locator("#recentName").getByText("First").waitFor();
  await context.setOffline(true);
  await page.getByRole("button", { name: "Open Keychain" }).click();
  await page.getByRole("heading", { name: "First" }).waitFor();
  await page.getByRole("button", { name: "Lock", exact: true }).click();
  await page.getByRole("button", { name: "Use existing Keychain" }).click();
  await page.getByRole("button", { name: "Unlock with Passkey" }).click();
  await page.getByRole("heading", { name: "First" }).waitFor();
  await page.getByRole("button", { name: "Lock", exact: true }).click();
  await page.getByRole("button", { name: "Create new Keychain" }).click();
  await page.fill("#label", "Separate");
  await page.getByRole("button", { name: "Create with Passphrase" }).click();
  const password = "violet harbor lantern maple";
  await page.fill("#email", "separate@example.test");
  await page.fill("#password", password);
  await page.getByRole("button", { name: "Create", exact: true }).click();
  await page.getByRole("heading", { name: "Separate" }).waitFor();
  await page.getByRole("button", { name: "Lock", exact: true }).click();
  await page.getByRole("button", { name: "Use existing Keychain" }).click();
  await page.getByRole("button", { name: "Unlock with Passkey" }).click();
  await page.getByRole("heading", { name: "First" }).waitFor();
  await page.getByRole("button", { name: "Lock", exact: true }).click();
  await page.getByRole("button", { name: "Use existing Keychain" }).click();
  await page.getByRole("button", { name: "Unlock with Passphrase" }).click();
  await page.fill("#email", "separate@example.test");
  await page.fill("#password", password);
  await page.getByRole("button", { name: "Confirm" }).click();
  await page.getByRole("heading", { name: "Separate" }).waitFor();
  assert.equal(await page.locator("#owners button").count(), 1);
  await page.evaluate(async mfid => {
    const { load } = await import("./local-keychain.js");
    const identity = await load(mfid);
    await identity.authenticate();
    const owners = await identity.ownerKeys.list();
    const current = owners.find(owner => owner.current);
    const other = owners.find(owner => !owner.current);
    await identity.rename("Offline name");
    await identity.ownerKeys.remove(other.id);
    const reopened = await load(mfid);
    if ((await reopened.info()).label !== null) throw Error("Name visible while locked");
    await reopened.authenticate();
    if ((await reopened.info()).label !== "Offline name" || (await reopened.ownerKeys.list()).length !== 1) throw Error("Lost update");
    for (const action of [() => reopened.ownerKeys.remove(other.id), () => identity.ownerKeys.remove(current.id)]) {
      try { await action(); } catch (error) { if (error.code === "invalid-input") continue; throw error; }
      throw Error("Invalid Owner accepted");
    }
  }, firstMfid);
  await context.setOffline(false);
  const second = await context.newPage();
  await second.goto(page.url());
  for (const tab of [page, second]) {
    await tab.evaluate(async mfid => {
      const store = await import("./src/store.js");
      const snapshot = await store.read(mfid);
      window.updateEnvelope = label => store.commit(snapshot,
        { ...snapshot, envelope: { ...snapshot.envelope, labelEnvelope: label } }, () => {}, mfid);
    }, firstMfid);
  }
  await page.evaluate(() => window.updateEnvelope("first fixture"));
  assert.equal(await second.evaluate(async () => {
    try { await window.updateEnvelope("stale fixture"); }
    catch (error) { return error.code; }
  }), "conflict");
  assert.equal(await page.evaluate(async mfid => {
    const store = await import("./src/store.js");
    return (await store.read(mfid)).envelope.labelEnvelope;
  }, firstMfid), "first fixture");
  await second.close();
  await page.evaluate(async () => {
    const db = await new Promise(resolve => {
      const request = indexedDB.open("myfield-local-keychain");
      request.onsuccess = () => resolve(request.result);
    });
    const tx = db.transaction("identity", "readwrite");
    tx.objectStore("identity").put({ format: "future-v2" }, "current");
    await new Promise(resolve => { tx.oncomplete = resolve; });
    db.close();
  });
  await page.reload();
  assert.equal(await page.evaluate(async () => {
    try { await (await import("./local-keychain.js")).load(); } catch (error) { return error.code; }
  }), "unsupported-format");
  assert.equal(await page.evaluate(async () => (await (await import("./src/store.js")).read()).format), "future-v2");
  await page.reload();
  assert.equal(await page.evaluate(async () => {
    try { await (await import("./local-keychain.js")).load(); } catch (error) { return error.code; }
  }), "unsupported-format");
  const mixedContext = await browser.newContext();
  const mixedPage = await mixedContext.newPage();
  const mixedCdp = await mixedContext.newCDPSession(mixedPage);
  await mixedCdp.send("WebAuthn.enable");
  await mixedCdp.send("WebAuthn.addVirtualAuthenticator", { options: {
    protocol: "ctap2", ctap2Version: "ctap2_1", transport: "internal", hasResidentKey: true,
    hasUserVerification: true, isUserVerified: true, hasPrf: true, automaticPresenceSimulation: true
  } });
  await mixedPage.goto(page.url());
  await mixedPage.evaluate(async () => {
    await import("./local-keychain.js");
    window.testStore = await import("./src/store.js");
  });
  await mixedContext.setOffline(true);
  await mixedPage.evaluate(async () => {
    const { create, load, setPrompts, unlockLocal } = await import("./local-keychain.js");
    const passphrase = { email: "Owner@Example.test", password: "violet harbor lantern maple" };
    const purposes = [];
    let password = passphrase.password;
    setPrompts({ async authorize(request) {
      purposes.push(request.purpose);
      return { ...passphrase, password };
    } });
    const k = await create({ label: "Local vault", passphrase });
    const stored = await window.testStore.read();
    if (stored.passphraseEnvelope.typ !== "auth.passphrase-envelope.v1" ||
        stored.passphraseEnvelope.ownerMethodId !== stored.envelope.entries[0].ownerMethodId ||
        stored.envelope.artifactType !== "auth.keychain.v1" || "authority" in stored.envelope.entries[0]) {
      throw Error("Unexpected persisted envelope format");
    }
    await k.ownerKeys.add({ label: "Browser key" });
    const [, second] = await k.ownerKeys.list();
    const mfid = (await k.info()).mfid;
    await k.signOut();
    if ((await k.info()).label !== null) throw Error("Sign-out retained decrypted name");
    await k.authenticate();
    const phraseKeychain = await unlockLocal("passphrase", { mfid });
    try {
      password = "incorrect password";
      await phraseKeychain.rename("Rejected");
      throw Error("Wrong password accepted");
    } catch (error) { if (error.code !== "invalid-input") throw error; }
    password = passphrase.password;
    await phraseKeychain.ownerKeys.remove(second.id);
    await phraseKeychain.rename("Only passphrase");
    const reopened = await load();
    await reopened.authenticate();
    if ((await reopened.info()).label !== "Only passphrase" || (await reopened.ownerKeys.list()).length !== 1) throw Error("Passphrase lifecycle failed");
    if (purposes.join(",") !== "add-owner,open,rename,remove-owner,rename,open") {
      throw Error("Unexpected Passphrase approval sequence: " + purposes.join(","));
    }
  });

  await t.test("retires the old worker without deleting local identities or unrelated caches", async () => {
    serveLegacyWorker = true;
    const migrationContext = await browser.newContext();
    const legacyPage = await migrationContext.newPage();
    await legacyPage.goto(demoUrl);
    const passphrase = { email: "owner@example.test", password: "violet harbor lantern maple" };
    const mfid = await legacyPage.evaluate(async input => {
      const { create } = await import("./local-keychain.js");
      const keychain = await create({ label: "Existing Keychain", passphrase: input });
      const cache = await caches.open("unrelated-cache");
      await cache.put("/unrelated", new Response("Keep this"));
      await navigator.serviceWorker.register("./sw.js");
      return (await keychain.info()).mfid;
    }, passphrase);
    await legacyPage.waitForFunction(() => !!navigator.serviceWorker.controller);
    await assert.rejects(legacyPage.reload(), /net::ERR_FAILED/);
    await legacyPage.close();

    serveLegacyWorker = false;
    const migrationPage = await migrationContext.newPage();
    await migrationPage.goto(demoUrl + "?recover=1");
    await migrationPage.waitForFunction(async () => (await navigator.serviceWorker.getRegistrations()).length === 0);
    assert.equal((await migrationPage.goto(demoUrl)).status(), 200);
    assert.deepEqual(await migrationPage.evaluate(() => caches.keys()), ["unrelated-cache"]);
    const result = await migrationPage.evaluate(async ({ mfid, passphrase }) => {
      const { load, setPrompts } = await import("./local-keychain.js");
      setPrompts({ authorize: async () => passphrase });
      const keychain = await load(mfid);
      await keychain.authenticate();
      return keychain.info();
    }, { mfid, passphrase });
    assert.equal(result.mfid, mfid);
    assert.equal(result.label, "Existing Keychain");
    await migrationContext.close();
  });
});
