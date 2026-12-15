import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtempSync, writeFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
const cwd = mkdtempSync(join(tmpdir(), "keychain-consumer-"));
try {
  const output = execFileSync("npm", ["pack", "--json", "--silent", "--pack-destination", cwd],
    { encoding: "utf8" });
  const [{ filename, files }] = JSON.parse(output);
  const paths = new Set(files.map(file => file.path));
  for (const required of ["dist/local-keychain.js", "dist/types/index.d.ts", "LICENSE", "NOTICE", "LICENSE.noble-hashes"]) {
    assert.ok(paths.has(required), `Missing package file: ${required}`);
  }
  for (const demoFile of ["dist/index.html", "dist/app.js", "dist/sw.js"]) {
    assert.ok(!paths.has(demoFile), `Demo file included in package: ${demoFile}`);
  }
  writeFileSync(join(cwd,"package.json"), '{"private":true,"type":"module"}');
  execFileSync("npm", ["install","--ignore-scripts","--no-audit","--no-fund","./"+filename], { cwd });
  writeFileSync(join(cwd, "consumer.ts"), `
import { create, load, setPrompts, unlockLocal, API_VERSION, type Keychain } from "@myfield/keychain";
export const version: 1 = API_VERSION;
export async function example(): Promise<Keychain> {
  setPrompts({ async authorize() { return {}; } });
  const keychain = await load() ?? await create({ label: "First" });
  await keychain.authenticate(undefined, { signal: new AbortController().signal });
  const { mfid } = await keychain.info();
  const [owner] = await keychain.ownerKeys.list();
  const label: string = owner.label;
  await keychain.ownerKeys.add({ label: label + " second" }, { beforeOwnerApproval() {} });
  await keychain.signOut();
  return unlockLocal("passkey", { mfid });
}
`);
  execFileSync(resolve("node_modules/.bin/tsc"), ["--strict","--noEmit","--module","nodenext","--target","es2022","consumer.ts"], {cwd,stdio:"inherit"});
  execFileSync(process.execPath, ["--input-type=module","-e",'import { API_VERSION } from "@myfield/keychain"; if(API_VERSION!==1) throw Error("API version");'], {cwd});
} finally {
  rmSync(cwd,{recursive:true,force:true});
}
