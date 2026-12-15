import { create, load, setPrompts, unlockLocal } from "./local-keychain.js";

const el = id => document.getElementById(id);
const names = ["Cedar", "Maple", "Willow", "Aspen", "Birch"];
const cacheKey = "keychain-demo:recent";
let keychain;
let recent;
try {
  const value = JSON.parse(localStorage.getItem(cacheKey));
  if (/^[a-f0-9]{32}$/.test(value?.mfid) && typeof value.label === "string") recent = value;
} catch {}

let mode = recent ? "current" : "choose";
let busy;
function icon(name) {
  const image = document.createElementNS("http://www.w3.org/2000/svg", "svg");
  image.setAttribute("aria-hidden", "true");
  image.setAttribute("fill", "none");
  image.setAttribute("stroke", "currentColor");
  image.setAttribute("stroke-width", "1.7");
  const use = document.createElementNS(image.namespaceURI, "use");
  use.setAttribute("href", "#" + name + "-icon");
  image.append(use);
  return image;
}

function button(id, name, text) {
  el(id).replaceChildren(icon(name), text);
}

function shuffle() {
  const choices = names.filter(name => name !== el("label").value);
  el("label").value = choices[Math.floor(Math.random() * choices.length)];
}

function entry(next) {
  mode = next;
  const current = mode === "current";
  const creating = mode === "create";
  el("entry").hidden = false;
  el("workspace").hidden = true;
  el("entryStatus").textContent = "";
  el("card").className = "card " + mode;
  el("title").textContent = current ? "" : creating ? "Create new Keychain" : "Use existing Keychain";
  el("label").required = creating;
  el("nameRow").hidden = !creating;
  el("recent").hidden = el("open").hidden = !current;
  el("passphrase").hidden = el("passkey").hidden = current;
  el("recentName").textContent = el("recentName").title = recent?.label ?? "";
  el("recentTail").textContent = recent ? recent.mfid.slice(-4) : "";
  button("passkey", "passkey", creating ? "Create with Passkey" : "Unlock with Passkey");
  button("passphrase", "key", creating ? "Create with Passphrase" : "Unlock with Passphrase");
  el("back").hidden = !recent && mode === "choose";
  el("back").textContent = current ? "Use existing Keychain" : "Back";
  el("alternate").textContent = creating ? "Use existing Keychain" : "Create new Keychain";
}

async function manage() {
  const keys = await keychain.ownerKeys.list();
  recent = await keychain.info();
  try { localStorage.setItem(cacheKey, JSON.stringify(recent)); } catch {}
  el("entry").hidden = true;
  el("workspace").hidden = false;
  el("name").textContent = el("sidebarName").textContent = recent.label;
  el("addPhrase").hidden = keys.some(key => key.kind === "passphrase");
  el("owners").replaceChildren(...keys.map(key => {
    const row = document.createElement("button");
    row.className = "owner";
    const passphrase = key.kind === "passphrase";
    const detail = document.createElement("small");
    detail.textContent = (passphrase ? "Passphrase" : "Passkey") + (key.current ? " · Current key" : "");
    row.append(icon(passphrase ? "key" : "passkey"), key.label ?? "Owner key", detail);
    row.onclick = () => run(async options => {
      if (key.current) {
        await dialog({ title: "Current Owner key", description: "This is your current Owner key.", submit: "Done" });
      } else if (await dialog({ title: passphrase ? "Remove Passphrase" : "Remove Owner key",
        description: "Confirm this change with your current Owner key.", submit: "Remove" })) {
        await keychain.ownerKeys.remove(key.id, options);
      }
    });
    return row;
  }));
}

function dialog({ title, description = "", draft, phrase = false, submit = "Confirm" }) {
  const modal = el("action");
  el("dialogTitle").textContent = title;
  el("description").textContent = description;
  el("description").hidden = !description;
  el("draftRow").hidden = draft === undefined;
  el("draft").required = draft !== undefined;
  el("draft").value = draft ?? "";
  el("emailRow").hidden = el("passwordRow").hidden = !phrase;
  el("email").required = el("password").required = phrase;
  el("submit").textContent = submit;
  modal.returnValue = "";
  modal.showModal();
  return new Promise(resolve => modal.addEventListener("close", () => {
    const value = phrase ? { email: el("email").value, password: el("password").value }
      : draft !== undefined ? el("draft").value.trim() : true;
    el("password").value = "";
    resolve(modal.returnValue === "ok" ? value : null);
  }, { once: true }));
}

setPrompts({
  async authorize(request) {
    const title = request.purpose === "open" && mode === "choose"
      ? "Unlock with Passphrase" : "Verify with Passphrase";
    return await dialog({ title, phrase: true }) ?? {};
  },
});

async function run(action) {
  if (busy) return;
  const status = el(el("workspace").hidden ? "entryStatus" : "manageStatus");
  status.textContent = "";
  busy = new AbortController();
  const cancel = el("cancel");
  cancel.hidden = false;
  try {
    await action({ signal: busy.signal });
    if (keychain) await manage();
  } catch (error) {
    status.textContent = error.message;
  } finally {
    busy = null;
    cancel.hidden = true;
  }
}

el("cancel").onclick = () => busy?.abort();
el("alternate").onclick = () => {
  if (busy) return;
  if (mode === "create") entry("choose");
  else { shuffle(); entry("create"); }
};
el("back").onclick = () => { if (!busy) entry(mode === "current" || !recent ? "choose" : "current"); };
el("shuffle").onclick = shuffle;
el("open").onclick = () => run(async options => {
  const stored = await load(recent.mfid);
  if (!stored) throw new Error("This Keychain is no longer stored in this browser.");
  await stored.authenticate(undefined, options);
  keychain = stored;
});

function start(kind) {
  run(async options => {
    if (mode === "choose") {
      keychain = await unlockLocal(kind, options);
      return;
    }
    const label = el("label").value.trim();
    if (!label) throw new Error("Enter a Keychain name");
    const passphrase = kind === "passphrase" ? await dialog({ title: "Create with Passphrase", phrase: true, submit: "Create" }) : null;
    if (kind === "passphrase" && !passphrase) return;
    keychain = await create(passphrase ? { label, passphrase } : { label }, { ...options, additional: true });
  });
}
el("passkey").onclick = () => start("passkey");
el("passphrase").onclick = () => start("passphrase");
el("rename").onclick = () => run(async options => {
  const label = await dialog({ title: "Rename Keychain", draft: (await keychain.info()).label,
    description: "Confirm this change with your current Owner key." });
  if (label) await keychain.rename(label, options);
});
el("add").onclick = () => run(async options => {
  const label = await dialog({ title: "Add Passkey", draft: "",
    description: "Confirm this change with your current Owner key." });
  if (label) await keychain.ownerKeys.add({ label }, options);
});
el("addPhrase").onclick = () => run(async options => {
  const passphrase = await dialog({ title: "Add Passphrase", phrase: true,
    description: "Confirm this change with your current Owner key." });
  if (passphrase) await keychain.ownerKeys.add({ passphrase }, options);
});
el("lock").onclick = async () => {
  if (busy) return;
  await keychain.signOut();
  keychain = null;
  el("manageStatus").textContent = "";
  entry(recent ? "current" : "choose");
};
el("recentIcon").append(icon("lock"));
button("open", "lock", "Open Keychain");
button("add", "passkey", "Add Passkey");
button("addPhrase", "key", "Add Passphrase");
entry(mode);
