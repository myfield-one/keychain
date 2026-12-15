# MyField Keychain

MyField Keychain is a runnable reference implementation of the core Keychain
management flows in the hosted MyField service. It will cover more features as
those features and their underlying protocols stabilize.

For a project overview and links to related repositories, see the
[MyField project repository](https://github.com/myfield-one/myfield).

The demo runs entirely in your browser without a backend. Create and unlock
MFID v1 Keychains with a Passkey or Passphrase and manage Owner Keys. Keychain
records are stored locally in IndexedDB.

[Try the Keychain demo](https://demo-keychain-myfield.pages.dev/).

Explore the full MyField service at [myfield.one](https://myfield.one/).

## Run the demo

Install Node.js 22 or later and Python 3, then run these commands from the
repository root.

```sh
npm ci
npm run build
npm run serve -- 8000
```

Open [localhost:8000](http://localhost:8000). Once the page loads, Keychain
operations run in your browser. Reloading the page requires access to the
server. The [demo source](examples/local-keychain/app.js) shows how to use the
browser API.

## Browser requirements

- Use a secure context with IndexedDB. Use `localhost` for development and a
  dedicated HTTPS origin when hosting the demo.
- Passkey Owners require an authenticator that supports ES256, user verification
  and the WebAuthn PRF extension. The demo uses the exact hostname as the
  Passkey RP ID.
- Local records stay with their browser origin. Opening the demo on another
  origin gives it separate storage. Clearing site data on the original origin
  deletes its local Keychains.

## Verify

Run `npm test` with Google Chrome installed, or set `CHROME_BIN` to a Chromium
executable. Run `npm run test:package` to verify the library package.

## License

[Apache-2.0](LICENSE). See [NOTICE](NOTICE) for source attribution and bundled
dependencies.
