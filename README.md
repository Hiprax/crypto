# @hiprax/crypto

🔐 **High-security encryption/decryption library** using AES-256-GCM and Argon2id, for **Node.js and the browser**, with full TypeScript support.

[![CI](https://github.com/Hiprax/crypto/actions/workflows/ci.yml/badge.svg)](https://github.com/Hiprax/crypto/actions/workflows/ci.yml)
[![codecov](https://codecov.io/gh/Hiprax/crypto/branch/main/graph/badge.svg)](https://codecov.io/gh/Hiprax/crypto)
[![CodeQL](https://github.com/Hiprax/crypto/actions/workflows/codeql.yml/badge.svg)](https://github.com/Hiprax/crypto/actions/workflows/codeql.yml)
[![npm provenance](https://img.shields.io/badge/npm-provenance-brightgreen?logo=npm&logoColor=white)](https://www.npmjs.com/package/@hiprax/crypto)
[![Post-Quantum Ready](https://img.shields.io/badge/post--quantum-ready-blueviolet)](#-post-quantum-security)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)
[![npm version](https://img.shields.io/npm/v/@hiprax/crypto)](https://www.npmjs.com/package/@hiprax/crypto)
[![TypeScript](https://img.shields.io/badge/TypeScript-6.0.3-blue.svg)](https://www.typescriptlang.org/)
[![Node.js](https://img.shields.io/badge/Node.js-22+-green.svg)](https://nodejs.org/)

---

## Contents

|                     |                                                                                                                                                                                                                                                                                                                                                                                 |
| ------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **Getting started** | [Features](#-features) · [Installation](#-installation) · [Module system](#module-system) · [Argon2 providers](#argon2-providers-native-node-built-in-wasm) · [Browser build](#browser-build) · [CommonJS interop](#commonjs-interop) · [Quick Start](#-quick-start)                                                                                                            |
| **Reference**       | [API Reference](#-api-reference) · [Constructor options](#constructor) · [Methods](#methods) · [Types and enums](#types-and-enums) · [Utility functions](#utility-functions) · [Wire-format and codec exports](#wire-format-and-codec-exports) · [Full export surface](#full-export-surface-at-a-glance)                                                                        |
| **Runtimes**        | [Isomorphic API & browser support](#-isomorphic-api--browser-support) · [Cross-runtime interop](#cross-runtime-interop) · [Browser Argon2id profile](#browser-argon2id-profile-32-mib-default-and-the-128-mib-decrypt-caveat) · [CSP for WASM](#content-security-policy-wasm) · [Node-only methods in the browser](#node-only-methods-throw-in-the-browser)                     |
| **Formats**         | [Ciphertext format (v1)](#ciphertext-format-v1) · [Key-committing format (v3)](#key-committing-format-v3) · [Container mode (v2)](#-container-mode-v2-envelope) · [Container format (v2)](#container-format-v2) · [Telling the formats apart](#telling-the-formats-apart) · [One ciphertext, many strings](#one-ciphertext-many-strings)                                                                                                                                                                 |
| **Configuration**   | [Sync vs async](#asynchronous-vs-synchronous-operations) · [Progress callbacks](#progress-callbacks-for-file-ops) · [Security levels](#security-levels) · [Password requirements](#password-requirements)                                                                                                                                                                       |
| **Security**        | [Security features](#-security-features) · [Input validation](#input-validation) · [Decrypting untrusted ciphertext](#decrypting-untrusted-ciphertext) · [Key commitment](#aes-gcm-is-not-key-committing) · [(key, IV) reuse boundary](#aes-gcm-key-iv-reuse--security-boundary-for-the-low-level-api) · [Post-quantum security](#-post-quantum-security) · [Threat model](#-threat-model) · [SECURITY.md](SECURITY.md) |
| **Errors**          | [Error handling](#-error-handling) · [Error types](#error-types) · [The original error](#the-original-error-cause) · [AES-GCM size limit](#the-aes-gcm-per-invocation-size-limit) · [Container error codes](#container-error-codes)                                                                                                                                                                                               |
| **Project**         | [Testing](#-testing) · [Remote test execution guide](#remote-test-execution-guide) · [Benchmarks](#-benchmarks) · [Development](#-development) · [Contributing](#-contributing) · [Changelog](CHANGELOG.md) · [License](#-license)                                                                                                                                                                                                            |

---

## ✨ Features

- 🔐 **AES-256-GCM** authenticated encryption
- 🔑 **Argon2id** memory-hard key derivation
- 🌐 **Isomorphic (Node + browser)** — the same `encryptBytes` / `decryptBytes` / `encryptText` / `decryptText` run in Node and the browser over **one** wire format, so a ciphertext produced in one runtime decrypts in the other ([details](#-isomorphic-api--browser-support))
- 🔮 **Post-quantum resistant by design** — symmetric-only cryptography, nothing for Shor's algorithm to break ([proofs](#-post-quantum-security))
- 📁 **Streaming file encryption AND decryption** (bounded memory regardless of file size). The output is written to a temp file and renamed into place once it is complete; [Output files](#output-files) has the exact rules, what a crash can leave behind and how Windows differs
- 📦 **Container mode** — an optional authenticated v2 envelope with confidential metadata (filename/mime) and an embedded, re-verified plaintext hash ([details](#-container-mode-v2-envelope))
- 🛡️ **Memory-safe** operations with secure clearing
- ✅ **Password** rules, and a score with detailed feedback
- 🔄 **Cross-platform** compatibility
- 📝 **Full TypeScript** support with strict typing
- 🧪 **Comprehensive testing** — 4,652 tests: 4,586 in the Node suite (53 files, Jest) plus 66 in a real headless Chromium (Vitest Browser Mode), behind a one-way coverage ratchet (98% statements / 94% branches / 98% functions / 98% lines)
- 🚀 **Modern ES modules** with tree-shaking support
- 🔒 **Security-focused** with constant-time comparisons
- 🔑 **Default passphrase** support for simplified usage

## 📦 Installation

```bash
npm install @hiprax/crypto
```

Install it from the npm registry, as above. An installation from a git URL (`npm install github:Hiprax/crypto`) also downloads this repository's development dependencies and runs its build on your machine, because the repository holds no compiled code. It also has no registry signature and no provenance attestation to check.

### Module system

This package is **ESM-only** (`"type": "module"`). It is not shipped with a CommonJS build because Node.js ESM consumers (the package minimum is Node 22) can use it directly via `import`, and CJS consumers can still load it via dynamic `import()`. See the [CommonJS interop](#commonjs-interop) section below.

The main entry (`.`) is an **[isomorphic](#-isomorphic-api--browser-support)** conditional export: Node resolves the Node build (`dist/index.js`) and browser bundlers resolve a separate, `node:`-free browser build (`dist/index.browser.js`). The `browser` build ships the same in-memory async API over Web Crypto + WebAssembly Argon2id — see [Browser build](#browser-build) and [Isomorphic API & Browser Support](#-isomorphic-api--browser-support).

**Other runtimes are not tested.** The tests run on Node.js (22, 24 and 26) and, for the browser build, in Chromium. Which build another tool takes depends on the `exports` conditions it sets: Deno and Bun, when they run your program, take the Node build through the `node` condition, while Wrangler, the bundler for Cloudflare Workers, selects the browser build. That a tool finds a build does not mean that the build works there, so test everything you use before you rely on Deno, Bun or an edge platform.

### Argon2 providers (native, Node built-in, WASM)

The async key-derivation paths (`encryptText`, `decryptText`, `encryptFile`, `decryptFile`, `deriveKey`) use Argon2id — the gold standard for password hashing. **Three** providers are supported and tried in order:

1. **Native [`argon2`](https://www.npmjs.com/package/argon2)** — fastest, but requires a working C++ toolchain (Python + node-gyp) at install time on platforms without a prebuilt binary. Declared as an **optional dependency**.
2. **Node's own `crypto.argon2`** — built into the runtime from **Node 24.7.0** onward. Nothing to install: no compiler, no WebAssembly package, no dependency of any kind. Like the native addon, it runs the derivation off the event loop.
3. **WASM [`hash-wasm`](https://www.npmjs.com/package/hash-wasm)** — pure WebAssembly, zero native deps, works everywhere Node.js runs, including Node 22, where there is no built-in. Declared as an **optional dependency**. It is also the provider the [browser build](#browser-build) uses unconditionally, because Web Crypto has no Argon2id. **Unlike the other two it computes synchronously on the calling thread, so in Node it blocks the event loop for the whole derivation** — see [Which provider answered, and why it matters](#which-provider-answered-and-why-it-matters) before using it to serve untrusted traffic.

> [!WARNING]
> **The async API is non-blocking on two of the three providers, not all three.** Measured on Node v24.19.0 at the default 128 MiB profile, with a 5 ms timer probing event-loop liveness: the native addon fired **76 of ~78** expected ticks and the built-in **85 of ~86**, while `hash-wasm` fired **0 of ~138** during a 694 ms derivation. At this library's own Node decrypt-budget ceiling a single `hash-wasm` derivation blocked for **6,309 ms**. Confirmed on Node v22.23.2 too (609 ms, 0 of ~121 ticks). Because both native packages are *optional* and a failed native build does not fail an `npm install`, a deployment can land on the blocking provider silently. Check with [`getArgon2Provider()`](#which-provider-answered-and-why-it-matters).

All three implement the same RFC 9106 Argon2id reference and derive **bit-identical** keys for the same `(password, salt, memoryCost, timeCost, parallelism, hashLength)` tuple — verified across nine parameter sets at development time, including the `memoryCost === 8 * parallelism` floor and memory values that are not a multiple of `4 * parallelism` (all three apply the same rounding). Six `(memoryCost, timeCost, parallelism)` tuples are pinned as regression tests in `src/__tests__/argon2-provider-parity.test.ts`, each checked against every provider the host has — all three where the native addon built and the runtime is Node >= 24.7, and never fewer than two, since one implementation cannot evidence a parity claim: the known-answer vector `(4096, 2, 1)`, plus `(8, 2, 1)`, `(9, 2, 1)`, `(100, 2, 7)`, `(8, 1, 1)` and `(4096, 1, 1)`. Exactly two of the six — the known-answer vector and `(8, 1, 1)` — are literally among the nine; the other four are neighbours chosen to reach the same corners, including a `timeCost` of 1, which `@types/node` declares out of range and which this library nonetheless permits and produces. (`parallelism` carries the identical wording and matters more, since `p = 1` is the default in essentially every ciphertext this library has produced; the known-answer vector and four of the five other tuples pin it.) A seventh case re-runs the known-answer tuple with a multi-byte, non-ASCII password in both NFC and NFD, which is what pins that the three providers agree on how a JavaScript string becomes bytes; an ASCII vector cannot say that, because ASCII is byte-identical under every plausible encoding. The remaining seven development probes are one-off checks recorded in no committed test. A v1 ciphertext produced under any one provider therefore round-trips under any other, and which provider answers is a performance and packaging question rather than a compatibility one. There is deliberately **no way to select one**, because all three derive the same key and a switch would only pick a slower one. That framing was incomplete before v1.9.0 and is worth stating precisely: the providers are interchangeable for *correctness*, but not for *threading*. Two derive off the event loop and one does not, which is a behavioural difference rather than a performance one. The answer is not a selection flag, which would let a caller pick a provider their host does not actually have; it is `getArgon2Provider()`, which reports the one that answered so a service can refuse to start on it.

Measured cost per derivation at the library's default 128 MiB / `t=3` / `p=1` profile, five runs each on the maintainer's Linux machine (Node v24.19.0) on **2026-09-21**: native **343 ms**, Node built-in **403 ms**, `hash-wasm` **597 ms**. Treat those as an order of magnitude rather than a budget. A single Argon2id derivation is not a stable constant, and this repository records more than one figure for the same operation — an earlier session on the same machine measured ~357 ms native against ~631 ms WASM on 2026-09-10, and [`bench/README.md`](bench/README.md) cites 395 ms — so budget for a wider spread on weaker hardware and run `npm run bench` for a number from your own host. To check the bit-identical claim yourself, hash the same tuple through each provider and compare the bytes — that is what `src/__tests__/argon2-provider-parity.test.ts` does. (`bench/kdf.mjs` will not tell you: it times whichever provider the chain resolves, it does not compare them.)

**On Node >= 24.7.0 the async API needs no optional dependency at all.** `npm i @hiprax/crypto --omit=optional` installs nothing but the package itself, and `encryptText` / `decryptText` / `encryptFile` / `decryptFile` / `deriveKey` still work, because the runtime supplies Argon2id. On **Node 22** — the package minimum, in Maintenance LTS until 2027-04-30 — there is no built-in, so one of the two optional packages is required for any async path; the synchronous PBKDF2 methods need neither on any version.

The library tries native first (highest performance), then the runtime's built-in, then WASM. If **all three** are unavailable, async encryption throws `CryptoError(MEMORY_ERROR, 'ARGON2_NOT_AVAILABLE')` with the message:

```text
argon2 native module unavailable. Install build tools (Python + node-gyp), or run on Node >= 24.7.0 (whose built-in `crypto.argon2` needs no install at all), or install the optional `hash-wasm` package for a pure-WASM Argon2id fallback (slower than native but works everywhere). Alternatively, use *Sync methods (PBKDF2). Native error: <msg>. Node built-in error: <msg>. WASM error: <msg>.
```

(the trailing `Native error: … Node built-in error: … WASM error: …` carries the concrete failure reason from each link of the chain, so "not installed" stays distinguishable from "installed but broken" for every one of them.)

#### Which provider answered, and why it matters

```typescript
import { getArgon2Provider } from '@hiprax/crypto/crypto-manager';

// 'native' | 'node' | 'wasm'. Forces the lazy load, so it is meaningful at boot.
if ((await getArgon2Provider()) === 'wasm') {
  throw new Error(
    'Argon2id resolved to the WASM provider, which blocks the event loop.'
  );
}
```

The three providers derive bit-identical keys, so this never affects whether a ciphertext round-trips. It affects **availability**: `hash-wasm` blocks the calling thread, so an endpoint that decrypts untrusted input on it can be stalled for seconds by a single small ciphertext, which is exactly what the async paths are supposed to prevent.

You will land on `hash-wasm` when the native addon is absent or unloadable, the runtime has no built-in `crypto.argon2` (Node below 24.7.0), and `hash-wasm` is installed. Prebuilt binaries cover `linux-x64`/`arm64`/`arm` (glibc **and** musl, so Alpine is fine), `darwin-arm64`, `freebsd-x64`/`arm64` and `win32-x64`. The gaps worth knowing: **Intel macOS (`darwin-x64`)** and `win32-arm64` have no prebuild and need a working C++ toolchain; so do `s390x`/`ppc64le`. A glibc older than the prebuild's build host fails to load. Bundlers and serverless packagers that cannot ship a `.node` binary will also fall through. None of these fails your install, because the dependency is optional.

**A short failure with one of a few known errors does not land you there.** Whichever provider loads first answers until the process ends, so the library tries the native package twice more, after 25 ms and after another 100 ms, before it goes on to the next provider. It does so if the first error has the code `EMFILE`, `ENFILE`, `EAGAIN`, `EBUSY`, `EINTR` or `ETIMEDOUT`, or begins with `No native build was found`. Where there really is no binary for your platform, this costs those 125 ms once per process, or on every call if no other provider loads either. It does not help if:

- the failure lasts longer than that, or has another reason: the next provider then answers until you restart the process;
- Node runs out of file descriptors just while it opens a `package.json` or links the binary. It then reports a missing package (Node 22), an invalid `package.json` (Node 24 and 26) or `ERR_DLOPEN_FAILED`, which look like lasting errors.

So check `getArgon2Provider()` at start-up, as above, if the provider matters to you.

Three remedies, in the order worth trying:

1. **Install a C++ toolchain** (Python + node-gyp) so the native addon builds.
2. **Run on Node >= 24.7.0**, whose built-in `crypto.argon2` needs no install at all and derives off the event loop.
3. **Move decryption into a `worker_thread`**, which keeps the main loop free whichever provider answers. This is the same recipe the [synchronous paths](#decrypting-untrusted-ciphertext) need, and it is the only one that works when you cannot change the install.

`getArgon2Provider` is exported from the `@hiprax/crypto/crypto-manager` subpath rather than the package root, because the root entry's surface is held to a deliberate shape (it exceeds the browser entry by exactly the Node-only file helpers) and this symbol is Node-only for a different reason.

To recover from an "all three unavailable" error, do any of the following — they are listed in the chain's own order, which is also fastest-first:

1. Install build tools and reinstall so `argon2`'s `node-gyp` step succeeds (best performance), **or**
2. Run on **Node >= 24.7.0**, where `crypto.argon2` is part of the runtime — the only option on this list that installs nothing, **or**
3. Install `hash-wasm` explicitly: `npm install hash-wasm` (no build tools needed; transparent fallback once installed), **or**
4. Use the synchronous methods (`encryptTextSync`, `decryptTextSync`, `encryptFileSync`, `decryptFileSync`, `deriveKeySync`) which use PBKDF2-HMAC-SHA256 and have no Argon2id provider dependency at all. Note that PBKDF2 is materially weaker than Argon2id against GPU/ASIC adversaries — prefer (1), (2) or (3) for new ciphertexts.

Note: the provider that loads first is kept for the lifetime of the process, also if it is a slower one that answered because the native package failed (see [above](#which-provider-answered-and-why-it-matters)). If **all three** fail, nothing is kept: the next call goes through the whole chain again. A package that you install or make readable meanwhile is then found within the same process. One that threw an error while Node ran its code is not run again by Node, except that the native package gets its two further tries on every call, if its error is one of those listed above.

### Browser build

`@hiprax/crypto` is **isomorphic**: the `.` entry is a conditional export, so a browser bundler (webpack 5, Vite/Rollup, esbuild, Next.js) automatically resolves the separate browser build (`dist/index.browser.js`) while Node resolves the Node build (`dist/index.js`). The browser build's import graph contains **zero `node:` builtins** and references no `Buffer`/`process` global, so nothing like `node:crypto`/`node:fs`/`node:stream` is ever dragged into your bundle. Three complementary static gates enforce this continuously (in CI and at publish), and they cover three disjoint defect classes:

- `npm run check:browser` — an esbuild `platform:'browser'` bundle of the browser entry; fails on any `node:` specifier reaching the browser graph.
- The ESLint `no-restricted-globals` (`Buffer`/`process`) + `no-restricted-imports` (`node:*`) override on the isomorphic source files — catches a bare `Buffer`/`process` **value** that esbuild cannot see, because a bundle succeeds and then `ReferenceError`s at runtime.
- `npm run check:types:browser` — type-checks a throwaway browser-only consumer against the built `dist/`, resolved through the package's `browser` export condition with `"types": []` and `"skipLibCheck": false`. This is the only gate that can see a **type-position** Node reference: `no-restricted-globals` does not fire on `interface X { y: Buffer }` (it inspects value references only), and esbuild erases types before it ever sees them. A Node type reaching `dist/index.browser.d.ts` — or anything it re-exports — now fails the build instead of reaching your project as a `Cannot find name 'Buffer'` error.

```bash
# The browser build needs the WASM Argon2id provider (Web Crypto has no Argon2id):
npm install @hiprax/crypto hash-wasm
```

```ts
// In a browser (or any bundler that sets the "browser" condition):
import { CryptoManager } from '@hiprax/crypto';

const cm = new CryptoManager(); // Web Crypto + hash-wasm Argon2id, 32 MiB default
// `password` is what the user has typed. Code for a browser is public, so never
// put a password into it, not through a build variable either.
const ct = await cm.encryptText('secret', password);
const back = await cm.decryptText(ct, password);
```

Requirements and behavioral differences from Node — the **32 MiB browser Argon2id default**, the **secure-context** requirement, the **CSP `'wasm-unsafe-eval'`** one-liner, the browser **memory-hygiene** caveats, and the Node-only methods that **throw `UNSUPPORTED_IN_BROWSER`** — are all covered under [Isomorphic API & Browser Support](#-isomorphic-api--browser-support). The `./crypto-manager` and `./utils` subpath exports remain **Node-only** (they pull in `node:fs`/`node:path`); import from the package root (`@hiprax/crypto`) in browser code.

### CommonJS interop

`@hiprax/crypto` is ESM-only. The `package.json` `exports` map has no `require` entry in any condition — the `.` entry resolves in JSON source order `browser → node → default`, and each of those branches nests its own `types` + `default` (so a browser bundler resolves `dist/index.browser.js` with the matching `dist/index.browser.d.ts`, while Node resolves `dist/index.js` with `dist/index.d.ts`); none of the branches is a `require` target. The supported and portable interop for CommonJS callers is a dynamic `import()` from an `async` function — it is the only pattern the test suite verifies:

```js
// my-cjs-file.cjs
async function main() {
  const { CryptoManager } = await import('@hiprax/crypto');
  const password = process.env.APP_PASSWORD;
  if (!password) throw new Error('APP_PASSWORD is not set');

  const cm = new CryptoManager();
  const ciphertext = await cm.encryptText('hello', password);
  console.log(ciphertext);
}
main();
```

On Node 22+ (the package minimum) a plain `require('@hiprax/crypto')` call may actually **succeed** via Node's built-in `require(esm)` path (enabled by default for ESM files with no top-level `await`). Do not rely on this: the behavior is undocumented as a stable API, the `require` path is untested by this library, and earlier minor releases of Node 22 may differ. `await import()` is the supported path.

If you need pure-CJS interop, the recommended path is to migrate the calling module to ESM (`"type": "module"` or `.mjs`).

## 🚀 Quick Start

**Never write a password into your source code.** The examples below read it from an environment variable. In your application it can also come from a secret store or from the user. Check that it is there, as the examples do: a variable that is not set is `undefined`, and a manager with a default passphrase would then use that one.

**If you decrypt input that others can send you, with a passphrase your service holds**, follow the [deployment rule](#deployment-rule-a-held-passphrase-facing-untrusted-input). The examples here do not set the limits that such a service needs.

### Basic Usage

#### Text: asynchronous operations (recommended)

```typescript
import { CryptoManager } from '@hiprax/crypto';

const password = process.env.APP_PASSWORD;
if (!password) throw new Error('APP_PASSWORD is not set');

const crypto = new CryptoManager();

// Encrypt text
const encrypted = await crypto.encryptText('Hello World', password);
console.log('Encrypted:', encrypted);

// Decrypt text
const decrypted = await crypto.decryptText(encrypted, password);
console.log('Decrypted:', decrypted);
```

#### Text: synchronous operations

For scenarios where you need synchronous operations (note: uses PBKDF2 instead of Argon2id for key derivation):

```typescript
import { CryptoManager } from '@hiprax/crypto';

const password = process.env.APP_PASSWORD;
if (!password) throw new Error('APP_PASSWORD is not set');

const crypto = new CryptoManager();

// Encrypt text synchronously
const encrypted = crypto.encryptTextSync('Hello World', password);
console.log('Encrypted:', encrypted);

// Decrypt text synchronously
const decrypted = crypto.decryptTextSync(encrypted, password);
console.log('Decrypted:', decrypted);
```

### Using Default Passphrase

You can set a default passphrase when creating the CryptoManager instance, which allows you to encrypt and decrypt without specifying a password each time:

```typescript
import { CryptoManager } from '@hiprax/crypto';

const passphrase = process.env.APP_PASSPHRASE;
if (!passphrase) throw new Error('APP_PASSPHRASE is not set');

// Create instance with default passphrase
const crypto = new CryptoManager({ defaultPassphrase: passphrase });

// Encrypt text without specifying password
const encrypted = await crypto.encryptText('Hello World');
console.log('Encrypted:', encrypted);

// Decrypt text without specifying password
const decrypted = await crypto.decryptText(encrypted);
console.log('Decrypted:', decrypted);

// You can still override with another password
const archivePassword = process.env.ARCHIVE_PASSWORD;
if (!archivePassword) throw new Error('ARCHIVE_PASSWORD is not set');
const encryptedWithCustom = await crypto.encryptText(
  'Hello World',
  archivePassword
);
```

**Only an absent password selects the default.** Omit the argument, or pass `undefined`. Any other value is taken as the password you meant, and an unusable one (`''`, `null`, `0`, `false` or any other non-string) is refused with `CryptoError(INVALID_INPUT, 'INVALID_PASSWORD')`, before any key is derived or any file is written. This holds for every encrypt and decrypt method that takes a password.

```typescript
await crypto.decryptText(encrypted); // uses the default passphrase
await crypto.decryptText(encrypted, undefined); // the same
await crypto.decryptText(encrypted, ''); // throws INVALID_PASSWORD
```

> **Do not pass caller-supplied passwords to a manager that holds a default.** A missing value still arrives as `undefined`: for a request body without a `password` property, `crypto.decryptText(blob, body.password)` is the same call as `crypto.decryptText(blob)`, so it uses your passphrase and returns the plaintext. The library cannot tell the two apart. Use two managers: one with the `defaultPassphrase` for your own data, and one without it for passwords that come from outside, which refuses a missing password as well as an empty one.

**Upgrading from v1.9.1 or earlier.** Those versions silently used the default passphrase for an explicit `''`, `null` or other falsy value.

- If you passed one to mean "use the default", omit the argument. Where another argument follows the password (`progress` in the four file methods, `meta` in `encryptContainer`), pass `undefined` in its place: `crypto.encryptFile(input, output, undefined, onProgress)`.
- Data encrypted that way was sealed under the default passphrase, not under an empty password. It still decrypts when you omit the argument.

> **Memory-retention caveat.** Configuring `defaultPassphrase` keeps the password resident as a regular V8 string for the full lifetime of the `CryptoManager` instance — and beyond, until V8's garbage collector reclaims any internal copies the engine made along the way (interning, deopt paths, etc.). The library cannot scrub V8 strings; `secureClear` only zero-fills byte arrays (`Uint8Array`, `Buffer` included). For long-lived processes that handle sensitive data, **prefer passing the password explicitly to each encrypt/decrypt call**: that bounds the password's V8-string lifetime to the call frame instead of the manager. The convenience of `defaultPassphrase` is appropriate for short-lived scripts, CLI tools, or scopes where the password's residency in process memory is not part of your threat model. See the [Threat Model](#-threat-model) section below for the broader memory-hygiene picture.

### File Encryption

#### Asynchronous File Operations (Recommended)

```typescript
import { CryptoManager } from '@hiprax/crypto';

const password = process.env.APP_PASSWORD;
if (!password) throw new Error('APP_PASSWORD is not set');

const crypto = new CryptoManager();

// Encrypt file
await crypto.encryptFile('input.txt', 'output.enc', password);

// Decrypt file
await crypto.decryptFile('output.enc', 'decrypted.txt', password);
```

#### Synchronous File Operations

For scenarios where you need synchronous file operations (note: uses PBKDF2 instead of Argon2id for key derivation):

```typescript
import { CryptoManager } from '@hiprax/crypto';

const password = process.env.APP_PASSWORD;
if (!password) throw new Error('APP_PASSWORD is not set');

const crypto = new CryptoManager();

// Encrypt file synchronously
crypto.encryptFileSync('input.txt', 'output.enc', password);

// Decrypt file synchronously
crypto.decryptFileSync('output.enc', 'decrypted.txt', password);
```

### File Encryption with Default Passphrase

#### Files with a default passphrase: asynchronous

```typescript
import { CryptoManager } from '@hiprax/crypto';

const passphrase = process.env.APP_PASSPHRASE;
if (!passphrase) throw new Error('APP_PASSPHRASE is not set');

// Create instance with default passphrase
const crypto = new CryptoManager({ defaultPassphrase: passphrase });

// Encrypt file without specifying password
await crypto.encryptFile('input.txt', 'output.enc');

// Decrypt file without specifying password
await crypto.decryptFile('output.enc', 'decrypted.txt');

// You can still override with another password
const archivePassword = process.env.ARCHIVE_PASSWORD;
if (!archivePassword) throw new Error('ARCHIVE_PASSWORD is not set');
await crypto.encryptFile('input.txt', 'output.enc', archivePassword);
```

#### Files with a default passphrase: synchronous

```typescript
import { CryptoManager } from '@hiprax/crypto';

const passphrase = process.env.APP_PASSPHRASE;
if (!passphrase) throw new Error('APP_PASSPHRASE is not set');

// Create instance with default passphrase
const crypto = new CryptoManager({ defaultPassphrase: passphrase });

// Encrypt file synchronously without specifying password
crypto.encryptFileSync('input.txt', 'output.enc');

// Decrypt file synchronously without specifying password
crypto.decryptFileSync('output.enc', 'decrypted.txt');

// You can still override with another password
const archivePassword = process.env.ARCHIVE_PASSWORD;
if (!archivePassword) throw new Error('ARCHIVE_PASSWORD is not set');
crypto.encryptFileSync('input.txt', 'output.enc', archivePassword);
```

### Custom Configuration

```typescript
import { CryptoManager } from '@hiprax/crypto';

const crypto = new CryptoManager({
  memoryCost: 2 ** 19, // 512 MiB — the ULTRA tier floor
  timeCost: 4, // Higher time cost
  parallelism: 2, // Use 2 threads
  aad: 'my-app-v1', // Custom AAD
});

console.log('Security Level:', crypto.getSecurityLevel()); // 'ultra'
```

Note: in pre-1.0 development (prior to the v0.15.0 dev iteration) the ULTRA tier was `memoryCost: 2 ** 18` (256 MiB). It is `2 ** 19` (512 MiB) in v1.0.0 so the bar tracks OWASP 2026 guidance — the previous ULTRA configuration now classifies as HIGH.

## 📚 API Reference

### CryptoManager

The main class for encryption/decryption operations.

#### Constructor

```typescript
const crypto = new CryptoManager(options?: CryptoManagerOptions);
```

**Options:**

- `memoryCost` (number): Argon2 memory cost in KiB (default: **131072** — `2 ** 17`, 128 MiB, the `HIGH` tier; see [Security Levels](#security-levels)). This is deliberately **above** every configuration OWASP lists. OWASP's [Password Storage Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html) does two separate things. It **states a minimum** — "Use Argon2id with a minimum configuration of 19 MiB of memory, an iteration count of 2, and 1 degree of parallelism" — and it separately **lists five configurations** that "provide an equal level of defense, and the only difference is a trade off between CPU and RAM usage": `m=47104` (46 MiB) `t=1`, `m=19456` (19 MiB) `t=2`, `m=12288` (12 MiB) `t=3`, `m=9216` (9 MiB) `t=4`, `m=7168` (7 MiB) `t=5`, all at `p=1`. It designates none of them a "first choice" — the ordering is a CPU/RAM trade-off, not a ranking — and the lower-memory rows are not below the minimum, because each raises `t` as `m` falls. At 128 MiB the library's default carries roughly 2.8x the memory of the highest-memory entry on that list and clears the stated minimum on both axes, so it is a conservative choice rather than a quotation from it. Resource-constrained callers (mobile, embedded, low-memory containers) can opt back into the previous 64 MiB profile by passing `memoryCost: 65536` (`2 ** 16`).
- `timeCost` (number): Argon2 time cost (default: 3)
- `parallelism` (number): Argon2 parallelism (default: 1)
- `aad` (string): Custom Additional Authenticated Data (default: 'secure-crypto-tool-v2'). It must be well-formed Unicode: a lone surrogate, half of a UTF-16 pair, is refused with `INVALID_AAD`, because it would be encoded as U+FFFD and two different contexts would be the same one. For data sealed under such an `aad`, see [Passwords that are refused](#passwords-that-are-refused).
- `defaultPassphrase` (string): Default passphrase to use when the `password` argument of an encryption/decryption method is omitted or `undefined`. Any other unusable value (`''`, `null`, a non-string) is refused with `INVALID_PASSWORD` and never selects it. The constructor refuses a weak one, unless `skipPasswordValidation` is `true`, and always one of the [passwords that are refused](#passwords-that-are-refused). A manager that holds one must not receive caller-supplied passwords; see [Using Default Passphrase](#using-default-passphrase).
- `legacyMode` (`'auto' | 'strict' | 'reject'`): How to handle legacy (pre-v1) ciphertexts during decryption — `'auto'` (default) accepts them, `'strict'` rejects with `LEGACY_FORMAT_REJECTED`, `'reject'` rejects with `UNSUPPORTED_FORMAT`. It does not affect the format of new ciphertexts. See [Ciphertext Format](#ciphertext-format-v1).
- `pbkdf2Iterations` (number): PBKDF2 iteration count for sync key derivation (default: **600000** — matches OWASP 2023+ recommendation for PBKDF2-HMAC-SHA256). The chosen value is embedded in every ciphertext header produced by sync paths so it travels with the ciphertext, and decryption uses it even if you change this option later, as long as it is within the manager's [`decryptKdfLimits`](#decrypting-untrusted-ciphertext) (by default up to 2,000,000 iterations, or up to this manager's own `pbkdf2Iterations` or `legacyPbkdf2Iterations`, whichever is higher). Must be a positive integer.
- `legacyPbkdf2Iterations` (number): PBKDF2 iteration count assumed when decrypting **legacy v0** sync ciphertexts (those produced before the versioned ciphertext format and which carry no embedded iteration count). Default: 100000 — the value baked into every v0 sync ciphertext produced by versions of this library prior to 0.11.0. Override only if you have legacy data that was produced with a non-default iteration count. It does not change how v1 and v3 ciphertexts are decrypted, but a value above 2,000,000 can also raise the ceiling `maxPbkdf2Iterations` of `decryptKdfLimits` when that is left out.
- `skipPasswordValidation` (boolean): When `true`, the constructor skips strength validation of `defaultPassphrase` only (default: `false`). This does **not** disable encryption-time password validation, and does **not** disable Unicode NFC normalisation or the refusal of [certain passwords](#passwords-that-are-refused) — use it solely to construct a manager for decrypting legacy data whose password predates the current strength rules. See [Password Requirements](#password-requirements).
- `decryptKdfLimits` (object): Ceilings — and optional floors — on the KDF cost this manager will honour from a **ciphertext's own header** when decrypting. A ciphertext carries the Argon2id/PBKDF2 parameters that produced it, and those bytes are not authenticated until after a key has been derived, so they control how much work an attacker can make you do before you can reject their input. Defaults to a generous but bounded budget (Node: `maxMemoryCost: 2 ** 19` = 512 MiB, `maxTimeCost: 10`, `maxParallelism: 16`, `maxWork: 2 ** 22` KiB-passes, `maxPbkdf2Iterations: 2_000_000`; the browser build is tighter still at `2 ** 18` / `2 ** 20`). Each omitted ceiling widens to _this instance's own_ cost, so a manager can always decrypt its own output, unless you set a ceiling below that cost or a floor above it. See [Decrypting untrusted ciphertext](#decrypting-untrusted-ciphertext).
- `legacyHeaderAad` (boolean): Backward-compat shim for v1 ciphertexts produced by **v1.0.0** (default: `false`). When `true`, v1 ciphertext AAD reverts to the v1.0.0 format (just `aad`, header bytes not bound) so v1.0.0-produced ciphertexts still decrypt; the default `false` binds the header bytes into the AAD. Affects v1 ciphertexts only (v0 always uses `aad` alone). **It also applies when the manager encrypts:** what it writes as v1 has an unauthenticated header too, and a manager without the option refuses it. The reverse holds as well: a manager with the option refuses v1 data written without it. So migrate with two managers, one with the option that only decrypts and one without it that encrypts. See [Migration: v1.0.0 → v1.1.0](#migration-v100--v110).
- `strictEncoding` (boolean): When `true`, `decryptText` and `decryptTextSync` accept only the exact string that encrypting produced, and refuse any other form of it with `INVALID_BASE64URL` before deriving a key (default: `false`). Set it if your application recognises a ciphertext by its string, for example in a list of used tokens. See [One ciphertext, many strings](#one-ciphertext-many-strings).
- `keyCommitment` (boolean): When `true`, the text, bytes and file methods, async and synchronous, write the key-committing format v3 instead of v1 (default: `false`). Such a ciphertext is 32 bytes longer and opens under one password only. Containers are not affected. See [Key-committing format (v3)](#key-committing-format-v3).
- `requireKeyCommitment` (boolean): When `true`, the methods that decrypt text, bytes and files, async and synchronous, open only v3 and refuse everything else before deriving a key, normally with `KEY_COMMITMENT_REQUIRED` (default: `false`). Needs `keyCommitment: true`. **`decryptContainer` and the low-level `decryptData` do not apply it.** See [Key-committing format (v3)](#key-committing-format-v3).

**The constructor checks the options, so a misconfiguration fails at construction rather than at first use.** Each rejection is a `CryptoError` with a specific `code`. Two options are not checked: `legacyHeaderAad` and `skipPasswordValidation` are on only if they are exactly `true`, and any other value, such as the string `'true'`, counts as off. An empty `defaultPassphrase` counts as not set, for example one from an empty environment variable, and with `skipPasswordValidation: true` neither the strength nor the type of the passphrase is checked (a string is still refused if it is one of the [passwords that are refused](#passwords-that-are-refused)). In these two cases you notice an empty value, or one that is not a string, only when a call needs it, with `INVALID_PASSWORD`. Pass an object or nothing: `new CryptoManager(null)` throws a plain `TypeError`.

**A misspelled option name is refused with `UNKNOWN_OPTION`**, because the option would have no effect and nothing else would say so: a manager made with `{ keyCommitment: true, requireKeycommitment: true }` would still open v1 ciphertexts. Two kinds of mistake are noticed in the object's own keys:

- another spelling of an option name, with other upper and lower case, `-` or `_`: `strictencoding`, `LEGACY_MODE`;
- one character inserted, removed or replaced in an option name of five letters or more: `memoryCosts`.

This also holds if the right name is there as well, for example when you spread `process.env` with a `MEMORY_COST` into the options. The message names the key and the option, never the value. Only one such key is let through: the field in which a class keeps an option behind a getter, named like the option with underscores before or after it (`_memoryCost` behind `get memoryCost()`).

**Every other unknown name is ignored**, so the object may carry settings of your own. That also means some mistakes stay unnoticed: two swapped letters, two typing errors in one name, another case or a `-` or `_` together with one more mistake (`strict_encodng`), any wrong, missing or extra letter in the short name `aad` (with `aadd` the default context stays in force, and nothing separates your applications), or an argument that is not an object, such as `new CryptoManager('strict')`. TypeScript reports all of these if you write the options directly in the call. At start-up you can compare `getParameters()` (the Argon2id costs), `getLegacyMode()`, `getDecryptKdfLimits()`, `getCommitmentPolicy()` and `hasDefaultPassphrase()` with what you meant. The other six options have no such method: `aad`, `strictEncoding`, `legacyHeaderAad`, `skipPasswordValidation`, `pbkdf2Iterations` and `legacyPbkdf2Iterations`.

| Rejected value                                                                                                                                                                                                                                                                                                 | `code`                                                                    | `type`             |
| -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------- | ------------------ |
| an own key that is nearly the name of an option (see above)                                                                                                                                                                                                                                                    | `UNKNOWN_OPTION`                                                          | `INVALID_INPUT`    |
| `memoryCost` not a positive integer / above `2 ** 22` / below `8 * parallelism`                                                                                                                                                                                                                                | `INVALID_MEMORY_COST` / `MEMORY_COST_TOO_LARGE` / `MEMORY_COST_TOO_SMALL` | `INVALID_INPUT`    |
| `timeCost` not a positive integer / above `100`                                                                                                                                                                                                                                                                | `INVALID_TIME_COST` / `TIME_COST_TOO_LARGE`                               | `INVALID_INPUT`    |
| `parallelism` not a positive integer / above `64`                                                                                                                                                                                                                                                              | `INVALID_PARALLELISM` / `PARALLELISM_TOO_LARGE`                           | `INVALID_INPUT`    |
| `pbkdf2Iterations` not a positive integer / above `10_000_000`                                                                                                                                                                                                                                                 | `INVALID_PBKDF2_ITERATIONS` / `PBKDF2_ITERATIONS_TOO_LARGE`               | `INVALID_INPUT`    |
| `legacyPbkdf2Iterations` not a positive integer / above `10_000_000`                                                                                                                                                                                                                                           | `INVALID_LEGACY_PBKDF2_ITERATIONS` / `LEGACY_PBKDF2_ITERATIONS_TOO_LARGE` | `INVALID_INPUT`    |
| `legacyMode` not one of `'auto'`/`'strict'`/`'reject'`                                                                                                                                                                                                                                                         | `INVALID_LEGACY_MODE`                                                     | `INVALID_INPUT`    |
| `aad` not a string, or with a lone surrogate (half of a UTF-16 pair)                                                                                                                                                                                                                                           | `INVALID_AAD`                                                             | `INVALID_INPUT`    |
| `strictEncoding` not a boolean                                                                                                                                                                                                                                                                                 | `INVALID_STRICT_ENCODING`                                                 | `INVALID_INPUT`    |
| `keyCommitment` or `requireKeyCommitment` not a boolean                                                                                                                                                                                                                                                        | `INVALID_KEY_COMMITMENT`                                                  | `INVALID_INPUT`    |
| `requireKeyCommitment: true` without `keyCommitment: true`                                                                                                                                                                                                                                                     | `INVALID_KEY_COMMITMENT_OPTIONS`                                          | `INVALID_INPUT`    |
| `defaultPassphrase` not empty and too weak, or not a string (unless `skipPasswordValidation: true`)                                                                                                                                                                                                            | `WEAK_PASSWORD`                                                           | `INVALID_PASSWORD` |
| `defaultPassphrase` with a lone surrogate / with more than 128 combining marks or letters that join the one before them in a row, also with `skipPasswordValidation: true`                                                                                                                                     | `PASSWORD_NOT_WELL_FORMED` / `PASSWORD_TOO_MANY_COMBINING_MARKS`          | `INVALID_INPUT`    |
| a field in `decryptKdfLimits` that is not the name of a limit                                                                                                                                                                                                                                                  | `INVALID_DECRYPT_KDF_LIMITS`                                              | `INVALID_INPUT`    |
| `decryptKdfLimits` not a plain object / a ceiling that is not a positive integer / a floor that is negative / a floor above the largest value its ceilings can actually reach (`min(maxWork, maxMemoryCost × maxTimeCost)`, so an unsatisfiable policy is caught at construction rather than on first decrypt) | `INVALID_DECRYPT_KDF_LIMITS`                                              | `INVALID_INPUT`    |
| any `decryptKdfLimits` field — ceiling **or** floor — above the corresponding wire-format cap (no header could carry such a value, so the limit could never bind)                                                                                                                                              | `DECRYPT_KDF_LIMIT_TOO_LARGE`                                             | `INVALID_INPUT`    |

The `memoryCost >= 8 * parallelism` floor is RFC 9106 §3.1 and is checked on the _resolved_ values, after defaults are applied — so `new CryptoManager({ memoryCost: 256, parallelism: 64 })` is rejected with `MEMORY_COST_TOO_SMALL` (256 < 512), while raising `parallelism` alone is fine because the 128 MiB default clears the floor for every legal `parallelism`. The three upper bounds mirror the wire-format DoS caps enforced by `parseHeader`: a value above them would produce a ciphertext this library then refuses to decrypt.

#### Methods

In every encrypt/decrypt method below that takes a `password`, omitting it (or passing `undefined`) selects the `defaultPassphrase`, if the manager holds one. Without one, or with an explicit `''`, `null` or non-string, the call fails with `INVALID_PASSWORD`. See [Using Default Passphrase](#using-default-passphrase).

In the examples from here on, `password` and `passphrase` are strings that your application has read from an environment variable or a secret store, or has asked the user for, as under [Quick Start](#-quick-start).

##### `encryptText(text: string, password?: string): Promise<string>`

Encrypts text with a password using Argon2id key derivation. If you omit `password` (or pass `undefined`) and a default passphrase is set, the default passphrase is used.

```typescript
const encrypted = await crypto.encryptText('Hello World', password);
// Returns: base64url encoded string

// With default passphrase
const crypto = new CryptoManager({ defaultPassphrase: passphrase });
const encrypted = await crypto.encryptText('Hello World');
```

##### `decryptText(encryptedText: string, password?: string): Promise<string>`

Decrypts text with a password. If you omit `password` (or pass `undefined`) and a default passphrase is set, the default passphrase is used. By default a string that was line-wrapped or converted to standard base64 opens too; `strictEncoding: true` refuses it, see [One ciphertext, many strings](#one-ciphertext-many-strings).

```typescript
const decrypted = await crypto.decryptText(encrypted, password);
// Returns: original text

// With default passphrase
const crypto = new CryptoManager({ defaultPassphrase: passphrase });
const decrypted = await crypto.decryptText(encrypted);
```

##### `encryptBytes(data: Uint8Array, password?: string): Promise<Uint8Array>`

**Isomorphic** in-memory encryption — the same method (and the same output bytes) runs in Node and the browser. Encrypts raw bytes with Argon2id key derivation, producing a v1 ciphertext in the text byte layout `[header:22][salt:32][iv:12][tag:16][ciphertext]`, or a [v3](#key-committing-format-v3) one with `keyCommitment`. `encryptText` is a thin base64url wrapper over this method, so both write the same bytes. The empty `Uint8Array` is accepted and produces a valid authenticated ciphertext; the caller's `data` buffer is never mutated or scrubbed. See [Isomorphic API & Browser Support](#-isomorphic-api--browser-support).

The data is copied before the method returns its promise, so what is sealed is the data as it was at the call, and you may reuse or transfer the buffer at once. The copy needs as much memory again as the data and is cleared when the call ends. An array whose `ArrayBuffer` has already been transferred away, for example with `postMessage`, or that no longer fits its resized buffer, is refused with `INVALID_DATA`. `encryptContainer` does the same. `encryptText` holds two copies of the encoded text.

```typescript
const bytes = new TextEncoder().encode('Hello World');
const ct = await crypto.encryptBytes(bytes, password);
// Returns: Uint8Array (v1 ciphertext, HPCR magic)
```

##### `decryptBytes(data: Uint8Array, password?: string): Promise<Uint8Array>`

**Isomorphic** counterpart of `encryptBytes`. Decrypts v1 or [v3](#key-committing-format-v3) (Argon2id) or legacy v0 ciphertext bytes, mirroring `decryptText`'s byte path exactly (header parse, embedded-parameter override, header-bound AAD, and the `legacyMode` v0 fallback). A wrong password and a change behind the header give the same generic code, `DECRYPTION_FAILED`. A changed header or a shortened ciphertext can give a more specific one, whatever the password.

The ciphertext is not copied, and it is read again after the key derivation. Leave the buffer alone until the promise has settled. In the browser its memory must not be a `SharedArrayBuffer` or a resizable `ArrayBuffer`: Web Crypto refuses both, and the call fails with `DECRYPTION_FAILED`, so pass a copy. Both also apply to `decryptContainer`.

```typescript
const back = await crypto.decryptBytes(ct, password);
console.log(new TextDecoder().decode(back)); // 'Hello World'
```

##### `encryptTextSync(text: string, password?: string): string`

Synchronous version of text encryption. Uses PBKDF2 for key derivation instead of Argon2id for synchronous operation.

```typescript
const encrypted = crypto.encryptTextSync('Hello World', password);
// Returns: base64url encoded string

// With default passphrase
const crypto = new CryptoManager({ defaultPassphrase: passphrase });
const encrypted = crypto.encryptTextSync('Hello World');
```

##### `decryptTextSync(encryptedText: string, password?: string): string`

Synchronous version of text decryption. Uses PBKDF2 for key derivation instead of Argon2id for synchronous operation. `strictEncoding` applies as in `decryptText`.

```typescript
const decrypted = crypto.decryptTextSync(encrypted, password);
// Returns: original text

// With default passphrase
const crypto = new CryptoManager({ defaultPassphrase: passphrase });
const decrypted = crypto.decryptTextSync(encrypted);
```

##### `encryptFile(inputPath: string, outputPath: string, password?: string, progress?: ProgressCallback): Promise<void>`

Encrypts a file with a password. Uses streaming, so peak memory is bounded by the stream's high-water mark regardless of input size. Output is written to a sibling temp file (`${outputPath}.<random>.tmp`, shortened if the name is very long) and atomically renamed to `outputPath` only on full success — readers of `outputPath` therefore do not see a half-written ciphertext (Windows has one exception), and an existing file at `outputPath` is replaced only at the very end; for the exact rules see [Output files](#output-files). If you omit `password` (or pass `undefined`) and a default passphrase is set, the default passphrase is used. Automatically creates the output directory if it doesn't exist. The input must be a regular file; see [Input files](#input-files). The optional `progress` callback receives `(bytesProcessed, totalBytes)` events — see [Progress callbacks for file ops](#progress-callbacks-for-file-ops) for the contract.

```typescript
await crypto.encryptFile('input.txt', 'output.enc', password);

// With default passphrase
const crypto = new CryptoManager({ defaultPassphrase: passphrase });
await crypto.encryptFile('input.txt', 'output.enc');

// With progress callback
await crypto.encryptFile(
  'input.txt',
  'output.enc',
  password,
  (processed, total) => {
    const pct = total === 0 ? 100 : Math.round((processed / total) * 100);
    console.log(`encrypt ${pct}% (${processed}/${total} bytes)`);
  }
);
```

##### `decryptFile(inputPath: string, outputPath: string, password?: string, progress?: ProgressCallback): Promise<void>`

Decrypts a file with a password. **Streams** the ciphertext through `crypto.createDecipheriv()` so the full ciphertext never sits in memory at once — multi-GiB ciphertexts decrypt with bounded memory. Output is written to a sibling temp file and atomically renamed to `outputPath` only after `decipher.final()` validates the GCM auth tag. On POSIX systems a new output is readable by its owner only (mode `0600`); see [Output files](#output-files). v0 (legacy, no header), v1 and [v3](#key-committing-format-v3) ciphertext files are supported (v0 subject to the constructor's `legacyMode`, and only v3 with `requireKeyCommitment`). If you omit `password` (or pass `undefined`) and a default passphrase is set, the default passphrase is used. Automatically creates the output directory if it doesn't exist. The input must be a regular file; see [Input files](#input-files). The optional `progress` callback receives `(bytesProcessed, totalBytes)` events where both values are denominated in input ciphertext bytes — see [Progress callbacks for file ops](#progress-callbacks-for-file-ops).

```typescript
await crypto.decryptFile('output.enc', 'decrypted.txt', password);

// With default passphrase
const crypto = new CryptoManager({ defaultPassphrase: passphrase });
await crypto.decryptFile('output.enc', 'decrypted.txt');

// With progress callback
await crypto.decryptFile(
  'output.enc',
  'decrypted.txt',
  password,
  (processed, total) => console.log(`decrypt ${processed}/${total} bytes`)
);
```

##### `encryptFileSync(inputPath: string, outputPath: string, password?: string, progress?: ProgressCallback): void`

Synchronous version of file encryption. Uses PBKDF2 for key derivation instead of Argon2id for synchronous operation. Like the async path, output is staged to a sibling temp file and atomically renamed to `outputPath` only on success; an existing file at `outputPath` is replaced only at the very end; for the exact rules see [Output files](#output-files). The input must be a regular file; see [Input files](#input-files). The optional `progress` callback fires twice — once before encryption (`0/totalBytes`) and once after the rename succeeds (`totalBytes/totalBytes`); the input is streamed internally in fixed 64 KiB chunks, but the synchronous encrypt path emits no per-chunk progress events between the two. See [Progress callbacks for file ops](#progress-callbacks-for-file-ops).

```typescript
crypto.encryptFileSync('input.txt', 'output.enc', password);

// With default passphrase
const crypto = new CryptoManager({ defaultPassphrase: passphrase });
crypto.encryptFileSync('input.txt', 'output.enc');

// With progress callback
crypto.encryptFileSync(
  'input.txt',
  'output.enc',
  password,
  (processed, total) => console.log(`encrypt ${processed}/${total} bytes`)
);
```

##### `decryptFileSync(inputPath: string, outputPath: string, password?: string, progress?: ProgressCallback): void`

Synchronous version of file decryption. **Streams** the ciphertext through `crypto.createDecipheriv()` in fixed 64 KiB chunks, read with `fs.readSync` and written with `fs.writeFileSync(fd, chunk)`, so peak memory is bounded regardless of input size. Uses PBKDF2 for key derivation instead of Argon2id for synchronous operation. v0 (legacy, no header), v1 and [v3](#key-committing-format-v3) ciphertext files are supported (v0 subject to `legacyMode`, and only v3 with `requireKeyCommitment`). Output is staged to a sibling temp file and atomically renamed only after `decipher.final()` validates the GCM auth tag. On POSIX systems a new output is readable by its owner only (mode `0600`); see [Output files](#output-files). The input must be a regular file; see [Input files](#input-files). The optional `progress` callback fires once before the body loop, once per body chunk, and once after the rename succeeds — see [Progress callbacks for file ops](#progress-callbacks-for-file-ops).

```typescript
crypto.decryptFileSync('output.enc', 'decrypted.txt', password);

// With default passphrase
const crypto = new CryptoManager({ defaultPassphrase: passphrase });
crypto.decryptFileSync('output.enc', 'decrypted.txt');

// With progress callback
crypto.decryptFileSync(
  'output.enc',
  'decrypted.txt',
  password,
  (processed, total) => console.log(`decrypt ${processed}/${total} bytes`)
);
```

##### Input files

These rules apply to all four file methods. The three `INPUT_FILE_*` codes below have the type `FILE_ERROR`.

- **The input must be a regular file.** A device such as `/dev/zero`, a named pipe or a directory is refused with the code `INPUT_FILE_NOT_REGULAR`, before any key derivation and before anything is written. The size of such an input does not say how much can be read from it. A symbolic link to a regular file is followed.
- **It must exist and be readable.** A missing file fails with the code `INPUT_FILE_NOT_FOUND`. If the file exists but cannot be opened, for example because you have no permission to read it, the call fails with the method's general code (`FILE_ENCRYPTION_FAILED`, `SYNC_FILE_DECRYPTION_FAILED` and so on).
- **When encrypting, the size must stay what it was when the file was opened.** If `encryptFile` or `encryptFileSync` finds more or fewer bytes than that, it fails with the code `INPUT_FILE_CHANGED`, leaves no output and keeps an existing file at `outputPath`. This also refuses files that report a wrong size, as most files under `/proc` do. The change is found while reading, so the key derivation has already run.
- **Not every change is detected.** One that keeps the size is not, and neither is data that is appended after the end of the file has been read: it is missing from the output, and if you encrypt in place (`outputPath` is the input itself), it is lost. If another process may write to the file while it is being encrypted (a log, a database), copy it to a private file first and encrypt the copy.

The decrypt methods do not use `INPUT_FILE_CHANGED`. They read the length the file had when it was opened, and the output is only written to `outputPath` if what they read passes authentication. Bytes appended after opening are not read and do not matter. Cutting off or damaging a part that has not been read yet makes the call fail, as for any damaged file.

##### Output files

These rules apply to all four file methods. If you start Node with `--permission`, a few of them change: see [Node's permission model](#nodes-permission-model).

- **The path is used exactly as you pass it.** It is not checked, not even for `..`, and a symbolic link to a directory on the way is followed. Missing directories are created with the permissions the umask leaves, and they stay if the call then fails, for example on a wrong password. If a part of the path comes from someone else, [check it first](#input-validation).
- **What is replaced must be a file.** If there is a named pipe, a socket or a device at `outputPath`, the call fails with the code `OUTPUT_FILE_NOT_REGULAR` (type `FILE_ERROR`), before any key derivation, and leaves it alone. The rename would put a regular file in its place, and the program at the other end would wait for data that never comes. This is checked once, at the start: a pipe that appears there later is still replaced. A symbolic link is not refused, even if it leads to a pipe: the link itself is replaced (Windows has an exception, see below). A directory makes the rename fail.
- **No truncated output** (Windows has an exception, see below). The data goes into a new file next to `outputPath`, named `${outputPath}.<random>.tmp`. (Most file systems allow 255 bytes for a file name. If the name of the temp file would be longer, the part in front of `.<random>.tmp` is shortened, so the name of your output can use all 255.) It is written through to the disk (`fsync`) and only then renamed to `outputPath`. If the call fails before the rename, the temp file is deleted (see below for when that is impossible) and an existing file at `outputPath` stays as it was. One thing can still fail after it: if your `progress` callback throws in its last call (`total`, `total`, after the rename), the call reports that error, but the new output is in place and complete. After a power failure `outputPath` holds the old file or the complete new one (with [Node's permission model](#nodes-permission-model) this is not certain on Windows and macOS). Which of the two is not guaranteed, because the directory itself is not synced.
- **If the process is killed, the temp file can stay behind.** Delete it. When decrypting, it holds decrypted data that may not have been authenticated yet, so never use it in place of the output. **Windows has one exception:** if the process was killed during the copy described below, `outputPath` is incomplete or missing, and the temp file is the only complete version of the output. If your input is a different file, run the call again, and delete the temp file after that. If you worked in place (`outputPath` is the input itself, or a link to it), the input is damaged as well: keep the temp file until you have made sure that `outputPath` holds either the old data or the complete new data. If it holds neither, the temp file is your data: move it to where you need it. Never move it over an `outputPath` that is intact: if the process was killed before the copy, the temp file is the incomplete one.
- **A temp file that is still there after a failed call is reported.** Usually a failed call deletes it. That can be impossible, for example because the folder has lost its write permission during the call, or because the temp file or a folder above it has been moved. The call then fails with the same code and message as otherwise, and `error.leftoverPath` holds the path of the temp file (relative, if your `outputPath` is). The file is also emptied if possible, so that no decrypted data stays in it. That does not work if it has been moved, if it may not be written to, or on a file system that does not number its files, as some network mounts do. **Look at `error.code` before you delete the file that `leftoverPath` names:** with `OUTPUT_COPY_INCOMPLETE` (Windows, see below) it was kept on purpose and is the only complete version of the data. `leftoverPath` is not enumerable, so `JSON.stringify(error)` leaves it out. Two kinds of error never have it. The temp file is then emptied as well if possible, but nothing tells you if it was not:
  - A [v3](#key-committing-format-v3) file that fails to authenticate (`DECRYPTION_FAILED`): the path would tell that the password was right.
  - What your own `progress` callback threw, because the library does not change it.
- **The temp file is always a new one.** If its name is already taken, also by a symbolic link, the call fails, and what is there is neither written to nor deleted.
- **Decrypted files are private.** On POSIX systems a new decrypted file has the mode `0600` (less if the umask takes away even that), and so does the temp file until its contents are authenticated. Mounts that show the same fixed permissions for every file are an exception. The same holds for a file that is decrypted in place, that is, when `outputPath` is the encrypted input itself, also under another name (a hard link): the permissions of the encrypted file were not chosen for its contents. If others need to read the file, call `chmod` after decrypting. New encrypted files follow the umask, like any other file.
- **Replacing your own file keeps its permissions**, except when decrypting in place (see above). A `0600` file stays `0600` and a `0640` file stays `0640`. This includes a decrypted file that an earlier version left at `0644`: run `chmod 600` on it once. A file that belongs to another user does not pass its permissions on, and neither does a symbolic link: the output is then treated as a new file. The link itself is replaced, and the file it points to is not touched (Windows has an exception, see below).
- **Use a directory that only you can write to.** Someone else who can write to it can move another file of yours, one that everybody may read, to `outputPath`, and the decrypted file then takes over its permissions. Nobody else may be able to rename one of the directories above it either: they could put another in its place during the call.
- **Owner, group, ACLs and extended attributes are not kept.** The output is a new file that belongs to you. Its group can differ from that of the file it replaces, so a kept `0640` can apply to a different group. On Linux, if the old file had an ACL, its group bits were the upper limit of that ACL, and on the new file they apply to the group itself, which may have had less access before. Set the permissions again after the call where this matters.
- **On Linux and macOS a failed rename is an error**, reported with the method's general code (`FILE_ENCRYPTION_FAILED` and so on), and `outputPath` is not changed. This happens, for example, when `outputPath` is itself a mount point, such as a single file mounted into a container. Mount its directory instead.
- **Windows differs in two ways.** It has no such permission bits, so access to the output depends on the folder it is in. And if the rename fails, for example because another program has the target open, the methods copy the data to `outputPath` instead. That copy writes into what is already there: it follows a symbolic link at `outputPath`, and if the file there has other names (hard links), the new contents, decrypted data included, appear under those names too. A rename leaves the other names with the old contents. The copy is also not atomic: if the process is killed during the copy, `outputPath` can be incomplete or missing, and the temp file is the only complete version (see above). The copy is not forced to the disk either, so a power failure shortly after the call can leave `outputPath` incomplete, and by then the temp file has been deleted. If the call reports an error after the rename has failed, there are three cases:
  - **The copy fails and has not changed the output**, for example because the other program still has it open. The call fails with the method's general code and the temp file is deleted, as after any other failure.
  - **The copy fails halfway**, for example on a full disk. The call fails with the code `OUTPUT_COPY_INCOMPLETE` (type `FILE_ERROR`). `outputPath` may be incomplete or missing, and the temp file is the only complete version of the data. **It is kept, so do not delete it:** move it to where you need it. The message and `error.leftoverPath` name it. The call fails in the same way if the methods cannot find out whether the output has changed.
  - **The copy is complete, but the temp file cannot be deleted**, not at a second try either. The call fails with the code `TEMP_FILE_NOT_REMOVED` (type `FILE_ERROR`), although the output is complete. The temp file is emptied if possible. Delete the file that `error.leftoverPath` names.

##### Node's permission model

The four file methods also work when Node is started with `--permission` (or `--experimental-permission`, on versions of Node 22 that do not know the short name). They need to read the input, and to read **and** write the folder of the output. For a program `app.js` that keeps its files in `data`:

```bash
node --permission \
  --allow-fs-read=app.js --allow-fs-read=package.json --allow-fs-read=node_modules \
  --allow-fs-read='data/*' --allow-fs-write='data/*' \
  app.js
```

Node refuses two system calls there, whatever you grant: the one that writes a finished file through to the disk (`fsync`), and the one that changes the permissions of an open file. So a few things differ:

- **The temp file has its final permissions from the start.** A decrypted file is always `0600`, also if it replaces a file with other permissions; call `chmod` afterwards if others need to read it. An encrypted file gets the permissions of your own file that it replaces, as they are when the temp file is created, less what the umask takes away: with the usual umask `022`, a `0664` file becomes `0644`.
- **Every write goes through to the disk** (`O_SYNC`), which is slower: 100 MiB took about 1 second instead of 0.1 on a fast SSD. Windows does not have this setting, so nothing forces the data to the disk there, and after a power failure the output can be incomplete. On macOS it may protect less than `fsync` does, because the drive can still hold the data in its own cache.
- **Writing without reading is not enough.** Node wants to read a file that it renames, and the temp file is renamed. If the folder may only be written to, every call fails with `ERR_ACCESS_DENIED` in `error.cause.code`, but only at its end: the key has been derived, and the data was in the temp file until that was deleted. When decrypting, that is decrypted data.
- **You can allow reading the temp files only**, for example with `--allow-fs-read='data/report.enc.*'` for the output `data/report.enc`. This works if the name of the output has at most 234 bytes. The temp file of a longer one does not begin with the whole name, so allow the folder instead. With a grant for the temp files only, the methods cannot look at what is already at `outputPath`. A pipe, a socket or a device there is replaced instead of refused, and an encrypted file does not keep the permissions of the file it replaces: `0600` becomes what the umask leaves, usually `0644`.
- **On Windows, a rename that Node refuses is not followed by a copy.**
- **`--permission-audit` changes the file methods in the same way**, although it is meant only to report.

For the Argon2id key derivation of the async methods, Node 22 uses `hash-wasm` under this flag, and Node 24.7.0 and later their built-in Argon2; neither needs a grant beyond the ones above. The native `argon2` package loads only with `--allow-addons`, and on Linux also needs `--allow-fs-read=/etc/alpine-release`: its loader looks for that file, even where it does not exist. Node warns that addons can get around the permission model. `getArgon2Provider()` tells you [which provider is in use](#argon2-providers-native-node-built-in-wasm).

##### `encryptContainer(data: Uint8Array, password?: string, meta?: ContainerMetadataInput): Promise<Uint8Array>`

**Isomorphic** (Node + browser). Encrypts `data` into a self-describing, authenticated **v2 container** — an additive envelope format (magic `HPCR`, version `0x02`) that is separate from the v1 text/file ciphertext. It wraps a random per-message data-encryption key under an Argon2id key-encryption key, stores optional `filename`/`mime` metadata **confidentially** (encrypted, never in cleartext; [lengths are visible](#-container-mode-v2-envelope)), and embeds the plaintext SHA-256 for an end-to-end integrity check. See [Container Mode](#-container-mode-v2-envelope).

```typescript
const data = new TextEncoder().encode('report contents');
const container = await crypto.encryptContainer(data, password, {
  filename: 'report.txt',
  mime: 'text/plain',
});
// Returns: Uint8Array (v2 container). In Node: writeFileSync('report.hpcr', container).
```

##### `decryptContainer(container: Uint8Array, password?: string): Promise<DecryptedContainer>`

**Isomorphic** counterpart of `encryptContainer`. Returns `{ data, meta }` where `meta` is the authenticated `{ filename?, mime?, size }`. Whoever sealed the container chose `filename` and `mime`, and they come back as they were sealed, so [do not use them in a path as they are](#the-sender-chooses-the-file-name-and-the-mime-type). The embedded SHA-256 is re-verified before returning; a mismatch throws `CryptoError` with code `CONTAINER_INTEGRITY_FAILED`. A v0, v1 or v3 blob (no `HPCR` magic, or a version byte other than `0x02`) is rejected before any key derivation runs, so `decryptContainer` never accepts a non-container.

```typescript
const { data, meta } = await crypto.decryptContainer(container, password);
console.log(meta); // { size: 15, filename: 'report.txt', mime: 'text/plain' }
console.log(new TextDecoder().decode(data)); // 'report contents'
```

##### `validatePassword(password: string): boolean`

Checks a password against the two [password requirements](#password-requirements). They do not tell whether it is easy to guess.

```typescript
const isValid = crypto.validatePassword(password);
// Returns: boolean
```

##### `generateSecureRandom(length: number): Buffer`

Generates cryptographically secure random bytes.

```typescript
const random = crypto.generateSecureRandom(32);
// Returns: Buffer
```

##### `deriveKey(password: string, salt: Buffer, overrides?: { memoryCost: number; timeCost: number; parallelism: number }): Promise<Buffer>`

Derives an encryption key from a password using Argon2id. The salt must be a 32-byte `Buffer` (`INVALID_SALT` otherwise). `overrides` replaces this instance's Argon2id parameters for a single call — it is how the decrypt paths honour the parameters embedded in a v1 or v3 header rather than the constructor's defaults; omit it for normal use. The method copies the salt and reads `overrides` before it returns the promise, so you may change both right after the call.

> [!WARNING]
> **`overrides` is not bounded by `decryptKdfLimits`.** This is a low-level primitive, so its cost parameters are yours rather than a ciphertext's and are deliberately unpoliced. Passing header-derived parameters straight through, as the second example below does, re-creates the pre-1.8.0 amplification in your own code. That example is safe only because the ciphertext is your own; on untrusted input call `assertKdfWithinDecryptLimits(header.params, cm.getDecryptKdfLimits())` first, or use the high-level decrypt methods, which do it for you. See [The low-level primitives are outside this policy](#the-low-level-primitives-are-outside-this-policy).

```typescript
const salt = crypto.generateSecureRandom(32);
const key = await crypto.deriveKey(password, salt);
// Returns: 32-byte Buffer

// Reproduce the key of an existing ciphertext: read its embedded parameters,
// and pair them with THAT ciphertext's own salt (bytes 22..54 of a v1 or v3
// record). For v1 this is the AES key; v3 makes its AES key from it.
const header = crypto.inspectHeader(ciphertext);
if (header !== null && header.params.kind === 'argon2id') {
  const embeddedSalt = Buffer.from(ciphertextBytes.subarray(22, 54));
  const sameKey = await crypto.deriveKey(password, embeddedSalt, header.params);
}
```

##### `deriveKeySync(password: string, salt: Buffer, iterations?: number): Buffer`

Synchronous version of key derivation using PBKDF2 (default: **600,000 iterations**, SHA-256) instead of Argon2id. Pass an explicit `iterations` argument to override the per-instance default (used internally to apply the iteration count embedded in v1 and v3 ciphertext headers, but you can also pass it directly when calling `deriveKeySync` yourself).

> [!WARNING]
> **`iterations` is not bounded by `decryptKdfLimits`, and this call blocks the event loop.** The same caller-obligation boundary as `deriveKey`, but sharper: `crypto.pbkdf2Sync` runs on the calling thread, so an attacker-chosen count stalls the whole process (measured 1.00 s at 2,000,000 iterations, 5,094 ms at the 10,000,000 wire cap) and nothing downstream will refuse it. Apply `assertKdfWithinDecryptLimits` yourself before passing a header-derived count.

```typescript
const salt = crypto.generateSecureRandom(32);
// Default iterations (600,000 — current OWASP recommendation)
const key = crypto.deriveKeySync(password, salt);
// Returns: 32-byte Buffer

// Override iterations explicitly
const customKey = crypto.deriveKeySync(password, salt, 250000);
```

##### `encryptData(data: Buffer, key: Buffer, iv: Buffer, aadOverride?: Buffer): EncryptionResult`

Low-level AES-256-GCM encryption. Returns `{ encrypted: Buffer, tag: Buffer }`. Every argument is type- and length-checked: `INVALID_DATA`, `INVALID_KEY` (32 bytes), `INVALID_IV` (12 bytes), `INVALID_AAD` (must be a `Buffer` when supplied).

`aadOverride` replaces the instance's configured `aad` for this one call. It is how the high-level v1 paths bind the on-disk header bytes into the auth tag. If you pass it, you must pass the byte-identical value to `decryptData`, or authentication fails.

`encryptData` and `decryptData` do not copy: they read the buffers you pass, while the call runs. A buffer whose memory has been transferred away has the length 0, so `encryptData` encrypts it as an empty message, without an error. `encryptBytes` refuses it.

> **Security:** the caller is responsible for ensuring each `(key, iv)` pair is used at most once. See [AES-GCM (key, IV) reuse](#aes-gcm-key-iv-reuse--security-boundary-for-the-low-level-api) for the full explanation and recommended pattern. Prefer `encryptText` / `encryptFile` for any code that does not have a specific reason to manage IVs by hand.

Throws `CryptoError(INVALID_INPUT, 'DATA_TOO_LARGE_FOR_GCM')` if `data` exceeds the AES-GCM per-invocation bound — see [The AES-GCM per-invocation size limit](#the-aes-gcm-per-invocation-size-limit).

```typescript
const key = crypto.generateSecureRandom(32);
const iv = crypto.generateSecureRandom(12); // fresh random IV per message
const { encrypted, tag } = crypto.encryptData(Buffer.from('data'), key, iv);
```

##### `decryptData(encryptedData: Buffer, key: Buffer, iv: Buffer, tag: Buffer, aadOverride?: Buffer): Buffer`

Low-level AES-256-GCM decryption. Returns the decrypted data as a Buffer.

The caller must supply the exact `(key, iv, tag)` that were produced by `encryptData`, plus the matching AAD — either the instance's configured `aad` (the default) or, if `encryptData` was given an `aadOverride`, that same override. Tag-check failure surfaces as `CryptoError` with code `DECRYPTION_FAILED` regardless of which condition failed (wrong key, wrong IV, wrong AAD, or tampered ciphertext) — the generic message is intentional, to avoid leaking which case applied. A ciphertext past the AES-GCM per-invocation bound is rejected up front with `DATA_TOO_LARGE_FOR_GCM`, since no such input could have been produced correctly.

```typescript
const decrypted = crypto.decryptData(encrypted, key, iv, tag);
```

##### `secureClear(buffer: Uint8Array): void`

Securely zeroes a buffer to remove sensitive data from memory. The parameter is `Uint8Array` (every Node `Buffer` is a `Uint8Array`, so existing `Buffer` call sites are unaffected); a plain `Uint8Array` — e.g. browser key material — is actually scrubbed rather than silently skipped, and so is one from another realm, such as an iframe or a `vm` context. Anything else is ignored, a `Proxy` of an array included. So is an array that cannot reach its data any more, because its memory was transferred to another owner or its buffer was made smaller: clear the data there. Best-effort only: it cannot reach immutable V8 strings or GC-managed copies (see [Threat Model](#-threat-model)).

```typescript
crypto.secureClear(key);
```

##### `getParameters(): EncryptionParameters`

Gets current encryption parameters.

```typescript
const params = crypto.getParameters();
// Returns: object with algorithm details
```

##### `getSecurityLevel(): SecurityLevel`

Gets security level based on configuration.

```typescript
const level = crypto.getSecurityLevel();
// Returns: 'low' | 'medium' | 'high' | 'ultra'
```

##### `hasDefaultPassphrase(): boolean`

Checks if a default passphrase is configured.

```typescript
const hasDefault = crypto.hasDefaultPassphrase();
// Returns: boolean indicating if default passphrase is set
```

##### `getLegacyMode(): LegacyMode`

Returns the configured legacy-format handling mode — one of `'auto'`, `'strict'`, or `'reject'` (see the `legacyMode` constructor option).

```typescript
const mode = crypto.getLegacyMode();
// Returns: 'auto' | 'strict' | 'reject'
```

##### `getCommitmentPolicy(): { keyCommitment: boolean; requireKeyCommitment: boolean }`

Returns whether the two [key-commitment](#key-committing-format-v3) options are on. Use it to check at start-up that a service which decrypts input from strangers refuses ciphertexts without a commitment. The object is a copy, so changing it does not change the manager. Containers and the low-level `decryptData` apply neither option, whatever it says.

```typescript
if (!crypto.getCommitmentPolicy().requireKeyCommitment) {
  throw new Error('this manager would open v1 ciphertexts');
}
```

##### `inspectHeader(input: string | Uint8Array): ParsedHeader | null`

Parses the header of a v1 or v3 ciphertext **without decrypting**. Returns a `ParsedHeader` (`{ version, kdfId, params, headerLen }`), whose `version` is `1` or `3`, or `null` when the input lacks the magic bytes (i.e. a legacy v0 ciphertext). Accepts either a base64url string (text-format output) or a `Uint8Array` (file contents — a Node `Buffer` is a `Uint8Array`, so `Buffer` inputs keep working). String inputs are validated as well-formed base64url **before** decoding and throw `CryptoError` with code `INVALID_BASE64URL` on malformed input — so an invalid string fails fast instead of being mistaken for a v0 ciphertext; byte inputs are read as-is. An empty string, or an argument that is neither a string nor a `Uint8Array`, throws code `INVALID_INPUT` instead. A buffer that begins with the magic but is otherwise malformed throws a specific parser `CryptoError` (e.g. `TRUNCATED_HEADER`, `UNSUPPORTED_KDF`, `INVALID_HEADER_PARAM`, `KDF_PARAMS_OUT_OF_BOUNDS`). See the worked example under [Ciphertext Format (v1)](#ciphertext-format-v1).

Inspecting a large ciphertext is cheap: since v1.6.0 only the first 32 base64url characters of a string input are decoded — enough for the 22-byte header with two bytes to spare — so the call allocates 24 bytes rather than a copy of the whole payload, whatever its size. The well-formedness check still scans the entire string (narrowing it would stop rejecting a malformed tail), but it does so in one allocation-free pass.

> **This is not a format sniffer.** A [v2 container](#container-format-v2) reuses the same `HPCR` magic and the same 22-byte header shape, so it passes the magic check and is then rejected on its version byte: `inspectHeader` on a container **throws** `CryptoError` with type `DECRYPTION_FAILED` and code `UNSUPPORTED_VERSION`. It never returns `null` for a container, and there is no input for which it reports "v2". If the input may be either format, classify it first — see [Telling the formats apart](#telling-the-formats-apart).

### Types and Enums

The library exports all types, interfaces, and enums for TypeScript consumers:

```typescript
import {
  // Error handling
  CryptoError,
  CryptoErrorType,
  // Enums
  SecurityLevel,
  EncryptionAlgorithm,
  // Interfaces
  type CryptoManagerOptions,
  type EncryptionResult, // Node only — names `Buffer`; see the note below
  type EncryptionParameters,
  type ValidationResult,
  type FileInfo,
  type RetryConfig,
  type ProgressCallback,
  // Type alias for the `legacyMode` option and `getLegacyMode()`
  type LegacyMode,
  // Container mode (v2 envelope)
  type ContainerMetadataInput,
  type ContainerMetadata,
  type DecryptedContainer,
  // Wire-format header types (returned by `inspectHeader` / `parseHeader`)
  type ParsedHeader,
  type KdfId,
  type KdfHeaderParams,
  type Argon2idHeaderParams,
  type Pbkdf2HeaderParams,
  // Options bag for `validatePath` (Node only — declared in the Node-only utils)
  type ValidatePathOptions,
} from '@hiprax/crypto';
```

`ParsedHeader` is `{ version, kdfId, params, headerLen }`, and `params` is the discriminated union `KdfHeaderParams = Argon2idHeaderParams | Pbkdf2HeaderParams` — narrow on `params.kind` (`'argon2id'` or `'pbkdf2-sha256'`) before reading `memoryCost` / `iterations`.

> **`EncryptionResult` is Node-only.** It describes the `{ encrypted: Buffer, tag: Buffer }` return of the low-level `encryptData`, so it names the Node `Buffer` global. As of v1.6.0 it lives in `crypto-manager.ts` rather than `types.ts` and is exported from `@hiprax/crypto` (unchanged) and, additionally, from `@hiprax/crypto/crypto-manager`. It is **not** part of the browser type surface — nothing on the browser build can produce one (`encryptData` there throws `UNSUPPORTED_IN_BROWSER`), and a browser-only TypeScript project would previously have failed to compile on the two `Buffer` references it carried. Every other name in the list above, except `ValidatePathOptions` (declared in the Node-only utils), is available in both runtimes.

### Utility Functions

Additional utility functions are also exported:

```typescript
import {
  validateFile,
  validatePath,
  generateRandomString,
  validatePasswordStrength,
  generateUUID,
  sha256,
  generateRandomHex,
  secureStringCompare,
  formatFileSize,
  getFileExtension,
  isTextFile,
  sanitizeFilename,
  createBackupPath,
  isValidBase64,
  isValidBase64Url,
  createProgressBar,
  sleep,
  retryWithBackoff,
  getFileInfo,
} from '@hiprax/crypto';

// Validate if file exists and is accessible (readable). A directory is valid too.
const fileValidation = await validateFile('path/to/file.txt');

// Validate if path is valid for writing.
// `validatePath` rejects empty input, null bytes, ASCII control characters
// (codepoints `< 0x20` or `0x7F`), Windows-illegal characters
// (`<`, `>`, `:`, `"`, `|`, `?`, `*` — drive-letter prefix excluded),
// and literal `..` traversal segments after `path.normalize`.
// On Windows it also rejects a path in which a file or directory name is
// reserved for a device (`CON`, `nul.txt`, `COM1`, ...) or ends with a dot or a
// space, because Windows can open something else than the path says.
// It accepts a name that starts with `-`, which a command-line program can take for
// an option, and on Windows network paths (`\\server\share\file`) and device paths
// (`\\.\pipe\name`). An `allowedRoot` that is an ordinary directory (next example)
// refuses the last two.
const pathValidation = validatePath('path/to/output.txt');

// Optional: enforce that the input path resolves inside an allowed root.
// Useful for catching within-drive cross-traversal that the literal-`..`
// segment check on its own cannot detect (because `path.normalize`
// collapses internal `..` cancel-outs to a clean path). The check is
// segment-aware (no `/etc/sec` ↔ `/etc/secret` collision). On Windows it is
// forward-slash-tolerant and ignores the case of the letters A to Z. Any other
// letter must have the same case in the path and in the root: `C:\ärger\x` is
// refused with the root `C:\Ärger`, even if Windows opens the same directory.
// NOTE: this is a syntactic / resolved-string check; it does NOT defend against
// symlink-based escapes ("Input Validation" below shows how to add that).
// On POSIX, `allowedRoot: '/'` does not mean "anywhere": it refuses every path
// except `/` itself. Leave `allowedRoot` out if every path is allowed.
// If it is there and is not a non-empty string, every path is refused, so a root
// from an environment variable that is not set (`process.env.UPLOAD_DIR`) does not
// switch the check off. The same goes for options that are an array or not an
// object, `null` included. That covers `paths.map(validatePath)`, where `map`
// passes the index as options: write `paths.map(p => validatePath(p))`.
// If there is no `allowedRoot` but a name that is nearly right, such as
// `allowdRoot` or `ALLOWED_ROOT`, every path is refused as well.
// `undefined` in place of the options counts as no options, so no containment is
// checked.
const inProject = validatePath('/home/user/project/data/file.txt', {
  allowedRoot: '/home/user/project',
});
// inProject.isValid === true

// NOTE: this example is Windows-specific. Both drive-letter accommodations
// (stripping `C:` before the invalid-character scan, and before the `..`
// segment scan) are gated on `process.platform === 'win32'`.
const escape = validatePath('C:\\Users\\..\\Windows', {
  allowedRoot: 'C:\\Users',
});
// On Windows: isValid === false, error === 'Path is outside the allowed root'
// On POSIX:   isValid === false, error === 'File path contains invalid characters'
//             (the `:` is never stripped there, so the earlier scan rejects it)

// Generate secure random string
// (default 32 chars ≈ 190 bits of entropy; request >= 44 chars for a full
// 128-bit post-quantum margin — see the sizing note below this block)
const randomString = generateRandomString(32);

// Validate password strength with detailed feedback
const passwordCheck = validatePasswordStrength('MyPassword123!'); // only an example
console.log('Valid:', passwordCheck.isValid); // the same answer as isValidPassword
console.log('Score:', passwordCheck.score); // 0-5, for guidance only
console.log('Feedback:', passwordCheck.feedback); // Array of suggestions
// The score is at most 2 for a repeated character or block, and for 25 very common
// passwords with anything but letters behind them; "Password Requirements" says more.
validatePasswordStrength('Password1!');
// { isValid: true, score: 2, feedback: ['Avoid common passwords'] }

// Generate UUID (v4 — 122 random bits; an identifier, NOT a bearer secret)
const uuid = generateUUID();

// Hash string with SHA-256 (encoded as UTF-8; a lone surrogate counts as U+FFFD)
const hash = sha256('hello world');

// Generate random hex string (each hex char = 4 bits; use >= 64 chars for
// 256-bit bearer secrets — see the sizing note below this block)
const hex = generateRandomHex(16);

// Secure string comparison (constant time). Compares the strings as they are:
// no Unicode normalisation, and two different lone surrogates are different
const isEqual = secureStringCompare('secret', 'secret');

// Format file size. Throws rather than guessing: NEGATIVE_FILE_SIZE for a negative
// count, INVALID_FILE_SIZE for NaN/Infinity/non-number, FILE_SIZE_TOO_LARGE above
// Number.MAX_SAFE_INTEGER. The unit ladder caps at TB. A fraction of a byte, such as
// an average, stays in Bytes: formatFileSize(0.5) is "0.5 Bytes".
const size = formatFileSize(1024 * 1024); // "1 MB"

// Get file extension (lowercase)
const ext = getFileExtension('photo.JPG'); // ".jpg"

// Check if file is text file
const isText = isTextFile('document.txt');

// Turn a string somebody else chose into one safe file name. The rules are in
// the note below this block.
const safeName = sanitizeFilename('file<name>.txt'); // "file_name_.txt"
sanitizeFilename('../../etc/passwd'); // "______etc_passwd"
sanitizeFilename('nul.txt'); // "_nul.txt" (reserved on Windows)

// Create backup path. The file name has at most 255 bytes in UTF-8, the limit of most
// file systems on Linux: a longer one is shortened between two characters, and the
// timestamp and the random part always stay. The directory is normalised as text
// (`a/../b/f.txt` gives a path in `b`). So resolve a path such as `link/../f.txt`, where
// `link` is a symbolic link, first: with `realpath` from `node:fs/promises` or with
// `fs.realpathSync.native`. `fs.realpathSync`, and `fs.realpath` with a callback, read
// `link/..` as text too.
const backupPath = createBackupPath('file.txt'); // "file_2026-06-30T12-00-00_a1b2c3.backup.txt"

// Validate base64
const isValid = isValidBase64('SGVsbG8gV29ybGQ=');

// Validate base64url (the format used by this library's encrypted output).
// Careful: `isValidBase64Url` (capital U, Node-only, from utils) is a thin
// delegate to `isValidBase64url` (lowercase u, isomorphic, from the codec).
// Identical behaviour, but only the lowercase spelling exists in the browser build.
const isValidUrl = isValidBase64Url('SGVsbG8gV29ybGQ');

// Create progress bar (width defaults to 30; `current` is clamped to 0..total,
// a non-positive/non-integer width falls back to 30, and total <= 0 yields 0%).
// `width` has no upper limit, and one too long for a string throws a RangeError:
// do not take it from untrusted input.
const progress = createProgressBar(50, 100); // "[███████████████░░░░░░░░░░░░░░░] 50%"

// Sleep for specified time, at most 2 ** 31 - 1 ms (about 25 days). For a longer time
// there is no wait at all: a timer cannot hold it, and Node runs it after 1 ms.
await sleep(1000); // Sleep for 1 second

// Retry with exponential backoff. Does not repeat a call that failed because of a
// wrong password; the note below this block says what is retried.
const result = await retryWithBackoff(
  async () => {
    // Some async operation that might fail
    return await someOperation();
  },
  { maxRetries: 3, baseDelay: 1000 }
);

// Get file information
const fileInfo = await getFileInfo('path/to/file.txt');
console.log('Size:', fileInfo.size);
console.log('Extension:', fileInfo.extension);
console.log('Is Text:', fileInfo.isTextFile);
```

> **What `sanitizeFilename` does.** It replaces `<>:"/\|?*`, white space, control characters and Unicode format characters (zero-width and bidirectional ones, for example) with `_`, and `..` with `__`. It cuts the name to 255 characters (UTF-16 units, as `string.length` counts them) before the extension, drops a dot at the end, and puts `_` before a name that is reserved on Windows, on every platform. An empty result becomes `'file'`.
>
> - Two inputs can give the same name, and the name can already exist. Write with `flag: 'wx'`, or add something unique to it.
> - Many file systems on Linux limit a name to 255 bytes. A long name outside ASCII can exceed that, and writing it then fails with `ENAMETOOLONG`.
> - Some real names change, because Persian and other scripts, and combined emoji, use zero-width characters. If you want to show the original name, keep it separately.
> - A few characters that look blank but are not format characters stay, such as U+2800 and U+3164. So a long name can still push its extension out of view. Decide by the extension, not by how the name looks.

> **What `retryWithBackoff` retries.** Every error that is not a `CryptoError` (with two exceptions, see below), and these `CryptoError`s: `ARGON2_NOT_AVAILABLE`, and any whose [`cause`](#the-original-error-cause) has the code `EAGAIN`, `EBUSY`, `EMFILE`, `ENFILE`, `EINTR` or `ETIMEDOUT` (a file in use, no free file descriptor, an interrupted call, a timeout). Every other `CryptoError` is re-thrown after the first call, whatever its type, for example after a wrong password (which costs a full key derivation each time), damaged data or a full disk. The system error code alone cannot show that a failure is permanent: an output path that is itself a [mount point](#output-files) also gives `EBUSY`, so that call is repeated until the retries are used up. A lock that Windows reports as `EPERM` is not retried. If your function throws something that is not an `Error`, that counts as an error too: it becomes the `cause` of a new `Error`.
>
> A value also counts as a `CryptoError` if its `name` is `CryptoError` and its `code` is a string, although `instanceof` says no. So an error of a second copy of this package is treated like one of the first, and so is an error that was sent as JSON, which has no `cause`. An error that a worker thread sends with `postMessage` loses both: build a new one from its parts, as in [this example](#decrypting-pbkdf2-format-ciphertext-without-blocking).
>
> The first exception is an error with the code `OUTPUT_COPY_INCOMPLETE` or `TEMP_FILE_NOT_REMOVED`. It is not repeated, whatever its `cause`, because the [output](#output-files) may already have been written to. If every attempt fails, you get the error of the last one. A temp file that an earlier attempt could not delete is named only in the error of that attempt, so look at `leftoverPath` inside your function if you need to know.
>
> The second exception is a file method cancelled by its [progress callback](#throwing-inside-a-progress-callback-aborts-the-operation). It is not repeated, and what it failed with is re-thrown unchanged. That value is recognised by identity, and only by the copy of this package whose file method was cancelled, so the call is repeated if your function puts it into an error of its own or uses the file method of another copy. It is also repeated if your function itself waits for the promise of an async callback and that rejects with a primitive, such as a string: reject with an `Error`.
>
> To decide yourself, pass `shouldRetry: (error, attempt) => boolean | Promise<boolean>`. It replaces this policy completely, so `() => true` also repeats a wrong password, a cancelled call and the two codes above. Return `false` for those two (and for your own cancel): if you work in place, a second call can encrypt the data twice or read a half-written file. A promise is waited for, and an error that `shouldRetry` itself throws or rejects with ends the retries.
>
> `maxRetries` is an integer from 0 to 30 and `baseDelay` a finite number of milliseconds, 0 or more. If you pass a config object, both are required; `shouldRetry` is a function or left out (`null` is refused). Anything else throws `CryptoError(INVALID_INPUT, 'INVALID_RETRY_CONFIG')` before your function is called. The delay doubles after each failed attempt, up to `2 ** 31 - 1` ms (about 25 days), the longest a timer can hold.

> **Sizing random secrets for a post-quantum margin.** `generateRandomString` and `generateRandomHex` draw from the OS CSPRNG, so their strength is purely a function of length. Grover's algorithm halves the effective entropy of a random secret against a quantum adversary, so to preserve a 128-bit post-quantum margin, size bearer secrets (API keys, session tokens, capability URLs) at **256 bits**: `generateRandomHex(64)` (64 hex chars) or `generateRandomString(44)` (≈262 bits). The defaults (32 chars) are ample for identifiers and classical threat models. `generateUUID` output carries 122 random bits and is designed as a collision-resistant _identifier_ — do not use it as an unguessable bearer token where post-quantum unpredictability matters. See [Post-Quantum Security](#-post-quantum-security).

### Wire-format and codec exports

Beyond `CryptoManager` and the utility helpers, both entry points re-export the wire-format
constants and the pure byte codecs. They exist so that tooling can classify, inspect and
transcode this library's output without decrypting it, and they are covered by the same
compatibility promise as the rest of the public API.

```typescript
import {
  // Password policy, shared with the manager
  isValidPassword,
  SECURITY_THRESHOLDS,

  // Format identity
  MAGIC_BYTES,
  MAGIC_LENGTH,
  VERSION_LENGTH,
  KDF_ID_LENGTH,
  KDF_PARAMS_LENGTH,
  HEADER_LENGTH, // 22
  FORMAT_VERSION, // 0x01 — v1 text/file ciphertext
  CONTAINER_VERSION, // 0x02 — v2 container
  FORMAT_VERSION_COMMITTED, // 0x03 — v3 key-committing text/file ciphertext
  KDF_ID_ARGON2ID, // 0x00
  KDF_ID_PBKDF2_SHA256, // 0x01

  // Header helpers
  hasMagic,
  packHeader,
  parseHeader,

  // Parser DoS caps (see Threat Model)
  MAX_ARGON2_MEMORY_COST, // 2 ** 22
  MAX_ARGON2_TIME_COST, // 100
  MAX_ARGON2_PARALLELISM, // 64
  MAX_PBKDF2_ITERATIONS, // 10_000_000

  // AES-GCM per-invocation bound
  MAX_GCM_PLAINTEXT_BYTES, // 2 ** 36 - 32
  assertGcmPlaintextLimit,

  // Pure, isomorphic byte codecs
  bytesToBase64url,
  base64urlToBytes,
  isValidBase64url,
  bytesToHex,
  utf8Encode,
  utf8Decode,
  concatBytes,
} from '@hiprax/crypto';
```

Five notes to read before you write code against these. The first three decide whether it behaves the same in both runtimes:

- **`MAGIC_BYTES` and the header helpers are typed per runtime**, and on the Node entry two
  of them are **`Buffer`-only by contract**. `hasMagic` returns `false` for a plain
  `Uint8Array`, and `parseHeader` throws `CryptoError(INVALID_INPUT, 'INVALID_HEADER_INPUT')`
  for one. That is a trap, because `encryptBytes` and `encryptContainer` return a plain
  `Uint8Array` in **both** runtimes even though those bytes genuinely begin with `HPCR`:

  ```typescript
  const bytes = await cm.encryptBytes(plaintext, password); // Uint8Array, starts "HPCR"

  hasMagic(bytes); // Node entry: false (!)   Browser entry: true
  parseHeader(bytes); // Node entry: THROWS INVALID_HEADER_INPUT
  hasMagic(Buffer.from(bytes)); // Node entry: true
  parseHeader(Buffer.from(bytes)); // Node entry: the parsed header
  cm.inspectHeader(bytes); // works on BOTH entries — prefer this
  ```

  The contract is preserved on purpose (these two were `Buffer`-typed long before the
  browser build existed). For code that must behave identically in both runtimes, use the
  `inspectHeader` **method**, or compare against `MAGIC_BYTES` element-wise; see
  [Telling the formats apart](#telling-the-formats-apart).

- **The codecs are byte-for-byte compatible with the Node `Buffer` equivalents**, leniency
  included: `base64urlToBytes` terminates at `=`, skips non-alphabet code units (so
  line-wrapped input decodes), accepts the standard `+`/`/` alphabet as aliases, and
  discards an incomplete trailing sextet. One exception: `Buffer` in Node.js 22.24.0, 24.24.0, 26.15.0 and later skips characters above `U+00FF`, which `base64urlToBytes` still reads by their low 8 bits. `isValidBase64url`, by contrast, is a strict
  **canonical** check: it returns `true` for exactly the strings `bytesToBase64url` emits.
  `decryptText` and `decryptTextSync` are as lenient as `base64urlToBytes` unless
  `strictEncoding` is on; see [One ciphertext, many strings](#one-ciphertext-many-strings).
- **`packHeader` / `parseHeader` run the same logic the library runs on itself**, DoS caps
  and RFC 9106 floor included, so a header `parseHeader` rejects is one no decrypt path
  would have honoured.
- **A parsed header is not always one of v1.** `FORMAT_VERSION_COMMITTED` (`0x03`) marks the
  [key-committing format](#key-committing-format-v3). `parseHeader` and `inspectHeader` report it
  as `version: 3`, and `packHeader` writes it when you pass it as the third argument. The body
  behind it is laid out differently, so check `version` before you take one apart yourself.
- **`bytesToHex`, `bytesToBase64url` and `concatBytes` need a byte array**: a `Uint8Array` (a
  `Buffer` is one) or a plain array of bytes. A string, a function, and anything else without a
  whole, non-negative `length` is refused with `INVALID_BYTES`. That includes an `ArrayBuffer`,
  which is what `crypto.subtle.digest` returns: write `bytesToHex(new Uint8Array(digest))`. An array of
  larger numbers, such as a `Uint16Array`, is not refused, but it is read number by number and
  not byte by byte.

### Full export surface at a glance

|                                                                                                              | Node entry                    | Browser entry                        |
| ------------------------------------------------------------------------------------------------------------ | ----------------------------- | ------------------------------------ |
| Runtime bindings                                                                                             | **57** (56 named + `default`) | **38** (37 named + `default`)        |
| `CryptoManager`, `SECURITY_THRESHOLDS`, `isValidPassword`, `CONTAINER_VERSION`                               | ✅                            | ✅                                   |
| `CryptoError`, `CryptoErrorType`, `SecurityLevel`, `EncryptionAlgorithm`                                     | ✅                            | ✅                                   |
| Wire-format constants + `hasMagic`/`packHeader`/`parseHeader`                                                | ✅ (`Buffer`-typed)           | ✅ (`Uint8Array`-typed)              |
| Decrypt KDF policy (`DEFAULT_DECRYPT_KDF_LIMITS`, `resolveDecryptKdfLimits`, `assertKdfWithinDecryptLimits`) | ✅                            | ✅                                   |
| Codecs (`bytesToBase64url`, …)                                                                               | ✅                            | ✅                                   |
| The 19 `utils` helpers (`validatePath`, `sha256`, `sleep`, …)                                                | ✅                            | ❌ Node-only (`node:fs`/`node:path`) |
| `EncryptionResult`, `ValidatePathOptions` (types)                                                            | ✅                            | ❌ Node-only                         |

The `@hiprax/crypto/crypto-manager` subpath also exports `__resetArgon2ModuleCacheForTesting` and `__peekArgon2ProviderForTesting`. They exist for this library's own tests, are not part of the supported API and can change or disappear in any release, so do not call them. They give access to no key and no password: the first makes the next call load its Argon2id provider again, the second says which one is loaded. To ask which provider answers, use [`getArgon2Provider()`](#which-provider-answered-and-why-it-matters).

Count the bindings yourself against a build:

```bash
node -e "import('@hiprax/crypto').then(m => console.log(Object.keys(m).sort().join('\n')))"
```

## 🌐 Isomorphic API & Browser Support

`@hiprax/crypto` runs the **same code, over the same wire format, in Node and the browser.** The in-memory async API — `encryptBytes` / `decryptBytes` / `encryptText` / `decryptText` / `encryptContainer` / `decryptContainer` / `inspectHeader` / `validatePassword` / `getParameters` / `getSecurityLevel` / `getCommitmentPolicy` — lives in a runtime-agnostic core and is available in both builds. The runtime-specific primitives (CSPRNG, Argon2id, AES-256-GCM, SHA-256) are the only thing that differs: Node uses `node:crypto` plus one of its [three Argon2id providers](#argon2-providers-native-node-built-in-wasm), the browser uses Web Crypto (SubtleCrypto) + WebAssembly Argon2id (`hash-wasm`). There is **exactly one ciphertext format** — a blob produced in one runtime decrypts in the other.

### Isomorphic in-memory API

`encryptBytes(data, password?)` / `decryptBytes(data, password?)` are the foundation: they take and return `Uint8Array`, and `encryptText` / `decryptText` are thin base64url wrappers over them (one code path, and the same wire format in both runtimes).

```ts
import { CryptoManager } from '@hiprax/crypto';

const cm = new CryptoManager();
const bytes = new TextEncoder().encode('Hello World'); // any Uint8Array, incl. binary
// `password`: in a browser, what the user has typed; never a part of the code.
const ct = await cm.encryptBytes(bytes, password); // Uint8Array
const back = await cm.decryptBytes(ct, password); // byte-identical
```

The empty `Uint8Array` is accepted and produces a valid authenticated ciphertext. The caller's `data` buffer is never mutated or scrubbed (it belongs to the caller).

### Cross-runtime interop

Because both runtimes share one format and one KDF (Argon2id, whose native, Node-built-in and WASM outputs are all bit-identical for the same parameters), a ciphertext crosses the boundary transparently:

```ts
// In the browser (32 MiB Argon2id default). `password` is what the user has typed:
const ct = await cm.encryptText('secret', password);
// ...transmit `ct` (a base64url string) to a Node service...

// In Node. `password` comes from the same user, with this request:
const plaintext = await new CryptoManager().decryptText(ct, password);
// -> 'secret'   (Node reads the KDF params embedded in the ciphertext header)
```

**Do not share a passphrase of your service with the browser.** Everyone who opens the page can read what its code contains, and could then decrypt and forge everything sealed under it. A password that crosses the boundary has to be the user's own, sent over HTTPS, and the Node side takes it with a manager that has no `defaultPassphrase` ([why](#using-default-passphrase)).

The reverse direction (Node → browser) works identically, subject to the memory caveat below.

### Browser usage (and `Blob` output)

Install the WASM Argon2id provider alongside the package (Web Crypto has no Argon2id), import from the package root, and — for large payloads — hand the ciphertext bytes to a `Blob`:

```bash
npm install @hiprax/crypto hash-wasm
```

```ts
import { CryptoManager } from '@hiprax/crypto';

const cm = new CryptoManager();

// Encrypt a File/Blob the user selected, entirely client-side:
async function encryptFileInBrowser(
  file: File,
  password: string
): Promise<Blob> {
  const plaintext = new Uint8Array(await file.arrayBuffer());
  const ct = await cm.encryptBytes(plaintext, password); // Uint8Array
  // `as BlobPart` is for TypeScript only: the type also allows a SharedArrayBuffer,
  // which a Blob does not take, but the library never returns one.
  return new Blob([ct as BlobPart], { type: 'application/octet-stream' });
}

// Decrypt back to a Blob for download:
async function decryptToBlob(
  ciphertext: Uint8Array,
  password: string
): Promise<Blob> {
  const plaintext = await cm.decryptBytes(ciphertext, password);
  return new Blob([plaintext as BlobPart]);
}
```

Browser large-file handling is **in-memory** (read the file, `encryptBytes`/`decryptBytes`, hand back a `Blob`): there is no browser streaming, because Web Crypto AES-GCM is one-shot. Peak memory is proportional to the payload size, and encrypting holds a copy of the data as well — a documented limit, not a bug.

### Browser Argon2id profile (32 MiB default) and the 128 MiB-decrypt caveat

The Node default is 128 MiB Argon2id (`memoryCost = 2 ** 17`, classified `HIGH`). The **browser default is a lighter 32 MiB** profile (`memoryCost = 2 ** 15`, `timeCost = 3`, `parallelism = 1`) — which still **strictly exceeds OWASP's stated minimum configuration on both axes**: 32 MiB against its 19 MiB, at `t=3` against its `t=2`. That is ≈1.68x the minimum's memory with an extra iteration on top. It is nevertheless classified `MEDIUM` by `getSecurityLevel()`, because 32 MiB is below this library's own `HIGH` threshold. This is a runtime-specific **default**, not a format change; you can pass an explicit `memoryCost`, and every ciphertext carries its own KDF parameters on the wire.

> **⚠️ Decrypt-side memory caveat.** Because each ciphertext header embeds the _exact_ `memoryCost` used to derive its key, decrypting a ciphertext produced at 128 MiB requires allocating 128 MiB — which can OOM a memory-constrained mobile browser tab (iOS Safari WASM ceilings are as low as ~64–120 MB). **Data intended to be decrypted in browsers should be encrypted at ≤ the browser memory profile** (e.g. the 32 MiB browser default). The wire format is identical across runtimes; only the affordable KDF cost differs. Before it derives a key, a browser manager also refuses a ciphertext that costs more than its [`decryptKdfLimits`](#decrypting-untrusted-ciphertext) accept: by default, for example, one made with 512 MiB (the `ULTRA` level). Node → browser interop is only reliable when the Node side encrypts within the browser's memory budget.

### Content-Security-Policy (WASM)

The browser Argon2id path compiles WebAssembly (`hash-wasm`). Under a strict CSP that sets `script-src` (or `default-src`) without `'unsafe-eval'`, WebAssembly compilation is blocked and throws a `CompileError`. Allow it with the strictly-narrower `'wasm-unsafe-eval'` (WASM only — not JS `eval`):

```http
Content-Security-Policy: script-src 'self' 'wasm-unsafe-eval'
```

`hash-wasm` instantiates from **inline bytes** (the WASM is embedded as base64), so **no `connect-src` entry and no network fetch** are needed. Pages with no CSP run WASM fine. Supported: Chrome/Edge 97+, Firefox 102+, Safari 16+.

### Browser memory-hygiene caveats

The browser build is honest about weaker memory hygiene than Node:

- **Opaque `CryptoKey`.** Web Crypto `importKey` copies the raw key bytes into a `CryptoKey` object the library can no longer reach — so `secureClear` cannot scrub it. The engine zeroes the transient raw-key copy it owns immediately after import, but the `CryptoKey` itself lives until GC.
- **Immutable V8 strings.** As in Node, passwords and decrypted text are JavaScript strings; they are GC-managed and cannot be zeroed (see [Threat Model](#-threat-model)).
- **`hash-wasm` keeps copies too**, of the password and of its own working data. [Memory Security](#memory-security) has the full list of what is cleared and what cannot be reached.
- **Secure context required.** `crypto.subtle` is only available in a [secure context](https://developer.mozilla.org/en-US/docs/Web/Security/Secure_Contexts) (HTTPS or `localhost`). On an insecure origin, `globalThis.crypto.subtle` is `undefined`, and every encrypt and decrypt call fails with a `CryptoError` whose [`cause`](#the-original-error-cause) is a `TypeError`. The code is `ENCRYPTION_FAILED` from `encryptBytes` and `encryptText`, `CONTAINER_ENCRYPTION_FAILED` from `encryptContainer`, and `DECRYPTION_FAILED` from the three methods that decrypt.

### Node-only methods throw in the browser

The synchronous (PBKDF2) paths, the streaming file paths, and the `Buffer`-typed low-level primitives cannot be expressed with one-shot, async Web Crypto, so in the browser build all eleven are present as stubs that raise `CryptoError(INVALID_INPUT, 'UNSUPPORTED_IN_BROWSER')`: `encryptTextSync`, `decryptTextSync`, `encryptFile`, `decryptFile`, `encryptFileSync`, `decryptFileSync`, `encryptData`, `decryptData`, `deriveKey`, `deriveKeySync`, and `generateSecureRandom`.

**Each stub fails the way its Node counterpart's signature promises**, which matters for error handling: the eight synchronous ones throw synchronously, while the three declared `async` (`deriveKey`, `encryptFile`, `decryptFile`) **reject** rather than throw, so a `.catch()` or a `try`/`await`/`catch` written against the Node build keeps working unchanged against the browser build. Use the in-memory async API (`encryptBytes` / `decryptBytes` / `encryptText` / `decryptText` / `encryptContainer` / `decryptContainer`) instead. The `./utils` file helpers are Node-only and are not exported from the browser build.

## 📦 Container Mode (v2 envelope)

Container mode is an **optional, additive** wire format (magic `HPCR`, version `0x02`) for sealing a payload **together with confidential metadata and an end-to-end integrity check**. It is separate from the v1 text/file ciphertext — it does not touch `encryptBytes`/`decryptBytes` — and, like the rest of the in-memory API, it is **isomorphic** (available in Node and the browser). It differs from `encryptBytes` in three ways:

1. **Two-layer keying (KEK/DEK).** An Argon2id key-encryption key (KEK), derived from the password, wraps a fresh random 32-byte data-encryption key (DEK) with AES-256-GCM; the DEK encrypts the metadata and the payload.
2. **Confidential metadata.** The optional `filename` / `mime` (plus the derived `size` and the plaintext SHA-256) are packed into a metadata block that is itself encrypted under the DEK, so their contents do not appear in cleartext anywhere in the output. **Two lengths are visible without the password:** the exact size of the payload, and the length of `filename` and `mime` taken together, so also whether there is any. To hide the size, pad the data before you seal it; to hide the length of name and type, leave them out. The other formats show the exact size of the data as well.
3. **End-to-end integrity.** The SHA-256 of the plaintext is embedded and re-verified on decrypt (`CONTAINER_INTEGRITY_FAILED` on mismatch), on top of the per-segment GCM authentication.

The AES-GCM AAD of all three segments (DEK-wrap, metadata, payload) is the configured context string (`aad`) bound to the verbatim 22-byte header, so tampering with the version, KDF parameters, or any reserved byte flips every tag — and, exactly like the v1 path, a custom `aad` provides cross-application domain separation: a container sealed by a manager configured with `aad: 'app-A'` cannot be opened by one configured with `aad: 'app-B'`, even with the same password and parameters.

### Usage

```ts
import { CryptoManager } from '@hiprax/crypto';

const cm = new CryptoManager();
const data = new TextEncoder().encode('report contents');

// `password`: in a browser, what the user has typed; never a part of the code.
const container = await cm.encryptContainer(data, password, {
  filename: 'report.txt',
  mime: 'text/plain',
});

const { data: back, meta } = await cm.decryptContainer(container, password);
console.log(meta); // { size: 15, filename: 'report.txt', mime: 'text/plain' }
```

Container mode is an **in-memory** format (no streaming). Persist or transmit the bytes with the idioms natural to each runtime:

```ts
// Node — a file container:
import { readFileSync, writeFileSync } from 'node:fs';
writeFileSync(
  'report.hpcr',
  await cm.encryptContainer(readFileSync('report.txt'), password, {
    filename: 'report.txt',
    mime: 'text/plain',
  })
);

// Browser — download as a Blob (`as BlobPart` is for TypeScript only):
const blob = new Blob([
  (await cm.encryptContainer(bytes, password, { filename })) as BlobPart,
]);
```

> The container is memory-bounded (the whole payload, and a copy of it while it is sealed, is held in memory to hash and encrypt it); it is intended for small-to-medium payloads. In Node, one call takes a payload of at most 2,147,483,646 bytes, just under 2 GiB, although the format has room for almost 4 GiB ([why](#the-aes-gcm-per-invocation-size-limit)). For larger files in Node, use the streaming `encryptFile` / `decryptFile` methods.

### The sender chooses the file name and the MIME type

`meta.filename` and `meta.mime` are what the person who sealed the container wrote; only a lone surrogate was sealed as U+FFFD. That they are authenticated means that nobody changed them on the way. It does not mean that they are harmless: `filename` can be `../../etc/cron.d/job`, `CON`, or a name that is displayed as `reportexe.txt` but ends in `.exe`. If you accept containers from people you do not trust, treat both as untrusted input.

**Pass a value through `sanitizeFilename` before it becomes a file name, or part of one:**

```ts
import { writeFile } from 'node:fs/promises';
import path from 'node:path';
import { sanitizeFilename } from '@hiprax/crypto';

const { data, meta } = await cm.decryptContainer(container, password);
const name = sanitizeFilename(meta.filename ?? ''); // 'file' if there is none
// 'wx' fails instead of replacing a file that already has this name.
await writeFile(path.join(inboxDir, name), data, { flag: 'wx', mode: 0o600 });
```

- **Use a directory that holds nothing else**, and not one that a web server serves. A sanitized name stays inside the directory, but it can still be `.htaccess` or `index.html`.
- **To ask whether a name was sealed at all, use `Object.hasOwn(meta, 'filename')`.** `meta` is an ordinary object. If a flaw elsewhere in your application lets an attacker write to `Object.prototype` (prototype pollution), `meta.filename` of a container without a file name reads as the attacker's value, and so does `meta.mime`. A plain read cannot show the difference.
- **Do not trust `mime` as a content type.** Compare it with a list of the types you expect before you send it as a `Content-Type` header or give it to a `Blob`. A page that opens a `text/html` blob URL runs the scripts in it with the rights of your site.
- **In a browser, `sanitizeFilename` is not available**, because the `utils` helpers are Node-only. A browser replaces path separators in the name of an `<a download>` link itself, but the sender still chooses the extension, such as `.exe`. Put the name on the page as text (`textContent`), never as HTML. If you send it to a server, sanitize it there.

### Version isolation

Container mode and the methods for text, bytes and files reject each other's blobs:

- Feeding a v2 container to `decryptBytes` / `decryptText` throws `CryptoError` (in the default `legacyMode: 'auto'` the header parser rejects the `0x02` version and the v0 fallback cannot rescue it, surfacing as `DECRYPTION_FAILED`; `strict` / `reject` surface `UNSUPPORTED_VERSION`).
- Feeding a v0, v1 or v3 blob to `decryptContainer` is rejected by a pure, DoS-bounded header parse **before any key derivation runs** (shorter than the 174-byte fixed overhead → `TRUNCATED_CONTAINER`; otherwise no `HPCR` magic → `CONTAINER_INVALID_MAGIC`, wrong version → `CONTAINER_UNSUPPORTED_VERSION`).

### Container error codes

The codes of the container methods, grouped by when they can fire. The password codes of every method that takes a password come on top (`INVALID_PASSWORD`, `WEAK_PASSWORD` when sealing, `PASSWORD_NOT_WELL_FORMED`, `PASSWORD_TOO_MANY_COMBINING_MARKS`), and so do the codes of the key derivation (`ARGON2_NOT_AVAILABLE`, `KEY_DERIVATION_FAILED`):

- **Argument type**: a `container` that is not a `Uint8Array` throws `INVALID_ENCRYPTED_DATA`, not a container-specific code — `decryptContainer` type-checks its own argument before it reaches the parser. (The parser has its own `INVALID_CONTAINER_INPUT` for the same condition, but the internal parser is not exported, so that code is unreachable through the public API.)
- **Pre-authentication structural parse** (before any key derivation): `TRUNCATED_CONTAINER` (shorter than the 174-byte fixed overhead, or a `metaLen` that overruns the buffer), `CONTAINER_INVALID_MAGIC`, `CONTAINER_UNSUPPORTED_VERSION` (version byte ≠ `0x02`), `CONTAINER_UNSUPPORTED_KDF`, `CONTAINER_INVALID_HEADER_PARAM` (a non-positive parameter, or `memoryCost < 8 * parallelism`), `CONTAINER_KDF_PARAMS_OUT_OF_BOUNDS`, `CONTAINER_KDF_COST_EXCEEDS_DECRYPT_LIMITS` and `CONTAINER_KDF_COST_BELOW_DECRYPT_MINIMUM` (within the wire-format caps but outside this manager's `decryptKdfLimits` budget).
- **Input validation on the seal side**: `INVALID_DATA` (`data` is not a `Uint8Array`, or its memory was transferred away), `INVALID_CONTAINER_META` (non-string `filename`/`mime`), `CONTAINER_METADATA_TOO_LARGE` (a field over 65535 UTF-8 bytes), `CONTAINER_DATA_TOO_LARGE` (payload over `0xffffffff`).
- **Post-authentication**: `CONTAINER_METADATA_MALFORMED` (the decrypted metadata block has an unknown flag bit, a length prefix that overruns, or trailing bytes), `CONTAINER_INTEGRITY_FAILED` (the decrypted payload does not match its embedded SHA-256, or its length does not match the sealed `size`).
- **Operation wrappers**, for a non-`CryptoError` that escapes the engine: `CONTAINER_ENCRYPTION_FAILED` (type `ENCRYPTION_FAILED`) and `CONTAINER_DECRYPTION_FAILED` (type `DECRYPTION_FAILED`).

Every code in the list above carries type `DECRYPTION_FAILED` except `INVALID_ENCRYPTED_DATA`, `TRUNCATED_CONTAINER`, `CONTAINER_KDF_PARAMS_OUT_OF_BOUNDS`, `CONTAINER_KDF_COST_EXCEEDS_DECRYPT_LIMITS`, `CONTAINER_KDF_COST_BELOW_DECRYPT_MINIMUM`, `INVALID_DATA`, `INVALID_CONTAINER_META`, `CONTAINER_METADATA_TOO_LARGE`, `CONTAINER_DATA_TOO_LARGE` and the unreachable `INVALID_CONTAINER_INPUT`, which are `INVALID_INPUT`, and `CONTAINER_ENCRYPTION_FAILED`, which is `ENCRYPTION_FAILED`. All of the above were confirmed by probe against this build. The byte layout is documented under [Container Format (v2)](#container-format-v2).

**What the codes give away.** A wrong password, a mismatched `aad` and a flipped bit in the encrypted parts all give the generic `DECRYPTION_FAILED`. A changed header or length field can give one of the structural codes instead, before a key is derived and whatever the password, so those say nothing about it. The two post-authentication codes do: they appear only after the password has unlocked the container. Someone who builds a container, or who exchanges the encrypted parts of a genuine one, can therefore tell from them that the password was right, although the call failed. Treat them like a success when you decide what an untrusted caller may see; [the deployment rule](#deployment-rule-a-held-passphrase-facing-untrusted-input) says what to do.

## 🔧 Configuration

### Asynchronous vs Synchronous Operations

The library provides both asynchronous and synchronous versions of encryption/decryption operations:

#### When to use the asynchronous methods (recommended)

- Use **Argon2id** for key derivation (more secure)
- Better for performance and scalability
- Non-blocking operations **on the native and built-in Argon2id providers**; on the WASM provider the derivation runs on the calling thread and blocks the event loop, so check [which provider answered](#which-provider-answered-and-why-it-matters) before serving untrusted traffic
- Methods: `encryptText()`, `decryptText()`, `encryptFile()`, `decryptFile()`

#### When to use the synchronous methods

- Use **PBKDF2** for key derivation (less secure but synchronous)
- Blocking operations
- Useful for simple scripts or when async/await is not available
- Methods: `encryptTextSync()`, `decryptTextSync()`, `encryptFileSync()`, `decryptFileSync()`

**Note**: Synchronous operations use PBKDF2 with **600,000 iterations** (SHA-256) by default — matching the OWASP 2023+ recommendation for PBKDF2-HMAC-SHA256 (still current in 2026). The iteration count is configurable via the constructor option `pbkdf2Iterations` and is embedded in every ciphertext header, so changing it later does not break old data, unless the iteration count of that data is outside the manager's [`decryptKdfLimits`](#decrypting-untrusted-ciphertext) (by default they accept up to 2,000,000, or up to the manager's own `pbkdf2Iterations` or `legacyPbkdf2Iterations`, whichever is higher). Argon2id (used by the async paths) remains the stronger choice for production use because it is memory-hard.

**Backward compatibility**: Versions of this library prior to 0.11.0 used 100,000 PBKDF2 iterations and did not embed the iteration count in the ciphertext. Such legacy v0 ciphertexts continue to decrypt successfully under the default `legacyMode: 'auto'`; the decoder uses `legacyPbkdf2Iterations` (default 100,000) as the assumed iteration count. Override `legacyPbkdf2Iterations` only if you have legacy data that was produced with a non-default value.

**Security upgrade rationale**: Bumping the default from 100,000 → 600,000 reflects the 6× increase in baseline GPU brute-force resistance recommended by OWASP since 2023. Existing v1 ciphertexts produced with the old default would still decrypt correctly because their iteration count is embedded in the header — only legacy v0 sync data is affected, and it remains decryptable under `legacyMode: 'auto'`.

**Important**: Synchronous and asynchronous functions are not compatible with each other due to different key derivation methods. Always use the same type (sync or async) for both encryption and decryption.

### Progress callbacks for file ops

All four file methods accept an optional fourth argument: a `progress` callback of type `ProgressCallback = (bytesProcessed: number, totalBytes: number) => void`. When supplied, the callback is invoked periodically during encryption/decryption, for example to update a UI. Its result is not waited for, so an async callback cannot hold the operation back. `progress` is a function, or `undefined` for none; anything else, `null` included, throws `CryptoError(INVALID_INPUT, 'INVALID_PROGRESS')` before a file is opened.

#### Contract

| Method            | Initial event     | Per-chunk events             | Final event                | Total denomination                |
| ----------------- | ----------------- | ---------------------------- | -------------------------- | --------------------------------- |
| `encryptFile`     | `(0, totalBytes)` | per readable `data` event    | `(totalBytes, totalBytes)` | input file size (plaintext bytes) |
| `decryptFile`     | `(0, totalBytes)` | per readable `data` event    | `(totalBytes, totalBytes)` | input file size (ciphertext)      |
| `encryptFileSync` | `(0, totalBytes)` | _none_ — no per-chunk events | `(totalBytes, totalBytes)` | input file size (plaintext bytes) |
| `decryptFileSync` | `(0, totalBytes)` | per 64 KiB chunk             | `(totalBytes, totalBytes)` | input file size (ciphertext)      |

Universal invariants: `processed` is monotonically non-decreasing across events for a single call, every event reports the same `total`, and the **final** invocation always has `processed === total` (so a call always ends with a "100% done" event). It is the only event that comes after the output is in place. Except in `encryptFileSync`, the last chunk usually reports `processed === total` as well, before the rename, so wait until the call has finished before you use the file.

#### Throwing inside a progress callback aborts the operation

If the callback throws, the file method stops and fails with what you threw. The temp file is deleted, and nothing is written to `outputPath`. (If the temp file cannot be deleted, it is emptied if possible, but what you threw [does not tell you](#output-files).) The last event (`total`, `total`) comes after the rename, so an exception thrown there cannot undo it: the call reports the error, but the complete new output is already at `outputPath`. This is the intentional design: silently swallowing the throw would hand back a "successful" encryption to a caller who thought they had aborted.

- **You get back the same value**, not a `CryptoError` around it, so `instanceof MyError` and `===` work. The library neither changes it nor looks into it: a frozen error, a function or an object of your own arrives as itself. Only a primitive, such as a string, arrives as the `cause` of a plain `Error`.
- **An async callback may cancel too, but only in time.** TypeScript accepts an `async` function here. Nothing waits for it, but if it rejects, `encryptFile` and `decryptFile` are cancelled as by a throw, provided they see the rejection before the rename. A later rejection is ignored, and so is every rejection in `encryptFileSync` and `decryptFileSync`, which return before it can be seen. To cancel for certain, throw from a function that is not async.
- **[`retryWithBackoff`](#utility-functions) does not repeat a cancelled call**, unless you pass a `shouldRetry` of your own that says so, or the file method belongs to another copy of this package. Repeating it would override your cancel. If the cancel came in the last event of an encryption in place (`inputPath` equal to `outputPath`), it would also encrypt the file once more.
- **A file error that comes after the cancel does not replace it.** You still get what you threw.

If you want best-effort progress reporting that never aborts the underlying op, wrap your callback in a try/catch yourself:

```typescript
await crypto.encryptFile(
  'input.txt',
  'output.enc',
  password,
  (processed, total) => {
    try {
      myUI.updateProgress(processed, total);
    } catch {
      // swallowed — encryption keeps going
    }
  }
);
```

#### Examples

```typescript
// `ProgressCallback` is an interface, so it needs a type-only import — a plain
// named import fails under `verbatimModuleSyntax` / `isolatedModules`.
import { CryptoManager, type ProgressCallback } from '@hiprax/crypto';

const crypto = new CryptoManager();

// Async encrypt with a console progress bar
const printProgress: ProgressCallback = (processed, total) => {
  const pct = total === 0 ? 100 : Math.round((processed / total) * 100);
  process.stdout.write(`\rencrypt ${pct}% (${processed}/${total} bytes)`);
};
await crypto.encryptFile('input.bin', 'output.enc', password, printProgress);

// Async decrypt with the same callback shape
await crypto.decryptFile(
  'output.enc',
  'decrypted.bin',
  password,
  (processed, total) => console.log(`decrypt ${processed}/${total} bytes`)
);

// Sync encrypt — fires once at start and once after the rename
crypto.encryptFileSync(
  'input.bin',
  'output.enc',
  password,
  (processed, total) => console.log(`sync encrypt ${processed}/${total}`)
);

// Sync decrypt — fires per 64 KiB chunk
crypto.decryptFileSync(
  'output.enc',
  'decrypted.bin',
  password,
  (processed, total) => console.log(`sync decrypt ${processed}/${total}`)
);
```

The `progress` argument is fully optional — every call shape that worked before this argument was added continues to work unchanged.

### Security Levels

The library supports different security levels based on Argon2 parameters. The current threshold table is the one that ships with the v1.0.0 stable release; it was last tightened during pre-1.0 development (in the v0.15.0 dev iteration, Task 18) to track OWASP 2026 guidance for Argon2id — the **HIGH** tier moved from `memoryCost: 2^16` (64 MiB) up to `memoryCost: 2^17` (128 MiB), and **ULTRA** moved from `2^18` up to `2^19` (512 MiB):

- **Low**: `memoryCost < 2^14` OR `timeCost < 2` (Fast, less secure — fallback tier)
- **Medium**: `memoryCost: 2^14` (16 MiB), `timeCost: 2` — **this library's own floor, and it sits below OWASP's stated minimum**: the same `t=2`, but 16 MiB against the 19 MiB OWASP asks for. Treat `MEDIUM` as a deliberate trade for resource-constrained devices, not as a recommended configuration. The 12/9/7 MiB rows in OWASP's list are not cover for it, because each pairs its lower memory with _more_ iterations, which `MEDIUM` does not. (The browser default is also classified `MEDIUM` by this table, but at 32 MiB / `t=3` it exceeds OWASP's minimum on both axes — the tier label is coarser than the comparison.)
- **High**: `memoryCost: 2^17` (128 MiB), `timeCost: 3` (**the Node default** — above every configuration OWASP lists, which top out at `m=47104` / 46 MiB, and far above the stated minimum)
- **Ultra**: `memoryCost: 2^19` (512 MiB), `timeCost: 4` (Maximum — paranoid tier for offline / async-only workloads)

A configuration is reported at a tier only when **both** `memoryCost` AND `timeCost` clear that tier's minimum; if either parameter falls short, classification falls through to the next-lower tier.

#### Migration note (any pre-1.0 dev release → v1.0.0)

The default `memoryCost` was bumped from `2^16` (64 MiB) to `2^17` (128 MiB) during pre-1.0 development and is the v1.0.0 stable default. This is a **deliberate performance regression** that doubles the memory footprint and roughly doubles the latency of every async key-derivation call. The trade-off buys roughly 2× the GPU brute-force resistance in line with current OWASP guidance.

- **Existing v1 ciphertexts continue to decrypt unchanged.** Each ciphertext header embeds the exact `memoryCost` / `timeCost` / `parallelism` that were used to derive its key, so the decoder applies the embedded values rather than the constructor default. Data encrypted under the old 64 MiB default round-trips under the new default with no migration step.
- **To opt back into the previous 64 MiB profile**, pass `memoryCost: 2 ** 16` to the `CryptoManager` constructor. This is the recommended escape hatch for resource-constrained environments (mobile, embedded, low-memory containers, shared free-tier hosts). Note: a `CryptoManager` configured this way will report `getSecurityLevel() === 'medium'` rather than `'high'`, which accurately reflects the post-bump threshold table.
- **To be classified ULTRA**, you now need `memoryCost: 2 ** 19` (512 MiB) AND `timeCost: 4`. The settings that used to earn ULTRA (`2 ** 18` = 256 MiB with `timeCost: 4`) now classify as HIGH, because 256 MiB clears the new HIGH floor of `2 ** 17` but not the new ULTRA floor of `2 ** 19`.

#### Programmatic introspection

The threshold table is exported as `SECURITY_THRESHOLDS` so downstream tooling can assert configurations meet a baseline at startup:

```typescript
import { CryptoManager, SECURITY_THRESHOLDS } from '@hiprax/crypto';

const cm = new CryptoManager({
  memoryCost: SECURITY_THRESHOLDS.HIGH.memoryCost,
  timeCost: SECURITY_THRESHOLDS.HIGH.timeCost,
});

// Or assert that whatever was configured meets your minimum:
const params = cm.getParameters();
if (
  params.argon2Options.memoryCost < SECURITY_THRESHOLDS.HIGH.memoryCost ||
  params.argon2Options.timeCost < SECURITY_THRESHOLDS.HIGH.timeCost
) {
  throw new Error('crypto policy below HIGH');
}
```

`SECURITY_THRESHOLDS` is `Object.freeze`d (recursively) and typed `as const`, so consumers cannot mutate it to weaken the bar at runtime.

#### Migration: v1.0.0 → v1.1.0

v1.1.0 ships **two security fixes** that change the on-disk wire format for v1 ciphertexts (a security-fix minor release; v0 ciphertexts are unaffected):

1. **The 22-byte v1 header is now bound to the AES-GCM auth tag** (via the AAD). Pre-fix, an attacker could flip bits in the header's reserved-byte regions (offsets 16–21 for Argon2id, 10–21 for PBKDF2-SHA256) without invalidating the auth tag — a categorical break of the integrity contract. Post-fix, ANY mutation of the header bytes (including reserved-byte regions) makes decryption fail: with `DECRYPTION_FAILED` (in the file methods `FILE_DECRYPTION_FAILED` or `SYNC_FILE_DECRYPTION_FAILED`) where only the GCM tag can notice it, as in a reserved byte, or with a more specific code where the header is refused before that (in the default `legacyMode: 'auto'` only the codes about KDF cost and bounds are kept, and the others normally become the generic code).
2. **`parseHeader` rejects out-of-range KDF parameters** with `KDF_PARAMS_OUT_OF_BOUNDS` BEFORE invoking the KDF. Caps: Argon2id `memoryCost <= 2^22` (4 GiB), `timeCost <= 100`, `parallelism <= 64`; PBKDF2 `iterations <= 10_000_000`. Note these bounds are **inclusive**, so they do not by themselves stop a ~100-byte ciphertext from requesting `memoryCost = 4 GiB`: that is what the per-instance `decryptKdfLimits` budget added in 1.8.0 is for — see [Decrypting untrusted ciphertext](#decrypting-untrusted-ciphertext). Additionally, `parseHeader` enforces the Argon2id RFC 9106 §3.1 cross-field floor `memoryCost >= 8 * parallelism` (code `INVALID_HEADER_PARAM`); no legitimately-produced ciphertext can violate this floor since the constructor enforces it at construction time.

**Impact on existing v1 ciphertexts:** v1 ciphertexts produced by **v1.0.0 specifically** were encrypted with the unbound AAD and therefore will NOT decrypt under v1.1.0's default. Two migration paths:

```typescript
// Option A: re-encrypt under v1.1.0 (recommended).
const cmLegacy = new CryptoManager({ legacyHeaderAad: true });
const cmNew = new CryptoManager(); // v1.1.0 default — header-bound AAD
const plaintext = await cmLegacy.decryptText(v100Ciphertext, password);
const v110Ciphertext = await cmNew.encryptText(plaintext, password);

// Option B: keep using legacyHeaderAad: true at decrypt time.
// Note this opts back in to the v1.0.0 vulnerability where reserved
// bytes are silently mutable. Recommend Option A. Never encrypt with this manager:
// what it writes has the same flaw, and a manager without the option refuses it.
const cmCompat = new CryptoManager({ legacyHeaderAad: true });
const compatPlaintext = await cmCompat.decryptText(v100Ciphertext, password);
```

v0 (legacy unversioned) ciphertexts are unaffected by either change — they always used (and continue to use) just the AAD context string for AAD, and they have no header to subject to the parameter caps.

### Password Requirements

A password is accepted if **either** of the following holds:

1. **Passphrase rule** — at least **20 characters**, regardless of character composition. This accepts passphrases of several words like `correct horse battery staple longer`, which are strong if the words were chosen at random.
2. **Composition rule** — at least **8 characters**, AND contains:
   - at least one uppercase letter (`[A-Z]`)
   - at least one lowercase letter (`[a-z]`)
   - at least one digit (`\d`)
   - at least one **non-alphanumeric** character (any character outside `[A-Za-z0-9]` — so `_`, `-`, `+`, `[`, `]`, non-ASCII punctuation, etc. all count as "special").

**These rules do not tell whether a password is easy to guess.** `Password1!` meets the second one and twenty times `a` the first. NIST [SP 800-63B](https://pages.nist.gov/800-63-4/sp800-63b.html#passwordver) asks for length instead of composition rules, but it also requires that a new password is compared with a list of commonly used, expected and compromised passwords. This library does not do that for you: if people choose the passwords, compare them with such a list before you use them here, or generate the password (see [`generateRandomString`](#utility-functions)).

`validatePasswordStrength` can help a person choose. Its `isValid` is the answer of the two rules above, and its `score` (0 to 5) and `feedback` are advice. The score is at most 2, with an entry in `feedback`, if the whole password is

- a block of 1 to 10 characters (UTF-16 units) that is repeated: at least two complete copies, and possibly the start of one more, or
- one of 25 very common passwords such as `password`, `qwerty` or `letmein`, in any case and with any digits, signs and spaces behind its last letter.

Nothing else caps the score, for example no sequence such as `abcdefgh`, so a score of 5 is not a proof of strength either.

Validation runs in every method that encrypts with a password: `encryptText`, `encryptTextSync`, `encryptBytes`, `encryptContainer`, `encryptFile` and `encryptFileSync`. A password that meets neither rule is refused with `WEAK_PASSWORD` before anything is encrypted. These two rules do **not** apply to decryption, so that data stays readable if they ever become stricter, nor to the low-level `deriveKey` and `deriveKeySync`, which accept a password of any strength. All of these methods refuse the [passwords listed below](#passwords-that-are-refused).

A `defaultPassphrase` (constructor option) that is not empty is also validated at construction time, so a weak one fails fast with `WEAK_PASSWORD` rather than at first use. An empty one counts as not set. If you need to decrypt legacy data encrypted under a weaker password, pass `skipPasswordValidation: true` to bypass the constructor check (this does **not** disable encryption-time validation, Unicode NFC normalisation, or the refusal of [certain passwords](#passwords-that-are-refused)).

**Memory hygiene of `defaultPassphrase`.** The library holds the configured `defaultPassphrase` for the instance, behind an accessor, as a plain V8 string. V8 strings are immutable and GC-managed, so `secureClear` (which only zero-fills byte arrays) cannot scrub them — the password stays resident for the full lifetime of the `CryptoManager` instance plus an unbounded GC tail for any internal V8 string copies. For sensitive workloads, **prefer passing the password explicitly to each `encrypt*` / `decrypt*` call** so the password's V8-string lifetime is bounded by the call frame rather than the manager instance. `defaultPassphrase` is a convenience for short-lived scripts and CLI tools where the additional retention is not part of your threat model. See [Threat Model](#-threat-model) for the broader memory-hygiene picture.

**A manager does not show its `defaultPassphrase`.** `console.log`, `util.inspect`, `JSON.stringify`, an error that carries the manager, and a copy made with a spread or `Object.assign` leave it out. Code that reads it on purpose still gets it: a subclass through `this.defaultPassphrase`, a debugger, or `util.inspect` with both `showHidden` and `getters` turned on. Two things stay yours to keep out of logs: the options object you gave the constructor, and the field of a subclass that declares its own `defaultPassphrase`.

Passwords are NFC-normalised (`String.prototype.normalize('NFC')`) before key derivation. This means `'café'` typed as a precomposed `é` (U+00E9) and the same character typed as `e + U+0301` (combining acute accent) derive the **same** key, however the input method composed it.

The two rules above are applied before that normalisation, to the string as you passed it, and they count UTF-16 units (`string.length`). A passphrase typed with combining characters can therefore reach 20 with fewer visible characters, and most emoji count as two or more. The key is always derived from the normalised form, so this changes which passwords are accepted, not how strong an accepted one is.

#### Passwords that are refused

Two kinds of password are refused before they are normalised and before a key is derived. This applies to every method that takes a password, **on decryption too**, to `deriveKey` and `deriveKeySync`, and to a `defaultPassphrase` at construction, also with `skipPasswordValidation: true`. The error has the type `INVALID_INPUT`, and its message does not contain the password.

| The password                                                                            | `code`                              |
| --------------------------------------------------------------------------------------- | ----------------------------------- |
| contains a lone surrogate, half of a UTF-16 pair, for example from an emoji cut in half | `PASSWORD_NOT_WELL_FORMED`          |
| has more than 128 combining marks, or letters that join the one before them, in a row   | `PASSWORD_TOO_MANY_COMBINING_MARKS` |

- **A lone surrogate** has no UTF-8 form. Every encoder writes U+FFFD (`\uFFFD`) for it, so passwords that differ only there would open the same data.
- **Combining marks, and letters that join the one before them,** are sorted and composed when a password is normalised, on the calling thread and in time that can grow with the square of the run. A password of 100 KB could stop the process for seconds. The letters are the Hangul vowels U+1161 to U+1175, the Hangul final consonants U+11A8 to U+11C2, and the vowel signs U+16D67 and U+16D68 of Kirat Rai; marks and letters are counted together. No real password comes near the limit: Unicode calls 30 combining marks in a row "significantly beyond what is required for any linguistic or technical usage" ([UAX #15](https://www.unicode.org/reports/tr15/#Stream_Safe_Text_Format)), and a Korean syllable has at most two of these letters, behind a first consonant that ends the run. With the limit, the time grows in proportion to the length of the password, so still set a maximum length for one that comes from a request.

`validatePassword` and `isValidPassword` only check the two rules above and can return `true` for such a password. No option turns the refusal off.

**Data sealed under such a password by version 1.10.0 or older can be recovered.**

- _A lone surrogate:_ replace it with the character it was encoded as. The result gives the same key. The same line repairs an `aad`.

  ```typescript
  const usable = value.replace(/\p{Surrogate}/gu, '\uFFFD');
  ```

  For a password, use it to open the old data, and seal that again under another one. Do not run it over every password that comes in: different passwords would then open the same data again.

- _Too many combining marks or joining letters:_ install version 1.10.0 beside this one under another name, open the data with it, and seal it again with this version under a password within the limit.

  ```bash
  npm install crypto-old@npm:@hiprax/crypto@1.10.0
  ```

  ```typescript
  import { CryptoManager as OldCryptoManager } from 'crypto-old';
  ```

**Other text is not refused.** A lone surrogate in the text you pass to `encryptText` or `encryptTextSync`, or in the `filename` or `mime` of a [container](#-container-mode-v2-envelope), comes back as U+FFFD, and `sha256` hashes it as U+FFFD. If you cut a text into pieces, cut between characters. Or encode the whole text first, cut the bytes, and seal them with `encryptBytes`.

### Ciphertext Format (v1)

This is the format every text, bytes and file method writes, async or sync, unless you turn on `keyCommitment`: then they write [v3](#key-committing-format-v3). It begins with a 22-byte versioned header. This makes the format self-describing: the KDF used and its exact parameters travel with the ciphertext, so a `CryptoManager` configured with different defaults can still decrypt data produced by another instance, if its cost is within the reading manager's [`decryptKdfLimits`](#decrypting-untrusted-ciphertext).

**Header layout (22 bytes total)**

| Offset | Length | Field        | Meaning                                                        |
| ------ | ------ | ------------ | -------------------------------------------------------------- |
| 0      | 4      | `magic`      | ASCII `"HPCR"`, also in v2 and v3; `version` tells them apart  |
| 4      | 1      | `version`    | `0x01`                                                         |
| 5      | 1      | `kdf-id`     | `0x00` = Argon2id (async paths), `0x01` = PBKDF2-SHA256 (sync) |
| 6      | 16     | `kdf-params` | KDF-specific parameter block (see below)                       |

**KDF parameter block (16 bytes, big-endian)**

For Argon2id (`kdf-id = 0x00`):

```text
[memoryCost: 4 bytes BE u32][timeCost: 4 bytes BE u32][parallelism: 2 bytes BE u16][reserved: 6 bytes zero]
```

For PBKDF2-SHA256 (`kdf-id = 0x01`):

```text
[iterations: 4 bytes BE u32][reserved: 12 bytes zero]
```

**Full ciphertext layouts**

Text (base64url-encoded):

```text
[v1 header: 22][salt: 32][iv: 12][tag: 16][ciphertext: variable]
```

File (binary):

```text
[v1 header: 22][salt: 32][iv: 12][ciphertext: variable][tag: 16]
```

The tag-position difference (text vs file) is unchanged from the legacy format: file encryption streams the ciphertext and only knows the auth tag once the stream completes, so it must append the tag at the end.

**Backward compatibility (v0)**

Ciphertexts produced before this format was introduced (no magic bytes) are still accepted by default. The constructor option `legacyMode` controls this behaviour:

- `'auto'` (default): legacy v0 ciphertexts are decrypted using the parameters configured on this `CryptoManager`.
- `'strict'`: legacy v0 ciphertexts are rejected with `CryptoError` code `LEGACY_FORMAT_REJECTED`.
- `'reject'`: legacy v0 ciphertexts are rejected with `CryptoError` code `UNSUPPORTED_FORMAT`.

There is no option to encrypt in v0.

```typescript
import { CryptoManager } from '@hiprax/crypto';

// Default: accept legacy v0 ciphertexts.
const auto = new CryptoManager();

// Refuse to decrypt anything that lacks a header.
const strict = new CryptoManager({ legacyMode: 'strict' });

// Inspect the format of an existing ciphertext without decrypting:
const encrypted = await auto.encryptText('hello', password);
const header = auto.inspectHeader(encrypted);
console.log(header); // { version: 1, kdfId: 0, params: { kind: 'argon2id', ... }, headerLen: 22 }
```

**Decryption error codes specific to the format header**

- `UNSUPPORTED_VERSION`: header magic matches but the version byte is not one the method reads — most often a [v2 container](#container-format-v2) (version `0x02`) fed to a method for text, bytes or files. They read `0x01` and `0x03` ([v3](#key-committing-format-v3)), and so does `inspectHeader`. `inspectHeader` reports the code unconditionally; the decrypt methods do not always (see the note below).
- `UNSUPPORTED_KDF`: header KDF identifier is unknown.
- `KDF_MISMATCH`: ciphertext was produced by the sync path but is being decrypted by the async path (or vice-versa).
- `INVALID_MAGIC`: only emitted by the low-level `parseHeader` helper when the magic check fails (the high-level decrypt methods treat that case as v0 and apply `legacyMode`).
- `TRUNCATED_HEADER`, `INVALID_HEADER_PARAM`: defensive parser errors for a malformed v1 or v3 header.
- `KDF_PARAMS_OUT_OF_BOUNDS`: a header asking for KDF work beyond the wire-format caps.
- `KDF_COST_EXCEEDS_DECRYPT_LIMITS` / `KDF_COST_BELOW_DECRYPT_MINIMUM`: a header within the wire-format caps but outside this manager's own `decryptKdfLimits` budget. Raised before any key derivation; the message names which ceiling fired.
- `LEGACY_FORMAT_REJECTED` / `UNSUPPORTED_FORMAT`: emitted in `'strict'`/`'reject'` modes when a v0 ciphertext is presented.
- `KEY_COMMITMENT_REQUIRED` (type `INVALID_INPUT`): the manager has `requireKeyCommitment` and the input is not [v3](#key-committing-format-v3). Raised before any key derivation. A few codes come before it: `KDF_PARAMS_OUT_OF_BOUNDS` in every mode, and in `'strict'`/`'reject'` modes the codes for a missing, unreadable or unsupported header. The `decryptKdfLimits` codes come after it, so they are only reported for v3.

**In the default `legacyMode: 'auto'`, most of the codes above are not what a decrypt call will actually report.** `auto` treats _any_ header-parse failure as "this might be a v0 ciphertext whose 32-byte random salt happened to start with `HPCR`", so it swallows the specific code and retries the blob as v0. Concretely:

|                                                | Behaviour                                                                                                                                                                                                                                                                                                                                                                                                                                  |
| ---------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| Masked in `auto`, visible in `strict`/`reject` | `UNSUPPORTED_VERSION`, `UNSUPPORTED_KDF`, `KDF_MISMATCH`, `INVALID_HEADER_PARAM`, `TRUNCATED_HEADER`                                                                                                                                                                                                                                                                                                                                       |
| Never masked, in any mode                      | `KDF_PARAMS_OUT_OF_BOUNDS`, `KDF_COST_EXCEEDS_DECRYPT_LIMITS`, `KDF_COST_BELOW_DECRYPT_MINIMUM`, and (since v1.9.0, only when a floor is configured) `FALLBACK_KDF_COST_BELOW_DECRYPT_MINIMUM` — DoS rejection is never traded away for legacy recovery. `KDF_PARAMS_OUT_OF_BOUNDS` is thrown again by the header-parse `catch` in every mode, and the other three are enforced _outside_ that `try`/`catch`, so `auto` cannot swallow any of them. The same holds for `KEY_COMMITMENT_REQUIRED`                          |
| What `auto` reports instead                    | `INVALID_ENCRYPTED_DATA_SIZE` if the blob is under 60 bytes, otherwise the generic `DECRYPTION_FAILED` (in the file methods `INVALID_ENCRYPTED_FILE_SIZE`, otherwise `FILE_DECRYPTION_FAILED` or `SYNC_FILE_DECRYPTION_FAILED`) — unless a `minWork`/`minPbkdf2Iterations` floor is configured and this manager's fallback cost does not meet it, in which case `FALLBACK_KDF_COST_BELOW_DECRYPT_MINIMUM` is reported ahead of both, because that check precedes the minimum-size check. With `requireKeyCommitment`, `KEY_COMMITMENT_REQUIRED` is reported instead |

That 60 is `salt + iv + tag` (32 + 12 + 16): the v0 retry treats the whole blob as a body with no header, so anything shorter fails the minimum-size check before any key derivation, and anything longer reaches GCM and fails authentication. Measured on this build: `decryptText` of an `encryptTextSync` ciphertext reports `DECRYPTION_FAILED` under `auto` and `KDF_MISMATCH` under `strict`; a 10-byte blob beginning `HPCR` reports `INVALID_ENCRYPTED_DATA_SIZE` under `auto` and `TRUNCATED_HEADER` under `strict`. **If you are debugging a format problem, construct a `strict` manager to see the real reason.**

### Key-committing format (v3)

AES-GCM does not commit to its key: someone who knows several candidate passwords can build one v1 ciphertext that opens under all of them, and so test several guesses with one attempt (see [AES-GCM is not key-committing](#aes-gcm-is-not-key-committing)). A v3 ciphertext carries a commitment to the key it was made with, and opens under that one only.

```typescript
const cm = new CryptoManager({
  keyCommitment: true, // write v3
  requireKeyCommitment: true, // and open nothing else
});

const token = await cm.encryptText('hello', password);
await cm.decryptText(token, password); // 'hello'
await cm.decryptText(v1Ciphertext, password); // throws KEY_COMMITMENT_REQUIRED
```

- **`keyCommitment` alone does not protect a service.** It decides what you write. An attacker can still send v1, and a manager without `requireKeyCommitment` opens it. A service that decrypts input from strangers needs both.
- **Both options cover every method for text, bytes and files, async and synchronous.** They do not cover [containers](#-container-mode-v2-envelope), which have a format of their own, or the low-level `encryptData` / `decryptData`. Do not pass untrusted input to `decryptContainer` or `decryptData` in the belief that `requireKeyCommitment` covers it.
- **Every manager of this version opens v3**, with or without the options. Version 1.9.1 and older ones cannot. In the default `'auto'` mode they report `DECRYPTION_FAILED`, and their file methods `FILE_DECRYPTION_FAILED` or `SYNC_FILE_DECRYPTION_FAILED`; in `'strict'` and `'reject'` modes all of them report `UNSUPPORTED_VERSION`. Upgrade every reader before you turn `keyCommitment` on.
- **Check that it is on.** `getCommitmentPolicy()` returns both options as the manager applies them.
- **Before you turn `requireKeyCommitment` on**, open the v0 and v1 data you still hold with a manager without it, and encrypt it again.
- **A wrong password and data changed behind the header give the same error**, with the code `DECRYPTION_FAILED` and no `cause`. This holds for files too, where v1 gives `FILE_DECRYPTION_FAILED` or `SYNC_FILE_DECRYPTION_FAILED`; an error in reading or writing a v3 file keeps its own code and `cause`. A changed header or a shortened ciphertext can give another code, whatever the password. The time can differ, more so for a large ciphertext, because after a wrong password nothing is decrypted. A `progress` callback can also tell the two apart: `decryptFile` and `decryptFileSync` never call it for a v3 file after a wrong password, but do call it when only the ciphertext or the tag was changed.
- **In the synchronous methods some passwords are the same key**, in every format. PBKDF2 uses HMAC, which pads a short password with zero bytes and hashes one longer than 64 bytes. So a password with a NUL character added at the end opens what the password itself opens, up to 64 bytes in all. This gives an attacker no further guesses worth having.

Text (base64url-encoded) and bytes:

```text
[header, version 0x03: 22][salt: 32][iv: 12][commitment: 32][tag: 16][ciphertext: variable]
```

File (binary), with the tag at the end as in v1:

```text
[header, version 0x03: 22][salt: 32][iv: 12][commitment: 32][ciphertext: variable][tag: 16]
```

The header is the one of v1 with another version byte. `K` is the key that Argon2id, or PBKDF2 in the synchronous methods, derives from the password, `||` joins bytes, and `aad` is the manager's `aad` option:

```text
AES key    = HMAC-SHA-256(K, "@hiprax/crypto v3 enc" || 0x01)
commitment = HMAC-SHA-256(K, "@hiprax/crypto v3 commit" || 0x00 || header || salt || iv || aad)
AES-GCM additional data = aad || header
```

The commitment is checked, in constant time, before anything is decrypted. `legacyHeaderAad` has no effect on v3: the header is always authenticated.

### Container Format (v2)

[Container mode](#-container-mode-v2-envelope) is an **additive, separate** wire format — it reuses the 22-byte header shape but stamps version `0x02` and does **not** touch the v0, v1 and v3 text/file paths. It seals a payload under a two-layer key hierarchy (an Argon2id key-encryption key wraps a random data-encryption key), encrypts a confidential metadata block, and embeds the plaintext SHA-256 for an end-to-end integrity check. All three GCM segments are bound to the verbatim header AAD.

```text
[magic "HPCR": 4][version 0x02: 1][kdf-id 0x00 (Argon2id): 1][kdf-params: 16]   # 22-byte header (AAD)
[salt: 32]
[kekIv: 12][wrappedDek: 32][kekTag: 16]                        # random 32-byte DEK, AES-256-GCM-wrapped under the Argon2id KEK
[metaIv: 12][metaLen: 4 BE u32][encMeta: metaLen][metaTag: 16] # confidential metadata, encrypted under the DEK
[dataIv: 12][encData: variable][dataTag: 16]                   # payload, encrypted under the DEK
```

The `kdf-params` block is the same Argon2id layout as v1 (`[memoryCost u32BE][timeCost u32BE][parallelism u16BE][reserved 6×0x00]`); containers are always Argon2id. The `encMeta` segment decrypts (under the DEK) to a canonical serialization of `{ flags, size, sha256, filename?, mime? }` — the filename/mime bytes are present **only** inside this encrypted block and never in cleartext. `metaLen` is not encrypted, so it shows how long the two are together, and the total length then gives the size of the payload. After the payload decrypts, its SHA-256 (and length) are re-checked against the sealed-in values; a mismatch throws `CONTAINER_INTEGRITY_FAILED`. See [Container Mode](#-container-mode-v2-envelope) for the API and error codes.

The three encrypted parts share the same additional data, and none carries a label that says which part it is. Someone without the password can therefore exchange the metadata and the payload of a container, and AES-GCM accepts both in the wrong place. `decryptContainer` still refuses the result: the payload is then read as metadata and has to be a valid metadata block (otherwise `CONTAINER_METADATA_MALFORMED`), and after that the SHA-256 in it has to match (otherwise `CONTAINER_INTEGRITY_FAILED`).

#### Telling the formats apart

The version byte sits at offset 4 in every format that has a header, and the version constants are exported from the Node **and** the browser entry point — `FORMAT_VERSION` (`0x01`, v1 text/file ciphertext), `CONTAINER_VERSION` (`0x02`, v2 container) and `FORMAT_VERSION_COMMITTED` (`0x03`, v3 text/file ciphertext). So a consumer holding raw bytes can route them without decrypting and without hard-coding a magic number:

```typescript
import {
  CONTAINER_VERSION,
  FORMAT_VERSION,
  FORMAT_VERSION_COMMITTED,
  MAGIC_BYTES,
} from '@hiprax/crypto';

const hasHpcrMagic = (bytes: Uint8Array): boolean =>
  bytes.length > MAGIC_BYTES.length &&
  MAGIC_BYTES.every((b, i) => bytes[i] === b);

const isHpcr = hasHpcrMagic(bytes);

if (isHpcr && bytes[4] === CONTAINER_VERSION) {
  // v2 container: metadata and the integrity check come back with the payload.
  const { data, meta } = await cm.decryptContainer(bytes, password);
} else if (
  isHpcr &&
  (bytes[4] === FORMAT_VERSION || bytes[4] === FORMAT_VERSION_COMMITTED)
) {
  // v1 or v3. On a container `inspectHeader` would throw, so call it here.
  const header = cm.inspectHeader(bytes); // { version, kdfId, params, headerLen }
  const plaintext = await cm.decryptBytes(bytes, password);
} else {
  // Legacy v0, a version no method decrypts, or not this library's output at all.
  // `decryptBytes` refuses the last two. For v0 it applies the configured
  // `legacyMode`: `'strict'`/`'reject'` refuse it outright.
  const plaintext = await cm.decryptBytes(bytes, password);
}
```

Two details make this correct rather than merely plausible:

- **Check the magic before reading byte 4.** A legacy v0 ciphertext opens with a 32-byte random salt, so roughly one in `2 ** 32` of them begins with the four `HPCR` bytes by chance (the library's `legacyMode: 'auto'` recovery exists for exactly that case). Reading `bytes[4]` on its own would misclassify any v0 blob whose fifth byte happens to be `0x02`.
- **Use `MAGIC_BYTES`, not the exported `hasMagic()`, on a `Uint8Array`.** The Node entry's `hasMagic` keeps its original contract of accepting only a real `Buffer` and returns `false` for anything else, while `encryptBytes` / `encryptContainer` return a plain `Uint8Array` in both runtimes. The browser entry's `hasMagic` accepts any `Uint8Array`. The byte comparison above behaves identically on both entries; `hasMagic` does not. Wrap the value (`hasMagic(Buffer.from(bytes))`) if you want the Node helper specifically. The same `Buffer`-only contract applies to the exported **`parseHeader`**, which throws `INVALID_HEADER_INPUT` on a plain `Uint8Array` from the Node entry — the `inspectHeader` _method_ used above takes `Uint8Array` and works on both entries, which is why the example calls that instead.

Note that `inspectHeader` is deliberately **not** part of this decision: it throws `UNSUPPORTED_VERSION` on a container. Classify first, then call it on the branch for v1 and v3.

#### One ciphertext, many strings

By default `decryptText` and `decryptTextSync` read their input leniently, and in the same way on every version of Node.js and in the browser: they skip characters that do not belong to the encoding, stop at the first `=`, take `+` and `/` for `-` and `_`, and take some non-ASCII characters for a letter (`Ł` for `A`). A ciphertext that was line-wrapped or converted to standard base64 on its way therefore still opens.

It also means that anyone can write one ciphertext as any number of other strings that open, without knowing the password. They learn nothing and cannot change the text. But an application that recognises a ciphertext **by its string** is fooled: a used token with a space added is not found in the list of used tokens. If yours does that, turn the leniency off:

```typescript
const cm = new CryptoManager({ strictEncoding: true });

await cm.decryptText(token, password); // the exact string: opens
await cm.decryptText(`${token} `, password); // throws INVALID_BASE64URL
```

The refusal comes before any key derivation. With the option on, nobody without the password can turn a string that opens into a different one that opens (`legacyHeaderAad` is an exception, see below). Someone who has the password can always encrypt the same text again, so an ID inside the encrypted text is the better thing to remember.

What to know before you turn it on:

- **Text encrypted by version 0.9.0 or older** is standard base64, and most of it is refused. Convert the stored strings once with `bytesToBase64url(base64urlToBytes(text))`. Do not convert each string as it arrives and then look up the original: that brings the other forms back.
- **A list of used tokens that you already have** may hold some in another form. Convert its entries in the same way, or such a token opens once more in its exact form.
- **With `legacyHeaderAad: true`** the header is not authenticated: it can be changed, and sometimes removed, and the ciphertext still opens.
- **Only the two text methods change.** The methods for bytes, containers and files do not take the ciphertext as a string, and `inspectHeader` always requires the exact form.

### Decrypting untrusted ciphertext

Every ciphertext this library produces carries, in cleartext, the KDF parameters
that produced it — that is what lets a ciphertext outlive a change to your
defaults. The cost is that those parameters are **unauthenticated at the moment
they are read**: the AES-GCM tag covering the header cannot be verified until a
key has been derived, and deriving that key is precisely the expensive step the
header controls. An attacker who can hand you a ~100-byte blob therefore chooses
how much work you do before you can reject it.

Two layers bound that. The **wire-format caps** in `parseHeader` bound what the
format can express (`memoryCost <= 2 ** 22`, `timeCost <= 100`,
`parallelism <= 64`, `iterations <= 10_000_000`) and are the same for everyone.
They are inclusive, so on their own they still admit 4 GiB and 100 passes. The
**per-instance decrypt budget**, `decryptKdfLimits`, is what bounds the work
_your_ process is willing to do:

```typescript
const cm = new CryptoManager({
  decryptKdfLimits: {
    maxMemoryCost: 2 ** 18, // KiB — peak RAM per derivation (256 MiB)
    maxTimeCost: 4,
    maxParallelism: 4,
    maxWork: 2 ** 20, // memoryCost × timeCost, the real CPU bound
    maxPbkdf2Iterations: 600_000,
  },
});
```

Anything over budget is refused with
`CryptoError(INVALID_INPUT, 'KDF_COST_EXCEEDS_DECRYPT_LIMITS')` — or the
`CONTAINER_`-prefixed form for a v2 container — **before any key is derived**,
and the message names which ceiling fired so you know which one to raise. You do
not have to set the option: the defaults below are already applied. They accept
far more than the default cost, though, so set lower ceilings if others choose
what you decrypt. If you decrypt it with a passphrase your service holds, follow
the [deployment rule](#deployment-rule-a-held-passphrase-facing-untrusted-input).

| Field                            | Node default         | Browser default     | Bounds                                                                                                                                                             |
| -------------------------------- | -------------------- | ------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `maxMemoryCost`                  | `2 ** 19` (512 MiB)  | `2 ** 18` (256 MiB) | peak resident memory                                                                                                                                               |
| `maxTimeCost`                    | `10`                 | `10`                | passes, and with `maxParallelism`, thread churn. Not simultaneously reachable with `maxMemoryCost`: `maxWork` binds first, so at 512 MiB only `t <= 8` is accepted |
| `maxParallelism`                 | `16`                 | `16`                | lanes, i.e. OS threads                                                                                                                                             |
| `maxWork`                        | `2 ** 22` KiB-passes | `2 ** 20`           | CPU time (`memoryCost × timeCost`)                                                                                                                                 |
| `maxPbkdf2Iterations`            | `2_000_000`          | `2_000_000`         | sync-path CPU                                                                                                                                                      |
| `minWork`, `minPbkdf2Iterations` | `0` (off)            | `0` (off)           | see "the opposite direction" below                                                                                                                                 |

**An omitted ceiling widens to this instance's own cost.** A manager configured
with `memoryCost: 2 ** 21` carries a `maxMemoryCost` of `2 ** 21`, so **a manager
can always decrypt its own output**, unless you set a ceiling below its own cost
or a floor above it. A ceiling you set explicitly is used exactly as given and
never widened. A field that is not in the table above is refused with
`INVALID_DECRYPT_KDF_LIMITS`, since a misspelled limit would limit nothing. Only the
field in which a class keeps a limit behind a getter is let through (`_maxWork`
behind `get maxWork()`). Read the effective budget with `getDecryptKdfLimits()`;
the exported `DEFAULT_DECRYPT_KDF_LIMITS` is the default _table_, not your
instance's budget.

**Why `maxWork` exists alongside the per-axis caps.** Argon2id's cost is
approximately `memoryCost × timeCost`, so capping only each axis bounds the
product at their multiple. `maxWork` bounds it directly, which is what lets the
per-axis ceilings stay generous: a cheap-but-many-passes header
(`m = 2 ** 17, t = 10`) is accepted while an expensive combination whose axes are
each individually legal (`m = 2 ** 19, t = 9`) is not. Conversely `maxTimeCost`
and `maxParallelism` are **not** redundant with `maxWork`: libargon2 is compiled
with threading and sets `threads = parallelism`, so a header of
`m = 512, t = 100, p = 64` is only 51,200 KiB-passes of hashing — invisible to a
product budget — yet asks for roughly 25,600 OS thread create/joins.

#### What this does not buy you

- **The synchronous paths are still unsuitable for untrusted input.**
  `decryptTextSync` and `decryptFileSync` call `crypto.pbkdf2Sync`, which runs on
  the calling thread. At the default ceiling of 2,000,000 iterations a single
  request blocks the Node event loop for **1.00 s** measured (299 ms at this
  library's own 600,000 default; 5,094 ms at the 10,000,000 wire cap), so on the
  order of one request per second saturates a process.
  **There is no in-library non-blocking path for PBKDF2-format ciphertext.** The
  async methods are Argon2id-only: internally `assertKdfMatches` refuses a PBKDF2
  header, though in the default `legacyMode: 'auto'` you observe the generic
  `DECRYPTION_FAILED` rather than `KDF_MISMATCH`, because the blob is retried as
  v0 first (see the `legacyMode` table under [Ciphertext Format (v1)](#ciphertext-format-v1)).
  Either way "use the async paths" is not actionable advice if what you hold is
  sync-format data. The supported workaround is a `worker_thread`, measured below;
  the long-term answer is to re-encrypt with the async API.
- **The async paths block the event loop on the WASM provider.** Only the native
  addon and Node's built-in `crypto.argon2` derive off the loop. `hash-wasm`
  computes on the calling thread: **0 of ~138 expected timer ticks during a
  694 ms derivation** at the 128 MiB default, and **6,309 ms** at this budget's
  own Node ceiling. Both Argon2id packages are optional and a failed native build
  does not fail an install, so this can be true of your deployment without
  anything saying so. Assert it at boot with
  [`getArgon2Provider()`](#which-provider-answered-and-why-it-matters).
- **`hash-wasm` works on one derivation at a time, and that is not a limit on
  requests.** Each derivation needs its full memory, so the library starts the
  next one when the one before has ended. Twelve decrypts started together at
  512 MiB, the most this budget accepts, took 6.1 GiB without this queue and take
  0.6 GiB with it on Node 22 and 24. What it does not do:
  - It does not free the event loop, which does not turn between derivations that
    are waiting: twelve decrypts at 128 MiB blocked it for about 6 seconds in one
    piece.
  - It does not limit how many calls wait, and each of them keeps what it works
    on: the encrypt methods their copy of the data, the decrypt methods the
    ciphertext, the file methods an open file.
  - **It does not lower the peak on Node 26**, where the memory of a finished
    derivation stays until some garbage collection: twelve still take 6.1 GiB, one
    after another as well as together. `hash-wasm` answers there only if there is
    neither the native addon nor `crypto.argon2`.
  - Every worker thread has a queue of its own, and so has every installed copy of
    this package.
- **On the other two providers, the async paths share a small pool.** The native
  addon and the built-in both run on the libuv threadpool, which defaults to
  **four** slots, so four concurrent derivations starve every other async `fs`,
  `dns`, `zlib` and `crypto` operation in the process. Measured: an unrelated
  `fs.readFile` completed in 3.5 ms at concurrency 2 and **527 ms at concurrency
  4**. Bounding per-request cost is necessary but not sufficient; rate limiting
  and concurrency control remain yours.
  **Raising `UV_THREADPOOL_SIZE` is a trade, not a fix.** It does restore
  responsiveness (7.9 ms at concurrency 4 with a pool of 8), but it raises peak
  memory and per-request latency in the same breath: at concurrency 8 the
  derivations took 873 ms wall at pool 4 against 2,038 ms at pool 16, and the
  process worst case at this budget's `maxMemoryCost` goes from **2 GiB** at pool
  4 to **8 GiB** at pool 16. Under attack a wider pool amplifies memory rather
  than protecting you. Bound concurrency in the application instead:

  ```typescript
  // Cap the decrypts that run, so an attacker cannot occupy the whole pool, and
  // the calls that wait, because each of them keeps its data in memory.
  const MAX_RUNNING = 2;
  const MAX_WAITING = 100;
  let running = 0;
  const waiting: Array<() => void> = [];

  async function boundedDecrypt(blob: Uint8Array) {
    if (running < MAX_RUNNING) {
      running += 1;
    } else {
      if (waiting.length >= MAX_WAITING) {
        throw new Error('Too many decrypts are waiting');
      }
      // Resolved by a call that ends: its slot is then ours, still counted.
      await new Promise<void>(resolve => waiting.push(resolve));
    }
    try {
      return await cm.decryptBytes(blob);
    } finally {
      const next = waiting.shift();
      if (next) next();
      else running -= 1;
    }
  }
  ```

  A call that ends hands its slot to the one that has waited longest. If it only
  freed the slot, a call that arrives at that moment could take it as well, and
  more than two would run. When a hundred calls are waiting, the next one fails at
  once: answer it like any other overload, for example with the status 503. The
  counters hold for all callers of this function in one process (a worker thread
  has its own), so limit the size of a message and the rate per client separately.
- **In the browser, Argon2id blocks the UI thread.** `hash-wasm` computes
  synchronously and enforces no memory ceiling of its own, which is why the
  browser default budget is tighter. Here, too, one derivation runs at a time, but
  Chromium frees the memory of a finished one only at a later garbage collection:
  24 at 128 MiB took 1.7 GiB one after another, and 3.1 GiB together. Consider
  tightening the budget further and running
  decryption in a Web Worker. This is the receiver-side answer to the
  [128 MiB-decrypt caveat](#browser-argon2id-profile-32-mib-default-and-the-128-mib-decrypt-caveat)
  above: rather than trusting whoever produced the ciphertext, cap what you will
  honour.
- **Do not echo `CryptoError.message` or `CryptoError.cause` to untrusted callers.**
  They are for your logs. A message can name the configured budget and the
  offending value, an input or output path, the text of a system or OpenSSL error
  and, with `ARGON2_NOT_AVAILABLE`, what went wrong with each Argon2id provider.
  `cause` can add a stack trace. Show end users a text of your own instead.
- **The budget is probeable, unless you left it at the defaults.**
  An attacker who can submit ciphertexts and observe accept-versus-reject can
  binary-search each boundary and learn the limits you set, and, because an omitted
  ceiling widens to this instance's own cost, your configured
  `memoryCost`/`timeCost`/`parallelism`, the higher of `pbkdf2Iterations` and
  `legacyPbkdf2Iterations`, and the derived `maxWork`, wherever they exceed the
  defaults. With the limits of the
  [deployment rule](#deployment-rule-a-held-passphrase-facing-untrusted-input)
  only one memory and time cost is accepted, so an attacker learns it by trying
  likely values, or from the error codes if you show them. **A manager left at the
  defaults leaks nothing at all**: every ceiling resolves to the shipped default
  table, so every such instance answers identically. The information has little value in any case,
  since any ciphertext you _produce_ already publishes its Argon2 parameters in cleartext
  in the header, though it is new information for a service that only ever
  decrypts. Note that the channel is the accept/reject *decision*, not the error
  text: a refusal is also distinguishable by its timing (microseconds, because it
  precedes the derivation) and by its error code, so redacting the message would
  close none of the three.

#### Pre-screening without decrypting

`inspectHeader` is deliberately **not** subject to this policy, so it can
classify any ciphertext. That makes it the right tool for a gateway that wants to
triage before committing to a decrypt, and the assertion helper is exported from
both entry points.

**A successful inspection does not mean the ciphertext is safe to decrypt.** It
applies the wire-format caps only, and those are inclusive: on their own they
still admit `memoryCost = 2 ** 22` (4 GiB). Apply the budget yourself.

**Classify the format before calling it.** `inspectHeader` is not
a format sniffer: a v2 container shares the `HPCR` magic and makes it **throw**
`UNSUPPORTED_VERSION`, so a gateway that handles both formats must branch on the
version byte first.

```typescript
import {
  MAGIC_BYTES,
  MAGIC_LENGTH,
  CONTAINER_VERSION,
  FORMAT_VERSION,
  FORMAT_VERSION_COMMITTED,
  assertKdfWithinDecryptLimits,
} from '@hiprax/crypto';

const isHpcr =
  blob.length > MAGIC_LENGTH && MAGIC_BYTES.every((b, i) => blob[i] === b);

const version = isHpcr ? blob[MAGIC_LENGTH] : undefined;

if (version === FORMAT_VERSION || version === FORMAT_VERSION_COMMITTED) {
  const header = cm.inspectHeader(blob); // never null on this branch
  // Throws before you spend anything.
  assertKdfWithinDecryptLimits(header!.params, cm.getDecryptKdfLimits());
} else if (version === CONTAINER_VERSION) {
  // v2 container: decryptContainer applies the budget itself.
} else {
  // Legacy v0, a version no method decrypts, or not ours at all.
}
```

`assertKdfWithinDecryptLimits` needs both arguments complete: the `params` of a
parsed header, and a table with all seven limits, as `getDecryptKdfLimits()`
returns it. If a value is missing or not a number, `NaN` included, or if `kind` is
unknown, it throws `INVALID_DECRYPT_KDF_LIMITS`: a comparison with a missing value or
`NaN` is always false, so that limit would refuse nothing. `Infinity` is accepted as
a ceiling.

If you do not need to triage, just call the decrypt method: it applies the budget
itself, before deriving anything.

#### The low-level primitives are outside this policy

`deriveKey`, `deriveKeySync`, `encryptData` and `decryptData` take **your**
parameters rather than a ciphertext's, so they are deliberately unpoliced, the
same caller-obligation boundary that governs `(key, iv)` reuse. The consequence
is worth stating plainly, because the dangerous shape looks reasonable:

```typescript
// UNSAFE on untrusted input. This is the pre-1.8.0 vulnerability, rebuilt by hand:
const header = cm.inspectHeader(blob);
if (header !== null && header.params.kind === 'argon2id') {
  const key = await cm.deriveKey(password, salt, header.params);
}
```

Nothing in that code bounds the work the header asked for. If you must
derive by hand, apply the budget first:

```typescript
const header = cm.inspectHeader(blob);
if (header !== null) {
  assertKdfWithinDecryptLimits(header.params, cm.getDecryptKdfLimits());
  const key =
    header.params.kind === 'argon2id'
      ? await cm.deriveKey(password, salt, header.params)
      : cm.deriveKeySync(password, salt, header.params.iterations);
}
```

#### Decrypting PBKDF2-format ciphertext without blocking

There is no in-library way to do this: the async paths are Argon2id-only. Run the
synchronous call in a worker instead, which keeps the main loop free (measured:
106 of ~108 expected timer ticks, against 0 of ~99 on the main thread).

```typescript
// worker.mjs
import { parentPort, workerData } from 'node:worker_threads';
import { CryptoError, CryptoManager } from '@hiprax/crypto';

const cm = new CryptoManager();
try {
  const plaintext = cm.decryptTextSync(workerData.blob, workerData.password);
  parentPort.postMessage({ plaintext });
} catch (error) {
  if (!(error instanceof CryptoError)) throw error;
  const { message, type, code } = error;
  parentPort.postMessage({ failure: { message, type, code } });
}
```

```typescript
// caller
import { Worker } from 'node:worker_threads';
import { CryptoError } from '@hiprax/crypto';

function decryptInWorker(blob: string, password: string): Promise<string> {
  return new Promise((resolve, reject) => {
    const w = new Worker(new URL('./worker.mjs', import.meta.url), {
      workerData: { blob, password },
    });
    w.on('message', ({ plaintext, failure }) => {
      if (failure) {
        reject(new CryptoError(failure.message, failure.type, failure.code));
      } else {
        resolve(plaintext);
      }
    });
    w.on('error', reject);
  });
}
```

The worker posts the parts of the error, and the caller builds a new `CryptoError`
from them. An error that is posted as it is arrives as a plain `Error` without its
`type` and `code`, and then
[`retryWithBackoff`](#utility-functions) would repeat a wrong password, one key
derivation each time. The new error has no [`cause`](#the-original-error-cause).

The same pattern is the fallback for Argon2id when you cannot avoid the WASM
provider.

#### The opposite direction: floors

An attacker can also make a ciphertext **too cheap**. If a service decrypts
attacker-supplied blobs using a held `defaultPassphrase` and the outcome is
observable, a header asking for minimal work removes the KDF cost that was
supposed to rate-limit guessing, turning the service into a cheap oracle for
candidates computed offline. The smallest work a header can ask for is
Argon2id at `memoryCost = 8`, `timeCost = 1`, `parallelism = 1` on the async
paths, and **a single PBKDF2 iteration** (`iterations = 1`) on the synchronous
paths. `minWork` and `minPbkdf2Iterations` set a floor.

**Since v1.9.0 a floor binds headerless input too.** A v0 ciphertext carries no
header, so there are no attacker-supplied parameters to police: the derivation
runs at your own fallback cost instead, which for the synchronous paths is
`legacyPbkdf2Iterations` (default 100,000). Until v1.9.0 the floor was simply
skipped there, which made it bypassable by stripping the header and being
answered six times cheaper than a typical 600,000 floor.

The check now asks whether the derivation **about to happen** meets the floor. If
it does not, the input is refused with
`CryptoError(INVALID_INPUT, 'FALLBACK_KDF_COST_BELOW_DECRYPT_MINIMUM')` before any
key is derived. If it does, the input is accepted exactly as before, so **raising
`legacyPbkdf2Iterations` (or your own `memoryCost`/`timeCost`) to meet the floor
remains a working remedy**, as does `legacyMode: 'strict'`/`'reject'`. Together
with the ceilings this gives an invariant **per derivation**: every derivation
a decrypt method performs costs at least the floor. It is **not** an invariant per
password guess. AES-GCM is not key-committing, so one v1 ciphertext can be built to
authenticate under several candidate passwords at once, and a single derivation
on your side can then answer for all of them. A floor makes the attacker pay at
least the floor for each candidate, but it does not reduce how many candidates
one query tests. See [AES-GCM is not key-committing](#aes-gcm-is-not-key-committing)
below.

Note the check is reached for anything the default `legacyMode: 'auto'` routes to
the headerless path, which includes a ciphertext handed to the wrong sync/async
method. That is deliberate rather than incidental: those inputs are about to be
derived at exactly the same fallback cost, so it is the same question.

They default to **off**, for two reasons. A floor would refuse legitimate
low-cost ciphertext — this library's own browser default is 32 MiB, and the
`MEDIUM` tier is only 32,768 work. More importantly a floor is in direct tension
with the ceilings beside it: enforcing a minimum forces a full Argon2id
derivation on _your_ server for every request an attacker sends. Application-level
rate limiting remains the primary defence against that load (against guessing,
see the [deployment rule](#deployment-rule-a-held-passphrase-facing-untrusted-input)
below). One knob is enough for both
axes: since `timeCost <= maxTimeCost`, requiring `m × t >= minWork` implies
`m >= minWork / maxTimeCost`, so at the default `maxTimeCost` of 10 a `minWork`
of 393,216 already forces `memoryCost >= ~38 MiB`, and with a `maxTimeCost` of 3,
the default `timeCost`, it forces the full 128 MiB.

**A floor does not replace a ceiling.** It says nothing about the most a header may
ask for, and the default ceilings are far above the default cost. So a manager with
floors for untrusted input also needs all five ceilings at its own cost:
`maxMemoryCost`, `maxTimeCost`, `maxParallelism`, `maxWork` and
`maxPbkdf2Iterations`. Item 2 of the deployment rule shows them.

#### AES-GCM is not key-committing

An AES-GCM tag proves that a ciphertext authenticates under the key you
decrypted it with. It does **not** prove that this is the only key it
authenticates under: AES-GCM is not _key-committing_. Someone who builds a
ciphertext, instead of encrypting a real message, can choose its bytes so that it
authenticates under several keys of their choosing at once, and under each of
those keys it decrypts to bytes that nobody sealed. The technique is published
(Len, Grubbs and Ristenpart, "Partitioning Oracle Attacks", USENIX Security
2021). Each additional key costs the builder about one more 16-byte block, and
the keys can come from k candidate passwords, because the salt and the KDF
parameters that turn a password into a key travel inside the blob the builder
writes.

**Who is exposed.** The property does nothing to someone decrypting their own
data with their own password, and an attacker who cannot submit ciphertext to
you, or cannot tell whether your decrypt succeeded, learns nothing from it. It
matters for a service that does all three of these:

- decrypts input an attacker can submit,
- with a passphrase the service holds (a `defaultPassphrase`, or a fixed
  password it passes on each call),
- and lets the submitter observe whether the decrypt succeeded, through its
  response, its status, its timing or what it does next.

Such a service is a _partitioning oracle_. One query no longer asks "is the
passphrase this guess?" but "is the passphrase any of these k guesses?", so a
rate limit of N queries becomes N × k guesses, and once a query succeeds, about
log2(k) further queries narrow the k candidates down to one. Success alone is the
signal; nothing has to name the password. `decryptText` does not fail on such a
decrypt either: the recovered bytes are almost never valid UTF-8, and the
decoder substitutes U+FFFD instead of throwing, so "no exception" is the signal
there.

**What the header adds, and what floors change.** The blob also names its own
KDF cost, and without a floor it can name the minimum given in the previous
subsection, so the attacker derives the k candidate keys offline almost for
free. A floor at your own cost makes each candidate cost them at least the
floor's work (`memoryCost × timeCost`, or the PBKDF2 iteration count). `minWork`
alone still lets a header trade memory for passes; a `maxTimeCost` at your own
`timeCost` prevents that too. This raises the price of every query, but **each
query still tests k candidates**. Ceilings and floors are cost controls; neither
one is key commitment.

**Where it applies.** Every format the decrypt methods accept except v3: v1 on the async
and the synchronous paths (the header is bound into the AAD, but the attacker
writes the header), and v0 wherever `legacyMode` admits it. A v2 container
limits it to at most three candidates per container, because the password
unlocks a fixed-size wrapped data key rather than a body whose length the sender
chooses; the container-specific error codes that follow a successful unwrap still
make that small multiplier observable.

**Bounding k.** k grows with the length of the blob. A service that knows the
size of what it decrypts (a session token, a fixed-format record) can refuse
anything longer before decrypting, which caps k at roughly the body length
divided by 16. It does not bring k down to 1.

**Bringing k down to 1.** Create the manager with `keyCommitment: true` and
`requireKeyCommitment: true`. Its methods for text, bytes and files, async and
synchronous, then open only the
[key-committing format](#key-committing-format-v3), in which a ciphertext
authenticates under one key, so one query tests one password. `decryptContainer`
does not apply the option. For containers, item 1 of the deployment rule below is
what makes the multiplier harmless, and it is worth following in either case: with
k at 1, a guessable passphrase can still be guessed.

#### Deployment rule: a held passphrase facing untrusted input

If a service decrypts input an attacker can submit, with a passphrase the
service holds, apply all six of these. The first is the one that makes the
multiplier harmless. The other five are defence in depth: neither alone nor
together do they stop one query from testing k candidates. What does stop it, for
everything but containers, is a manager with `keyCommitment: true` and
`requireKeyCommitment: true` (see
[Key-committing format (v3)](#key-committing-format-v3)). Add both as well.

1. **A random passphrase of at least 128 bits, never a chosen one.** Against
   2^128 possibilities, k guesses per query gives an attacker nothing usable.
   Password validation is not an entropy check: the composition rule accepts
   eight-character passwords that sit near the top of every guessing list.
   Generate the passphrase once, store it as a secret (never in source), and
   load it at start-up:

   ```typescript
   // Node: 22 characters from a 62-symbol alphabet, 22 × log2(62) ≈ 131 bits.
   // Longer is fine; 21 characters would be ≈ 125 bits, below the rule.
   import { generateRandomString } from '@hiprax/crypto';
   const passphrase = generateRandomString(22);
   ```

   ```typescript
   // Browser (generateRandomString is Node-only): 32 random bytes = 256 bits,
   // written as 43 base64url characters.
   import { bytesToBase64url } from '@hiprax/crypto';
   const passphrase = bytesToBase64url(
     crypto.getRandomValues(new Uint8Array(32))
   );
   ```

   Both are at least 20 characters long, so both pass the passphrase rule of
   [Password Requirements](#password-requirements) as a `defaultPassphrase`
   without `skipPasswordValidation`.

2. **Floors and ceilings at the manager's own cost.** A header that asks for less
   work, or for more of anything, is then refused before any derivation.
   - The floors: `minWork` equal to `memoryCost × timeCost` (393,216 at the Node
     defaults) and `minPbkdf2Iterations` equal to `pbkdf2Iterations` (600,000 by
     default). With them, every candidate costs the attacker at least the floor's
     work.
   - All five ceilings: `maxMemoryCost` equal to `memoryCost`, `maxTimeCost` to
     `timeCost`, `maxParallelism` to `parallelism`, `maxWork` to
     `memoryCost × timeCost` and `maxPbkdf2Iterations` to `pbkdf2Iterations`. A
     ceiling you leave out stays at its default (or at the manager's own cost, if
     that is higher), and the defaults are far above the default cost: a message of
     130 bytes can then ask for 512 MiB, eight passes and 16 threads. That took
     5 seconds of CPU time and 564 MiB, against 0.4 seconds and 183 MiB at the
     default cost (Node v24.24.0, the whole process). `maxWork` alone is not
     enough: it does not see the number of threads, and it lets a header with a
     single pass ask for three times the default memory.

   The manager then opens only data sealed at exactly its own memory and time
   cost, or its own PBKDF2 iteration count. Anything else is refused, your own
   older data and that of a browser client at its 32 MiB default included. So
   use one cost everywhere, and re-encrypt older data before you set these
   limits. To change the cost later, keep a second manager until everything is
   sealed again. It differs from this one only in its cost: it has the old cost,
   all of these limits set to the old cost, and the same passphrase, `aad`,
   `legacyMode` and key-commitment options. Never give input from others to a
   manager that holds this passphrase and lacks any of this, not even as a second
   attempt.

3. **`legacyMode: 'strict'`** (or `'reject'`). Under the default `'auto'`, a
   malformed blob of 60 bytes or more is retried as headerless v0 and receives a
   full derivation at your own fallback cost, unless parsing rejects its KDF
   parameters as over the wire-format caps or a configured floor sits above that
   fallback cost (both refuse it first). `'strict'` refuses malformed and headerless input
   before deriving anything, so only a well-formed header reaches the KDF and
   the budget. It refuses legitimate v0 data too: re-encrypt any you
   still hold first.
4. **Rate limiting and concurrency control**, per client and overall, sized on
   the understanding that each attempt may test k candidates. The
   `boundedDecrypt` sketch under [What this does not buy you](#what-this-does-not-buy-you)
   bounds concurrency; rate limiting is yours to add.
5. **No externally visible difference between success and failure.** The
   response, its status and shape, its timing, and anything the service does
   next should not reveal whether a submitted blob authenticated, failed, or was
   refused by policy; never return `CryptoError.code`, `CryptoError.message` or
   `CryptoError.cause`.
   Because a decrypt under a colliding candidate returns bytes nobody sealed,
   validate the plaintext as strictly as your format allows and answer a
   malformed one exactly as you answer a failed decrypt. This narrows the signal
   rather than removing it, which is why item 1 does not depend on it.
6. **A per-application `aad`.** The default, `'secure-crypto-tool-v2'`, is
   shared by every application that keeps it, so a ciphertext sealed by any of
   them under the same passphrase authenticates in all of them. Your own string
   (for example `'example.com/session-token/v1'`) separates your ciphertext from
   everyone else's. It is domain separation, not a secret: assume an attacker
   knows it, and it does not reduce k. Choose it before you seal anything,
   because changing it makes every existing ciphertext fail with
   `DECRYPTION_FAILED`; for data already sealed under the default, keep a
   manager with the old value for reading and re-encrypt. If others can send that
   manager input, every other item of this rule applies to it too.

Use the manager that holds the passphrase only for input that is meant to be
opened with it. If the same service also accepts passwords from its callers,
give those calls a second manager with the same ceilings (floors protect a
passphrase the service holds) but without a `defaultPassphrase`: a missing password arrives as `undefined` and would select the
held one (see [Using Default Passphrase](#using-default-passphrase)).

On Node, items 1, 2, 3 and 6 and the two key-commitment options look like this
together; items 4 and 5 live in your application, not in the manager:

```typescript
import { CryptoManager } from '@hiprax/crypto';

// The >= 128-bit random passphrase from item 1, loaded from your secret store.
const passphrase = process.env.TOKEN_PASSPHRASE;
if (!passphrase) throw new Error('TOKEN_PASSPHRASE is not set');

// This manager's own cost (the Node defaults, spelled out so the limits match).
const memoryCost = 2 ** 17;
const timeCost = 3;
const parallelism = 1;
const pbkdf2Iterations = 600_000;

const tokens = new CryptoManager({
  memoryCost,
  timeCost,
  parallelism,
  pbkdf2Iterations,
  defaultPassphrase: passphrase,
  aad: 'example.com/session-token/v1', // item 6
  legacyMode: 'strict', // item 3
  decryptKdfLimits: {
    // Item 2: no header may ask for less than this manager's own cost ...
    minWork: memoryCost * timeCost,
    minPbkdf2Iterations: pbkdf2Iterations,
    // ... or for more.
    maxMemoryCost: memoryCost,
    maxTimeCost: timeCost,
    maxParallelism: parallelism,
    maxWork: memoryCost * timeCost,
    maxPbkdf2Iterations: pbkdf2Iterations,
  },
  keyCommitment: true, // write v3
  requireKeyCommitment: true, // open nothing else: one query, one candidate
});
```

## 🔒 Security Features

### Cryptographic Security

- **AES-256-GCM**: Authenticated encryption with Galois/Counter Mode
- **Argon2id**: Memory-hard key derivation function (winner of Password Hashing Competition)
- **Secure Random**: every salt, IV and temp-file suffix comes from the platform CSPRNG — `crypto.randomBytes()` in Node, `crypto.getRandomValues()` in the browser. There is no userland PRNG anywhere in the library
- **Constant-time Operations**: `crypto.timingSafeEqual` for `secureStringCompare` and for the commitment of a [v3](#key-committing-format-v3) ciphertext (in the browser, `SubtleCrypto.verify`), and a constant-time byte compare for the container's embedded SHA-256 check

### AES-GCM (key, IV) reuse — security boundary for the low-level API

> **WARNING.** The low-level `encryptData(data, key, iv)` / `decryptData(data, key, iv, tag)` methods place the IV-uniqueness obligation on the caller. AES-GCM is **catastrophically broken** if a `(key, iv)` pair is ever used to encrypt two different plaintexts — an observer can XOR the two ciphertexts to recover the XOR of the plaintexts (the keystream cancels), and additionally the GCM authentication subkey leaks, which lets the attacker forge authenticated ciphertexts under that key. The integrity guarantee is gone.
>
> When you call `encryptData` directly:
>
> - **Use a fresh random IV for every message.** Generate it with `cm.generateSecureRandom(12)` and never persist or reuse it under the same key.
> - **Cap each key at roughly `2 ** 32` invocations.** With random 96-bit IVs, collisions become non-negligible beyond this birthday bound (NIST SP 800-38D); rotate the key — for example, by re-deriving from a fresh per-message salt — well before then.
> - **Treat `encryptData` with a fixed `(key, iv)` as deterministic by design.** This is _not_ a feature, it is a symptom of the attack surface above. The test `encryptData with reused (key, iv) is deterministic — security boundary documentation` in the test suite locks this property in as a guardrail.
>
> The high-level methods (`encryptText`/`encryptFile` and their `Sync` siblings) do **not** expose this footgun: they generate a fresh random IV per message AND derive a fresh key from a fresh per-message salt, so a `(key, iv)` collision across two messages is computationally negligible. Prefer the high-level API for any work that does not have a specific reason to manage IVs by hand.

### Memory Security

Zero-filled after use, whether the call returns or throws, once the input has been accepted:

- **Keys**: every key a method derives for itself, including the buffer the Argon2id provider delivered it in, the encryption key that v3 makes from it, and a container's key-encryption and data keys
- **Plaintext**: the library's own copies in the text, bytes and container methods, in `decryptData` and in the synchronous file methods. That includes what the decipher releases before the tag has been checked, and a container's metadata block, SHA-256 digest, file name and MIME type
- **Strings given to two helpers**: the two copies that `secureStringCompare` makes, and the bytes that `isValidBase64` decodes
- **Password bytes in the synchronous methods**: the encoded copy that PBKDF2 is given. The asynchronous methods differ, see below
- **Ciphertext**: the decoded input of `decryptText` and `decryptTextSync`, and the 64 KiB read buffer of `decryptFileSync`. Ciphertext, salts, IVs and tags are not secret, and other copies of them may remain

Left for you to clear, for example with `secureClear`:

- the buffers you pass in, and the ones you get back: the key from `deriveKey` / `deriveKeySync`, and the plaintext from `decryptBytes`, `decryptData` and `decryptContainer`

Out of the library's reach:

- **The file data that `encryptFile` and `decryptFile` stream.** Node owns those chunks. The derived key is still cleared
- **Whatever the code underneath keeps for itself**: Node's `crypto` and OpenSSL, the `argon2` and `hash-wasm` packages, and Web Crypto with its opaque `CryptoKey`. This is not only native or WebAssembly memory. Both packages also copy the password into ordinary JavaScript byte arrays that they do not clear, and `hash-wasm` leaves working data there from which the derived key can be computed
- **JavaScript strings**: passwords, decrypted text, a configured `defaultPassphrase`

**In Node, the asynchronous methods leave the password in memory that other Buffers share.** The library hands it to the Argon2id provider as a string, and all three providers (the `argon2` package, Node's own `crypto.argon2` and `hash-wasm`) then write a short one into the block described next. The `argon2` package would do so with bytes as well. The password stays there until Node releases the whole block, which it cannot do while any Buffer from it is in use. The synchronous methods do not leave it there.

**Small Buffers share memory in Node.** `Buffer.from('x')` and a small `Buffer.concat` are cut out of one block, 8 KiB in Node 22 and 64 KiB in Node 24 and 26. Any code that gets such a Buffer can read the whole block through its `.buffer`, and `postMessage` or `structuredClone` sends the whole block along. The keys, ciphertexts and plaintexts that the methods of this library return have memory of their own, so they carry nothing else. A small Buffer of your own can carry a password. Copy it before you hand it to a worker or to code you do not trust:

```typescript
worker.postMessage(new Uint8Array(small)); // a copy that carries its own bytes only
```

This is best-effort hygiene, not a forensic wipe. See [Threat Model](#-threat-model) for the boundary.

### Input Validation

**Values are checked at run time.** The constructor checks its options (with the exceptions listed under [Constructor](#constructor)), and the `CryptoManager` methods check passwords, data, keys, salts, IVs and tags before they use them. A value that cannot be used is refused with a `CryptoError` whose `code` says what was wrong. This does not depend on TypeScript, so it covers JavaScript callers as well.

**Paths are not checked for where they lead.** `encryptFile`, `decryptFile`, `encryptFileSync` and `decryptFileSync` use `inputPath` and `outputPath` exactly as you pass them. They do not call `validatePath`; they only refuse an input that is not a regular file and a pipe, a socket or a device at `outputPath` (see [Input files](#input-files) and [Output files](#output-files)). `..` works, symbolic links are followed, and missing output directories are created. Only a link at `outputPath` itself is replaced instead of followed, and on Windows not always: if the rename fails there, the data is copied, and the copy follows the link (see [Output files](#output-files)). If a path, or a part of one, comes from someone else, check it before the call:

```typescript
import { realpath } from 'node:fs/promises';
import path from 'node:path';
import { CryptoManager, validatePath } from '@hiprax/crypto';

const cm = new CryptoManager();

/** Decrypts `sourceName` to `targetName`; both have to be inside `directory`. */
async function decryptInside(
  directory: string,
  sourceName: string,
  targetName: string,
  password: string
): Promise<void> {
  const root = await realpath(directory);
  const inside = (file: string): string => {
    const check = validatePath(file, { allowedRoot: root });
    if (!check.isValid) throw new Error(check.error);
    return file;
  };

  // First the text of each path, then where it really leads.
  const source = inside(await realpath(inside(path.resolve(root, sourceName))));
  const target = inside(path.resolve(root, targetName));
  inside(await realpath(path.dirname(target)));

  await cm.decryptFile(source, target, password);
}
```

- **Both steps are needed.** `validatePath` looks only at the text of a path. It cannot see that `uploads/link` is a symbolic link to `/etc`; `realpath` can.
- **Open the path you checked**, `source` and `target` in the example, never the one you were given. As text, `uploads/link/../file` is `uploads/file`, and `validatePath`, `path.resolve`, `fs.realpathSync` and the `fs.realpath` that takes a callback all read it that way. (The one from `node:fs/promises` in the example does not.) Linux and macOS follow the link first and open `file` in the directory above its target. So a path can pass every check and still open a file outside.
- **Use a directory that no other user can write to** (mode `0700`), and decrypt into it. Someone else who can write there can put a link in place between the check and the call, and on Windows a link that is already at the target can be followed.
- **The directory of the target must exist.** `realpath` fails if it does not, so the call never creates one in the wrong place.
- **`validatePath` is strict about characters.** It refuses `<>:"|?*` on every platform, although POSIX allows them in a name. It accepts invisible and bidirectional characters, because they change only how a path looks, not where it leads.
- **A root that cannot be used refuses every path.** That covers `undefined`, `null`, `''` and anything else that is not a non-empty string, as well as options that are an array, a function or not an object. Options without an `allowedRoot` but with a name that is nearly right refuse every path too: in other case, with `-` or `_`, or with one character inserted, removed or replaced, as in `{ allowdRoot: root }`. Two mistakes are not noticed, and then no containment is checked at all: a name further away than that, such as `root` or one with two swapped letters, and `undefined` in place of the whole object, such as a `config.pathOptions` that nobody set. So write the object in the call, `validatePath(path, { allowedRoot: root })`: TypeScript then reports a misspelled name, and the object is always there.
- **If you only need a file name**, not a path, pass it through `sanitizeFilename` and join it to your directory, as for [the file name in a container](#the-sender-chooses-the-file-name-and-the-mime-type).

## 🔮 Post-Quantum Security

**Every byte this library encrypts is protected by cryptography that the world's leading standards bodies treat as quantum-resistant.** Not by accident — by design: the library is _symmetric-only_, and symmetric cryptography at 256-bit strength survives the quantum era.

Quantum computers threaten cryptography through two very different algorithms:

- **Shor's algorithm** completely breaks public-key cryptography — RSA, Diffie-Hellman, ECDH, ECDSA, all elliptic curves. This is the catastrophic, exponential break driving the global post-quantum migration. **This library contains zero public-key cryptography** — no key exchange, no signatures, no certificates — so there is nothing for Shor's algorithm to attack.
- **Grover's algorithm** yields only a _quadratic_ speedup against symmetric cryptography: a 256-bit key drops to roughly 128-bit effective strength — still far beyond any conceivable attack, and in practice even that figure is pessimistic for the attacker because Grover parallelizes poorly and is gate-depth limited. Every key, salt, and KDF output in this library is 256-bit.

The NIST post-quantum standards (FIPS 203 ML-KEM, FIPS 204 ML-DSA, FIPS 205 SLH-DSA) replace **public-key** primitives only; NIST states explicitly that its symmetric standards are **not** part of the PQC transition. A symmetric-only library therefore needs **no post-quantum migration** — no algorithm swap, no format change, and nothing for consumers to update, ever, for quantum reasons.

This posture is **identical in the browser build.** The [isomorphic browser build](#-isomorphic-api--browser-support) uses the same symmetric primitives (AES-256-GCM, Argon2id, HMAC-SHA-256, SHA-256) over the same wire format — Web Crypto and WebAssembly Argon2id are different _implementations_ of the same algorithms, not different algorithms. The only cross-runtime difference is the Argon2id default _memory cost_ (32 MiB in the browser vs 128 MiB in Node), which changes brute-force cost, not the post-quantum standing of any primitive.

### Primitive-by-primitive

| Primitive                         | Role                       | Post-quantum status                                                                                                                                                                                                               |
| --------------------------------- | -------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **AES-256-GCM**                   | Authenticated encryption   | NIST post-quantum security **Category 5** (the highest tier). NSA CNSA 2.0 retains AES-256 for National Security Systems **up to TOP SECRET** in the quantum era. BSI recommends 256-bit symmetric keys for long-term protection. |
| **Argon2id** (async KDF)          | Password → key             | Memory-hardness _survives_ quantum evaluation: peer-reviewed analysis shows the memory cost carries over into the reversible circuits Grover requires, making every quantum guess astronomically expensive.                       |
| **PBKDF2-HMAC-SHA256** (sync KDF) | Password → key             | HMAC and KDF constructions are listed by NIST IR 8547 among the symmetric standards that will **not** be transitioned. 256-bit output ≈ 128-bit effective post-quantum strength.                                                  |
| **HMAC-SHA-256** (v3 format)      | Key separation, commitment | A symmetric standard that NIST IR 8547 leaves out of the transition, with a 256-bit key and a 256-bit output. Used only by the [key-committing format](#key-committing-format-v3).                                                |
| **SHA-256** (utility)             | Hashing                    | 256-bit preimage strength = NIST post-quantum **Category 5**.                                                                                                                                                                     |
| **CSPRNG** (`crypto.randomBytes`) | Salts, IVs                 | OS-level SP 800-90A DRBGs reseeded from kernel entropy; quantum computing changes nothing structural about their security.                                                                                                        |

### The proofs

These are not marketing claims — each one traces to an official standards-body position or peer-reviewed result:

1. **NIST, Post-Quantum Cryptography FAQ** — NIST considers it "quite likely" that Grover's algorithm "will provide little or no advantage in attacking AES, and AES 128 will remain secure for decades to come". Asked whether to double the key length now, it answers that "current applications can continue to use AES with key sizes 128, 192, or 256 bits". <https://csrc.nist.gov/projects/post-quantum-cryptography/faqs>
2. **NIST IR 8547, _Transition to Post-Quantum Cryptography Standards_** — symmetric standards (block ciphers, hash functions, HMAC, KDFs) are excluded from the PQC transition; AES-256 anchors security **Category 5**; the 2030/2035 deprecation timelines apply to RSA/ECC only. <https://nvlpubs.nist.gov/nistpubs/ir/2024/NIST.IR.8547.ipd.pdf>
3. **NSA, Commercial National Security Algorithm Suite 2.0** — retains AES-256 as the symmetric cipher for National Security Systems up to TOP SECRET; only public-key algorithms are replaced (by ML-KEM / ML-DSA). <https://media.defense.gov/2022/Sep/07/2003071836/-1/-1/0/CSI_CNSA_2.0_FAQ_.PDF> (that direct PDF link is often blocked to non-browser clients; the stable landing page is <https://www.nsa.gov/Press-Room/Digital-Media-Center/Document-Gallery/igphoto/2003071836/>)
4. **BSI TR-02102-1** (Germany's federal cyber-security agency) — the impact of quantum computers on symmetric mechanisms is far milder than on asymmetric ones; 256-bit keys are recommended for high or long-term protection needs. <https://www.bsi.bund.de/SharedDocs/Downloads/EN/BSI/Publications/TechGuidelines/TG02102/BSI-TR-02102-1.pdf>
5. **Amy, Di Matteo, Gheorghiu, Mosca, Parent & Schanck (SAC 2016)** — a fault-tolerant Grover preimage attack on SHA-256 costs ≈2^153.8 surface-code cycles of _depth_, vastly above the naive 2^128 query count, because Grover cannot be parallelized efficiently. <https://arxiv.org/abs/1603.09383>
6. **Blocki, Holman & Lee (TCC 2022)**, with the EUROCRYPT 2025 follow-up — memory-hard functions retain their cost inside the reversible circuits a quantum attacker must build; cheap memory-erasing classical strategies do not translate into cheap quantum circuits. <https://arxiv.org/abs/2110.04191>, <https://eprint.iacr.org/2024/334>
7. **Song, Eum, Kwon, Sim, Lee & Seo (2023)** — a concrete Grover-oracle quantum circuit for Argon2, quantifying the enormous qubit and depth cost of attacking a memory-hard KDF on quantum hardware. <https://eprint.iacr.org/2023/1150>
8. **Kaplan, Leurent, Leverrier & Naya-Plasencia (CRYPTO 2016)** — the only known "quantum break" of GCM (a Simon's-algorithm forgery) requires the attacker to query your _live keyed encryption device in quantum superposition_ (the "Q2" model) — a scenario that cannot arise against encrypted data at rest. Even within that model, GCM's _confidentiality_ core (CTR mode) remains provably secure. <https://arxiv.org/abs/1602.05973>

### The one honest caveat: the password is the battlefield

A quantum computer will not break AES-256 — it will try to guess your password. Grover's algorithm halves the effective entropy of a password search, so the _password_, not the cipher, is the residual quantum attack surface. Three design properties blunt that attack:

- Every ciphertext uses a fresh **32-byte random salt**, so an attacker cannot amortize one search across many ciphertexts — precomputation and batch attacks are dead on arrival.
- On the async path, every single guess must pay the full **Argon2id memory-hard evaluation** (128 MiB at the Node default profile; 32 MiB at the browser default) — which on quantum hardware must be built as a reversible circuit holding the entire memory array in logical qubits, an astronomical overhead (proofs 6-7 above).
- The sync PBKDF2 path is equally quantum-resistant at the primitive level, but it is not memory-hard — prefer the async (Argon2id) methods for long-lived, high-value data.

**Recommendation for "harvest now, decrypt later" threat models:** use the async (Argon2id) methods with a high-entropy passphrase — for example **8-10 randomly generated diceware words (≈103-129 bits of entropy)**. Even against an idealized Grover attacker that leaves ≈52-65 bits of _quantum-effective_ entropy where every guess costs a full memory-hard KDF evaluation — comfortably out of reach.

### Why there is no Kyber/Dilithium "hybrid mode"

Because it would be security theater. ML-KEM (Kyber) protects **key exchange**; ML-DSA (Dilithium) provides **digital signatures**. This library performs neither: keys are derived locally from your password, and nothing is ever negotiated over a wire or signed. There is no classical key exchange to hybridize and no signature scheme to upgrade. Bolting PQC primitives onto a symmetric-only design would add attack surface and dependencies without adding security.

### Crypto-agility, just in case

Every v1 and v3 ciphertext embeds its own KDF identifier and full KDF parameters in the [versioned header](#ciphertext-format-v1), so stronger defaults or an additional KDF can ship in a **minor release** while every old ciphertext remains decryptable forever — they are self-describing. The header's version byte reserves a clean, well-defined escape hatch for a cipher change if cryptographic guidance ever demands one — `0x01` is this v1 ciphertext format, `0x02` is the additive [v2 container](#container-format-v2) and `0x03` is the additive [key-committing format](#key-committing-format-v3), so `0x04` onward remain unallocated; no change of cipher is needed or foreseen. One layer is deliberately out of this library's hands: the distribution channel (npm provenance signatures, registry TLS) relies on the ecosystem's classical public-key infrastructure. That layer is npm's and Sigstore's to migrate, is a real-time integrity check rather than harvestable ciphertext, and has no bearing on the confidentiality of anything you encrypt.

The formal, audit-facing version of this posture lives in [SECURITY.md](SECURITY.md#post-quantum-posture).

## 🧪 Testing

Run the test suite:

```bash
npm test
```

Run tests with coverage:

```bash
npm run test:coverage
```

Run tests in watch mode:

```bash
npm run test:watch
```

The Node suite runs under Jest (`npm test`, aliased as `npm run test:node`). The **real-browser** suite runs under [Vitest Browser Mode](https://vitest.dev/guide/browser/) in headless Chromium — it imports the built browser entry and proves cross-runtime interop (a Node-produced ciphertext decrypts in a real browser):

```bash
npm run build          # the browser suite imports dist/index.browser.js
npm run test:browser   # headless Chromium via Playwright
```

Four static gates back the browser build and the published package, and all four run in CI on every push and pull request to `main` or `master`: `npm run check:browser` (an esbuild `platform:'browser'` bundle that fails on any `node:` specifier reaching the browser graph), `npm run check:types:browser` (type-checks a browser-only consumer against `dist/` with no Node types available, so a Node type in the browser declaration graph fails the build), `npm run check:exports` (`publint` + `@arethetypeswrong/cli`), and `npm run check:tarball` (asks npm what it would actually pack, then requires every path the `exports` map resolves to and forbids anything that must never ship — sources, tests, source maps, lockfiles, env files, credential material and editor/backup scratch files). The last one exists because `npm pack --dry-run` asserts nothing on its own, and because npm force-includes any root file whose name stem is `readme`, `license`, `licence` or `copying` regardless of `.npmignore`, so a stray `README.md.tmp` would otherwise be published. It deliberately pins no file count, which would go red on every legitimate new `dist/` module.

Everything above is chained into a single command, which stops at the first failure:

```bash
npm run verify
```

It runs `lint` → `type-check` → `build` → `test` → `check:browser` → `check:types:browser` → `check:exports` → `check:tarball`, and takes about two minutes. `prepublishOnly` is defined as exactly `npm run verify`, and the release workflow runs the same command before it packs, so the gate that guards a release and the gate a contributor runs cannot drift apart. `npm run test:coverage` enforces the coverage floor separately (a one-way ratchet: currently 98% statements, 94% branches, 98% functions, 98% lines), and `npm run test:browser` covers the real-Chromium tier.

Those commands form the first three of four tiers. The times were measured on **2026-12-25** with Node v24.24.0, one step after the other, on a machine with 48 threads that other work was using at the same time (load 19 to 44), with 53 suites and 4,574 tests. The Jest step takes most of the time. At a load of 22 the same `npm run verify` took 95 s, and at a load of 44 up to 133 s (on Node 22), so treat the figures as an order of magnitude, and measure again when the contents of a tier change:

| Tier     | Command                                                           | Measured                                                                                     | When                                                                                              |
| -------- | ----------------------------------------------------------------- | -------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------- |
| FAST     | `npm run lint && npm run type-check && npm run build && npm test` | 1 m 52 s (lint 11.1 s, type-check 1.7 s, build 2.2 s, test 97.5 s)                           | every change                                                                                      |
| FULL     | `npm run verify`                                                  | 1 m 58 s: FAST plus the four `check:*` gates                                                 | before every push; also `prepublishOnly`                                                          |
| BROWSER  | `npm run build && npm run test:browser`                           | about 8 s (66 Chromium tests), after a one-time `npx playwright install --with-deps chromium` | when the browser graph, the wire format or the container format changes, and before every release |
| SECURITY | `npm run check:security`                                          | about 15 s, almost 3 min on a heavily loaded machine                                         | before a push that changes dependencies or workflows, and before every release                    |

FAST is a strict prefix of FULL, and the four remaining gates add about 6 seconds, so there is no reason to run FAST when FULL is affordable. The coverage ratchet is enforced by `npm run test:coverage`, which CI runs in its equivalent form (`npm test -- --coverage`) on its Ubuntu / Node 22 leg; note that `npm run verify` runs Jest without `--coverage`, so a green `verify` does not by itself assert the coverage floor.

The SECURITY tier runs every security scanner of the project in one command: `npm audit` (all dependencies, and those a consumer installs) and `npm audit signatures`, [gitleaks](https://github.com/gitleaks/gitleaks) over the whole git history and over the files that would be published, [osv-scanner](https://github.com/google/osv-scanner), [zizmor](https://github.com/zizmorcore/zizmor) and [actionlint](https://github.com/rhysd/actionlint) over the workflows, and [semgrep](https://github.com/semgrep/semgrep) over the sources and the package. It fails on a high or critical advisory (on any advisory in what a consumer installs), on a secret, on a finding in a workflow or in the code, and when a scanner is missing, has another version than the recorded one, or did not read what it was given. Lower advisories are counted in its output but do not fail it. It needs a network connection and tools that `npm ci` does not install (it prints where to get each one), so it is not part of `npm run verify` or of any workflow. The reports stay in a temporary directory, whose path it prints.

To run all of this on another machine, see the [remote test execution guide](#remote-test-execution-guide).

## REMOTE TEST EXECUTION GUIDE

How to run every gate of this repository on another machine over SSH, so that a lost connection does not stop it. It is for contributors; users of the package do not need it. It assumes a machine that you can already reach with `ssh spare`. Nothing in it is specific to a cloud provider.

### What you are signing up for

Minutes, not hours. One run does the following, in this order:

| Gate | Command | 4 CPUs, 8 GB | 48 threads, busy |
| --- | --- | --- | --- |
| `install` | `npm ci` | 4 s | 4 s |
| `verify` | `npm run verify` | 103 s | 97 s |
| `coverage` | `npm run test:coverage` | 76 s | 77 s |
| `browser` | `npm run build && npm run test:browser` | 13 s | 17 s |
| `security` | `npm run check:security` | 78 s | 77 s |
| | all five | **4 min 34 s** | **4 min 32 s** |

Measured on 2026-12-22 with Node.js 24.22.3 and 2,835 tests, both at the same time: a 48-thread machine that other work was using too, and on it a clean Ubuntu 24.04 container limited to 4 CPUs and 8 GB of memory. The Jest suite takes most of the time, once in `verify` and once more with coverage; the larger machine was hardly faster. `security` varies most: an earlier run in the container took 48 s. The suite has grown since then: on 2026-12-25, with Node.js 24.24.0 and 4,574 tests, the 48-thread machine took 118 s for `verify`, 67 s for `coverage`, 8 s for `browser` and 15 s for `security`, one gate after the other at a load of 19 to 44. The container was not measured again.

The benchmarks (`npm run bench`) belong to no tier and are not part of this.

### Provision the machine, once

The commands are for Ubuntu 24.04 on x86-64. On another system, install the same tools from the release pages that they come from. First the system packages:

```bash
sudo apt-get update
sudo apt-get install -y ca-certificates curl git rsync tar xz-utils
```

Then Node.js, checked against its SHA-256 before it is unpacked. Skip this block if the machine has version 24 or newer, or 22.13 or a later 22: the package itself supports every 22, but ESLint does not.

```bash
mkdir -p ~/crypto-tools ~/.local/bin && cd ~/crypto-tools
curl -fsSLO https://nodejs.org/dist/v24.22.3/node-v24.22.3-linux-x64.tar.xz
echo '4f2b175a6d53a5c617a80dba2676238a0688cef28c6da4eba35c7d844e66fcfb  node-v24.22.3-linux-x64.tar.xz' | sha256sum --check &&
  tar -xJf node-v24.22.3-linux-x64.tar.xz -C ~/.local --strip-components=1
```

Then the scanners, checked in the same way:

```bash
mkdir -p ~/crypto-tools ~/.local/bin && cd ~/crypto-tools
github=https://github.com
curl -fsSLO $github/gitleaks/gitleaks/releases/download/v8.30.1/gitleaks_8.30.1_linux_x64.tar.gz
curl -fsSLO $github/google/osv-scanner/releases/download/v2.4.0/osv-scanner_linux_amd64
curl -fsSLO $github/rhysd/actionlint/releases/download/v1.7.12/actionlint_1.7.12_linux_amd64.tar.gz
curl -fsSLO $github/koalaman/shellcheck/releases/download/v0.11.0/shellcheck-v0.11.0.linux.x86_64.tar.xz
curl -fsSLO $github/astral-sh/uv/releases/download/0.13.6/uv-x86_64-unknown-linux-gnu.tar.gz

sha256sum --check <<'SUMS' || echo 'STOP: do not unpack these files'
551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb  gitleaks_8.30.1_linux_x64.tar.gz
15314940c10d26af9c6649f150b8a47c1262e8fc7e17b1d1029b0e479e8ed8a0  osv-scanner_linux_amd64
8aca8db96f1b94770f1b0d72b6dddcb1ebb8123cb3712530b08cc387b349a3d8  actionlint_1.7.12_linux_amd64.tar.gz
8c3be12b05d5c177a04c29e3c78ce89ac86f1595681cab149b65b97c4e227198  shellcheck-v0.11.0.linux.x86_64.tar.xz
f29c3e94ffabd7e6f3ba521dba169a9b7ec12100bf3257087f0f24f6123f3645  uv-x86_64-unknown-linux-gnu.tar.gz
SUMS
```

If every line says `OK`, unpack them:

```bash
cd ~/crypto-tools
tar -xzf gitleaks_8.30.1_linux_x64.tar.gz -C ~/.local/bin gitleaks
tar -xzf actionlint_1.7.12_linux_amd64.tar.gz -C ~/.local/bin actionlint
tar -xJf shellcheck-v0.11.0.linux.x86_64.tar.xz -C ~/.local/bin --strip-components=1 shellcheck-v0.11.0/shellcheck
tar -xzf uv-x86_64-unknown-linux-gnu.tar.gz -C ~/.local/bin --strip-components=1
install -m 755 osv-scanner_linux_amd64 ~/.local/bin/osv-scanner
export PATH="$HOME/.local/bin:$PATH"
uv tool install --python 3.13 semgrep==1.179.0
```

`uvx`, which comes with uv, downloads zizmor 1.33.1 on first use. The versions of the six scanners are not a suggestion: `npm run check:security` fails on any other one, because its results are recorded for these. It does not check the versions of uv and Node.js.

| Tool | Needed by | If it is missing |
| --- | --- | --- |
| Node.js 22 or newer (ESLint needs 22.13 or a later 22, or 24 or newer) | everything | an older one is not refused: `npm ci` only warns (`EBADENGINE`). With Node.js 20.20.2, on 2026-12-25, everything installed and built, and then two tests of `npm test` failed |
| gitleaks, osv-scanner, semgrep, actionlint, shellcheck, uv | `check:security` | the gate `tools` fails and prints where to get it |
| `git`, `tar` | `verify`, `test:coverage`, `check:security` | if one of them is missing, the tests that run the release scripts fail on Linux; in `check:security`, without `git` the gates that list files or read the history fail, without `tar` those that read the package |
| `mkfifo` (part of every normal Linux) | `verify`, `test:coverage` | the tests that use a named pipe fail with `spawnSync mkfifo ENOENT` |
| Chromium and its system libraries | `test:browser` | see below |
| Network access | `npm ci`, `check:security` | `npm ci` fails; the audits, osv-scanner and semgrep fail |

Then the repository, with its whole history (no `--depth`: the secret scan reads every commit), and the browser. For a branch other than `main`, push it, clone the repository or fork that has it, and add `-b <branch>` to `git clone`.

```bash
git clone https://github.com/Hiprax/crypto.git ~/crypto
cd ~/crypto
npm ci
npx playwright install --with-deps chromium
```

**Chromium is the one prerequisite that is easy to miss, because nothing declares it.** `npm ci` does not install it and no script checks for it. Without it `npm run test:browser` fails with `Executable doesn't exist` and `no tests`, and without `--with-deps` it fails with `error while loading shared libraries`. Both look like a broken suite; neither is. Run the last command again after every upgrade of `playwright`, which wants its own Chromium version.

Plan for 4 GB of disk space. A home directory with everything above in it, after one run, came to 2.5 GB: `~/.local` 786 MB (mostly Node.js and semgrep), Chromium 700 MB, the npm cache 388 MB, the cache of uv 376 MB (partly shared with `~/.local`), the checkout 251 MB (`node_modules/` 242 MB, `coverage/` 3 MB, `dist/` under 1 MB) and the vulnerability database of osv-scanner 216 MB. The system packages, most of them for Chromium, add about 450 MB, and each run directory 18 MB. The processes of a run used up to 2 GB of memory with 4 CPUs; Jest starts one worker less than there are CPUs, so more CPUs need more memory. The run keeps its temporary files in its own directory (up to 100 MB), not in `/tmp`, which on many systems is held in memory.

### Confirm the machine before you start

```bash
cd ~/crypto
node --input-type=module -e '
import { execFileSync } from "node:child_process";
import { chromium } from "playwright";
import { TOOLS } from "./scripts/security-gates.mjs";
console.log("node", process.version);
for (const [name, tool] of Object.entries(TOOLS)) {
  let found = "MISSING";
  try {
    const out = execFileSync(tool.command, tool.versionArgs, { encoding: "utf8", stdio: ["ignore", "pipe", "ignore"] });
    found = tool.pattern.exec(out)?.[1] ?? "UNREADABLE";
  } catch {}
  console.log(name, found, found === tool.version ? "ok" : `WRONG, needs ${tool.version}: ${tool.hint}`);
}
const browser = await chromium.launch();
console.log("chromium", browser.version(), "ok");
await browser.close();
'
df -h ~/crypto
```

The line of every tool and of Chromium must end in `ok`. This takes a few seconds, and it really starts Chromium.

### Start it so that a lost connection cannot stop it

Write the script once. It stays outside the checkout, because the source scan also reads untracked files:

```bash
cat > ~/crypto-run.sh <<'SCRIPT'
#!/bin/sh
# crypto-run.sh <checkout> <run directory>
run=$2
: > "$run/gates.txt"
echo $$ > "$run/pid"
export PATH="$HOME/.local/bin:$PATH" TMPDIR="$run/tmp"

finish() {
  echo "$1" > "$run/exit-code"
  exit "$1"
}

failed=0
gate() {
  name=$1
  shift
  echo "$name" > "$run/current"
  start=$(date +%s)
  "$@" > "$run/$name.log" 2>&1
  code=$?
  echo "$name exit=$code $(($(date +%s) - start))s" >> "$run/gates.txt"
  [ "$code" -eq 0 ] || failed=1
  return "$code"
}

cd "$1" || finish 2
gate install npm ci || finish 2
gate verify npm run verify
gate coverage npm run test:coverage
gate browser sh -c 'npm run build && npm run test:browser'
gate security npm run check:security
finish "$failed"
SCRIPT
```

Then start it, once per run:

```bash
RUN=~/crypto-runs/$(date -u +%Y%m%dT%H%M%SZ)
mkdir -p "$RUN/tmp"
setsid --fork sh ~/crypto-run.sh ~/crypto "$RUN" > "$RUN/run.log" 2>&1 < /dev/null
sleep 1
ps -o pid,ppid,sid,tty,cmd -p "$(cat "$RUN/pid")"
```

The line that `ps` prints is the proof that you can log out: the parent is process 1 and there is no terminal (`?`). `setsid --fork` gives the run a session of its own, which the end of your SSH session does not reach. The script goes on after a failed gate, so that one failure does not hide the next, and stops early only if `npm ci` fails.

### Check on it, and tell finished from killed

```bash
RUN=$(ls -d ~/crypto-runs/* | tail -n 1)
cat "$RUN/gates.txt"
if [ -f "$RUN/exit-code" ]; then
  echo "FINISHED, exit $(cat "$RUN/exit-code")"
elif pgrep -s "$(cat "$RUN/pid")" > /dev/null; then
  echo "RUNNING: $(cat "$RUN/current")"
else
  echo "KILLED during $(cat "$RUN/current"): it left no verdict"
fi
```

This is one check for all three questions, from any later connection. `exit-code` is written last, so it is the only proof that a run finished; a process ID is not, because another process can get the same one. To follow the gate that is running: `tail -f "$RUN/$(cat "$RUN/current").log"`. It can stay silent for more than a minute while Jest runs its slowest suites, and `check:security` prints its results only at the end, so compare the time with the table above before you call a gate stuck. In `check:security` every scanner is stopped after five minutes, which counts as a failure.

A run that was killed says so and names the gate. The script cannot know why. The usual reasons are a restart (`uptime -s`), too little memory (the kernel log says so, and reading it needs administrator rights), or a system that ends all processes of a user at logout (`KillUserProcesses=yes` in the configuration of `systemd-logind`; Ubuntu does not do that by default).

### Read the verdict

| `exit-code` | Meaning |
| --- | --- |
| `0` | every gate passed |
| `1` | at least one gate failed: `grep -v exit=0 "$RUN/gates.txt"` names it, `$RUN/<gate>.log` has its output |
| `2` | nothing was tested: the checkout is missing (`run.log` says so) or `npm ci` failed (`install.log`) |
| no file | still running, or killed |

### Re-running only what failed

Fix the cause, then run that command alone in the checkout, for example `npm run check:security`. `verify` stops at its first failure, so everything after the step that failed was not run: repeat the step, for example `npm run lint`, and then all of `npm run verify`. `test:browser` tests `dist/`, so run `npm run build` before it. This is only for finding the cause. The verdict that counts is a new complete run with `exit-code` 0. To test newer commits, run `git pull --ff-only` first.

Do not start a second run in the same checkout while one is running: every gate but `coverage` deletes and rebuilds `dist/`.

### When something goes wrong

- **`uv tool install` ends with `No such file or directory: 'cc'`.** uv chose a Python version for which a dependency of semgrep has no ready-made build. Use the command above with `--python 3.13`; it needs no compiler.
- **`npm: command not found` from `ssh spare 'npm …'`.** Such a command does not read your login profile, so `~/.local/bin` is not in `PATH`. Use `ssh spare "bash -lc 'cd crypto && npm run lint'"`. The run script sets `PATH` itself.
- **`the clone is shallow`** in `security.log`. Run `git fetch --unshallow`.
- **`re-baseline deliberately`** in `security.log`. A scanner has another version than the one listed above. Install the listed one.
- **`printed no report of the expected shape`** for the npm gates, together with failures of osv-scanner and semgrep. The machine has no network access, or a proxy blocks it.
- **`check:security` fails although nothing changed.** It asks for today's advisories and rules, so a new one can turn it red. Read the finding; do not repeat the run until it passes.
- **A gate has `exit=137`, and its log ends with `Killed`.** Something ended that process, usually the kernel because memory ran out.

### Bring the results home

Run this on your own machine:

```bash
rsync -az spare:crypto-runs/ crypto-runs/
```

One run is about 18 MB. The reports of the scanners are in `tmp/crypto-security-*`; `summary.json` there has every verdict. The coverage report stays in the checkout, in `coverage/`.

A run changes no tracked file. In the checkout it writes only to `node_modules/`, `dist/` and `coverage/`, which git ignores; everything else goes to the run directory and to the caches of the tools. Nothing has to be committed afterwards, and nothing should be: the logs contain your user name, absolute paths and the list of every dependency.

### When it is over

To stop a run, end its whole session, not only the script. It then counts as killed. Do this only while the check above says `RUNNING`: later the same number can belong to another process.

```bash
RUN=$(ls -d ~/crypto-runs/* | tail -n 1)
pkill -TERM -s "$(cat "$RUN/pid")"
```

To remove what this guide put on the machine, except the system packages, the contents of `~/.local` and `~/.npm`, and a few small files of semgrep:

```bash
rm -rf ~/crypto ~/crypto-run.sh ~/crypto-runs ~/crypto-tools
rm -rf ~/.cache/ms-playwright ~/.cache/osv-scanner ~/.cache/uv
```

The second line empties caches that other projects of the same user may share.

## ⚡ Benchmarks

A [tinybench](https://github.com/tinylibs/tinybench)-driven benchmark suite lives in [`bench/`](bench/). It measures the paths that are most representative of real workloads — the base64url and hex codecs and `inspectHeader` on their own, Argon2id and PBKDF2 key derivation, `encryptText` at 1 KiB and 1 MiB, and `encryptFile` / `decryptFile` streaming on a 10 MiB payload — against the compiled `dist/` output, so build first:

```bash
npm run build
npm run bench
```

The full suite takes roughly **2.5-5.5 minutes** on a modern laptop. Argon2id at the default 128 MiB / `t=3` / `p=1` profile dominates the wall time (each derivation takes ~100-400 ms depending on the host), and every encrypt path performs one derivation per call. The codec group is the exception: it performs no key derivation in any measured case, which is the point of it — the KDF is large enough to hide a codec regression entirely. It runs first and takes ~45 s. To run a single bench file in isolation:

```bash
node bench/codec.mjs          # base64url + hex codecs + inspectHeader (no KDF in any MEASURED
                              # case; one cheap Argon2id run happens in setup to build the
                              # fixture)
node bench/kdf.mjs            # Argon2id + PBKDF2 only
node bench/encrypt-text.mjs   # 1 KiB and 1 MiB text encrypt
node bench/encrypt-file.mjs   # 10 MiB encrypt + decrypt streaming
```

Benchmarks are intentionally **not** wired into CI — the absolute numbers vary too much between hosted-runner generations to be useful as a regression check, and 128 MiB Argon2id is too slow for the matrix budget. See [`bench/README.md`](bench/README.md) for the full output format and per-case methodology notes.

## 🔍 Error Handling

The library uses custom error types for better error handling:

```typescript
import { CryptoError, CryptoErrorType } from '@hiprax/crypto';

try {
  await crypto.encryptText('', '');
} catch (error) {
  if (error instanceof CryptoError) {
    console.log('Error Type:', error.type);
    console.log('Error Code:', error.code);
    console.log('Message:', error.message);
  }
}
```

### Error Types

- `INVALID_PASSWORD`: Password-related errors
- `INVALID_INPUT`: Invalid input parameters
- `ENCRYPTION_FAILED`: Encryption operation failures
- `DECRYPTION_FAILED`: Decryption operation failures
- `FILE_ERROR`: File system errors
- `MEMORY_ERROR`: Memory-related errors
- `VALIDATION_ERROR`: Validation failures

**Branch on `code`, not on `type`.** `CryptoError.type` is one of the seven coarse categories above; `CryptoError.code` is the specific, stable discriminator — the library raises **99** distinct codes. New codes are only ever added to `code` (a plain `string`), never to the `CryptoErrorType` enum, so a release can describe a new failure without a breaking type change.

Two consequences worth knowing when writing handlers:

- **A code is not pinned to one type.** `INVALID_HEADER_PARAM` is `INVALID_INPUT` when `packHeader` rejects an out-of-width value and `DECRYPTION_FAILED` when `parseHeader` rejects a non-positive parameter; `UNSUPPORTED_KDF` and `UNSUPPORTED_VERSION` split the same way. Matching on `code` alone is correct in both.
- **A key-derivation failure is re-typed on decrypt paths.** `KEY_DERIVATION_FAILED` / `SYNC_KEY_DERIVATION_FAILED` carry `ENCRYPTION_FAILED` when raised by a direct `deriveKey` / `deriveKeySync` call (a derivation is neither direction), and are re-typed to `DECRYPTION_FAILED` when they surface inside a decrypt. The `code` is preserved either way.

Notable codes beyond the format/parser codes above: `UNSUPPORTED_IN_BROWSER` (type `INVALID_INPUT`) — a Node-only method was called on the [browser build](#-isomorphic-api--browser-support); `ARGON2_NOT_AVAILABLE` (type `MEMORY_ERROR`) — no Argon2id provider is available (in Node, run on 24.7.0+ for the built-in, or install native build tools or `hash-wasm` — see [Argon2 providers](#argon2-providers-native-node-built-in-wasm); in the browser, install `hash-wasm`); `DATA_TOO_LARGE_FOR_GCM` (type `INVALID_INPUT`) — see below; `PASSWORD_NOT_WELL_FORMED` and `PASSWORD_TOO_MANY_COMBINING_MARKS` (type `INVALID_INPUT`) — see [Passwords that are refused](#passwords-that-are-refused); `UNKNOWN_OPTION` (type `INVALID_INPUT`) — an option name is misspelled, see [Constructor](#constructor); `INVALID_BYTES` (type `INVALID_INPUT`) — a [codec helper](#wire-format-and-codec-exports) was given something that is not a byte array; `INPUT_FILE_NOT_FOUND`, `INPUT_FILE_NOT_REGULAR` and `INPUT_FILE_CHANGED` (type `FILE_ERROR`) — a file method cannot use its input, see [Input files](#input-files); `OUTPUT_FILE_NOT_REGULAR` (type `FILE_ERROR`) — there is a pipe, a socket or a device at the output path, see [Output files](#output-files); `OUTPUT_COPY_INCOMPLETE` and `TEMP_FILE_NOT_REMOVED` (type `FILE_ERROR`, only on Windows) — a file could not be put in its place cleanly, and `error.leftoverPath` names a file you have to look after, see [Output files](#output-files); and the [container-mode codes](#container-error-codes) such as `CONTAINER_INTEGRITY_FAILED`.

### The original error (`cause`)

When the library turns another error into a `CryptoError`, such as a system error, an OpenSSL or Web Crypto error or a failure inside an Argon2 package, `error.cause` holds the original. Use it to tell apart reasons that share one `code`:

```typescript
try {
  await crypto.encryptFile('input.txt', 'output.enc', password);
} catch (error) {
  if (error instanceof CryptoError && error.code === 'FILE_ENCRYPTION_FAILED') {
    const reason = (error.cause as { code?: string } | undefined)?.code;
    if (reason === 'ENOSPC') console.error('The disk is full');
  }
}
```

There is no `cause` when the library found the problem itself, for example a weak password. A [v3](#key-committing-format-v3) ciphertext that fails to authenticate never has one either, because it would tell that the password was right; a failure of the platform inside AES-GCM decryption looks the same there. When no Argon2id provider could be loaded (`ARGON2_NOT_AVAILABLE`), it is the error of the last one tried, and the message names all of them. `cause` belongs in your own logs, not in a response: it can contain file paths and a stack trace. The same is true of `message`, which can contain paths as well. `JSON.stringify(error)` leaves `cause` out, but `console.log` and many loggers print it.

### The AES-GCM per-invocation size limit

NIST [SP 800-38D](https://nvlpubs.nist.gov/nistpubs/legacy/sp/nistspecialpublication800-38d.pdf) section 5.2.1.1 caps a single AES-GCM invocation at `2 ** 39 - 256` bits of plaintext — `2 ** 36 - 32` bytes, 68,719,476,704 bytes, about 64 GiB. Beyond that the 32-bit block counter wraps, the keystream repeats, and the result has **neither confidentiality nor authenticity**. Neither OpenSSL's EVP layer nor Node's `crypto.createCipheriv` enforces it, so a library that does not check simply returns broken ciphertext.

This library checks. `encryptBytes`, `decryptBytes`, `encryptData`, `decryptData`, `encryptFile`, `encryptFileSync`, `decryptFile` and `decryptFileSync` throw `CryptoError` with type `INVALID_INPUT` and code `DATA_TOO_LARGE_FOR_GCM` for anything past the bound. The check runs **before** any key derivation, before any temp file is created and before any cipher is constructed, so a refused call leaves no output file, no `.tmp` file, and no wasted Argon2id run. There is deliberately **no opt-out**: an opt-out would be an opt-in to a broken construction. This check accepts inputs at exactly the limit, but in Node, data passed in one piece meets a lower limit first (below). For a file, the size is taken when it is opened, and the encrypt methods refuse to go past it if the file [grows meanwhile](#input-files).

The bound is asserted on the ciphertext body too, which has one consequence when upgrading: a ciphertext larger than the bound produced by **1.5.0 or earlier** is now refused on decryption rather than decrypted. Counter wrap is deterministic and the tag mask is fixed, so an earlier version could read back its own oversized output even though that output had neither confidentiality nor authenticity. If you hold such an artifact — a single file over 68,719,476,704 bytes — pin `@hiprax/crypto@1.5.0` to recover the plaintext, then re-encrypt it in chunks.

The bound and its assertion helper are exported from both entry points, so you can range-check ahead of a call:

```typescript
import {
  MAX_GCM_PLAINTEXT_BYTES,
  assertGcmPlaintextLimit,
} from '@hiprax/crypto';

console.log(MAX_GCM_PLAINTEXT_BYTES); // 68719476704

// Throws CryptoError(INVALID_INPUT, 'DATA_TOO_LARGE_FOR_GCM') past the bound.
assertGcmPlaintextLimit(fileSizeInBytes);
```

In practice this is a bound on a _single_ call, not on how much data the library can protect: split larger payloads across separate calls, each of which gets its own fresh salt, key and IV. Container mode is already stricter — a v2 container's payload is capped at `0xffffffff` bytes (just under 4 GiB, the width of the size field in its metadata block) and rejects anything larger with `CONTAINER_DATA_TOO_LARGE`, well below the GCM limit. `decryptContainer` has no size check of its own, neither for this cap nor for the GCM bound: a larger container cannot open, because its payload has to have the length in that 32-bit field, but it is refused late, after the key derivation or even after it has been decrypted. If you accept containers from others, limit their size before the call. The text API is bounded far earlier still by V8's maximum string length. Read it off your own runtime rather than trusting a figure here: `require('buffer').constants.MAX_STRING_LENGTH` is `536870888` (512 MiB of characters) on Node 24.19.0, and base64url expands 4:3, so `encryptText` tops out near **384 MiB of plaintext**. `encryptBytes` never materialises a string, so that ceiling does not apply to it.

**Node has a lower limit for data that is passed in one piece:** `2 ** 31 - 2` bytes (2,147,483,646, just under 2 GiB) per cipher call, measured on Node 22, 24 and 26. It applies to `encryptBytes`, `decryptBytes`, `encryptContainer`, `decryptContainer`, `encryptData` and `decryptData`. With more data, up to the limits above, they fail with the code `ENCRYPTION_FAILED`, `CONTAINER_ENCRYPTION_FAILED` or `DECRYPTION_FAILED`, and those that take a password only after they have derived the key. The four file methods read and write in pieces, so this limit does not apply to them.

## 📦 Development

### Verifying everything

```bash
npm run verify
```

The single gate. It chains `lint` → `type-check` → `build` → `test` → `check:browser` → `check:types:browser` → `check:exports` → `check:tarball` and stops at the first failure (one to two minutes). `prepublishOnly` is defined as exactly this command and the release workflow runs it before packing, so a release passes the same gate as a working session. Run it before opening a pull request; the individual steps below are for iterating.

### Building

```bash
npm run build
```

### Linting

```bash
npm run lint
npm run lint:fix
```

### Formatting

```bash
npm run format
```

### Type Checking

```bash
npm run type-check
```

## 🤝 Contributing

1. Fork the repository
2. Create a feature branch
3. Make your changes
4. Add tests for new functionality
5. Ensure all tests pass
6. Submit a pull request

## 🎯 Threat Model

A cryptography library is only as useful as its honesty about what it does and does not protect against. The list below is descriptive, not aspirational — it documents the actual security boundary of this codebase. The companion [SECURITY.md](SECURITY.md) covers the disclosure policy and the formal in-scope / out-of-scope split for vulnerability reports; the section below is the engineering-level rationale.

### What this library defends against (in scope)

- **Confidentiality of plaintext** under a strong password, against a passive observer who captures the ciphertext at rest or in transit. Confidentiality is bounded by AES-256-GCM and the chosen KDF (Argon2id or PBKDF2-HMAC-SHA256 — see [Security Levels](#security-levels)).
- **Ciphertext indistinguishability under chosen-plaintext attack (IND-CPA).** Each encryption draws a fresh 32-byte salt and a fresh 96-bit IV from the OS CSPRNG, so two encryptions of the same plaintext under the same password are distinct ciphertexts and cannot be correlated by an observer who has seen previous outputs, except by their size, which is visible. AES-256-GCM's underlying CTR-mode keystream provides the standard IND-CPA guarantee.
- **Authenticity and integrity of ciphertext (including the header).** AES-256-GCM produces a 128-bit authentication tag covering the salt, IV, ciphertext body, and AAD. As of v1.1.0 the AAD bound to v1 ciphertexts includes the configured AAD context string (`"secure-crypto-tool-v2"` by default) **concatenated with the verbatim 22 bytes of the v1 header** — so any single-bit modification to the ciphertext, salt, IV, header (including the reserved-byte regions inside the KDF parameter block), or AAD context makes `decrypt*` fail rather than return wrong plaintext. The code is `DECRYPTION_FAILED`, or the method's own one in the file methods; a changed header can also give a more specific one. v0 (legacy) ciphertexts use just the AAD context string for AAD, since they have no header to bind. v1 ciphertexts produced by v1.0.0 (which pre-dates the header binding) can be decrypted by setting the constructor option `legacyHeaderAad: true` — see [Migration: v1.0.0 → v1.1.0](#migration-v100--v110) above. Authenticity is relative to the key that verifies: AES-GCM is not key-committing, so a v1 ciphertext an attacker _builds_, rather than modifies from a genuine one, can authenticate under several candidate passwords at once. That matters to a service that decrypts attacker-supplied input with a passphrase it holds; see [AES-GCM is not key-committing](#aes-gcm-is-not-key-committing) and the deployment rule after it. The [v3 format](#key-committing-format-v3) removes this, for a manager that accepts nothing else.
- **DoS protection against attacker-controlled KDF cost, in two layers.** The header of a ciphertext carries the KDF parameters that produced it, and those bytes are unauthenticated at the moment they are read — the GCM tag covering them cannot be checked until a key has been derived, which is the expensive step they control. **Layer one, the wire-format caps:** `parseHeader` refuses `memoryCost > 2^22` (4 GiB), `timeCost > 100`, `parallelism > 64`, or PBKDF2 `iterations > 10_000_000` with `CryptoError(INVALID_INPUT, 'KDF_PARAMS_OUT_OF_BOUNDS')`. These bound what the format can _express_, and they apply to `inspectHeader` too, so tooling sees the same bounded values as decrypt. **Layer two, the per-instance decrypt budget** (`decryptKdfLimits`, added in 1.8.0): what _this process_ is willing to spend before it knows the ciphertext is genuine, defaulting to 512 MiB / `2^22` KiB-passes on Node and tighter in the browser. Both layers reject before any key derivation, so a malicious ~100-byte ciphertext cannot pin gigabytes of RAM or burn minutes of CPU. See [Decrypting untrusted ciphertext](#decrypting-untrusted-ciphertext) for what the second layer does and does not buy — in particular, the synchronous PBKDF2 paths remain unsuitable for untrusted input.
- **DoS protection against the password itself.** Unicode normalisation can take quadratic time on a long run of combining marks, or of letters that join the one before them, so a password with more than 128 of these in a row is refused before it is normalised. What remains grows in proportion to the length of the password, which stays yours to limit. See [Passwords that are refused](#passwords-that-are-refused).
- **Format integrity.** The v1 and v3 ciphertext header (`HPCR` magic + version + KDF id + KDF params) is parsed with explicit length checks and bounded numeric ranges; malformed input surfaces as `CryptoError` with a specific code (`TRUNCATED_HEADER`, `INVALID_HEADER_PARAM`, `KDF_PARAMS_OUT_OF_BOUNDS`, `UNSUPPORTED_VERSION`, etc.) rather than a crash, infinite loop, or out-of-bounds read. See [Ciphertext Format (v1)](#ciphertext-format-v1).
- **Path traversal, where you check a path with the helpers (syntactic).** The four file methods use a path as it is; [Input Validation](#input-validation) shows how to check one first. `validatePath` rejects null bytes, ASCII control characters (`< 0x20` or `0x7F`), Windows-illegal characters, and literal `..` segments after `path.normalize`. The optional `allowedRoot` option performs a segment-aware resolved-prefix containment check so within-drive cross-traversal (e.g. `C:\\Users\\..\\Windows` against `allowedRoot: 'C:\\Users'`) is caught even though `path.normalize` collapses the `..` to a clean string. On Windows it also rejects reserved device names (`CON`, `nul.txt`) and names that end with a dot or a space. `sanitizeFilename` turns an untrusted string into a single file name: it replaces separators, control characters, Unicode format characters (such as the bidirectional ones) and `..`, and disarms reserved device names. The [file name in a container](#the-sender-chooses-the-file-name-and-the-mime-type) is such a string.
- **Constant-time comparison primitives.** `secureStringCompare` uses `crypto.timingSafeEqual` so equal-length string compares do not leak bytewise differences via timing. It compares UTF-16 code units in arrays of its own and clears them afterwards. (Length itself is leaked — see Out of Scope.)
- **Memory hygiene for buffer-resident secrets.** The library zeroes the byte arrays in which it held key material and plaintext, on a best-effort basis. [Memory Security](#memory-security) lists what is cleared, what is left to you and what cannot be reached (see also Out of Scope for the V8 caveat).

### What this library does NOT defend against (out of scope)

- **Rubber-hose cryptanalysis.** If the password is coerced out of the user, the library cannot help. Strong-password validation does not survive an attacker who can compel the user to reveal it.
- **Weak passwords.** Encryption is only as strong as the password. The library checks two simple rules at encryption time, which a common password can meet (8-char composition rule OR ≥20-char passphrase rule — see [Password Requirements](#password-requirements)), but the caller is responsible for sourcing high-entropy inputs and protecting against credential reuse. A weak password makes Argon2id/PBKDF2 brute-force tractable regardless of the parameters.
- **Side-channel attacks beyond constant-time comparison.** The library compares secret values in constant time ([Cryptographic Security](#cryptographic-security) lists them), and authentication tags are compared inside OpenSSL or Web Crypto, as part of the decryption. The library does NOT defend against cache-timing, power-analysis, electromagnetic-emanation, or microarchitectural side channels in the underlying AES-256-GCM, Argon2id, or PBKDF2 implementations (which run in OpenSSL via Node.js's `crypto` module and, for Argon2id, in whichever of the three providers resolves — the `argon2` native addon, Node's own `crypto.argon2`, or the `hash-wasm` WebAssembly build). Hardened deployments must rely on the host's mitigations (microcode, hypervisor isolation, etc.).
- **Low password entropy against a future quantum adversary.** The primitives themselves are quantum-resistant — the library contains no public-key cryptography for Shor's algorithm to break, and AES-256, Argon2id, PBKDF2-HMAC-SHA256, and HMAC-SHA-256 retain ≥128-bit effective strength under Grover's algorithm per NIST, NSA CNSA 2.0, and BSI guidance (see [Post-Quantum Security](#-post-quantum-security) for the full posture and sources). What no cipher can fix is a weak password: Grover halves the effective entropy of the password search space, so a "harvest now, decrypt later" adversary with future quantum capability attacks the password, not AES-256. If that adversary is in your threat model, use the async (Argon2id) path with a high-entropy passphrase (e.g. 8-10 random diceware words, ≈103-129 bits). The deliberate absence of a Kyber/Dilithium hybrid mode is not a gap: those standards replace key exchange and signatures, and this library performs neither.
- **Replay and exchange.** That a ciphertext opens does not show when it was sealed, what for, or whether you have seen it before. So someone without the password can send you an old ciphertext again (replay), or put one valid ciphertext in the place of another (exchange), for example the record of one user in place of the record of another. In the formats v0 and v1, that a ciphertext opens does not even prove that somebody sealed this content: see [AES-GCM is not key-committing](#aes-gcm-is-not-key-committing).
  - Against exchange, use the `aad` option: create a manager whose `aad` names the purpose and the record, such as `example.com/users/42/email`. A ciphertext sealed under any other `aad` then does not open. Creating a manager derives no key, so one per record is cheap. Build the string so that two different records can never give the same one.
  - Against replay, `aad` does not help, because an old ciphertext of the same record has the same one. Put a version number, a point in time or an ID that is used once into the data before you encrypt it, and check it after decrypting.
- **OS CSPRNG compromise.** All randomness (salt, IV, container DEK, temp-file suffix) is sourced from `crypto.randomBytes`/`crypto.randomUUID` in Node and `crypto.getRandomValues` in the browser, all of which delegate to the host's CSPRNG (`getrandom(2)` on Linux, `BCryptGenRandom` on Windows, `SecRandomCopyBytes` on macOS). If the OS RNG is backdoored, virtualised onto a deterministic shim, or seeded with insufficient entropy at boot, the library inherits that compromise — IVs may collide, salts may be predictable, and the IND-CPA guarantee degrades. Detecting OS-level RNG compromise is outside the library's scope.
- **String-copy memory leaks via V8.** `secureClear` zeroes the bytes of a Buffer, but V8 may have already created internal string copies of password or plaintext data for hashing, interning, or deoptimisation paths. Those copies are unreachable to `Buffer.fill(0)` and live until garbage collection. Treat `secureClear` as defence-in-depth, not as a forensic-grade wipe. The same caveat applies — more directly, by deliberate retention rather than incidental V8 behaviour — to `CryptoManager` instances configured with `defaultPassphrase`: the library stores the passphrase as a regular V8 string for the manager's lifetime and cannot scrub it. For sensitive workloads, pass the password explicitly to each `encrypt*` / `decrypt*` call instead of configuring `defaultPassphrase`. See [Password Requirements](#password-requirements) for the full retention discussion.
- **Symlink-based path traversal.** The file methods follow symbolic links. One at `outputPath` itself is replaced, except on Windows if the rename fails: the copy made then follows it. `validatePath` is a syntactic check; it does not call `fs.realpath` and does not prevent a path like `/safe/dir/symlinkToEtc` from escaping via the symlink. Callers that need symlink-safe path validation must perform their own `realpath`-based check and open the path that it returned, as in [Input Validation](#input-validation), or operate inside a chroot/sandbox.
- **Length leaks in comparison.** `secureStringCompare` only protects against bytewise timing differences within an equal-length compare. The lengths of the inputs still show in the time it takes, because the work depends on them. For comparing values where length itself is sensitive, hash both sides first. `sha256` counts a lone surrogate as U+FFFD, so strings that differ only there are then equal; refuse them beforehand if that matters.
- **Denial of service via legitimate-input resource exhaustion.** A caller that asks the library to encrypt a 50 GiB file will see 50 GiB read, about as much written, and the CPU time for it, while the memory use stays bounded — that is a workload property, not a vulnerability. Argon2id at the default `memoryCost: 2^17` allocates 128 MiB per derivation; an attacker who can trigger many concurrent derivations against a single host can DoS it. Rate-limiting and resource sandboxing are caller responsibilities. Note: DoS _via maliciously-crafted ciphertext headers_ — a ~100-byte ciphertext asking the parser to honour an expensive `memoryCost`/`timeCost`/`iterations` — is **in scope**, and is bounded in two layers: `KDF_PARAMS_OUT_OF_BOUNDS` for anything past the wire-format caps, and `KDF_COST_EXCEEDS_DECRYPT_LIMITS` for anything past this instance's `decryptKdfLimits` budget. Both fire before any KDF work runs. Note that the wire-format caps are _inclusive_: `memoryCost = 4 GiB` is exactly the largest value they accept, which is why the second layer exists. See "What this library defends against" above.

### Reporting

For the formal vulnerability disclosure policy, scope rules, supported-versions table, and contact channels, see [SECURITY.md](SECURITY.md).

## 📜 Changelog

Release notes for every version live in [CHANGELOG.md](CHANGELOG.md). The CHANGELOG is bundled into the published npm tarball, so it is also available offline at `node_modules/@hiprax/crypto/CHANGELOG.md` after install.

## 📄 License

MIT License - see [LICENSE](LICENSE) file for details.

## 🔗 Links

- [NPM Package](https://www.npmjs.com/package/@hiprax/crypto)
- [GitHub Repository](https://github.com/Hiprax/crypto)
- [Issue Tracker](https://github.com/Hiprax/crypto/issues)
- [Changelog](CHANGELOG.md)
- [Security Policy](SECURITY.md)

## ⚠️ Security Notice

This library is designed for security but should be used as part of a comprehensive security strategy. Always:

- Use strong, unique passwords
- Keep your dependencies updated
- Follow security best practices
- Consider additional security measures for critical applications

For the full security policy — including the [Threat Model](#-threat-model) section above for what is and isn't in scope — see [SECURITY.md](SECURITY.md).

### Reporting a Vulnerability

If you believe you have found a security issue in `@hiprax/crypto`, **please do not file a public issue**. Read [SECURITY.md](SECURITY.md) for the full disclosure policy and report the issue privately via [GitHub Security Advisories](https://github.com/Hiprax/crypto/security/advisories/new) or by emailing `security@hiprax.com`. Initial acknowledgements are sent within 72 hours.

## 🆘 Support

For support, please:

1. Check the [documentation](https://github.com/Hiprax/crypto#readme)
2. Search [existing issues](https://github.com/Hiprax/crypto/issues)
3. Create a new issue if needed

---

**Made with ❤️ for secure applications**
