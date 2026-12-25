# Security Policy

`@hiprax/crypto` is a cryptography library. Bugs here can compromise the
confidentiality, integrity, or authenticity of user data, so we treat security
reports as a top priority and would rather hear about a suspected issue than
miss a real one. Thanks for taking the time to investigate.

## Supported Versions

The package is post-1.0 stable. Only the current `1.x` major line receives
security updates; pre-1.0 (`0.x`) lines are end-of-life and will not be
patched. The next major bump (whenever `2.0.0` ships) will establish whether
the previous major continues to receive security fixes; until then, the
single supported line is `1.x`.

| Version | Supported          |
| ------- | ------------------ |
| 1.x     | :white_check_mark: |
| 0.17.x  | :x:                |
| 0.16.x  | :x:                |
| 0.15.x  | :x:                |
| < 0.15  | :x:                |

If you need a fix backported to an unsupported line because you cannot upgrade,
include the constraint in your report and we will evaluate it on a case-by-case
basis. There is no guarantee of a backport.

## Reporting a Vulnerability

**Please do not file public issues, pull requests, or discussions for security
problems.** Public disclosure before a patch is ready puts every other user of
the library at risk.

Use one of these private channels instead:

1. **GitHub Security Advisories (preferred).** Use the **Report a
   vulnerability** button on the repository's
   [Security tab](https://github.com/Hiprax/crypto/security/advisories/new).
   Private vulnerability reporting is enabled, so this form is open to anyone
   with a GitHub account, not just maintainers. It is private, free, and gives
   us a structured workflow for issuing fixes and CVEs. This is the channel we
   will use to coordinate the fix and disclosure with you.
2. **Email.** If GitHub's advisory flow is not available to you, send the
   report to `security@hiprax.com`. Please include the same information as a
   GitHub advisory would: affected version(s), a clear reproduction (or proof
   of concept), the impact, and any suggested mitigations or patches.

If you would like to encrypt your email, request our PGP key in your initial
contact and we will respond with the current key fingerprint and material.

## Expected Response Times

| Stage                        | Target                                       |
| ---------------------------- | -------------------------------------------- |
| Initial acknowledgement      | Within **72 hours** of receipt               |
| Triage and severity decision | Within **7 days** of acknowledgement         |
| Fix or mitigation timeline   | Communicated alongside triage                |
| Public disclosure            | Coordinated with the reporter once fix ships |

If you have not heard back within 72 hours of submitting a private advisory,
please follow up — it usually means the notification was missed, not ignored.

We will credit the reporter in the advisory and the release notes unless you
prefer to remain anonymous. Please tell us in the report which you prefer.

## Coordinated Disclosure

We follow a standard coordinated-disclosure model:

1. You report the issue privately.
2. We acknowledge, triage, and develop a fix in a private advisory branch.
3. We publish a patched release with the version bumped per
   [semver](https://semver.org/) and the [CHANGELOG](CHANGELOG.md) updated.
4. We publish the GitHub Security Advisory (with CVE if appropriate) once the
   patched version is available, naming the reporter unless they have asked
   to remain anonymous.

We aim to keep the embargo window short — usually no more than 90 days — and
will let you know if we need more time.

## Scope

The following classes of issue are **in scope** for this policy and will be
treated as security incidents:

- **Cryptographic correctness.** Wrong algorithm parameters, incorrect padding,
  authentication-tag verification bypasses, malleable ciphertexts, KDF usage
  bugs, or any deviation from the documented constructions (AES-256-GCM,
  Argon2id, PBKDF2-HMAC-SHA256, and the HMAC-SHA-256 key schedule of the v3
  format). That `decryptText` and `decryptTextSync`
  accept the same ciphertext bytes written as different strings is documented
  behaviour; the `strictEncoding` option turns it off (see `README.md`, "One
  ciphertext, many strings").
- **Key handling.** Keys derived from the wrong inputs, key material reused
  unsafely (e.g. AES-GCM `(key, iv)` reuse from the high-level API), keys
  leaking through error messages or unexpected return values, or key material
  not being cleared from buffers when documented to be cleared.
- **Side channels.** Timing oracles in password / tag / key comparisons, error
  messages that distinguish wrong-password from corrupt-ciphertext (the
  generic `DECRYPTION_FAILED` is intentional — see the README "Error Handling"
  section).
- **Authenticity bypass.** Any path that lets ciphertext be modified without
  the GCM auth tag flagging it, including header tampering on v1 and v3 ciphertexts.
- **Format / parser issues.** Bugs in the ciphertext header parsers — the v1 and v3
  header parser (`format.ts` / the pure `format-core.ts`) and the v2 container
  parser (`core.ts`) — that allow malformed input to cause crashes, infinite
  loops, out-of-bounds reads, or the wrong KDF / parameters being applied.
- **Resource amplification from unauthenticated ciphertext parameters.** A
  ciphertext carries the KDF parameters that produced it, and they cannot be
  authenticated until after a key has been derived. A small attacker-supplied
  blob that causes disproportionate CPU, memory, thread or event-loop
  consumption _before_ authentication is in scope, and is bounded by the
  wire-format caps together with the per-instance `decryptKdfLimits` budget.
  The same is true of a password: normalising a long run of combining marks, or of
  letters that join the one before them, can take quadratic time, so a password with
  more than 128 of these in a row is refused before that
  (`PASSWORD_TOO_MANY_COMBINING_MARKS`; README "Passwords that are refused" names the
  letters), and the remaining work grows in proportion to its length.
  This is distinct from the large-input exclusion below: the concern is
  amplification relative to input size, not cost proportional to it.
- **Guessing amplification from the construction.** AES-GCM is not
  key-committing: one crafted ciphertext can authenticate under several
  candidate passwords at once, so a service that decrypts attacker-supplied
  input with a passphrase it holds, and reveals whether the decrypt succeeded,
  answers several guesses per query (a partitioning oracle; Len, Grubbs and
  Ristenpart, USENIX Security 2021). This is a property of the construction this
  library composes, not of any particular password, and it is **in scope**.
  This property is already acknowledged and needs no new report; what is
  treated as a security issue is a way to test more passwords per query or per
  derivation than this property allows, or to bring the cost of a guess below
  this library's configured KDF policy. For v0, v1 and containers it is
  mitigated by documentation: the README sections "AES-GCM is not
  key-committing" and "Deployment rule: a held passphrase facing untrusted
  input" give the rule, whose first item, a random passphrase of at least
  128 bits, is the one that makes the multiplier harmless. A manager created with
  `keyCommitment` and `requireKeyCommitment` removes the multiplier from every
  method that decrypts text, bytes or files, async or synchronous: they then accept
  only the key-committing format v3. A v3 ciphertext that opens under two
  passwords, or an input that is not v3 and that one of these methods decrypts all
  the same, is a security issue. The exceptions are passwords that are the same key
  by design: Unicode spellings of one password with the same NFC form (every
  method), and, in the synchronous methods only, passwords that PBKDF2 itself does
  not tell apart, such as one with and without a NUL character at its end (see
  `README.md`, "Key-committing format (v3)"). Passwords that differ only in a lone
  surrogate are not an exception, although every encoder would write the same bytes
  for them: every method that derives a key refuses a password with one
  (`PASSWORD_NOT_WELL_FORMED`), when it encrypts and when it decrypts. The two
  key-commitment options do not cover the low-level `decryptData` and containers;
  for containers see "Containers and key commitment" below.
- **Path handling.** In scope: a path that `validatePath` accepts although its
  documented rules exclude it, for example one that resolves outside
  `allowedRoot`; a string that `sanitizeFilename` turns into a name that leaves
  the directory it is joined to; and a file method that reads or writes anything
  other than the paths it was given, its temp file and the directories it has to
  create. Documented behaviour, and not a vulnerability: `encryptFile`,
  `decryptFile` and their synchronous forms use both paths exactly as they are
  given. Apart from refusing an input that is not a regular file and an output
  that is a pipe, a socket or a device, they do not check them, they follow
  symbolic links on the way, and they create missing output directories. `validatePath` looks only at the text of a
  path and does not see symbolic links. An application that takes a path from
  someone else has to check it first, and then open the path it has checked and not
  the original one; `README.md` "Input Validation" shows how.
  That `decryptContainer` returns the file name and MIME type as the sender sealed
  them, without making them safe, is documented behaviour too.
- **Exposure of decrypted files.** A decrypted file, or the temp file it is
  written to, that other local users can read contrary to the rules in "Files
  written by the library" below.
- **Vulnerabilities in `argon2` or other runtime dependencies that materially
  weaken the library's guarantees.** These will be fixed by bumping the
  affected dep; please report them privately the same way. Note that as of
  v1.7.0 the Node build's Argon2id can come from any of three providers (see
  "Argon2id providers" below): a defect in the optional `argon2` or `hash-wasm`
  packages is in scope here, while a defect in Node's own `crypto.argon2`
  belongs to the Node.js project and should be reported through
  <https://github.com/nodejs/node/security>. If it affects how this library
  _uses_ the built-in — wrong parameters, a mishandled error, a key not
  cleared — that part is ours; tell us as well.

## Out of Scope

The following are **not** treated as security issues by this project. Please
file them as regular GitHub issues instead — we still want the bug reports,
just through the normal channel:

- **Denial of service via large _legitimate_ input.** Encrypting a 50 GiB
  file is going to use a lot of disk and CPU time; that's not a vulnerability,
  that's how encryption works. The file methods stream, so their memory use stays
  bounded (see the README "File Encryption" section), but a caller that passes
  pathologically large inputs is responsible for their own resource limits.
  **This exclusion is about cost proportional to input size only.** Resource
  _amplification_ — a small attacker-controlled ciphertext causing
  disproportionate work before authentication — is explicitly **in scope**; see
  the Scope section above. Three things that remain caller responsibilities even
  so, and are documented rather than treated as defects: the synchronous
  PBKDF2 paths run on the calling thread, so they are unsuitable for untrusted
  input at any iteration count; the async Argon2id paths share the libuv
  threadpool when the resolved provider is the native addon or the runtime's
  built-in, so concurrency control and rate limiting are yours; and when the
  resolved provider is `hash-wasm` the async paths do not use that pool at all
  but derive on the calling thread, one key after another, blocking the event loop
  for the duration
  (measured 694 ms at the 128 MiB default and 6,309 ms at the Node decrypt
  budget's ceiling, with zero timer ticks in both). Since both Argon2id packages
  are optional and a failed native build does not fail an install, a deployment
  can be in that state silently; `getArgon2Provider()` reports which provider
  answered so a service can refuse to start on the blocking one.
- **Vulnerabilities in transitive dev dependencies.** Issues in `jest`,
  `eslint`, `typescript` etc. that only affect the development
  toolchain and not the published package are tracked through GitHub Issues
  and `npm audit`. If a transitive dep ends up shipped in `dist/`, it
  becomes in scope.
- **Brute-force / password-guessing attacks against weak passwords.** The
  library checks a password against two simple rules on encryption (see README
  "Password Requirements"). A common password such as `Password1!` can meet them,
  and the library does not refuse it: comparing passwords with a list of known
  ones is left to the application. If a
  caller bypasses the rules or chooses a weak password that meets them, the
  resulting ciphertext is no stronger than the password. This is a
  limitation of the underlying construction, not a bug. The exclusion covers
  guessing one password per attempt at the cost the configured KDF policy
  intends; a way to test several passwords with one attempt, such as the AEAD
  non-commitment described under Scope, is not a weak-password report and stays
  in scope.
- **Theoretical attacks against AES-256-GCM, Argon2id, or PBKDF2-HMAC-SHA256
  themselves.** If a generic break of one of these primitives is published,
  we will respond. Generic "quantum computers will eventually break this"
  reports are answered by the documented
  [post-quantum posture](#post-quantum-posture) below and are not actionable
  unless they present a concrete new attack that invalidates it. Known
  properties of these primitives that this library's composition exposes, such
  as AES-GCM's lack of key commitment, are not covered by this exclusion; see
  Scope.
- **Missing best-practice hardening that has no documented impact** (e.g.
  "the library should also support XChaCha20"). File those as feature
  requests through GitHub Issues.

## Post-quantum posture

The library's position on quantum computing is documented here so security
reports and audits can reference it directly.

1. **There is no public-key cryptography in this library.** No RSA, no
   elliptic curves, no key exchange, no signatures, no certificates. Shor's
   algorithm — the quantum attack that catastrophically breaks public-key
   cryptography and motivates the NIST PQC standards (FIPS 203 ML-KEM,
   FIPS 204 ML-DSA, FIPS 205 SLH-DSA) — has no target here. Consequently
   there is **no post-quantum migration to perform**: those standards
   replace primitives this library does not use.
2. **Every primitive is treated as quantum-resistant by the relevant
   standards bodies at the parameter sizes used.** AES-256-GCM sits at NIST
   post-quantum security Category 5 and is retained by NSA CNSA 2.0 for
   National Security Systems up to TOP SECRET; NIST IR 8547 explicitly
   excludes the symmetric standards (block ciphers, hash functions, HMAC,
   KDFs) from the PQC transition; BSI TR-02102-1 recommends 256-bit
   symmetric keys for long-term protection, which is what the library uses.
   HMAC-SHA-256, which the key-committing format v3 uses to make its encryption key
   and its commitment from the KDF output, is one of the standards that stay.
   Grover's algorithm yields only a quadratic speedup that parallelizes
   poorly and is gate-depth limited — NIST's own FAQ considers it "quite likely"
   that it "will provide little or no advantage in attacking AES". The browser
   build introduces **no new primitive**: it uses the same AES-256-GCM, Argon2id, HMAC-SHA-256, and SHA-256
   (via Web Crypto and WebAssembly `hash-wasm`) over the same wire format, so
   this posture applies unchanged across runtimes. The only cross-runtime
   difference is the Argon2id default memory cost (32 MiB in the browser vs
   128 MiB in Node), which affects brute-force cost, not post-quantum standing.
3. **The residual quantum-relevant risk is password entropy, not the
   cryptography.** Grover halves the effective entropy of an offline
   password search. Mitigations in the design: per-message 32-byte random
   salts (no cross-ciphertext amortization) and the memory-hard Argon2id
   KDF, whose evaluation cost provably carries over into the reversible
   circuits a quantum attacker must build (Blocki-Holman-Lee, TCC 2022).
   Callers with harvest-now-decrypt-later threat models should use the
   async (Argon2id) path with a high-entropy passphrase — see the README
   "Post-Quantum Security" section for caller-facing guidance.
4. **Crypto-agility is built into the wire format.** Each v1 and v3 ciphertext
   embeds its KDF identifier and full KDF parameters, so defaults can be
   raised (or a KDF added) in a minor release while old ciphertexts remain
   decryptable; the header's version byte reserves a clean escape hatch
   should guidance ever require a cipher change — `0x01` is the v1
   ciphertext, `0x02` the additive v2 container and `0x03` the key-committing
   v3 ciphertext, leaving `0x04` onward free. No change of cipher is needed or foreseen.
5. **Hybrid PQC modes (ML-KEM/ML-DSA) are deliberately absent** because the
   library performs no key exchange and no signing; there is nothing to
   hybridize, and adding those primitives would add attack surface without
   adding security.

The distribution channel (npm provenance via Sigstore, registry TLS) relies
on the ecosystem's classical public-key infrastructure. That layer is
outside this package's control, is a real-time integrity mechanism rather
than harvestable ciphertext, and does not affect the confidentiality of
data encrypted with this library.

Primary sources: NIST PQC FAQ
(<https://csrc.nist.gov/projects/post-quantum-cryptography/faqs>);
NIST IR 8547
(<https://nvlpubs.nist.gov/nistpubs/ir/2024/NIST.IR.8547.ipd.pdf>);
NSA CNSA 2.0 FAQ
(<https://media.defense.gov/2022/Sep/07/2003071836/-1/-1/0/CSI_CNSA_2.0_FAQ_.PDF>);
BSI TR-02102-1; Kaplan et al., CRYPTO 2016
(<https://arxiv.org/abs/1602.05973>), whose Simon's-algorithm forgery
applies only in the superposition-query (Q2) model and not to data at
rest; Blocki, Holman & Lee, TCC 2022
(<https://arxiv.org/abs/2110.04191>).

Reports claiming quantum vulnerability are in scope **only** if they
present a concrete attack that invalidates one of the five points above
under a realistic (classical-query, Q1) threat model.

## Browser build (threat-model notes)

As of v1.5.0 the library is isomorphic: the same in-memory async API
(`encryptBytes`/`decryptBytes`/`encryptText`/`decryptText`/
`encryptContainer`/`decryptContainer`) runs in Node and in the browser over
**one** wire format. The browser build uses Web Crypto (SubtleCrypto) for
AES-256-GCM/SHA-256/CSPRNG and WebAssembly `hash-wasm` for Argon2id — the
same primitives as Node, so the cryptographic guarantees above are unchanged.
The differences that are relevant to a threat model are documented here so
reports and audits can reference them:

1. **Weaker memory hygiene than Node.** Web Crypto `importKey` copies the raw
   AES key bytes into an opaque `CryptoKey` object that JavaScript cannot
   reach or zero — so `secureClear` cannot scrub it (the engine does zero the
   transient raw-key copy it owns immediately after import). Combined with the
   immutable, GC-managed nature of V8 strings (passwords, decrypted text), the
   browser cannot forensically wipe key/plaintext material. Treat in-browser
   secret residency as bounded by GC, not by `secureClear`. This is a stronger
   form of the "String-copy memory leaks via V8" caveat below and is **out of
   scope** as a reportable vulnerability, the same as the Node V8 caveat.
2. **Secure-context requirement.** `crypto.subtle` is only exposed in a
   [secure context](https://developer.mozilla.org/en-US/docs/Web/Security/Secure_Contexts)
   (HTTPS or `localhost`). On an insecure origin the engine cannot run and
   throws; serving the app over plain HTTP is a deployment error, not a
   library bug.
3. **Content-Security-Policy.** The browser Argon2id path compiles
   WebAssembly, which a strict CSP blocks unless `script-src` includes
   `'wasm-unsafe-eval'` (strictly narrower than `'unsafe-eval'` — WASM only).
   `hash-wasm` instantiates from inline bytes, so no `connect-src` entry and
   no network fetch are involved; nothing leaves the browser. See the README
   "Content-Security-Policy (WASM)" subsection for the exact header.
4. **No `node:` in the browser graph.** The browser entry
   (`dist/index.browser.js`) imports zero `node:` builtins and references no
   `Buffer`/`process` global; this isolation is enforced continuously (in CI
   and at publish) by three complementary static gates, which cover three
   disjoint defect classes: an esbuild `platform:'browser'` bundle gate
   (`npm run check:browser`) that fails on any `node:` specifier reaching the
   browser graph; an ESLint `no-restricted-globals` (`Buffer`/`process`) +
   `no-restricted-imports` (`node:*`) override on the isomorphic source files
   that catches a bare `Buffer`/`process` **value** esbuild cannot see; and
   `npm run check:types:browser`, which type-checks a browser-only consumer
   against the built `dist/` through the `browser` export condition with no
   Node types available. Only the third can see a **type-position** Node
   reference: `no-restricted-globals` inspects value references only, and
   esbuild erases types before it sees them, so a Node type reaching
   `dist/index.browser.d.ts` or anything it re-exports fails the build too.
   So `node:crypto`/`node:fs`/`node:stream` can never enter a consumer's
   bundle.
5. **Node-only methods are unavailable, not silently degraded.** The
   synchronous (PBKDF2), streaming-file, and `Buffer`-typed low-level methods
   throw `CryptoError(INVALID_INPUT, 'UNSUPPORTED_IN_BROWSER')` in the browser
   build rather than falling back to a weaker construction — there is no
   silent security downgrade.

## Security-relevant configuration defaults

For reference, the library currently ships with the following security
defaults. If a reported issue is mitigated by changing one of these,
please call that out explicitly in the report.

- **Default Argon2id parameters** (async paths, Node build): `memoryCost = 2 ** 17`
  (128 MiB), `timeCost = 3`, `parallelism = 1`. This is roughly 2.8x the memory of
  the highest-memory Argon2id configuration OWASP's Password Storage Cheat Sheet
  lists (`m=47104` / 46 MiB) and far above its stated minimum of 19 MiB at
  `t=2` / `p=1`. OWASP designates no "first choice" among its five listed
  configurations; they are described as providing "an equal level of defense",
  differing only in a CPU/RAM trade-off. This library's default is a deliberately
  conservative choice, not a quotation from that list.
- **Default Argon2id parameters** (browser build): `memoryCost = 2 ** 15`
  (32 MiB), `timeCost = 3`, `parallelism = 1` — a lighter default to avoid
  OOM on memory-constrained mobile browsers, and still strictly above OWASP's
  stated minimum configuration on both axes: ≈1.68× its 19 MiB of memory, at
  `t=3` against its `t=2`. Note the library classifies this profile `MEDIUM`,
  whose _threshold_ (16 MiB / `t=2`) does sit below that minimum; the browser
  default itself does not. This is a runtime-specific default, not a
  format change; each ciphertext embeds the exact KDF parameters used, so a
  ciphertext decrypts wherever `decryptKdfLimits` accepts them and there is enough memory.
- **Default PBKDF2 iterations** (sync paths, Node only): `600000`. Matches the
  OWASP 2023+ recommendation for PBKDF2-HMAC-SHA256, still current in 2026.
- **Ciphertext format**: v1, or with `keyCommitment: true` v3, in the text, bytes
  and file methods (22-byte versioned header with embedded KDF
  parameters). Legacy v0 ciphertexts are accepted under
  `legacyMode: 'auto'` (the default) and rejected under `'strict'` /
  `'reject'`. The optional v2 **container** format (magic `HPCR`, version
  `0x02`) is a separate, additive envelope — a two-layer KEK/DEK hierarchy,
  confidential encrypted metadata, and an embedded plaintext SHA-256 that is
  re-verified on decrypt (`CONTAINER_INTEGRITY_FAILED` on mismatch). It does
  not touch the v0, v1 and v3 paths and each format rejects the other's blobs.
- **Containers and key commitment**: `keyCommitment` and `requireKeyCommitment` do
  not apply to containers, by decision. The password of a container only unlocks a
  wrapped key of fixed size, so one crafted container can test at most three
  candidate passwords, not a number that grows with its length. That small
  multiplier remains, and the deployment rule in `README.md` applies to it: a random
  passphrase of at least 128 bits makes it harmless. If you need one password per
  query, use the text, bytes or file methods of a manager with both options on;
  without them, those methods accept v1, where the number is not even limited to
  three. The three encrypted parts of a
  container (the wrapped key, the metadata and the payload) also share the same
  additional data, so none of them carries a label that says which part it is.
  Someone without the password can therefore exchange the metadata and the payload
  of a container, and AES-GCM accepts both. The checks behind it refuse the result:
  the payload must then be a valid metadata block, and the SHA-256 in it must match.
  Commitment and such labels both need a new container version; they are deferred
  until there is one.
- **Default passphrase**: none. If you configure a `defaultPassphrase`, every
  method that encrypts or decrypts with a password uses it when the password is
  omitted or `undefined`. An empty string, `null` or any other unusable value is refused
  with `INVALID_PASSWORD`. A password or `defaultPassphrase` with a lone surrogate, or
  with more than 128 combining marks or joining letters in a row, is refused with
  `PASSWORD_NOT_WELL_FORMED` or `PASSWORD_TOO_MANY_COMBINING_MARKS`. A missing JSON property arrives as `undefined`, so a
  manager that holds a default passphrase must not be given passwords that come
  from callers: a request without one would be answered with yours. Use a second
  manager without a default for those (`README.md`, "Using Default Passphrase").
- **AAD**: `"secure-crypto-tool-v2"` by default, configurable per instance.
  The default is shared by every application that keeps it, so a service that
  decrypts untrusted input should set its own (README "Deployment rule: a held
  passphrase facing untrusted input"); it separates applications, but it is
  not a secret and does not provide key commitment (the `keyCommitment` option does).
- **Argon2id providers** (async paths, Node build): three, tried in a fixed
  order — the optional native [`argon2`](https://www.npmjs.com/package/argon2)
  addon, then Node's own `crypto.argon2` (built into the runtime from **Node
  24.7.0**), then the optional pure-WebAssembly
  [`hash-wasm`](https://www.npmjs.com/package/hash-wasm). All three implement
  the RFC 9106 Argon2id reference and derive **bit-identical** keys for the
  same `(password, salt, memoryCost, timeCost, parallelism, hashLength)`
  tuple — verified across nine parameter sets at development time, including
  the `memoryCost === 8 * parallelism` floor. Six tuples are pinned as
  standing regression tests, alongside a multi-byte non-ASCII password in two
  normalisation forms, each checked against every provider the host has (all
  three here, and never fewer than two); two of the six are literally among the
  nine and the rest are neighbours chosen to reach the same corners, including
  the `timeCost` and `parallelism` values `@types/node` documents as out of
  range while this library permits them. Either way, which one answers is a question
  of speed, availability and packaging (`hash-wasm` blocks the calling thread, see
  "Out of Scope") and has **no effect on the strength or the portability
  of a ciphertext**. There is deliberately no way to select one:
  interchangeable providers make a switch a way to choose a slower one and
  nothing else. Two consequences are worth stating for a threat model.
  First, the **supply-chain surface is now optional**: on Node >= 24.7.0,
  `npm i @hiprax/crypto --omit=optional` gives a fully working async API with
  **no third-party Argon2id code in the dependency tree at all**, which is the
  smallest attack surface this library can be installed with. Second, on
  **Node 22** — the `engines.node` floor — there is no built-in, so one of the
  two optional packages remains required for any async path. If none of the
  three is available, the async paths **refuse** with
  `CryptoError(MEMORY_ERROR, 'ARGON2_NOT_AVAILABLE')`; they never silently
  downgrade to PBKDF2 or to a weaker profile.
  The browser build is unaffected by this: it uses `hash-wasm`
  unconditionally, because Web Crypto has no Argon2id.

- **Decrypt-side KDF budget** (`decryptKdfLimits`, since v1.8.0): the ceilings
  this library will honour from a ciphertext's own header. Node defaults to
  `maxMemoryCost: 2 ** 19` (512 MiB), `maxTimeCost: 10`, `maxParallelism: 16`,
  `maxWork: 2 ** 22` KiB-passes and `maxPbkdf2Iterations: 2_000_000`; the
  browser build is tighter on exactly two of those, `maxMemoryCost: 2 ** 18` and
  `maxWork: 2 ** 20`, while `maxTimeCost`, `maxParallelism` and
  `maxPbkdf2Iterations` are identical to Node's. It is tighter because its only
  Argon2id provider blocks the calling thread and enforces no memory ceiling of
  its own. Note that the ceilings bound ONE derivation. How many are at work at the
  same time depends on the provider: the native addon and Node's built-in run on
  the libuv threadpool, so at most four by default, and `hash-wasm` runs one at a
  time, in Node and in the browser (since v1.11.0; each worker thread and each
  installed copy of the package counts for itself). Neither limits how many calls
  are waiting, and each of those keeps its data in memory or, in the file methods, a
  file open, so a limit on requests is yours to set. Nor does one at a time always mean the memory of one: on Node 26,
  and for a while in Chromium, a finished `hash-wasm` derivation keeps its memory
  until a garbage collection. Each omitted ceiling widens to the instance's own configured cost, so
  a manager can always decrypt its own output, unless you set a ceiling below that
  cost or a floor above it. The optional `minWork` / `minPbkdf2Iterations` floors default to off.
  The defaults accept far more than the default cost, so set lower ceilings if others
  choose what you decrypt. A service that decrypts input
  from others with a passphrase it holds should set all five ceilings and both floors to
  the manager's own cost (`README.md`, "Deployment rule: a held passphrase facing
  untrusted input").
- **Refused at the call or at construction, with no option to turn it off** (new in
  1.11.0, all of type `INVALID_INPUT`): a password, `defaultPassphrase` or `aad` with
  a lone surrogate (`PASSWORD_NOT_WELL_FORMED`, for `aad` `INVALID_AAD`); a password
  or `defaultPassphrase` with more than 128 combining marks or joining letters in a
  row (`PASSWORD_TOO_MANY_COMBINING_MARKS`); an option name that is nearly right
  (`UNKNOWN_OPTION`); a field of `decryptKdfLimits` that is not the name of a limit,
  and an incomplete table or header parameters for `assertKdfWithinDecryptLimits`
  (`INVALID_DECRYPT_KDF_LIMITS`); a `progress` argument that is not a function
  (`INVALID_PROGRESS`); `bytesToHex`, `bytesToBase64url` or `concatBytes` given a
  string, a function, or anything without a whole, non-negative `length`, such as an
  `ArrayBuffer` (`INVALID_BYTES`); data for `encryptBytes` or `encryptContainer` whose
  memory was transferred away (`INVALID_DATA`). The low-level `encryptData` does not
  notice such data and encrypts an empty message. A pipe,
  a socket or a device at the output path of a file method is refused with
  `OUTPUT_FILE_NOT_REGULAR` (type `FILE_ERROR`), and `validatePath` refuses every path
  when `allowedRoot` or its options cannot be used ("Known limitations").

See the [README](README.md) for the full parameter reference.

## Files written by the library

This is the model for `encryptFile`, `decryptFile`, `encryptFileSync` and
`decryptFileSync` (Node only). `README.md` "Output files" has every detail.

- **Decrypted files are private on POSIX systems.** A new decrypted file has the
  mode `0600`, or less if the umask takes away even that. So does the temp file
  that receives the data before it is authenticated. A mount that shows the same
  fixed permissions for every file is an exception. New encrypted files follow the
  umask.
- **So is a file that is decrypted in place.** If the output is the encrypted input
  itself, also through a hard link, it gets `0600` and not the permissions of the
  encrypted file. 1.10.0 gave it those, and earlier versions followed the umask, so
  check files that were decrypted that way.
- **Any other replaced file passes its permissions on**, if it is a regular file of
  the same user. When decrypting, they are set only after the contents have been
  authenticated. A decrypted file that an earlier version left at `0644` stays at
  `0644` until you change it. Owner, group and ACLs are not kept.
- **The temp file is always a new one**, next to the output. If its name is taken,
  also by a symbolic link, the call fails. A symbolic link at `outputPath` is
  replaced, not followed (see Windows below).
- **A named pipe, a socket or a device at `outputPath` is refused**
  (`OUTPUT_FILE_NOT_REGULAR`) before a key is derived. This is a check for
  mistakes, not a protection against someone who can write to the directory: what
  appears there during the call is still replaced.
- **The output gets its name only when it is complete.** The data is written, the
  tag is checked when decrypting, the temp file is flushed to the disk, and then
  it is renamed. The directory is not flushed, so after a power failure either the
  old or the new file can be there.
- **A temp file that cannot be deleted is not passed over in silence.** It is
  emptied if possible, and the error names it in `leftoverPath`. Before it is
  emptied, it is opened again without following a symbolic link, and its device and
  inode are compared with those of the file the call created, so that no other file
  is emptied. Deleting goes by the name only, which is one more reason why the
  directory has to be yours. Two kinds of error do not name the file: a v3 file that
  fails to authenticate, because that would tell that the password was right, and
  what the caller's own `progress` callback threw.
- **Windows differs.** It has no such permission bits, so access depends on the
  folder. If the rename fails there, the data is copied to `outputPath` instead,
  unless Node's permission model refused the rename. The
  copy writes into what is already there: it follows a symbolic link at `outputPath`,
  and if the file has other names (hard links), the new contents, decrypted data
  included, appear under those names too. If the process is killed during the
  copy, the output can be incomplete or missing, and the temp file is the only
  complete version.
  The copy is not flushed to the disk, so a power failure soon after it can damage
  the output when the temp file is already gone. If the copy itself fails after it has
  changed the output, or if that cannot be told, the temp file is the only complete
  version of the data and is kept (`OUTPUT_COPY_INCOMPLETE`). When decrypting, it holds
  authenticated plaintext. A copy that Node's permission model refused never started,
  and the temp file is then deleted as usual.
  If the copy is complete and the temp file cannot be deleted, the call fails with
  `TEMP_FILE_NOT_REMOVED`.
- **The directory has to be yours.** Someone else who can write to it can replace
  files in it, also between two steps of a call. Nobody else may be able to rename a
  directory above it either, because they could put another in its place.
- **Node's permission model** (`--permission`) allows neither `fsync` nor a change of
  permissions on an open file. The temp file is then written with `O_SYNC` (not on
  Windows) and has its final permissions from the start: `0600` for every decrypted
  file. On Windows nothing forces the data to the disk then, and on macOS the drive
  may still hold it in its cache, so after a power failure the output can be
  incomplete. Allow the methods to read and to write the directory.
  If they may only write to it, a call fails, but only at the rename: until then the
  decrypted data is in the temp file. If they may read the temp files only, a pipe is
  not refused, and an encrypted file that replaces a `0600` one gets the usual
  permissions.

## Known limitations

These are known and documented. A report that only repeats one of them is not
needed; a way to do more with it than is described here is welcome.

- **A killed process can leave a temp file** (`<output>.<random>.tmp`, with a very
  long output name shortened) next to the output. After a decrypt it holds plaintext
  that may not have been authenticated. On POSIX systems it is `0600` until then;
  once authenticated, it can already have the permissions of the file it was about to
  replace. Delete it, and do not use it. The exception is Windows: if the process was
  killed while it copied the temp file to the output, the output is incomplete or
  missing and the temp file is the only complete version, so keep it until you have a
  complete output. If the output was the input itself, or a link to it, look at the
  output first. Only if it holds neither the old data nor the complete new data is
  the temp file your data. Never move it over an output that is intact: if the
  process was killed before the copy, the temp file is the incomplete one.
  A call that fails deletes its temp file, except with `OUTPUT_COPY_INCOMPLETE` (see
  above). If deleting is impossible, it empties the file, but not if the file has been
  moved, may not be written to, or is on a file system without inode numbers. Keeping
  unauthenticated data off the disk needs a format that authenticates a file in
  parts, which this library does not have.
- **Error messages are for logs.** `message` can contain input and output paths,
  the configured KDF budget, the text of system errors and, with
  `ARGON2_NOT_AVAILABLE`, what went wrong with each Argon2id provider. `cause` can
  add a stack trace. Do not send either to an end user.
- **A container shows whether its password was right**, even one that is refused:
  `CONTAINER_METADATA_MALFORMED` and `CONTAINER_INTEGRITY_FAILED` occur only after
  the password has unlocked it. With one crafted container this answers for at
  most three candidate passwords (see "Containers and key commitment" above).
- **`decryptContainer` has no size limit of its own, and refuses late.** In Node a
  payload of more than 2,147,483,646 bytes (just under 2 GiB) fails, but only after
  the key has been derived. In a browser, one of 4 GiB or more cannot open either: its
  length has to match a 32-bit field, and that is checked after decrypting. Limit the
  size of what you accept.
- **A container hides its metadata, not their length.** The exact size of the payload
  and the length of file name and MIME type taken together are visible without the
  password. So is the size of the data in every other format.
- **An old or a different ciphertext is not recognised.** Someone without the password
  can send a ciphertext again, or put one in the place of another that was sealed under
  the same password and `aad`. A separate `aad` for each purpose and record prevents the
  second; only a value inside the encrypted data that the application checks, such as a
  version number, prevents the first (`README.md`, "Threat Model").
- **`legacyMode: 'auto'` spends a key derivation on malformed input.** A blob of
  60 bytes or more without a readable header is tried as the legacy v0 format, at
  the manager's own Argon2id cost, or `legacyPbkdf2Iterations` in the synchronous
  methods. `legacyMode: 'strict'` refuses it before that.
- **`legacyHeaderAad: true` leaves the header of v1 ciphertexts unauthenticated.**
  The reserved header bytes are not checked to be zero, and in this mode nothing
  else covers them: the header can be changed, and sometimes removed, and the
  ciphertext still opens. This includes the v1 ciphertexts that a manager with the
  option writes, and a manager without it refuses those. The option exists only to
  read data written by v1.0.0. Decrypt with it, and encrypt again with a second
  manager that does not have it.
- **Not every mistake in the configuration is noticed.** The constructor refuses an
  option name that is nearly right (`requireKeycommitment`) and ignores any other
  unknown name, among them one with two swapped letters or two typing errors, one
  in other case or with `-` or `_` that has one more mistake (`strict_encodng`), or
  `aad` with a wrong, missing or extra letter (the default context then stays in
  force), and an argument that is not an object (`null` throws a plain `TypeError`).
  `validatePath` refuses every path when `allowedRoot` is present and is not a
  non-empty string, or when the options are an array, a function or not an object
  (so `paths.map(validatePath)` refuses every path), or when `allowedRoot` is missing
  and another name is nearly right (`allowdRoot`, `ALLOWED_ROOT`). It does not notice a
  name further away than that, such as one with two swapped letters, or `undefined` in
  place of the whole options object, and then checks no containment. Write the options
  directly in the call: TypeScript then reports these mistakes, and the object cannot
  be missing.
- **Prototype pollution.** Options that exist only on `Object.prototype` are
  ignored, except in the `overrides` of `deriveKey` if you leave a field out. The
  `meta` object that `decryptContainer` returns is an ordinary object, so while
  `Object.prototype` is polluted, a file name or MIME type that was never sealed
  reads as the planted value; `Object.hasOwn(meta, 'filename')` tells them apart.
  Node's own streams also look names up on their objects, which can make a file
  method fail or never finish, or crash the process.
- **The passphrase rule counts before normalisation.** The 20 characters are
  UTF-16 units of the string as it was passed in, while the key is derived from its
  NFC form, which can be shorter. This does not weaken a key; it only means that the
  number is not a measure of entropy.
- **The list of letters that count towards the limit of 128 in a password is that of
  Unicode 17.** Combining marks are counted as the runtime knows them, but the letters
  that join the one before them are a fixed list. If a later Unicode version adds such
  a letter, a long run of it can take quadratic time on a runtime that knows it,
  until a release of this package counts it too. A maximum length for passwords bounds
  that as well.
- **`validatePath` with `allowedRoot: '/'`** refuses every path except `/` itself
  on POSIX systems. On Windows it refuses a path that differs from `allowedRoot` in
  the case of a letter other than A to Z, although Windows may treat both as the same
  directory. Both fail closed.
- **Some arguments have no upper limit**, because they are the caller's own:
  the cost parameters of `deriveKey` and `deriveKeySync`, the length of a password,
  whose normalisation blocks the calling thread for a time in proportion to it, and
  the `width` of `createProgressBar`, which throws a `RangeError` when the string
  would be too long. Do not take them from untrusted input without a limit.
- **A native `argon2` package that cannot load for longer than about an eighth of a
  second leaves the next provider in place until the process restarts.** The library
  tries the package again after 25 ms and after another 100 ms, and only after a few
  known passing errors (`README.md`, "Which provider answered, and why it matters"); a
  shortage while its `package.json` is read or its binary is opened is not recognised.
  On Node 22 the next provider is `hash-wasm`, which blocks the calling thread. Check
  `getArgon2Provider()` at start-up.
- **The asynchronous methods leave a short password in the memory that small
  Buffers share** in Node: see "Memory-retention caveats" below.
- **Under Node's permission model on Windows nothing forces the data to the disk**:
  see "Files written by the library" above.
- **Two functions for tests are reachable** through the
  `@hiprax/crypto/crypto-manager` subpath: `__resetArgon2ModuleCacheForTesting` and
  `__peekArgon2ProviderForTesting`. They reveal no secret and change no key. They are
  not supported API.
- **Installing from a git URL runs the build on your machine.** npm then also
  installs the development dependencies, and there is no registry signature or
  provenance to check. Install from the npm registry instead.

The default `aad` that all applications share, and the commitment options that are
off by default, are described under "Security-relevant configuration defaults". The
limits of the input checks when encrypting a file are in `README.md` "Input files".

## Release integrity

**This section takes effect only together with the settings under "Maintainer
setup".** They live outside this repository, on GitHub and npmjs.com, and are made
by hand. Until steps 1 to 3 there are done, the workflow restricts nothing. No file
in this repository can show whether the settings are in place.

With them in place, versions are published by the
[`release.yml`](https://github.com/Hiprax/crypto/blob/main/.github/workflows/release.yml)
workflow, which runs on a `vX.Y.Z` tag. In its present form, new after version
1.9.1, it is split into four jobs so that the code of the development toolchain
never runs beside the identity that can publish.

| Job              | What it does                                                                                                                                 | What it may do                   |
| ---------------- | -------------------------------------------------------------------------------------------------------------------------------------------- | -------------------------------- |
| `build`          | Checks that the tag is the checked-out commit and matches `package.json`, runs `npm run verify`, packs the tarball and records its SHA-512   | Read the repository              |
| `rebuild-check`  | Builds the same tag again without install scripts and requires an identical tarball: the same files, the same bytes, `package.json` included | Read the repository              |
| `publish`        | Waits for the owner's approval, checks the SHA-512 again and publishes that tarball. It checks out no source and installs no package         | Request the npm publish identity |
| `github-release` | Creates the GitHub Release from the matching `CHANGELOG.md` section                                                                          | Write to the repository          |

- **No long-lived npm token is used.** The `publish` job exchanges a short-lived
  GitHub identity for a publish credential
  ([trusted publishing](https://docs.npmjs.com/trusted-publishers/)). The job
  runs in the `npm-publish` environment, which waits for the owner's approval
  once step 1 of the setup is done.
- **Provenance is mandatory.** `npm publish` runs with `--provenance` and fails
  if the attestation cannot be produced. You can check the registry signatures
  and attestations of what you installed with `npm audit signatures`.
- **The second build installs five packages and no other.** `rebuild-check`
  takes only what compiling needs from `package-lock.json`: `typescript`,
  `@types/node`, `undici-types`, `argon2` and `hash-wasm`, each with its version
  and hash. It checks that `node_modules` holds nothing else and calls the
  compiler by its path. Any other package in the lockfile can still alter the
  first build, for example by claiming the command `tsc` or `node`, but not the
  second one. If that changes the tarball, the comparison fails. This is new
  in version 1.11.0.
- **Every action in this workflow is pinned to a commit SHA**, and only first-party `actions/*`
  are used. The CI and CodeQL workflows are pinned in the same way. The one stored
  secret they use, the Codecov upload token, is held by a job that installs no
  package.
- `src/__tests__/workflow-hardening.test.ts` pins these properties, so a change
  that weakens one of them fails the test suite.

**What this does not cover.** The Codecov action in CI downloads its
command-line tool on every run and checks its signature; the pin does not cover
that tool. The comparison of the two builds cannot notice what is the same in
both: a compromise of one of the five packages named above, of npm or Node.js,
of GitHub's runner image or of a pinned action, or a harmful change in the
tagged source itself, its lockfile included. Nor does it show that the tests
really passed, only that the tarball is what the source gives. GitHub's runners,
GitHub's own actions and the npm registry
are trusted. The browser tests in CI take Chromium from the GitHub Actions cache
if it is there, and do not verify that copy again; that job can only read the
repository, and no release job uses the cache. The steps below
close the route through GitHub Actions. A maintainer who is signed in to
npm, or a write token if one exists, can still publish directly; the npm setting
in step 5 closes the token route.

### Maintainer setup

These settings are changed by hand, in this order. Steps 1, 4 and 5 are safe at
any time, so do not hold them back for the second part of step 3. Step 3 must
come after step 2, and step 6 comes last.

1. **Create the `npm-publish` environment** in the repository settings. Add the
   owner as required reviewer (self-review allowed) and limit deployments to
   tags matching `v*`. If the environment is missing when the workflow runs,
   GitHub creates one with no protection at all.
2. **Merge the workflow into `main`.**
3. **Replace the npm trusted publisher**, in the package settings on npmjs.com or
   with `npm trust`. This has two parts, at two different times.
   - **Right after step 2, delete the existing one.** It names no environment, so
     while it exists a workflow on any branch can publish without the approval.
     It cannot be edited, and npm accepts several side by side, so adding a new
     one does not replace it. No release can publish until the second part is
     done, which is the safe state between releases.
   - **When a release is ready, create the new one** for repository
     `Hiprax/crypto`, workflow `release.yml`, environment `npm-publish`, with
     direct `npm publish` allowed (`--allow-publish` with `npm trust github`).
     Without that permission a new trusted publisher can only stage a version.
     Do not create it in advance: it expires if it does not complete a publish
     within 2 days.
4. **Create a separate tag ruleset** for `refs/tags/v*` with the single rule
   "Restrict creations" and "Repository admin" as its only bypass. Do not add
   the rule, or any bypass, to the existing `release-tags` ruleset: a bypass
   covers every rule of its ruleset, so it would also allow release tags to be
   moved and deleted.
5. **Recommended:** make `Browser tests (real Chromium)` a required check on
   `main`, and set the default workflow token permissions to read-only. On
   npmjs.com, set the publishing access of the package to "Require two-factor
   authentication and disallow tokens".
6. **Rehearse on the next tag.** Pushing the tag starts the real release, which
   stops at the `npm-publish` approval. Do not approve it yet.
   - Run `gh workflow run release.yml --ref vX.Y.Z -f dry_run=true` and approve
     that run. It publishes nothing. It fails if npm does not accept the workflow
     as a trusted publisher.
   - When it is green, approve the real run.

**If the order is wrong.** Replacing the trusted publisher before the workflow is
merged makes npm reject the old workflow, so every release fails until the merge.
Leaving the old trusted publisher in place keeps the unapproved route open, and a
rehearsal can then pass through it without testing the new one. Running the new
workflow before the environment exists removes the approval.
Approving the real run before the rehearsal means the first test of the setup is
a real publish. Release tags cannot be moved, so a fault in the workflow itself,
whichever run finds it, can only be fixed under a new version. A wrong
trusted-publisher setting does not cost the version: delete it, create it again
and re-run the failed job.

A rehearsal proves the tag, the tarball and the npm identity. It does not
exercise the provenance attestation, the upload or the GitHub Release, and it may
not reveal that direct `npm publish` was left out in step 3.

## Memory-retention caveats

`secureClear` zeroes byte arrays (`Uint8Array`, `Buffer` included) holding key material and
plaintext after use, on a best-effort basis. README "Memory Security" lists
which buffers are cleared and which are left to the caller. These known
retention paths are NOT closed by `secureClear` and are documented here so
callers can make informed decisions:

- **V8 internal string copies.** Password and plaintext strings passed to
  the library (and any intermediate copies V8 creates for hashing,
  interning, or deoptimisation) live in V8's heap as immutable string
  objects. `Buffer.fill(0)` does not reach those copies. They are
  reclaimed only by the V8 garbage collector on its own schedule. This is
  documented in the README "Threat Model" under "String-copy memory
  leaks via V8".
- **`defaultPassphrase` retention.** The `defaultPassphrase` constructor
  option is held by the `CryptoManager` instance as a regular V8
  string. This is a deliberate design trade-off (convenience over
  scrubability) and the library cannot zero it. By default, printing,
  serialising or copying the manager does not show it; README "Password
  Requirements" names the exceptions. The passphrase remains
  resident for the full lifetime of the manager instance, plus any
  unbounded GC tail for V8-internal copies. For sensitive workloads,
  prefer passing the password explicitly to each encrypt/decrypt call
  rather than configuring a `defaultPassphrase` — that bounds the
  password's V8-string lifetime to the call frame. See the README
  "Default Passphrase" / "Password Requirements" sections for the
  caller-facing version of this guidance.
- **Streamed file data.** `encryptFile` and `decryptFile` pass the file
  through Node streams, and Node owns the chunks, so the plaintext in them is
  not cleared. The derived key is. The synchronous file methods clear their
  chunks.
- **Copies made by the code underneath.** Whatever Node's `crypto` and
  OpenSSL, the `argon2` and `hash-wasm` packages or Web Crypto (its
  `CryptoKey` included) still hold after a call cannot be reached from here.
  Part of it is on the JavaScript heap: both packages copy the password into
  byte arrays that they do not clear, and `hash-wasm` leaves working data
  there from which the derived key can be computed.
- **The password in the memory that small Buffers share (Node, asynchronous
  methods).** The library hands the password to the Argon2id provider as a
  string, and all three providers (the `argon2` package, Node's own
  `crypto.argon2` and `hash-wasm`) encode it with Node's `Buffer`. The `argon2`
  package would copy bytes in the same way. A short password then lies in a
  block of memory that Node shares between small Buffers, until that whole block
  is released. Code that holds any Buffer from the block can
  read all of it through `.buffer`, and `postMessage` or `structuredClone` of
  such a Buffer sends it along. The synchronous methods are not affected: they
  hand PBKDF2 bytes that they clear. README "Memory Security" says how to pass a
  small Buffer on.

Reports about additional retention paths (e.g. compiler-emitted register
spills, OS-level swap leaking sensitive pages to disk, debugger
attachment exfiltrating heap snapshots) are welcome but generally fall
under the "side channels" category and are bounded by what the host
environment exposes — see "Side channels" in the Scope section above.
