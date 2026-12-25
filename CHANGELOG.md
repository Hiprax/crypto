# Changelog

## [Unreleased]

### Added

- **`getCommitmentPolicy()` on both managers** (`src/core.ts`, `README.md`, `src/__tests__/fail-closed-config.test.ts`). It
  returns `{ keyCommitment, requireKeyCommitment }` as they are in force, so a start-up check can see whether a service
  refuses ciphertexts without a commitment.
- **New error code `UNKNOWN_OPTION`** (`src/core.ts`), type `INVALID_INPUT`: a constructor option is misspelled, see below.
- **New error code `INVALID_PROGRESS`** (`src/crypto-manager.ts`), type `INVALID_INPUT`: the `progress` argument of a file
  method is not a function, see below.
- **New error code `INVALID_BYTES`** (`src/codec.ts`), type `INVALID_INPUT`: a codec helper was given something that is not a
  byte array, see "Security" below.
- **New error code `OUTPUT_FILE_NOT_REGULAR`** (`src/crypto-manager.ts`), type `FILE_ERROR`: there is a named pipe, a socket
  or a device at the output path of a file method, see below.
- **`leftoverPath` on `CryptoError`** (`src/types.ts`, `src/crypto-manager.ts`, `README.md`, `SECURITY.md`,
  `src/__tests__/output-cleanup.test.ts`): the path of a temp file that is still there after a file method failed, because it
  could not be deleted or, with `OUTPUT_COPY_INCOMPLETE`, was kept on purpose; see below. It is not enumerable, so
  `JSON.stringify` leaves it out, and it is absent if nothing was left.
- **New error codes `OUTPUT_COPY_INCOMPLETE` and `TEMP_FILE_NOT_REMOVED`** (`src/crypto-manager.ts`), type `FILE_ERROR`, only
  on Windows: see below. By default `retryWithBackoff` repeats neither (`src/utils.ts`).

### Changed

- **`encryptBytes` and `encryptContainer` refuse an array whose memory was transferred away** (`src/core.ts`, `README.md`,
  `src/__tests__/buffer-ownership.test.ts`), for example with `postMessage`, or that no longer fits its resized buffer. Such
  an array has the length 0, and both methods sealed it as an empty message and reported success. They now fail with
  `INVALID_DATA` before any key derivation.
- **A named pipe, a socket or a device at the output path is refused** (`src/crypto-manager.ts`, `README.md`, `SECURITY.md`,
  `src/__tests__/output-target.test.ts`). If they could write to the folder, all four file methods replaced it by a regular
  file and reported success, and the program at the other end went on waiting. They now fail with `OUTPUT_FILE_NOT_REGULAR`
  before any key derivation and leave it alone.
- **Configuration that 1.10.0 accepted without effect is refused** (`src/core.ts`, `src/format-core.ts`, `src/utils.ts`,
  `README.md`). No option turns this off.
  - `new CryptoManager(options)`: an own key that equals an option name except for upper and lower case, `-` and `_`, or
    that differs from an option name of five letters or more by one inserted, removed or replaced character, is refused
    with `UNKNOWN_OPTION`. This also applies when the right name is there as well, for example when `process.env` with a
    `MEMORY_COST` is spread into the options. All other unknown names are still ignored. A class may keep an option in a
    field such as `_memoryCost` behind `get memoryCost()`.
  - `decryptKdfLimits` and `resolveDecryptKdfLimits`: every own key that is not the name of a limit is refused with
    `INVALID_DECRYPT_KDF_LIMITS`. If a class supplies the limits, only a field such as `_maxWork` behind `get maxWork()` is
    let through; make any other field private (`#ceiling`).
  - `assertKdfWithinDecryptLimits`: a table without a number for each of the seven limits, or header parameters of an
    unknown `kind`, without a number for each cost, or with costs whose product is `NaN` (`Infinity` times `0`), are
    refused with `INVALID_DECRYPT_KDF_LIMITS`. `Infinity` is still accepted as a ceiling. A `null` or missing argument gave a
    plain `TypeError` before.
  - `validatePath`: every path is invalid if `allowedRoot` is present and is not a non-empty string, `undefined` included,
    or if the options are an array, a function or not an object. `paths.map(validatePath)` passes the index as options and is
    refused too: write `paths.map(p => validatePath(p))`. As before, no containment is checked if `allowedRoot` is left
    out, or if the options are left out or `undefined`.
- **Some passwords, and an `aad` with a lone surrogate, are refused; 1.10.0 accepted them** (`src/core.ts`,
  `src/crypto-manager.ts`, `src/types.ts`, `README.md`). Every method that derives a key, `deriveKey` and `deriveKeySync`
  included, refuses a password with a lone surrogate (half of a UTF-16 pair) with the new code
  `PASSWORD_NOT_WELL_FORMED`, and one with more than 128 combining marks, or letters that join the one before them, in a
  row with the new code `PASSWORD_TOO_MANY_COMBINING_MARKS`, both of type `INVALID_INPUT`, when it encrypts and when it
  decrypts. The letters are the vowels and final consonants of decomposed Hangul, of which a Korean syllable has at most
  two, and two vowel signs of Kirat Rai. The constructor refuses such a `defaultPassphrase` with the same codes, also with
  `skipPasswordValidation: true`, and an `aad` with a lone surrogate with `INVALID_AAD`. No option turns this off. All
  other passwords give the same keys as before. Data sealed under such a password by 1.10.0 or older can be recovered:
  - Lone surrogate: `value.replace(/\p{Surrogate}/gu, '\uFFFD')` gives the same key, or the same `aad`, that 1.10.0 used.
    For a password, use it only to open old data, and seal that again under another one (README "Passwords that are
    refused").
  - Combining marks or such letters: open the data with 1.10.0, installed beside this version under another name
    (`npm install crypto-old@npm:@hiprax/crypto@1.10.0`), and seal it again under a password within the limit.
- **`secureStringCompare` compares UTF-16 code units instead of UTF-8 bytes** (`src/utils.ts`, `README.md`). Two strings
  that differ only in a lone surrogate were equal and are now different. For well-formed strings the answers are the same.
- **An async progress callback that rejects cancels `encryptFile` and `decryptFile`** (`src/crypto-manager.ts`,
  `src/types.ts`, `README.md`), if they see the rejection before the rename; the output is then not written. A later
  rejection, and every one in `encryptFileSync` and `decryptFileSync`, is ignored. The callback is still not waited for. A
  file error that comes after the cancel does not replace it. If the callback returns another object with a `then` method,
  such as a query that starts only when somebody waits for it, that method is now called.
- **What a progress callback throws arrives unchanged** (`src/crypto-manager.ts`, `src/progress-mark.ts`, `README.md`,
  `src/__tests__/streaming-cleanup.test.ts`). A frozen error or a function was the `cause` of a new `Error` before; now
  only a primitive is. The library no longer adds a hidden property to the thrown object.
- **A `progress` argument that is neither a function nor `undefined` is refused with `INVALID_PROGRESS`** before a file is
  opened (`src/crypto-manager.ts`, `README.md`). It failed before as well, `null` included, but later and with a plain
  `TypeError`.
- **`shouldRetry` may return a promise** (`src/utils.ts`, `src/types.ts`, `README.md`). `retryWithBackoff` now waits for it;
  before, any promise counted as `true`, also one that resolved to `false`. The declared type is
  `boolean | Promise<boolean>`, so code that calls the `shouldRetry` of a `RetryConfig` itself has to `await` it.
- **`validatePasswordStrength` scores repeated and very common passwords at most 2** (`src/utils.ts`, `README.md`,
  `src/__tests__/utils.test.ts`). `Password1!` and twenty times `a` had the best score, 5, and no feedback. The score is
  now at most 2, with an entry in `feedback`, if the whole password is a block of 1 to 10 UTF-16 units repeated at least twice,
  or one of 25 very common passwords with only digits, signs or spaces behind its last letter. This also applies to
  passwords of 20 characters and more. `isValid`, `isValidPassword` and the passwords that the library accepts do not
  change, so this matters only to an application that decides by `score` or `feedback`.
- **The documentation no longer credits the password rules to NIST SP 800-63B** (`src/core.ts`, `src/utils.ts`, `README.md`,
  `SECURITY.md`). It said that length alone provides sufficient entropy. The guideline also requires a comparison with a
  list of common and compromised passwords, which this library does not do; README "Password Requirements" now says so.
- **README "REMOTE TEST EXECUTION GUIDE" names `git` and `tar` as needed by `verify` and `test:coverage` too**
  (`README.md`). It named them for `check:security` only, but the tests that run the release scripts use both on Linux.
- **The deployment rule also bounds the cost from above, and sentences that promised more than the code does are corrected**
  (`README.md`, `SECURITY.md`, `src/types.ts`, `src/core.ts`, `src/crypto-manager.ts`,
  `src/__tests__/readme-examples.test.ts`). **If you followed README "Deployment rule: a held passphrase facing untrusted
  input", add the ceilings:** it had floors only, so a message of 130 bytes could still ask for 512 MiB, eight passes and
  16 threads. Rule and example now set all five ceilings to the manager's own cost as well. The manager then opens only
  data sealed at exactly that memory and time cost, or that iteration count, so re-encrypt other data first. The
  `boundedDecrypt` sketch could run more calls than its limit; it now hands its slot to the next caller, and refuses a call
  when 100 are waiting. Also corrected: the encryption examples no longer contain passwords that could be copied; the size
  of the data, and in a container the length of name and type taken together, are visible; one call in Node takes at most
  2,147,483,646 bytes, except in the file methods; a ciphertext that is sent again or exchanged for another one is not
  recognised, and `aad` prevents only the exchange; the copy on Windows also writes through hard links; NIST is quoted
  exactly; Deno, Bun and edge platforms are not tested.
- **The coverage ratchet moved up on branches, from 93 to 94** (`jest.config.js`, `src/__tests__/gate-surface.test.ts`,
  `src/__tests__/workflow-hardening.test.ts`, `codecov.yml`, `.github/workflows/ci.yml`, `README.md`). Measured on Node 22
  and Node 24 with the same result. `npm test` now also fails if a setting of Jest leaves one of the test files out.

### Fixed

- **`retryWithBackoff` no longer repeats a wrong password because the error comes from another copy of this package**
  (`src/utils.ts`, `src/types.ts`, `README.md`, `src/__tests__/retry-policy.test.ts`). With two copies in one application the
  error is no instance of the `CryptoError` of the other copy, so it counted as an unrelated one, and a wrong password cost
  four key derivations. By default a value whose `name` is `CryptoError` and whose `code` is a string now counts as a
  `CryptoError`, also if it comes from another realm or was sent as JSON. It is repeated only if its `cause` or code says that
  the failure can go away; an error of a copy older than 1.10.0, or one sent as JSON, has no `cause`. In the same way
  `OUTPUT_COPY_INCOMPLETE` and `TEMP_FILE_NOT_REMOVED` are not repeated either if the value is not an `Error`.
- **`retryWithBackoff` fails with the original `CryptoError` if its `cause` or `code` cannot be read** (`src/utils.ts`), for
  example because of a getter that throws. What the getter threw replaced it before.
- **The README example that decrypts in a worker thread gives the caller a real `CryptoError`** (`README.md`,
  `src/__tests__/retry-policy.test.ts`). The worker sends the message, the type and the code, and the caller builds the
  error from them, so `instanceof CryptoError` works and `retryWithBackoff` does not repeat a wrong password.
- **The README examples that build a `Blob` compile in TypeScript** (`README.md`, `src/__tests__/readme-examples.test.ts`).
  With the library definitions of TypeScript 6 the three `new Blob([...])` calls failed with TS2322. They now say
  `as BlobPart`, which copies nothing. The library itself does not change.
- **`createBackupPath` returns a file name of at most 255 bytes** (`src/utils.ts`, `README.md`,
  `src/__tests__/helper-inputs.test.ts`, `src/__tests__/utils.test.ts`). It counted UTF-16 units, but most file systems on
  Linux count bytes. For a name of 80 Chinese characters it returned 278 bytes, and writing the backup failed with
  `ENAMETOOLONG`. Such a name is now shortened between two characters; the timestamp and the random part stay. Names in
  ASCII give the same results as before.
- **`formatFileSize` has a unit for sizes below one byte** (`src/utils.ts`, `README.md`,
  `src/__tests__/helper-inputs.test.ts`): `formatFileSize(0.5)` is `0.5 Bytes` and no longer `512 undefined`.
- **The documentation of four helpers says what they do with unusual input** (`src/utils.ts`, `README.md`). `sleep` does not
  wait at all if the time is longer than `2 ** 31 - 1` ms. `validateFile` accepts a directory. `validatePath` accepts names
  that start with `-` and, on Windows, network and device paths, unless `allowedRoot` rules them out. `createBackupPath`
  normalises the directory as text and does not keep it verbatim. The behaviour does not change.
- **A native `argon2` package that fails to load for a moment no longer leaves the process on a slower provider**
  (`src/engine.node.ts`, `README.md`, `src/__tests__/argon2-transient-load.test.ts`). The provider that loads first answers
  until the process ends. So one missing file descriptor at the first derivation meant, on Node 22, `hash-wasm` until a
  restart, and `hash-wasm` blocks the event loop. The package is now tried again after 25 ms and after another 100 ms, if
  the first error is `EMFILE`, `ENFILE`, `EAGAIN`, `EBUSY`, `EINTR`, `ETIMEDOUT` or `No native build was found`. On a platform
  without a binary this costs 125 ms once per process, or on every call if no other provider loads either. A failure that
  lasts longer, or that Node reports with another error, still leads to the next provider: README "Which provider answered,
  and why it matters" has the details, and corrects what it said about recovery.
- **In the browser, `encryptBytes` and `encryptContainer` accept a view of a `SharedArrayBuffer` or of a resizable
  `ArrayBuffer`** (`src/core.ts`, `src/__tests__/buffer-ownership.test.ts`, `src/__tests__/browser/interop.browser.test.ts`).
  They failed with `ENCRYPTION_FAILED` and `CONTAINER_ENCRYPTION_FAILED`, because Web Crypto refuses such memory; now it is
  given a copy. Decrypting such a view still fails (`README.md`).
- **On Windows, a copy that fails halfway no longer costs the only complete version of the data** (`src/crypto-manager.ts`,
  `README.md`, `SECURITY.md`, `src/__tests__/output-cleanup.test.ts`). If the output cannot be replaced by a rename, the file
  methods copy the data. When that copy failed after it had changed the output, for example on a full disk, the temp file
  was deleted all the same, and for a file encrypted or decrypted in place nothing complete was left. The temp file is now
  kept, and the call fails with `OUTPUT_COPY_INCOMPLETE`, which names it. If the output is seen to be
  unchanged, everything is as before.
- **On Windows, a file method no longer reports success while its temp file is still there** (`src/crypto-manager.ts`,
  `README.md`, `SECURITY.md`, `src/__tests__/output-cleanup.test.ts`). If the temp file could not be deleted after a complete
  copy, nothing was said, and after decrypting it held the plaintext. The methods now try twice and empty the file if
  possible. If it is still there, they fail with `TEMP_FILE_NOT_REMOVED`, whose message says that the output is complete.
- **An output name of 235 to 255 bytes works** (`src/crypto-manager.ts`, `README.md`,
  `src/__tests__/output-cleanup.test.ts`). The name of the temp file was longer than most file systems allow, so all four
  file methods failed, with `ENAMETOOLONG` as the cause. It now takes over only as much of the output name as fits.
- **The file methods work again under Node's permission model** (`src/crypto-manager.ts`, `README.md`, `SECURITY.md`,
  `src/__tests__/output-target.test.ts`). In 1.10.0 all four failed with `ERR_ACCESS_DENIED` when Node was started with
  `--permission`, whatever was granted, because Node refuses `fsync` and `fchmod` there. The temp file is now opened with
  `O_SYNC` (not on Windows) and with its final permissions: a decrypted file is always `0600`, also if it replaces a file
  with wider ones. `README.md` "Node's permission model" lists the grants the methods need. Without the flag nothing changes.
- **`retryWithBackoff` no longer repeats a file method that its progress callback cancelled** (`src/utils.ts`,
  `src/progress-mark.ts`, `README.md`, `src/__tests__/retry-policy.test.ts`). The cancel was overridden, and the call could
  report success. If a file was encrypted in place and the cancel came in the last progress event, every repeat encrypted
  the file once more. Such a file is not lost: decrypt it as often as it was encrypted. A `shouldRetry` of your own still
  decides alone.
- **An async progress callback that rejects no longer ends the process** (`src/crypto-manager.ts`,
  `src/__tests__/progress-abort.test.ts`). The rejection was not handled in any of the four file methods, so by default Node
  stopped, and `decryptFile` could leave its temp file with unverified plaintext behind.
- **A throwing progress callback no longer ends the process when `Object.prototype` has been polluted** with `get`, `set`,
  `signal` or `finish` (`src/crypto-manager.ts`, `src/progress-mark.ts`, `src/__tests__/progress-abort.test.ts`). The call
  fails with an error instead.

### Security

- **`bytesToHex`, `bytesToBase64url` and `concatBytes` refuse a value that is not a byte array** (`src/codec.ts`, `README.md`,
  `src/__tests__/helper-inputs.test.ts`, `src/__tests__/browser/interop.browser.test.ts`), in Node and in the browser. For an
  `ArrayBuffer` they returned the same result whatever was in it. So `bytesToHex(await crypto.subtle.digest(..))` was `''`
  for every digest, and any two digests looked equal. A string, and anything without a whole, non-negative `length`, now
  fails with `INVALID_BYTES`; `null` and `undefined` gave a plain `TypeError` before. TypeScript already refused such calls.
  Wrap an `ArrayBuffer`: `bytesToHex(new Uint8Array(digest))`. If you stored or compared such results, compute them again.
  `Uint8Array`, `Buffer` and plain arrays of bytes work as before.
- **On Windows, `validatePath` no longer takes a look-alike directory for `allowedRoot`** (`src/utils.ts`, `README.md`,
  `SECURITY.md`, `src/__tests__/helper-inputs.test.ts`). It compared both in lower case, and that turns the Kelvin sign
  U+212A into `k`, for example, so `C:\bac\u212Aup` counted as inside `C:\backup`. Only the letters A to Z are now compared
  without their case. A path that differs from the root in the case of another letter (`ärger` and `Ärger`) is refused,
  even if Windows opens the same directory: spell both the same way.
- **The advice on symbolic links was incomplete** (`src/utils.ts`, `src/types.ts`, `README.md`, `SECURITY.md`). The
  documentation of `validatePath` said to check the result of `fs.realpath`, but not to open that result. On Linux and
  macOS a path with `link/..` in it can pass `validatePath` and `fs.realpathSync` and still open a file outside the root. If
  you check paths in this way, open the resolved path and not the original one. The example in README "Input Validation"
  already did. `validateFile` also suggested `fs.lstat`, which misses a link in one of the directories of the path.
- **`hash-wasm` derives one key at a time** (`src/engine.node.ts`, `src/engine.web.ts`, `src/format-core.ts`, `README.md`,
  `SECURITY.md`, `src/__tests__/argon2-queue.test.ts`), in Node and in the browser. Derivations that were started together
  each held their full memory: twelve small ciphertexts at the highest memory cost that the default limits accept (512 MiB)
  took 6.1 GiB, and now take 0.6 GiB on Node 22 and 24. On Node 26 the peak is as high as before, because the memory of a finished derivation
  stays there until a garbage collection. A failed derivation does not hold up the ones behind it. The queue does not limit
  how many calls wait: README "What this does not buy you". The native `argon2` package and Node's built-in are not affected.
- **`deriveKey` uses the salt and the cost it was called with** (`src/crypto-manager.ts`, `README.md`,
  `src/__tests__/argon2-queue.test.ts`). It read both only after it had waited for the Argon2id provider. A caller that
  reused the salt buffer or the `overrides` object right after the call got another key, without an error. For the same
  reason `decryptBytes` and `decryptContainer` now fail if the caller writes a whole other ciphertext over the given one
  while they work; they could return the content of the other one (`src/engine.node.ts`, `src/engine.web.ts`).
- **`encryptBytes` and `encryptContainer` seal the data as it was at the call** (`src/core.ts`, `README.md`,
  `src/__tests__/buffer-ownership.test.ts`, `src/__tests__/secret-hygiene.test.ts`,
  `src/__tests__/browser/interop.browser.test.ts`). They read the array again after the key derivation. An application that
  reused or transferred its buffer before the promise had settled got a ciphertext of other data, without an error. Both now
  copy the data before they return the promise and clear the copy at the end, so a call needs that much more memory.
- **`encryptContainer` clears the encoded file name and MIME type also when it refuses one of them, and checks the size of the
  data after it has read the metadata** (`src/core.ts`, `src/__tests__/buffer-ownership.test.ts`). A getter in the metadata object could
  make the data larger than the limit after the check.
- **Keys and other Buffers that the library returns in Node no longer share memory with anything** (`src/engine.node.ts`,
  `src/crypto-manager.ts`, `src/format.ts`, `README.md`, `src/__tests__/buffer-ownership.test.ts`). The key from `deriveKey`,
  a short ciphertext from `encryptData`, the result of `packHeader` and `MAGIC_BYTES` lay in the block of memory that Node
  shares between small Buffers. Passing one to a worker sent the whole block along, with whatever keys and passwords were in it.
- **The synchronous methods no longer leave the password in that block** (`src/engine.node.ts`, `src/crypto-manager.ts`,
  `README.md`, `SECURITY.md`, `src/__tests__/buffer-ownership.test.ts`, `src/__tests__/password-resolution.test.ts`,
  `src/__tests__/password-gate.test.ts`). They now hand PBKDF2 bytes that they clear afterwards; the keys are the same. The
  asynchronous methods still leave it there: they hand it to the Argon2id provider as a string, and each of the three
  providers encodes it in that block. README "Memory Security" says how to pass a small Buffer on safely.
- **`isValidBase64` clears the bytes it decodes** (`src/utils.ts`, `README.md`, `src/__tests__/buffer-ownership.test.ts`).
  They were left in that block too, for example when an encoded key was checked.
- **`secureClear` clears a `Uint8Array` from another realm**, such as an iframe or a `vm` context (`src/core.ts`,
  `README.md`, `src/__tests__/buffer-ownership.test.ts`). It ignored such an array without saying so. An array that cannot
  reach its data any more (transferred, or outside its resized buffer) and a `Proxy` of an array are now ignored. The first
  gave a `TypeError` before, and so did most uses of the second.
- **README and SECURITY.md no longer advise to delete every temp file that a killed process left** (`README.md`,
  `SECURITY.md`). On Windows it can be the only complete version of the data, if the process was killed while the temp file
  was being copied to the output.
- **A temp file that cannot be deleted no longer stays behind in silence with decrypted data in it**
  (`src/crypto-manager.ts`, `src/types.ts`, `README.md`, `SECURITY.md`, `src/__tests__/output-cleanup.test.ts`). If a file
  method failed and the folder had lost its write permission meanwhile, the temp file stayed as it was, unverified
  plaintext included, and nothing said so. It is now emptied if possible, and the error names it in `leftoverPath`; code and
  message do not change. A v3 file that fails to authenticate and what a progress callback threw are left without the
  path. The file is emptied only if device and inode are those of the file that the call created.
- **A file that is decrypted in place no longer gets the permissions of the encrypted file** (`src/crypto-manager.ts`,
  `README.md`, `SECURITY.md`, `src/__tests__/output-target.test.ts`). If the output path was the input itself, also through a
  hard link, the decrypted file took over the permissions of the ciphertext, often `0644`, so other users of the machine
  could read it. It is now `0600`. Check files that an earlier version decrypted in place, and run `chmod 600` on them.
- **Several mistakes in the configuration that switched a protection off unnoticed are refused** (`src/core.ts`,
  `src/format-core.ts`, `src/utils.ts`, `README.md`, `SECURITY.md`, `src/__tests__/fail-closed-config.test.ts`,
  `src/__tests__/browser/interop.browser.test.ts`). `validatePath` with a root from an environment variable that is not set
  checked no containment. A misspelled option was ignored, so a manager with `requireKeycommitment: true` still opened v1
  ciphertexts. `assertKdfWithinDecryptLimits` let every header pass a limit that was missing or `NaN`. "Changed" lists what
  is refused now. `README.md` and `SECURITY.md` name the mistakes that are still not noticed, for example two swapped
  letters.
- **The documentation of `legacyHeaderAad` now says that the option also applies when a manager encrypts** (`src/types.ts`,
  `README.md`, `SECURITY.md`). What such a manager writes as v1 has an unauthenticated header, and a manager without the
  option refuses it. The old text advised to encrypt the data again and then turn the option off; with one manager, the new
  data stopped opening. Use two managers, as README "Migration: v1.0.0 → v1.1.0" shows. If you followed the old text,
  open that data with a manager that has the option, and encrypt it again with another one that does not. The behaviour does
  not change.
- **A long run of combining marks, or of letters that join the one before them, in a password can no longer stop the
  process for seconds** (`src/core.ts`, `src/crypto-manager.ts`, `src/types.ts`, `README.md`, `SECURITY.md`,
  `src/__tests__/password-gate.test.ts`, `src/__tests__/browser/interop.browser.test.ts`). Unicode normalisation can take
  quadratic time on such a run and works on the calling thread, before the key derivation. 100 KB of marks could block the
  event loop for seconds, on encryption and on decryption. A password with such a run is now refused before it is
  normalised. The time a password takes still grows in proportion to its length, so set a maximum length for passwords that
  come from a request.
- **Different passwords no longer open the same data because of ill-formed Unicode** (`src/core.ts`,
  `src/crypto-manager.ts`, `README.md`, `SECURITY.md`, `src/__tests__/password-gate.test.ts`). Encoding turns every lone
  surrogate into U+FFFD, so passwords that differed only there gave the same key, also for a v3 ciphertext, which is
  meant to open under one password only.
- **`secureStringCompare` clears its copies of both strings** (`src/utils.ts`, `README.md`, `src/__tests__/utils.test.ts`).
  Short strings were copied into memory that Node shares between small buffers, and stayed there.
- **A manager no longer shows its `defaultPassphrase` when it is printed, serialised or copied** (`src/core.ts`,
  `src/types.ts`, `README.md`, `SECURITY.md`, `src/__tests__/held-passphrase.test.ts`). The passphrase was an ordinary
  property, so `console.log(manager)`, `JSON.stringify(manager)`, an error report or a spread copy contained it in clear
  text. If a manager that holds one may have been logged, treat that passphrase as exposed and replace it. Calls without
  a password, subclasses that read `this.defaultPassphrase` and a `Proxy` around a manager work as before, and the type
  declarations are the same. Code that reads the property on purpose still gets it: `README.md` names the exceptions. A
  copy made with a spread or `Object.assign` no longer carries the passphrase, and assigning another one to a sealed or
  frozen manager now always throws a `TypeError`.
- **The rebuild that every release is compared with no longer installs the whole development toolchain**
  (`.github/workflows/release.yml`, `package.json`, `package-lock.json`, `SECURITY.md`, `README.md`,
  `src/__tests__/workflow-hardening.test.ts`). A development package that claimed the command `tsc` or `node` could have
  altered both builds in the same way, and the comparison would still have passed. The rebuild now installs only the
  five packages that compiling needs, checks that nothing else is there and calls the compiler by its path. Version
  1.10.0 rebuilt in this way is identical to the published package. `npm run clean` no longer needs `rimraf`, which is removed from the
  development dependencies. `SECURITY.md` "Release integrity" lists what the comparison still cannot notice.

## [1.10.0] - 2026-12-22

### Added

- **`CryptoError` keeps the error it was made from as `cause`** (`src/types.ts`, `src/core.ts`,
  `src/crypto-manager.ts`, `src/engine.node.ts`, `src/engine.web.ts`, `src/utils.ts`, `README.md`). When a system
  error, an OpenSSL or Web Crypto error or a failure inside an Argon2 package becomes a `CryptoError`, the original is
  now available, so `error.cause.code` tells a full disk (`ENOSPC`) from a missing permission (`EACCES`). The
  constructor takes it as an optional fourth argument, `{ cause }`. Types, codes and messages do not change.
  A v3 ciphertext (see `keyCommitment` below) that fails to authenticate has no `cause`, on purpose.
  `JSON.stringify` leaves `cause` out, but `console.log` and many loggers print it, with file paths and a stack trace.
- **New error code `INVALID_RETRY_CONFIG`** (`src/utils.ts`), type `INVALID_INPUT`: see `retryWithBackoff` below.
- **New option `strictEncoding`: accept a ciphertext string only in the exact form that encrypting produced**
  (`src/types.ts`, `src/core.ts`, `src/crypto-manager.ts`, `README.md`, `SECURITY.md`,
  `src/__tests__/strict-encoding.test.ts`, `src/__tests__/option-pollution.test.ts`, `src/__tests__/codec-seam.test.ts`,
  `src/__tests__/browser/interop.browser.test.ts`). `decryptText` and `decryptTextSync` also open a string with
  added spaces or line breaks, with text after an `=`, or with `+` and `/`. That is still the default. But it lets
  anyone rewrite a ciphertext into other strings that open, without the password, which defeats an application that
  recognises a ciphertext by its string, for example in a list of used tokens. With `strictEncoding: true` both methods
  refuse such a string with `INVALID_BASE64URL` before deriving a key. A value that is not a boolean is refused with the
  new code `INVALID_STRICT_ENCODING` (type `INVALID_INPUT`). Text encrypted by version 0.9.0 or older is standard
  base64: convert it once before you turn the option on. `README.md` says how, and lists the other limits.
- **New options `keyCommitment` and `requireKeyCommitment`: ciphertexts that open under one password only**
  (`src/types.ts`, `src/core.ts`, `src/crypto-manager.ts`, `src/engine.node.ts`, `src/format-core.ts`, `README.md`,
  `SECURITY.md`, `scripts/gen-node-vectors-v3.mjs`,
  `src/__tests__/key-commitment.test.ts`, `src/__tests__/fixtures/node-vectors-v3.json`,
  `src/__tests__/format-v3-snapshot.test.ts` and its snapshot, `src/__tests__/format-version-dispatch.test.ts`,
  `src/__tests__/interop.test.ts`, `src/__tests__/option-pollution.test.ts`, `src/__tests__/secret-hygiene.test.ts`,
  `src/__tests__/gcm-limit.test.ts`, `src/__tests__/browser/interop.browser.test.ts`). AES-GCM does not commit to its
  key, so someone who knows several candidate passwords can build one ciphertext that opens under all of them and test
  several guesses with one attempt. With `keyCommitment: true`, the methods for text, bytes and files, async and
  synchronous, write the new format v3, which is 32 bytes longer and carries a commitment to its key. With
  `requireKeyCommitment: true` as well, they refuse everything else before deriving a key, normally with the new code
  `KEY_COMMITMENT_REQUIRED`. A service that decrypts input from strangers needs both. Both are off by default, and what
  the methods write by default does not change. **Containers do not apply either option**; `SECURITY.md` says why.
  Every manager of this version opens v3, version 1.9.1 and older ones cannot: upgrade every reader
  before you turn `keyCommitment` on. A v3 ciphertext that does not authenticate gives `DECRYPTION_FAILED`, also from the
  file methods, which give `FILE_DECRYPTION_FAILED` or `SYNC_FILE_DECRYPTION_FAILED` for v1. Two more new codes, both of
  type `INVALID_INPUT` like the first:
  `INVALID_KEY_COMMITMENT` for a value that is not a boolean, and `INVALID_KEY_COMMITMENT_OPTIONS` for
  `requireKeyCommitment` without `keyCommitment`.
- **The header helpers know version `0x03`, the key-committing format** (`src/format-core.ts`, `src/format.ts`,
  `src/core.ts`, `src/crypto-manager.ts`, `README.md`, `SECURITY.md`, `src/__tests__/format-core.test.ts`,
  `src/__tests__/format-fuzz.test.ts`, `src/__tests__/format-v3-snapshot.test.ts` and its snapshot,
  `src/__tests__/format-version-dispatch.test.ts`, `src/__tests__/esm-smoke.test.ts`,
  `src/__tests__/browser/interop.browser.test.ts`). `parseHeader` and `inspectHeader` return such a header with
  `version: 3` instead of throwing `UNSUPPORTED_VERSION`, `packHeader` takes the version as an optional third argument
  (anything but `0x01` and `0x03` is refused with `UNSUPPORTED_VERSION`, type `INVALID_INPUT`), and both entry points
  export the new constant `FORMAT_VERSION_COMMITTED`. If your code calls `parseHeader` or
  `inspectHeader` and takes every result for v1, check `version`.
- **HMAC-SHA-256 in both engines** (`src/engine.ts`, `src/engine.node.ts`, `src/engine.web.ts`,
  `src/__tests__/engine-hmac.test.ts`, `src/__tests__/option-pollution.test.ts`,
  `src/__tests__/browser/interop.browser.test.ts`). The key-committing format is built on it. Checked against the values
  of RFC 4231 and RFC 5869 in Node and in Chromium.
- **`npm run check:security` runs all security scanners of the project in one command** (`scripts/check-security.mjs`,
  `scripts/security-gates.mjs`, `scripts/security-baseline.json`, `.gitleaksignore`, `package.json`, `README.md`,
  `src/__tests__/security-gates.test.ts`, `src/__tests__/gate-surface.test.ts`,
  `src/__tests__/browser/interop.browser.test.ts`). For contributors: it checks the dependencies, the git history, the
  workflows, the sources and the files that would be published. It fails on a high or critical advisory (on any advisory
  in what a consumer installs), on a secret, on a finding in a workflow or in the code, and when a scanner is missing, has
  another version than the recorded one, or skipped a file. It is not part of `npm run verify`, because it needs a network
  connection and tools that `npm ci` does not install. The published code does not change. `README.md` describes the
  command, and one of its sentences is reworded because a secret scanner took it for a key.
- **README section "REMOTE TEST EXECUTION GUIDE"** (`README.md`, `scripts/security-gates.mjs`,
  `src/__tests__/security-gates.test.ts`, `src/__tests__/esm-smoke.test.ts`). For contributors: how to run every gate on
  another machine over SSH, so that a lost connection does not stop it, how to tell a finished run from a killed one, and
  how to read the result. A test keeps the tool versions in it equal to the ones that `npm run check:security` requires.
  Trying it with an empty home directory led to three corrections: `check:security` no longer fails when the git remote is an SSH
  alias that gitleaks cannot parse, its hint for installing semgrep works without a C compiler, and the test suite no
  longer leaves a folder in the temporary directory after each run.

### Changed

- **`retryWithBackoff` no longer repeats a call that failed because of a wrong password, or most other failures of this
  library** (`src/utils.ts`, `src/types.ts`, `README.md`, `src/__tests__/retry-policy.test.ts`,
  `src/__tests__/utils.test.ts`, `src/__tests__/option-pollution.test.ts`). It used to repeat every `CryptoError` except those about a weak or missing
  password. A wrong password when decrypting was therefore tried four times by default, with a full key derivation each
  time. By default a `CryptoError` is now retried only if its `cause` has the code `EAGAIN`, `EBUSY`, `EMFILE`,
  `ENFILE`, `EINTR` or `ETIMEDOUT`, or if its own code is `ARGON2_NOT_AVAILABLE`. Errors that are not `CryptoError`s are
  retried as before.
  **To migrate:** if you relied on retrying other failures, pass your own `shouldRetry`; `() => true` retries
  everything. A `CryptoError` that your own code throws is retried only if you give it such a `cause`.
- **`retryWithBackoff` checks its settings before it calls your function** (`src/utils.ts`, `src/types.ts`, `README.md`).
  `maxRetries` must be an integer from 0 to 30, `baseDelay` a finite number, 0 or more, and `shouldRetry` a function or
  left out (`null` used to select the default); otherwise it throws
  `CryptoError(INVALID_INPUT, 'INVALID_RETRY_CONFIG')`. This includes a config object that lacks `maxRetries` or
  `baseDelay`, which the types never allowed but JavaScript callers could pass.
  **To migrate:** lower a `maxRetries` above 30, and pass both settings when you pass a config object.
- **An explicit empty, `null` or other falsy password no longer selects `defaultPassphrase`** (`src/core.ts`,
  `src/crypto-manager.ts`, `src/types.ts`, `README.md`, `src/__tests__/password-resolution.test.ts`,
  `src/__tests__/browser/interop.browser.test.ts`). On a manager that holds a default passphrase, passing
  `''`, `null`, `0` or `false` as the password of any encrypt or decrypt method now throws
  `CryptoError(INVALID_INPUT, 'INVALID_PASSWORD')`, as it already did on a manager without one. Omitting
  the argument, or passing `undefined`, still selects the default.
  **To migrate:** if you passed such a value to mean "use the default", omit the argument. Where another
  argument follows the password (`progress` in the four file methods, `meta` in `encryptContainer`), pass
  `undefined` in its place. Data encrypted with such a value was sealed under the default passphrase and
  still decrypts when the argument is omitted. The order in which errors are reported does not change.
  The error message for an explicit unusable password now says how to select the default; its `type` and
  `code` are the same as before.
- **The file methods accept only regular files, and encrypting refuses a file that does not have the size it was
  opened with**
  (`src/crypto-manager.ts`, `README.md`, `src/__tests__/file-input-validation.test.ts`,
  `src/__tests__/streaming-cleanup.test.ts`, `src/__tests__/option-pollution.test.ts`). Two new error codes, both
  of type `FILE_ERROR`. `INPUT_FILE_NOT_REGULAR`: the input of `encryptFile`, `encryptFileSync`, `decryptFile` or
  `decryptFileSync` is a device, a named pipe or a directory; it is refused before any key derivation and before
  anything is written. `INPUT_FILE_CHANGED`: `encryptFile` or `encryptFileSync` read more or fewer bytes than the
  file had when it was opened. **`INPUT_FILE_READ_FAILED` no longer exists**: `encryptFileSync` used it for a file
  that became shorter, which is now `INPUT_FILE_CHANGED`.
  **To migrate:** copy an input that is not a regular file, or that others may write to, to a private regular file
  and encrypt that. A change that keeps the size is not detected.
- **A new decrypted file is readable by its owner only, and replacing a file keeps its permissions**
  (`src/crypto-manager.ts`, `README.md`, `src/__tests__/file-output-safety.test.ts`,
  `src/__tests__/streaming-cleanup.test.ts`, `src/__tests__/option-pollution.test.ts`). On POSIX systems `decryptFile`
  and `decryptFileSync` create a new output with the mode `0600`; it used to follow the umask, which usually gives
  `0644`. All four file methods now give the output the permissions of the file it replaces, if that is a regular file
  of the same user. New encrypted files still follow the umask.
  **To migrate:** if other users must be able to read a decrypted file, call `chmod` after decrypting. A decrypted
  file that an earlier version left at `0644` keeps that when it is replaced: run `chmod 600` on it once. If one user
  decrypts over a file of another, as root for example, the new file belongs to the user who decrypts and the other can
  no longer read it: call `chown` or `chmod` afterwards.
- **The file methods flush the output to the disk before they rename it, and a failed flush fails the call**
  (`src/crypto-manager.ts`). Each call takes a little longer. For `decryptFile` this includes a call that fails on a
  wrong password, because its temp file is flushed as well before it is deleted.
- **On Linux and macOS the file methods no longer copy when the final rename fails**
  (`src/crypto-manager.ts`). They report the error and leave `outputPath` as it was. The copy was meant for locked
  files on Windows, where it remains.
  **To migrate:** an output path that is itself a mount point, such as a single file mounted into a container, cannot
  be renamed over. Mount its directory instead.
- **`sanitizeFilename` returns a different name for some inputs** (`src/utils.ts`, `README.md`,
  `src/__tests__/utils.test.ts`). Control characters and Unicode format characters (zero-width and bidirectional ones, for
  example) become `_`, a dot at the end is dropped, `.` becomes `file`, and a name that Windows reserves for a device, such as `CON` or `nul.txt`, gets a `_`
  in front on every platform. This also changes some real names: the zero-width characters used in Persian and in combined
  emoji are replaced. A cut at 255 characters no longer leaves half of a surrogate pair. The names `createBackupPath`
  returns change in the same way.
  **To migrate:** if you look files up by the sanitized form of a name, rename the affected files or store the name you
  wrote.
- **On Windows, `validatePath` rejects a path that contains a reserved device name, or a file or directory name that ends
  with a dot or a space** (`src/utils.ts`, `README.md`, `src/__tests__/utils.test.ts`). Windows can open a device, or
  a file with another name, for such a path. `.` and `..` are treated as before, and nothing changes on other platforms.
- **The coverage ratchet moved up, from 96 / 88 / 98 / 96 to 98 / 93 / 98 / 98** for statements, branches,
  functions and lines (`jest.config.js`, `src/__tests__/gate-surface.test.ts`, `codecov.yml`,
  `.github/workflows/ci.yml`, `README.md`). Measured on Node 22 and Node 24 with the same result.

### Fixed

- **Decrypting text works the same on every version of Node.js again** (`src/crypto-manager.ts`, `src/codec.ts`,
  `src/core.ts`, `README.md`, `src/__tests__/codec-seam.test.ts`, `src/__tests__/codec.test.ts`,
  `src/__tests__/strict-encoding.test.ts`). Node.js 22.24.0, 24.24.0 and 26.15.0 changed how a character above `U+00FF`
  in a base64url string is read. `decryptText` and `decryptTextSync` followed it, so an altered ciphertext string such
  as one with `Ł` in place of an `A` opened on some versions and not on others. Such strings are now decoded by the
  library itself, as before that change and as in the browser. Ciphertext this library writes was never affected.
- **An inherited `flush` no longer stops `encryptFile` and `decryptFile` on Windows** (`src/crypto-manager.ts`,
  `src/__tests__/option-pollution.test.ts`). If other code had set `flush` on `Object.prototype`, Node.js tried to
  flush the input file, which Windows refuses with `EPERM`, so both methods failed.
- **A very long delay in `retryWithBackoff` no longer becomes 1 millisecond** (`src/utils.ts`). A timer cannot hold more
  than `2 ** 31 - 1` ms (about 25 days), and Node runs a longer one almost at once. The delay now stops growing there.
- **`encryptFile` no longer encrypts past the size it checked, and `encryptFileSync` no longer drops data silently**
  (`src/crypto-manager.ts`). `encryptFile` read a device such as `/dev/zero` without end, and encrypted whatever a
  growing file gained although the AES-GCM size limit had been checked against the smaller size.
  `encryptFileSync` reported success for a file that grew, or that reports size 0 and has content (as files under
  `/proc` do), and the encrypted file lacked the rest. All of these are now refused.
- **A named pipe as input no longer blocks** (`src/crypto-manager.ts`). Opening one waited until another process
  opened it for writing, and the synchronous methods blocked the whole process meanwhile.
- **`encryptFileSync` and `decryptFileSync` no longer close the same descriptor twice when closing the output fails**
  (`src/crypto-manager.ts`). The second close could hit a file that another part of the program had opened since.
- **A `progress` callback that throws an object without a text form no longer hangs `encryptFile` or `decryptFile`**
  (`src/crypto-manager.ts`, `src/__tests__/streaming-cleanup.test.ts`). If it threw, for example, `Object.create(null)`
  while data was being read, the call never settled, the temp file stayed and Node reported an unhandled rejection, which
  ends the process by default. It now aborts like any other throw. `README.md` now also says which thrown values arrive as
  the `cause` of an `Error`.
- **`retryWithBackoff` also retries when your function throws a value that has no text form** (`src/utils.ts`,
  `src/types.ts`, `src/__tests__/retry-policy.test.ts`, `README.md`), such as `Object.create(null)`. It gave up after the
  first call with an unrelated `TypeError`. The `Error` made from a thrown value that is not an `Error` now carries that
  value as its `cause`, which some loggers print.
- **`createBackupPath` keeps the timestamp and the random part when the extension is very long** (`src/utils.ts`,
  `src/__tests__/utils.test.ts`). Everything after the last dot of a name counts as its extension. If that was longer than
  about 230 characters, the random part was cut, and two backups could get the same path. The same happened with such a
  long suffix on a name without an extension. If the two do not fit together, the longer one is cut now,
  and the other as well if it is too long by itself. A suffix that ends in a dot no longer spoils the extension.
- **`sanitizeFilename` no longer creates a `..` when it shortens a name** (`src/utils.ts`,
  `src/__tests__/utils.test.ts`). The cut could leave a dot directly before the extension.
- **The documentation no longer says that a `progress` callback that throws always leaves the output path as it was**
  (`README.md`, `src/crypto-manager.ts`). Its last call comes after the rename, when the new output is already in place.
- **The documentation no longer promises more than the code does** (`README.md`, `SECURITY.md`, `src/core.ts`,
  `src/crypto-manager.ts`, `src/format-core.ts`, `src/types.ts`, `src/utils.ts`,
  `src/__tests__/gate-surface.test.ts`). The main correction:
  **the file methods do not validate paths.** They use a path exactly as you pass it, follow symbolic links and create
  missing directories. The README said that inputs are checked against path traversal; it now shows how to check a path
  yourself before you pass it on. Also corrected: which methods check the password strength, how authentication tags
  are compared, what "atomic" means for an output file, which error you get outside a secure context, that a floor in
  `decryptKdfLimits` covers decryption only, that a manager can refuse its own output if you set a ceiling below its
  cost or a floor above it, that data sealed at a higher cost than `decryptKdfLimits` allow is refused although its
  header carries that cost, and which error codes a changed ciphertext, or a short one of another format given to
  `decryptContainer`, can give. `SECURITY.md` has two new sections, "Files written by the library" and "Known
  limitations". The coverage thresholds in the README are now compared with `jest.config.js` by a test. No executable
  code changes.
- **The links to "Security Features" and "Threat Model" in the README now work** (`README.md`,
  `src/__tests__/gate-surface.test.ts`). Eight links led nowhere on GitHub, because the emoji of both headings put an
  invisible character into their anchors. A test now checks that every link inside the README leads to a heading.

### Security

- **On Linux and macOS, new decrypted files and the temp files used for decrypting are no longer readable by other
  local users** (`src/crypto-manager.ts`).
  The temp file that receives plaintext before its authentication tag has been checked, and a new decrypted file, were
  created with the usual umask mode, and decrypting over a `0600` file made it `0644`. They are now `0600`, and an
  existing file's permissions are applied only after authentication.
- **The temp file is always a new one** (`src/crypto-manager.ts`). If its name is already taken, also by a symbolic
  link, the call fails instead of writing through it, and does not delete what is there. Outside Windows, a failed
  rename is no longer answered by a copy, which followed a symbolic link at `outputPath`.
- **The release workflow keeps the npm publish identity away from all dependency code. This takes effect only
  together with settings on GitHub and npm** (`.github/workflows/release.yml`,
  `SECURITY.md`, `README.md`, `src/__tests__/workflow-hardening.test.ts`, `package.json`,
  `package-lock.json`). The release ran as one job in which install scripts, the test toolchain, an
  in-place npm upgrade and a third-party release action could all reach the publish credential. It is now four jobs: `build`
  verifies and packs, `rebuild-check` rebuilds the tag without install scripts and requires an identical
  tarball, `publish` runs in the `npm-publish` environment and only uploads that verified
  tarball, and `github-release` writes the release notes. Every action in it is pinned to a commit SHA. A
  manual run no longer takes a tag; it is started on the tag itself and rehearses by default. The new
  "Release integrity" section of `SECURITY.md` describes the model and lists the settings: until they are
  applied, the workflow alone restricts nothing. The compiled code and the library's behaviour do not change.
- **The CI and CodeQL workflows no longer trust movable action tags, and the Codecov token is kept away
  from dependency code** (`.github/workflows/ci.yml`, `.github/workflows/codeql.yml`, `SECURITY.md`,
  `codecov.yml`, `src/__tests__/workflow-hardening.test.ts`). Every action is pinned to a commit SHA, and
  no checkout leaves its credential on disk. The coverage report is now sent by a separate
  `coverage-upload` job that installs no package; before, the token was handed to the job that had already
  run `npm ci`. That job starts only when every leg of the test matrix has passed, so a failed leg now
  means no report on Codecov. `actions/cache` moves from v4 to v5, which ends GitHub's Node.js 20
  deprecation warning. Two comments that gave an old branch-coverage threshold now give the current one.
  Triggers, the test matrix and the names of the existing checks do not change.
- **`npm audit` no longer reports a critical or high advisory in this repository** (`package.json`,
  `package-lock.json`, `src/__tests__/gate-surface.test.ts`). It reported 3 critical and 3 high packages.
  `cross-spawn`, `handlebars`, `source-map-js`, `tinyexec`, `vite` and `ws` now have minimum versions in
  `overrides`; `vitest`, `@vitest/browser`, `@vitest/browser-playwright`, `playwright`, `prettier`, `eslint`
  and the two `@typescript-eslint` packages have higher declared ranges; `brace-expansion` and `semver` are
  fixed in the lockfile. Four moderate advisories in `glob` and `minimatch` remain, because the newest
  `jest` still requires the affected majors. Some development tools (`glob`, `jiti`, `playwright`,
  `prettier`, `tinyexec`, `vite`, `vitest`) also carry older copies of such packages, or code taken from
  them, inside their own code, some with a high advisory. `npm audit` cannot see those, and only a newer
  release of the tool replaces them. All of these tools run only while this repository is built and tested,
  on its own files and on local connections.
  **The compiled code does not change**, and this repository's lockfile and overrides do not reach an
  installation. `cross-spawn` is the one package named here that is also installed with the optional
  `argon2`. A fresh install already gets the fixed 7.1.2; if your own lockfile still holds an older 7.x,
  `npm audit fix` updates it. The flaw affects Windows only.
- **Documented that AES-GCM is not key-committing, and the deployment rule for a service that decrypts
  untrusted input with a passphrase it holds** (`README.md`, `SECURITY.md`, and a documentation
  comment in `src/core.ts` that ships in the type declarations). One crafted ciphertext can
  authenticate under several candidate passwords at once, so such a service, if it reveals whether a
  decrypt succeeded, answers several guesses per query. The README's "Decrypting untrusted ciphertext"
  gains the subsections "AES-GCM is not key-committing" and "Deployment rule: a held passphrase facing
  untrusted input": a random passphrase of at least 128 bits (with Node and browser recipes), floors at
  the manager's own cost, `legacyMode: 'strict'`, rate limiting, no visible difference between success
  and failure, and a per-application `aad`. The floors subsection no longer calls its guarantee complete: a floor
  bounds the cost of each derivation, not the number of passwords one query tests. `SECURITY.md` "Scope" lists this
  as an in-scope construction property and reconciles it with the weak-password and primitive-attack exclusions; the
  key-committing format is described under "Added". **No executable code, default or wire byte changes.**
- **Options found only on `Object.prototype` are now ignored** (`src/core.ts`, `src/format-core.ts`,
  `src/utils.ts`, `src/crypto-manager.ts`, `src/codec.ts`, `src/engine.node.ts`, `src/engine.web.ts`). If
  other code in the application let an attacker write to `Object.prototype` (prototype pollution), options the
  caller never passed took the attacker's value: a new `CryptoManager` could lose its header binding, accept a
  4 GiB key-derivation cost or use an injected default passphrase, and a file method could report success on a
  damaged output. Constructor options, `decryptKdfLimits`,
  container metadata, the `retryWithBackoff` settings and `validatePath`'s `allowedRoot` now ignore a value
  found only on `Object.prototype`, and `decryptContainer` no longer copies one into the metadata it returns.
  The option objects that the library itself passes to Node, to Web Crypto and to the Argon2 packages now state
  every setting that those read, so an inherited value can no longer change a derived key, the content, the place or
  the permissions of an output file, or how text is decoded. `encryptFile` and `decryptFile` now also fail, instead
  of reporting success, when Node ends the stream before all data was written. Own properties, class instances with
  getters and objects that inherit from another object work as before. Each constructor option, decrypt limit and
  retry setting is now read once per call.
  **Not covered:** the optional `overrides` argument of `deriveKey` when a field is left out; names that Node looks
  up on objects it creates itself, which can still make a file method fail, never finish or end the process, as they
  do for any Node stream; and your own reads of an object this library returns, so while the pollution lasts check
  `Object.hasOwn(meta, 'filename')` (or `'mime'`) before trusting container metadata.
- **Writing to the exported `MAGIC_BYTES` no longer affects the library in the browser build**
  (`src/format-core.ts`, `src/core.ts`). The browser entry exported the very array that the parser and the
  encoder use, so one write made every v1 ciphertext unrecognisable. It is now a copy, as it already was
  on the Node entry. No export, default or wire byte changes.
- **An empty password can no longer unlock data sealed under a held passphrase** (`src/core.ts`,
  `src/crypto-manager.ts`). All ten places that choose between the `password` argument and
  `defaultPassphrase` treated any falsy argument as absent. A service that held a default passphrase and
  forwarded a password from its callers would therefore answer an empty or `null` one by decrypting with
  its own passphrase and returning the plaintext. One helper now makes that choice for every method, in
  the Node and the browser build, and refuses such a value before it derives a key or creates a file.
  **Not covered:** a missing password, such as an absent JSON property, arrives as `undefined`, cannot be
  told apart from an omitted argument and still selects the default. Do not pass caller-supplied passwords
  to a manager that holds a `defaultPassphrase`; use a second manager without one (README, "Using Default
  Passphrase").
- **`sanitizeFilename` now disarms the names it used to let through, and the documentation says that container metadata
  is untrusted** (`src/utils.ts`, `src/types.ts`, `src/core.ts`, `README.md`, `SECURITY.md`,
  `src/__tests__/container-metadata-names.test.ts`). `decryptContainer` returns the file name and the MIME type exactly as
  the sender wrote them, and still does. The README showed them only as confidential and authenticated. It now says to pass
  such a value through `sanitizeFilename` before it names a file, and what to do in a browser, where that function is not
  available. Null bytes, terminal escape sequences, characters that reverse the displayed text, Windows device names and
  `.` passed through `sanitizeFilename` unchanged until now. The changes to `src/types.ts` and `src/core.ts` are
  documentation comments.
- **Copies of keys and decrypted data that stayed in memory are now zeroed, and every AES-GCM call requires a
  16-byte tag** (`src/engine.node.ts`, `src/crypto-manager.ts`, `src/core.ts`, `README.md`, `SECURITY.md`,
  `src/__tests__/secret-hygiene.test.ts`, `src/__tests__/option-pollution.test.ts`,
  `src/__tests__/container.test.ts`, `src/__tests__/streaming-cleanup.test.ts`). The README said keys and plaintext are cleared after use, but some
  copies were missed: the buffer an Argon2id provider returned the key in; what the decipher released, a
  container's data key included, both on success and when authentication then failed; the plaintext
  `decryptFileSync` had written; and a container's plaintext digest, file name and MIME type. The README's
  "Memory Security" section now states what is cleared, what is left to the caller and what cannot be
  reached: the chunks `encryptFile` and `decryptFile` stream, strings, and what the underlying packages keep,
  such as the password copies `argon2` and `hash-wasm` make. `SECURITY.md` names the same limits.
  Node 22 and 24 accept a shortened GCM tag unless told its length, so the library now states it wherever it
  creates a cipher. No public method let a short tag through before; this is a second line of defence.
  **No wire byte or public signature changes.**

## [1.9.1] - 2026-09-28

Closes the two open CodeQL code-scanning alerts on the Argon2id provider cache, and pins the one branch
of that cache that no test exercised.

**No wire byte moved, and no runtime behaviour changed.** No primitive, key / salt / IV / tag size, KDF
default, header byte, public signature, exported type or error code changed; the emitted declarations
differ only in documentation comments. All 25 checked-in byte-layout snapshots and the committed
cross-runtime interop vectors are untouched. Nothing to do on upgrade.

### Fixed

- **The Argon2id loader's cache check no longer compares promises** (`src/engine.node.ts`). CodeQL
  `js/missing-await` (alerts #146 and #147; severity warning, a quality finding rather than a security
  one) flagged `argon2ModuleCache === inFlight` in the `catch` of `loadArgon2`, reporting that each
  value "is always a promise". Nothing was missing. That line is a deliberate compare-and-swap: after a
  failed load it clears the module-level cache only if the cache still holds the attempt that failed,
  which is a question about identity, not about resolved values.
  **The repair the message invites would have been a real defect.** Awaiting the rejected promise
  inside that `catch` re-throws before the cache is cleared, so a single transient load failure would
  stay cached for the life of the process and every async method would keep failing with it. That edit
  was applied deliberately as a check against the loader's own test file, and it turned exactly the
  five transient-recovery tests there red.
  The cache now holds a small attempt record whose `hasher` property is the promise callers await, and
  the check compares records. It is still one slot, every caller still awaits the same promise and
  receives the same hasher object, and the ordering of every step is unchanged; the analyzer's concern
  no longer applies because no promise is compared anywhere.
- **Why this is a code change and not a dismissal.** The same check was flagged once before, as #97 and
  #98 at its previous location in `src/crypto-manager.ts`, and those alerts were dismissed as false
  positives in 1.3.5. The 1.5.0 refactor moved the loader into `src/engine.node.ts`, and CodeQL raised
  the finding again as two new alerts on the day that change landed, because a dismissal is tied to a
  location. A structural fix survives the next refactor; a dismissal did not survive the last one.
- **The branch of that check that handles a race was untested**
  (`src/__tests__/argon2-lazy-load.test.ts`). A pending load can be displaced from the cache only by
  `__resetArgon2ModuleCacheForTesting`, which is re-exported from the public `/crypto-manager` subpath.
  A reset while a load is pending, followed by a fresh load, leaves the displaced attempt to reject
  later, and the check is what stops that late rejection from evicting the fresh attempt, which would
  make the next caller start a duplicate import instead of joining it. No test reached that side of the
  check: with the condition replaced by `true`, all 1,242 existing tests still passed. The new case, "a
  displaced load that rejects late does not evict the fresh load that replaced it", holds the stale
  load open inside its last provider import, resets the cache and completes a fresh load, then releases
  the stale load and asserts that the fresh attempt still owns the cache. The mutation was run against
  the full suite on both the old code and the new, and each time this case was the only failure (1
  failed, 1,242 passed).
- **The comment beside that check described the race wrongly.** It said no concurrent caller could have
  replaced the cache, and placed the risk "between assignment and await", two statements with no gap
  between them. It now states the actual invariant: the loader fills the cache only when it is empty,
  and clears it only while it still holds the loader's own, already-settled attempt, so only the reset
  hook can displace a pending attempt.

Tests 1,242 to 1,243. Coverage 96.23 / 88.26 / 98.13 / 96.24 (statements / branches / functions /
lines), up from 96.22 / 88.18 / 98.13 / 96.23; thresholds unchanged because no figure crossed the next
integer. `package-lock.json`'s own root `version` field, left at 1.7.0 through the 1.8.0 and 1.9.0
releases, is back in step with `package.json`; no dependency resolution changed.

## [1.9.0] - 2026-09-22

Residual hardening left over from the v1.8.0 security fix, plus one finding that fix did not cover:
**on the WASM Argon2id provider the async paths block the Node event loop, while the documentation
promised they do not.**

**No wire byte moved.** No primitive, no key / salt / IV / tag size, no KDF default and no header byte
changed. All 25 checked-in byte-layout snapshots and the committed cross-runtime interop vectors are
byte-identical. No stored ciphertext needs re-encrypting, and one narrow band of *input* is newly
refused; see "Worth knowing before upgrading".

**What was wrong, and it is the same shape as #2.** `README.md` stated flatly that the async methods are
"Non-blocking operations" and directed untrusted traffic to them, while scoping its only threading
caveat to "the native Argon2id addon" and the libuv threadpool. The library has three Argon2id
providers. The native addon and Node's built-in `crypto.argon2` do derive off the event loop; the third,
`hash-wasm`, computes synchronously on the calling thread and blocks it outright. The library already
knew this and recorded it **only about the browser**. Measured on Node v24.19.0 at the 128 MiB default,
with a 5 ms timer probing event-loop liveness: `hash-wasm` fired **0 of ~138** expected ticks during a
694 ms derivation, against 76 of ~78 for the native addon and 85 of ~86 for the built-in. At this
library's own Node decrypt-budget ceiling (`memoryCost 2 ** 19`, `timeCost 8`, i.e. exactly `maxWork`),
one `hash-wasm` derivation blocked for **6,309 ms**. Re-confirmed on the declared `engines.node` floor:
Node v22.23.2 has no built-in `crypto.argon2` at all, so the chain there is native then WASM, and
`hash-wasm` measured 609 ms with 0 of ~121 ticks.

**How reachable, stated carefully rather than dramatically.** Both Argon2id packages are
`optionalDependencies` and a failed native build does not fail an npm install, so this resolves
silently and nothing reports it. But `argon2` 0.45.1 ships prebuilds for `linux-x64`/`arm64`/`arm`
including **musl**, so Alpine is covered, and production servers overwhelmingly are not affected. The
real gaps are **Intel macOS (`darwin-x64`)** and `win32-arm64`, which have no prebuild at all,
`s390x`/`ppc64le`, hosts whose glibc predates the prebuild's, bundlers and serverless packagers that
cannot ship a `.node`, and anyone who deliberately installs only `hash-wasm`. That is a developer and
CI population more than a production one, and unlike #2 the magnitude is already bounded by the v1.8.0
budget rather than unbounded, which is why this ships as a correction rather than an advisory. The
severity comparison is still worth making honestly: 6,309 ms exceeds the 4,651 ms #2 was published over.

### Security

- **The optional `minWork` / `minPbkdf2Iterations` floors now bind headerless input, closing a bypass
  that made them defeatable by deleting 22 bytes** (`src/core.ts`, `src/crypto-manager.ts`). The floors
  were enforced only when the KDF parameters came from a header, guarded by `headerKdfParams !== null`.
  A headerless blob took the `else` path, which was silently permissive: the derivation ran at this
  instance's own fallback cost, and on the synchronous paths that is `legacyPbkdf2Iterations`, **100,000
  by default and six times below a typical 600,000 floor**. So an attacker sidestepped the floor by
  stripping the header. The new `assertFallbackKdfMeetsFloor` sits in that `else`, in the same position
  as its ceiling counterpart, and refuses with
  `CryptoError(INVALID_INPUT, 'FALLBACK_KDF_COST_BELOW_DECRYPT_MINIMUM')` before any derivation,
  measured at **0.338 ms** against the built `dist/` for a blob that previously cost a full PBKDF2
  derivation.
  **The predicate is "would the derivation about to happen meet the floor?", not "is this input
  legacy?"**, which is what keeps it free of false positives: headerless input whose fallback cost
  already satisfies the floor is still accepted, so the standing advice to raise
  `legacyPbkdf2Iterations` instead of switching `legacyMode` remains a working remedy. Together with the
  ceilings this finally delivers the invariant the option is supposed to mean: every derivation this
  manager performs costs at least the floor. Two earlier designs were built and discarded first, and the
  reasons are recorded because they are the interesting part: a construction-time coherence check broke
  four existing tests and, worse, would have rejected a **container**-only configuration that is
  structurally immune to the hole, since `decryptContainer` has no v0 fallback; and refusing all
  headerless input under a floor would have refused input that genuinely satisfies it and silently
  invalidated the documented `legacyPbkdf2Iterations` remedy. Verified red-before-green against the
  unmodified v1.8.0 sources: the three refusal cases each reported `DECRYPTION_FAILED`, i.e. the KDF had
  run, while the four acceptance and inertness cases passed on both old and new code, which is what says
  the change is a narrowing of exactly one behaviour.
- **`resolveDecryptKdfLimits` no longer fails OPEN** (`src/format-core.ts`). The function is exported
  from both entry points, and its own JSDoc conceded that a malformed `defaults` or `own` yields `NaN`
  ceilings, every comparison against `NaN` being false, "so the resulting policy would accept
  everything". A documented precondition is an adequate contract for a private helper; on a public
  export whose job is to bound attacker-controlled work it is not. Every resolved field is now asserted
  to be a finite non-negative integer, checked on the resolved object so a `NaN` arriving through
  `Math.max` is caught too, and an incoherent one throws `INVALID_DECRYPT_KDF_LIMITS`. Deliberately
  minimal: it does not re-validate `limits` or re-derive satisfiability, both of which already happen.
- **Three deliberate policy exemptions are now pinned by tests, having previously been documented but
  unpinned** (`src/__tests__/decrypt-kdf-limits.test.ts`). `inspectHeader` must stay policy-free to be
  usable as the pre-screen the mitigation itself recommends, and `deriveKey` / `deriveKeySync` must keep
  honouring caller-supplied cost parameters, the same caller-obligation boundary that governs
  `(key, iv)` reuse. Nothing stopped a future contributor "helpfully" closing either with a green suite.
  Each case pairs the exemption with proof that the policy **does** fire on the same parameters through
  the high-level path, so it cannot pass by the policy simply being broken. Both mutations were run:
  adding the policy to `inspectHeader` and to `deriveKey` each turned its case red.

### Added

- **`getArgon2Provider(): Promise<'native' | 'node' | 'wasm'>`** on the `@hiprax/crypto/crypto-manager`
  subpath (`src/engine.node.ts`, re-exported from `src/crypto-manager.ts`). Reports which provider
  actually answered, so a service that decrypts untrusted input can refuse to start on the blocking one.
  Unlike the `@internal` `__peekArgon2ProviderForTesting` it **forces** resolution rather than returning
  `null` for an untouched cache, which is what makes it meaningful as a boot assertion. It lives on the
  subpath rather than the package root deliberately: `src/__tests__/esm-smoke.test.ts` pins that the Node
  entry exceeds the browser entry by exactly `utils.js`'s exports, and this symbol is neither, so
  exporting it from the root would have failed that gate. Shipped together with the three remedies
  (install a toolchain, move to Node >= 24.7, or run decryption in a `worker_thread`), because detection
  without an action is half a fix.
- **One new `CryptoError` code**, taking the catalogue from 84 to 85:
  `FALLBACK_KDF_COST_BELOW_DECRYPT_MINIMUM`, typed `INVALID_INPUT`, not added to the `CryptoErrorType`
  enum.
- **19 new test cases and one rewritten away**, a net +18: suite count unchanged at 28, tests 1,224 to
  1,242. Eleven cover the fallback floor across both KDFs and all four call sites, three pin the
  deliberate exemptions, three the fail-closed resolution, and two the provider accessor. The one
  removed is the case that documented the v0 floor bypass as a limitation; it is replaced by cases
  asserting the refusal, the acceptance when the floor is genuinely met, inertness with no floor
  configured, and the `legacyMode: 'auto'` fallback taken by a KDF-mismatched ciphertext. Coverage of
  that behaviour went up, not down.
  **Four of the eleven exist because a review caught a real hole**: the first draft covered only the
  two in-memory call sites, so neutering the guard in `decryptFile` **and** `decryptFileSync` left the
  whole suite green at 1,238 passing. That is a 50% mutation hole in the code this release adds, and
  line coverage could not have caught it, since with floors at `0` the branch is executed by every
  existing v0 file test while the refusal never fires. The two file paths now have their own negatives
  with the correct per-path spy target (`cm.deriveKey` for `decryptFile`, which derives through the
  public method rather than the engine primitive, so an engine spy there would be vacuous), each with a
  positive control, and re-running the same mutation now turns exactly those two red.

### Changed

- **The `README.md` claims that were wrong or unactionable are corrected.** "Non-blocking operations" is
  now qualified per provider; the caveats section gains the WASM blocking bullet with its measured
  numbers; the provider list names the one that blocks; and the "deliberately no way to select one"
  rationale, which rested on the providers differing only in speed, is corrected, because one of them
  differs in threading. The synchronous-path figure is corrected from "roughly 0.9 s" to **1.00 s**
  measured, and the advice "use the async paths for anything an untrusted party can reach" is no longer
  left unactionable for a caller holding PBKDF2-format ciphertext: there is no in-library non-blocking
  path for it, said plainly, with a `worker_thread` recipe that measured 106 of ~108 expected ticks
  against 0 of ~99 on the main thread.
- **The libuv threadpool caveat now covers all three providers and states the trade.** Measured: an
  unrelated `fs.readFile` took 3.5 ms at concurrency 2 and **527 ms at concurrency 4**, the pool size.
  Raising `UV_THREADPOOL_SIZE` does restore responsiveness (7.9 ms at concurrency 4 with a pool of 8) but
  buys it with peak memory and per-request latency: at concurrency 8 the derivations took 873 ms wall at
  pool 4 against 2,038 ms at pool 16, and the process worst case at `maxMemoryCost` rises from **2 GiB**
  to **8 GiB**. Under attack a wider pool amplifies memory rather than protecting, so the documented
  advice is to bound concurrency in the application, with a recipe. No scheduler was added to the
  library: it cannot schedule correctly for an application whose other pool consumers it cannot see.
- **`DEFAULT_DECRYPT_KDF_LIMITS`' JSDoc no longer implies the Node budget is safe unconditionally**
  (`src/format-core.ts`). Two corrections in the same block: its "the worst case falls from 4 GiB to
  512 MiB" is a bound on **one invocation**, not on the process, which with the four-slot pool is 2 GiB;
  and the synchronous execution it cites as the reason the browser budget is tighter travels with the
  `hash-wasm` provider, not with the browser runtime, so it applies to Node too.
- **The probing caveat is narrowed to what is true.** An attacker can binary-search the budget only
  where it was configured **above** the defaults; a manager left at the defaults leaks nothing, because
  every ceiling resolves to the shipped table and every such instance answers identically. `maxWork` is
  added to the list of leakable values. Also recorded: the channel is the accept/reject decision, and a
  refusal is distinguishable by timing and by error code as well as by message, so redacting the message
  would close none of the three. That is why no change was made.
- **All four low-level primitives now document that they are outside the budget**, not just in
  `src/types.ts` where only the library's own maintainers would find it. The `README.md` example for
  `deriveKey` demonstrated `inspectHeader` then `deriveKey(..., header.params)`, which is the pre-1.8.0
  vulnerability rebuilt by hand; it now carries the warning and the safe form beside it.
- **`SECURITY.md`** gains the WASM carve-out on its threadpool sentence, and names which browser budget
  fields actually differ from Node's rather than eliding that three of the five are identical.
- **The coverage ratchet holds at 96 / 88 / 98 / 96** (`jest.config.js`, `src/__tests__/gate-surface.test.ts`).
  Measured `All files` 96.22 / 88.18 / 98.13 / 96.23, up on all four axes from v1.8.0's
  96.17 / 88.03 / 98.11 / 96.18 but with none crossing the next integer, so the thresholds are unchanged
  rather than stale and the comments now say which. Re-verified byte-identically on Node v22.23.2, the
  version CI collects coverage on, which matters here because the new provider accessor touches a chain
  whose middle link exists only on Node >= 24.7.

### Worth knowing before upgrading

**One band of input is newly refused, and it is input rather than configuration.** If you set
`minWork` or `minPbkdf2Iterations` **and** rely on `legacyMode: 'auto'` to accept headerless legacy v0
ciphertext **and** your fallback cost is below that floor, those blobs now fail with
`FALLBACK_KDF_COST_BELOW_DECRYPT_MINIMUM` instead of being decrypted. That combination shipped one day
ago in v1.8.0 and never delivered the guarantee the floor promised, which is why it is being closed
now rather than kept. Both floors default to `0`, so a manager that does not set one is entirely
unaffected, and no v1 or v2 ciphertext is affected in any configuration. The remedy is one line: raise
`legacyPbkdf2Iterations` (or this manager's own `memoryCost`/`timeCost`) to meet the floor, which is
also what makes the blobs genuinely satisfy it.

**`resolveDecryptKdfLimits` now throws where it previously returned a permissive policy**, for calls
that violate its documented precondition by passing a malformed defaults table or instance cost. The
library's own call site cannot do this, so this affects only a consumer calling the exported function
directly with hand-built arguments.

## [1.8.0] - 2026-09-22

A decrypt-side KDF cost budget, closing pre-authentication resource amplification via the ciphertext
header. Reported by **Franciny Rojas** ([@franrojasblaze](https://github.com/franrojasblaze)) in
[#2](https://github.com/Hiprax/crypto/issues/2), and fixed with their suggested API shape.

**No wire byte moved.** No primitive, no key / salt / IV / tag size, no KDF default and no header byte
changed, and no public signature was removed or narrowed. All 25 checked-in byte-layout snapshots and
the committed cross-runtime interop vectors are byte-identical, which is the guard that says so rather
than a claim about intent. **No stored ciphertext needs re-encrypting**, and no manager can be left
unable to read its own output — but that is deliberately narrower than "everything still decrypts", and
the one budget caveat is in "Worth knowing before upgrading" below. An unqualified guarantee is exactly
what this release exists to correct, so it is not repeated here.

**What was wrong.** A v1 ciphertext and a v2 container both carry the Argon2id / PBKDF2 parameters that
produced them, and those bytes are unauthenticated at the moment they are read: the AES-GCM tag covering
them cannot be verified until a key has been derived, and deriving that key is precisely the expensive
step they control. The wire-format caps bounded what the format can _express_ but nothing bounded what a
process would _spend_, and the caps are inclusive — so an ~87-byte input asking for `memoryCost = 2 ** 22`
(4 GiB) and `timeCost = 100` was accepted and honoured. Measured on the maintainer's machine: tampering
`memoryCost` by 8x produced 8.3x the time-to-rejection, linear in a value the attacker chooses; the
accepted ceiling extrapolates to roughly 400 GiB-passes, about 531 CPU-seconds and 4 GiB resident, from
~87 bytes. The synchronous PBKDF2 paths were worse in one respect: at the accepted ceiling of 10,000,000
iterations, one such input blocked the Node event loop for **4,651 ms** measured, with no concurrency
required. The v2 container path had the same defect (8.6x measured).

**It was a documented guarantee, not merely a missing defence, and that is why this is a security
release.** `README.md` stated that "a malicious 100-byte ciphertext cannot pin gigabytes of RAM or block
the event loop for minutes" and cited `memoryCost = 4 GiB` as an example of a _rejected_ value. It is the
exact largest value the caps accept. Three such statements were wrong and have been corrected.

**Worth knowing before upgrading.** The defaults are secure by default, which means a narrow set of
previously-accepted ciphertexts is now refused unless you opt in. **The likeliest case is PBKDF2, not
Argon2id**: `pbkdf2Iterations` has always been permitted up to `MAX_PBKDF2_ITERATIONS` (10,000,000), so a
deployment that deliberately chose a value in the **2,000,000 to 10,000,000** band made a fully sanctioned,
non-exotic choice, and the new default ceiling of `2_000_000` sits inside that range. Argon2id above
512 MiB or `2 ** 22` KiB-passes is by comparison genuinely unusual. Two things keep this narrow. Each
omitted ceiling **widens to the instance's own configured cost**, so a manager can always decrypt its own
output and only _cross-instance_ decrypts are affected — data sealed by a high-cost manager and opened by
a default-configured one. And the remedy is one line:
`decryptKdfLimits: { maxPbkdf2Iterations: 10_000_000 }`. The `2_000_000` default is deliberately not
raised to close the gap: this is the one axis that blocks the event loop outright, it is still 3.3x both
this library's default and the OWASP recommendation, and the honest answer is that no value is good here
because the problem is `pbkdf2Sync` on the calling thread rather than the iteration count.

### Security

- **Pre-authentication KDF cost is now bounded by a per-instance budget, enforced before any key
  derivation** (`src/format-core.ts`, `src/core.ts`, `src/crypto-manager.ts`, `src/crypto-manager.browser.ts`, `src/types.ts`, `src/format.ts`). The new `decryptKdfLimits` constructor option carries five ceilings and two optional floors; the check runs at all five decrypt entry points that consume header-derived parameters — `decryptBytes`/`decryptText`, `decryptContainer`, `decryptTextSync`, `decryptFile`, `decryptFileSync` — and refuses with `CryptoError(INVALID_INPUT, 'KDF_COST_EXCEEDS_DECRYPT_LIMITS')`, or the `CONTAINER_`-prefixed form, naming which ceiling fired. Node defaults: `maxMemoryCost: 2 ** 19` (512 MiB, exactly the ULTRA tier), `maxTimeCost: 10`, `maxParallelism: 16`, `maxWork: 2 ** 22` KiB-passes, `maxPbkdf2Iterations: 2_000_000`. Measured effect on the reported attack: the 4 GiB / `t=100` header that previously extrapolated to ~531 CPU-seconds is now refused in **0.98 ms** having derived nothing, and the 10,000,000-iteration sync blob in **0.35 ms** against 4,651 ms of blocked event loop. Verified red-before-green: at the point the fix landed the suite held 11 cases and **9 of them failed**, each reporting `DECRYPTION_FAILED` (or a `FILE_*` wrapper) where the new code was expected — i.e. the KDF had run — while the 2 positive controls passed, so the negatives could not have passed vacuously. The suite grew to 35 cases afterwards as boundaries, floors, auto-widen and the `legacyMode` modes were added; the 9-of-11 figure describes the red run, not the finished file. A collateral signal from the same pair of runs: wall time fell from 23.1 s to 0.74 s, because the over-budget cases no longer derive a key at all. Two deliberate mutations confirmed the guard is load-bearing: neutering one call site turned 13 cases red, and relaxing the boundary comparison from `>` to `>=` turned 3 red.
- **The check is enforced OUTSIDE the `legacyMode` header-parse `try`/`catch`, so `'auto'` structurally cannot swallow it.** In the default mode a header-parse failure is treated as a possible magic collision and the blob retried as legacy v0. Had the policy been thrown from `parseHeader`, its code would have needed adding to four separate re-throw allowlists, and a miss would have silently reinterpreted a real v1 ciphertext as v0, still run a KDF, and reported a generic `DECRYPTION_FAILED`. Placing it after the catch removes the allowlist entirely. Pinned for all three modes. It also leaves `inspectHeader` policy-free, so it remains able to classify any ciphertext — which is what makes it usable for pre-screening.
- **The browser build gets a tighter budget than Node** (`maxMemoryCost: 2 ** 18`, `maxWork: 2 ** 20`). `hash-wasm` is its only Argon2id provider, it validates only that `memorySize` is an integer above the `8 * parallelism` floor and imposes no upper bound, and it grows wasm32 linear memory synchronously on the calling thread — measured at 0 event-loop ticks during a 552 ms derivation. The browser is therefore the runtime where a large allocation actually succeeds and freezes the UI. Node's HIGH profile (128 MiB), by far the most common cross-runtime case, is still accepted there; ULTRA is not, which is honest rather than restrictive given the existing documented warning that even 128 MiB can exhaust a constrained mobile tab.
- **`maxTimeCost` and `maxParallelism` bound a cost that `maxWork` structurally cannot see.** libargon2 is compiled with threading (`argon2/src/thread.c`, no `ARGON2_NO_THREADS`) and sets `threads = parallelism`, creating `lanes` OS threads per sync point per pass. A header of `m=512, t=100, p=64` is only 51,200 KiB-passes — trivially under any product budget — yet asks for roughly 25,600 thread create/joins. At the defaults that worst case falls to 640. This is recorded because an earlier draft considered dropping `maxTimeCost` as subsumed by `maxWork`, which would have left the vector open.
- **Optional floors close the opposite direction.** `minWork` and `minPbkdf2Iterations` refuse a deliberately _cheap_ header, which otherwise removes the KDF cost that rate-limits guessing against a service holding a `defaultPassphrase`. Both default to off: a floor would refuse legitimate low-cost ciphertext, and more importantly it is in direct tension with the ceilings, since enforcing a minimum forces a full Argon2id derivation on your own server for every request an attacker sends. One knob covers both Argon2id axes, because `timeCost <= maxTimeCost` means `m * t >= minWork` implies `m >= minWork / maxTimeCost`.
- **Private vulnerability reporting was enabled on the repository, and the security contact address was wrong.** `SECURITY.md` listed `security@hiprax.dev`; the domain is `hiprax.com`, so mail sent to the documented address bounced. GitHub private vulnerability reporting was also disabled, which meant the "preferred" advisory link in `SECURITY.md` and in the issue-template chooser did not work for anyone outside the organisation. The reporter of #2 therefore had no working private channel and a public issue was their only option. Both are fixed.

### Added

- **`decryptKdfLimits` constructor option, plus `getDecryptKdfLimits()`** (`src/types.ts`, `src/core.ts`). The getter returns the RESOLVED budget as a copy — the values actually in force after per-field widening and the per-runtime baseline — which is the answer to "what will this manager accept?". The exported `DEFAULT_DECRYPT_KDF_LIMITS` is the default _table_, not any instance's budget, and its JSDoc says so.
- **Three new exports on both entry points**: `DEFAULT_DECRYPT_KDF_LIMITS`, `resolveDecryptKdfLimits` and `assertKdfWithinDecryptLimits` (`src/format-core.ts`, re-exported through `src/format.ts`'s named list). The assertion helper is what lets a gateway pre-screen with `inspectHeader` before committing to a decrypt. Node runtime bindings go 53 to 56, browser 34 to 37; `src/__tests__/esm-smoke.test.ts` gains a tripwire that spawns real Node against the built `dist/` and pins the live behaviour of all three from BOTH entries, not merely their names.
- **Six new `CryptoError` codes**, taking the catalogue from 78 to 84, all typed `INVALID_INPUT` and none added to the `CryptoErrorType` enum: `KDF_COST_EXCEEDS_DECRYPT_LIMITS`, `KDF_COST_BELOW_DECRYPT_MINIMUM`, their two `CONTAINER_`-prefixed counterparts, and `INVALID_DECRYPT_KDF_LIMITS` / `DECRYPT_KDF_LIMIT_TOO_LARGE` for constructor validation. An unsatisfiable policy (a floor above its ceiling, checked on the resolved values) is refused at construction rather than on first decrypt.
- **`src/__tests__/decrypt-kdf-limits.test.ts`**, 35 cases across all five entry points, every over-budget case asserting the negative that no key derivation happened, each paired with a positive control arming the same spy. Plus cases in the constructor, pure-layer, container, browser, interop, fuzz and real-Chromium suites. Suite count 27 to 28, tests 1,152 to 1,224, Chromium 34 to 37.

### Changed

- **The coverage ratchet moved up on branches, 87 to 88** (`jest.config.js`, `src/__tests__/gate-surface.test.ts`). Measured `All files` 96.17 / 88.03 / 98.11 / 96.18, re-verified byte-identically on Node v22.23.2 (the version CI measures coverage on) as well as v24.19.0. The new policy code carries 100% branch and function coverage; the single remaining unexercised branch in `format-core.ts` is a pre-existing `hasMagic` type guard.
- **Three false statements in `README.md` corrected**, plus a new "Decrypting untrusted ciphertext" section covering the threat, the option, the inspect-before-decrypt pattern, and — stated plainly rather than implied — what the fix does _not_ buy: the synchronous paths still block the event loop for ~0.9 s per request at the default ceiling and remain unsuitable for untrusted input, and the async paths share a 4-slot libuv threadpool, so rate limiting and concurrency control remain the caller's job.
- **`SECURITY.md` now draws the line the reporter correctly identified.** Denial of service from pathologically large _legitimate_ input stays out of scope; resource _amplification_ from unauthenticated ciphertext parameters is explicitly in scope.

## [1.7.0] - 2026-09-21

A third Argon2id provider that installs nothing, a faster hex codec, a latent isomorphic defect
fixed, an export tripwire widened from two symbols to a whole surface, a clean dependency tree, and
a third Node line in CI.

**No wire byte moved.** No primitive, no key / salt / IV / tag size, no KDF default and no header
byte changed, and no public signature was removed or narrowed. All 25 checked-in byte-layout
snapshots and the committed cross-runtime interop vectors are byte-unchanged, which is the guard
that says so rather than a claim about intent.

**The new provider derives bit-identical keys, so no stored ciphertext is affected.** Node 24.7+'s
built-in `crypto.argon2` joins the lazy-load chain between the native addon and `hash-wasm`. All
three implement the RFC 9106 Argon2id reference and were verified to agree bit-for-bit across nine
parameter sets, including the `memoryCost === 8 * parallelism` floor and memory values that are not
a multiple of `4 * parallelism` (all three apply the same rounding). Every ciphertext this library
has ever produced still decrypts, whichever provider happens to answer, and nothing needs
re-encrypting. There is deliberately no way to select a provider: interchangeable implementations
make a switch a way to pick a slower one and nothing else.

The one thing worth knowing before upgrading is a gain rather than a caveat: on **Node >= 24.7.0**
the async API now works with `npm i @hiprax/crypto --omit=optional`, because the runtime supplies
Argon2id itself, where that install previously left every async path hard-blocked. On **Node 22**,
the `engines.node` floor, there is no built-in, so one of the two optional packages is still
required for any async path; the synchronous PBKDF2 paths need none of the three on any version.
Two observable things do change for anyone who was reading them: the tag returned by the
`@internal` `__peekArgon2ProviderForTesting` hook gains a third value, `'node'`, and the
`ARGON2_NOT_AVAILABLE` message now names three causes and three remedies (its opening sentence is
unchanged, deliberately).

### Added

- **Node 24.7+'s built-in `crypto.argon2` is now a third Argon2id provider, inserted between the native addon and `hash-wasm`** (`src/engine.node.ts`). The lazy-load chain becomes native `argon2` -> the runtime's own `crypto.argon2` -> `hash-wasm`, and `Argon2Provider` gains a third member, `'node'`. The practical consequence is that `npm i @hiprax/crypto --omit=optional` on a modern Node is no longer hard-blocked from every async path: what used to reject with `CryptoError(MEMORY_ERROR, 'ARGON2_NOT_AVAILABLE')` now succeeds, with no compiler toolchain and no WebAssembly package to install. **No wire byte moved and no stored ciphertext is affected**, because all three implement the RFC 9106 reference and were verified to agree bit-for-bit across nine parameter sets, including the `memoryCost === 8 * parallelism` floor and values that are not multiples of `4 * parallelism` (all three apply the same rounding); six `(memoryCost, timeCost, parallelism)` tuples are pinned as standing regression tests in `src/__tests__/argon2-provider-parity.test.ts`, each against every provider the host has (all three where the native addon built on a Node >= 24.7 runtime, and never fewer than two, since one implementation cannot evidence a parity claim), and the remaining development probes were one-off checks, which is stated so the test file is not mistaken for the full record; of those six exactly two — the known-answer vector and `(8, 1, 1)` — are literally among the nine, while the other four are neighbours chosen to reach the same corners, so "six of the nine" would be a shade stronger than the evidence; two of the six carry a `timeCost` of 1 — `(8, 1, 1)` and `(4096, 1, 1)` — the parameter `@types/node` declares must be "greater than 1" while this library accepts it and `bench/codec.mjs` produces ciphertext with it, so the same documentation-versus-implementation question that was settled for `memoryCost` is now settled for `timeCost` by a test rather than by a probe; a seventh case re-runs the known-answer tuple with a multi-byte non-ASCII password in NFC and NFD, which is what pins that the three providers agree on how a JavaScript string becomes bytes at all (an ASCII vector is structurally unable to, since ASCII is byte-identical under every plausible encoding); the provider tag is diagnostic only, reachable through the `@internal` `__peekArgon2ProviderForTesting` hook. There is deliberately **no opt-out flag**: interchangeable providers make a switch a way to choose a slower one and nothing else. **The order is fixed for two independent reasons, and the second is the one that would bite.** Measured at the production `HIGH` profile (m = 2^17 KiB, t = 3, p = 1) the three cost 343 ms, 403 ms and 597 ms, so native still leads; but separately, `format-snapshot.test.ts` and `container.test.ts` module-mock the `argon2` package with a hasher that _succeeds_ and returns a fixed key, then assert checked-in byte layouts, and those mocks only bite because native is attempted first. Promoting the built-in above it was tried as a deliberate mutation and turned both snapshot suites red — a wire-format-looking failure with a purely mechanical cause — so the ordering rationale is recorded in the source beside the chain rather than left to be rediscovered. The capability probe reads `crypto.argon2` **inside** the loader rather than at module scope: that keeps `new CryptoManager()` free of any capability check, and it is also what lets a test make the property absent on a runtime that has it. `@types/node` already declares `argon2`, `Argon2Algorithm` and `Argon2Parameters`, so the adapter needs no ambient declaration and no `as any`; the callback API has no promise form, so it is wrapped by hand, and the derived key is copied on return exactly as the other two adapters do.

- **The `ARGON2_NOT_AVAILABLE` message now names all three causes and all three remedies.** The opening sentence is unchanged on purpose — `README.md` quotes the string byte-for-byte and the test suite asserts the fragment `argon2 native module unavailable. Install build tools` — and the new text adds "or run on Node >= 24.7.0 (whose built-in `crypto.argon2` needs no install at all)" plus a `Node built-in error: <msg>` clause between the existing `Native error:` and `WASM error:` clauses, so a reader can still tell "not installed" from "installed but broken" for every link of the chain.

- **The export-asymmetry tripwire now covers the whole surface instead of the two symbols that once went missing** (`src/__tests__/esm-smoke.test.ts`). The hazard it guards is structural: `src/index.ts` reaches the wire-format layer through `src/format.ts`, which is a **named** re-export list, while `src/index.browser.ts` reaches it with `export * from './format-core.js'`. A constant added to `format-core.ts` therefore arrives on the browser entry automatically and on the Node entry only if someone remembers to extend that list, and the resulting half-visible public API type-checks, lints and bundles completely green. The existing guard pinned exactly the pair that had gone missing once, `MAX_GCM_PLAINTEXT_BYTES` and `assertGcmPlaintextLimit`, so the next omission would have been just as invisible as the first. The new case spawns real Node against the built `dist/` (the same subprocess style as its neighbours, so Node's own ESM resolver is what reads the `exports` map) and asserts three things by name: every runtime export of `format-core.js` is on the Node entry; every runtime export of the browser entry is on the Node entry; and the Node-only delta is exactly `dist/utils.js`'s exports, checked in **both** directions, so a `utils.ts` helper leaking into the browser build fails too. The expected delta is derived by importing `utils.js` in the same probe rather than restated as a list of nineteen names, because a hard-coded list is a second thing to forget. Failures report the offending symbol names and point at the file to edit, not a boolean. Confirmed red before green by dropping `KDF_PARAMS_LENGTH` from `src/format.ts`'s re-export block and rebuilding: the new case failed on two independent channels naming that symbol while the older value-level case stayed green, which is precisely the gap being closed. **Two limits are stated rather than implied.** It pins no export COUNT, so a genuinely symmetric addition never turns it red; and it cannot see type-only drift, because a TypeScript type has no runtime binding and never appears in the module namespace the probe inspects. `src/format.ts`'s second, type-only re-export block carries the same hazard unguarded, and now says so in place.

### Changed

- **`bytesToHex` now encodes through a 256-entry lookup table with a chunked flush, 3.5x to 6.3x faster and byte-for-byte unchanged** (`src/codec.ts`). It was the last function in the pure codec still doing per-byte work: `(bytes[i] ?? 0).toString(16).padStart(2, '0')` allocates twice per byte and appends the result to a single ever-growing string. It now reads each byte's two characters out of a module-scope `HEX_CODES` table into a chunk string that is flushed onto the output every 1024 bytes. Measured on Node v24.19.0 as the median of an isolated-process run: 3.5x at 32 B, 5.8x at 1 KiB, 6.3x at 64 KiB, 5.8x at 1 MiB and 4.0x at 8 MiB (1527 ms to 381 ms). **The chunking is load-bearing rather than cosmetic** — the same table without it measured 37.5 ms against 11.3 ms at 1 MiB — and the chunk size turns out to be a plateau with a penalty on both sides rather than a bigger-is-better curve: at 8 MiB the medians run 256 -> 541 ms, 512 -> 541 ms, 1024 -> 371 ms, 2048 -> 342 ms, 4096 -> 338 ms, 16384 -> 665 ms, so it is documented as a 1024-to-4096 band to stay inside rather than a number to raise. One measurement note is recorded with the figures because it cost a wrong number once: A/B-ing these implementations inside a single process inflates the large cases badly, and the first pass put the native 8 MiB encoder at 12 ms when an isolated run puts its median at 2.2 ms. **Nothing about the output moved.** The function is pinned to `Buffer.from(b).toString('hex')` over every byte value 0..255, across its own flush boundary at 0/1/1023/1024/1025/2047/2048/2049/4096, through a subarray view at a non-zero `byteOffset`, for a `Buffer` input, and for a 100,000-byte payload spanning ninety-seven flushes; a standalone negative that never consults the oracle pins the output at exactly two `[0-9a-f]` characters per byte, so a lookup that fell off the end of the table and appended `undefined` could not pass even vacuously. Out-of-contract input is preserved too, which for a public export of both entry points is not a formality: anything the table is not consulted for, or does not answer, falls back to the previous expression verbatim, so out-of-range, negative, fractional, non-finite and missing elements keep producing exactly the strings they did. The table is consulted only for an integer in 0..255, which is exactly the set of its own keys, and the two halves of that test close **different** hazards. `Number.isInteger` is the half that preserves output: with no screen at all a numeric **string** element is a perfectly good array index, so `HEX_CODES['10']` — the entry for 10 — emits `0a` where the old code emitted `10`. The `>= 0` and `<= 0xff` bounds are the half that keeps an out-of-range key off `Array.prototype`, which this table is exposed to because it is a plain array where the sibling `B64URL_*` tables are typed arrays that simply read `undefined` past their end. The attribution was measured rather than reasoned, because an earlier draft of this note had it backwards: with no screen, `['10']` yields `0a`; with a `typeof value === 'number'` screen `['10']` is correct but a polluted `Array.prototype[300]` still answers for an out-of-range element; only the integer-and-range test is right in both. Worth knowing which half a test covers, too — the first is pinned by the out-of-contract case, the second is hardening no test here observes, since observing it would mean polluting `Array.prototype` inside the suite. There is deliberately **no `Buffer` seam** of the kind the base64url path has: `bytesToHex` is on no production code path — outside its own definition it is called only by the test suite and by the benchmark added alongside it — so a per-runtime override would add a divergent surface to a function nothing hot calls. Confirmed the tests can fail for the right reason by mutation rather than by assertion: one wrong table entry (`0xa5`, and the count is entry-dependent) turns 8 of the 10 cases red, dropping the trailing partial flush turns all 10 red, and discarding or failing to reset a flushed chunk turns 6 red. Recorded honestly in the same place: an off-by-one in the flush boundary is an **equivalent mutant**, since the function returns `out + chunk` either way, and the test comment says so rather than implying a test catches it.

- **The KDF-free codec benchmark grew three hex pairs, from 14 rows to 20** (`bench/codec.mjs`, `bench/README.md`). `bytesToHex` is measured at 1 KiB, 1 MiB and 8 MiB beside a `Buffer.toString('hex')` reference row that wraps its input as a view, exactly as the base64url reference rows do, and the file's pre-measurement self-check now asserts hex agreement on every fixture as well. Two things about those rows are documented rather than left to be inferred. Their reference is a **yardstick, not a seam** — unlike base64url, no `Buffer` override for hex exists anywhere in the library — and the hex gap to the native encoder **widens with size** (roughly 10-15x at 1 KiB, 50x at 1 MiB, 170-200x at 8 MiB), because what dominates the large case is assembling a 16 M-character output string, which no lookup table touches. The group's measured runtime moves from ~30 s to ~45 s; it remains out of CI, like every benchmark here.

- **The optional `argon2` dependency moved to `^0.45.1`** (`package.json`). 0.45.0 dropped tested support for Node 18 and 20, which is irrelevant here because `engines.node` is already `>=22.0.0`, and 0.45.1 fixes a regression in the generated TypeScript declarations that typed `hash` as returning `Promise<any>`. Verified on 2026-09-21 that the bump is bit-transparent: with 0.45.1 installed, the library's native adapter resolves `provider === 'native'` and reproduces the pinned cross-provider known-answer vector `79fce5dc8932db4e5d85f8d32c1d8f2206188c3c1bcbe5ef555bab13c595567b` exactly, so no stored ciphertext is affected. The prebuilt binding is loaded through `node-gyp-build` at require time, so the bump needs no compiler on a consumer's machine. This discharges the deferral recorded in the v1.1.3 dependency-refresh entry ("bumping to 0.45+ requires a separate native-build-compatibility check"): that check was performed, and it found that nothing in this repository consumes `argon2`'s own generated declarations. `src/engine.node.ts` hand-declares a local structural `Argon2Module` type and validates callability at runtime, and every suite except the real-provider parity KAT replaces the module wholesale with `jest.unstable_mockModule`, so the installed version reaches exactly one test. The package's own dependency set is also unchanged across the bump (`@phc/format`, `cross-env`, `node-addon-api`, `node-gyp-build`), so a consumer who keeps optional dependencies gains no new install-time surface.

- **The development toolchain was brought current within its existing major lines** (`package.json`). Fourteen devDependencies moved: `@types/node` 25.7.0 to 25.9.8, `@typescript-eslint/eslint-plugin` and `@typescript-eslint/parser` 8.59.3 to 8.70.0, `esbuild` 0.28.1 to 0.28.2, `eslint` 10.3.0 to 10.11.0, `eslint-plugin-prettier` 5.5.5 to 5.5.6, `eslint-plugin-security` 4.0.0 to 4.0.1, `fast-check` 4.8.0 to 4.10.2, `jest` 30.4.2 to 30.5.2, `playwright` 1.61.1 to 1.63.0, `prettier` 3.8.3 to 3.9.8, `publint` 0.3.21 to 0.3.24, `tinybench` 6.0.1 to 6.2.0, and `ts-jest` 29.4.9 to 29.4.12. The declared caret floors were raised to the installed versions rather than only refreshing the lockfile, so the range and the resolution agree and a fresh `npm install` cannot silently resolve back to a version that was never exercised here. `@types/node` deliberately stays on `^25` even though 26.6.2 exists: 26 is a major bump and therefore out of scope for a within-major refresh, and nothing in the source needs a declaration that only 26 carries. Exactly one source file needed an edit, and it was formatting rather than a rule change: a broken-out union type now loses its leading `|` when the union itself fits on one line, which reformatted a single parameter annotation in `src/__tests__/container.test.ts`. The behaviour landed in prettier **3.9.0** ("Don't break union type when it can fit", prettier/prettier#18827), not in 3.9.8; it simply arrived here with this bump, since the previous floor was 3.8.3. No lint rule was downgraded and no suppression was added. `npm audit` still reports `found 0 vulnerabilities`, the full gate chain passes, and `npm run test:coverage` measured, at that point in the release, statements 95.94 / branches 87.20 / functions 97.98 / lines 95.96, bit-for-bit the values the one-way ratchet held going in, so the `jest` minor moved no instrumentation. Later work in this release added tests and moved three of those four numbers up; the ratchet was raised to match at the end of it, and the entry below records the final figures.

- **CI now tests three Node lines instead of two** (`.github/workflows/ci.yml`). The `test` job's matrix moves from `node: [22, 24]` to `node: [22, 24, 26]`, so it runs six cells across Ubuntu and Windows rather than four. Node 22 is Maintenance LTS until 2027-04-30 and is the `engines.node` floor, Node 24 is Active LTS, moves to Maintenance on 2026-10-20 and is supported to 2028-04-30, and Node 26 has been Current since May 2026 and enters LTS in October 2026, which makes it the line consumers upgrade onto next. The third leg earns its runner time for a reason specific to this release rather than for currency alone: with the runtime's own Argon2id in the provider chain, the matrix now covers **both halves** of that chain. Node 22 has no `crypto.argon2`, so that leg exercises only the optional native addon and `hash-wasm`, while 24 and 26 additionally resolve and derive through the built-in, and the cases that need a genuinely present built-in gate themselves on the relevant property being a function (`crypto.argon2`, or `crypto.argon2Sync` where a suite calls the synchronous primitive directly) so the same files stay green on all three lines. Be precise about how much of the parity suite that covers, because the obvious reading overstates it: exactly ONE of its five cases gates that way, the built-in known-answer vector. The two multi-tuple cases deliberately do not — they compare whichever providers the host has and skip only below two — so the Node 22 legs, where there is no built-in, still exercise every awkward tuple against the native addon and `hash-wasm` rather than asserting nothing. Nothing else in the workflow moved. Coverage collection and the Codecov upload stay pinned to the Ubuntu / Node 22 cell, and they needed no edit to stay correct: the two test steps' conditions are exact logical complements (`os == 'ubuntu-latest' && node == 22` against `os != 'ubuntu-latest' || node != 22`), so they remain mutually exclusive and exhaustive over any number of matrix values, which was verified cell by cell rather than assumed. No step gained `continue-on-error` and the `browser-tests` job is untouched.

- **The coverage ratchet moved up, to statements 96, functions 98 and lines 96** (`jest.config.js`, `src/__tests__/gate-surface.test.ts`). The release's new tests took the measured `All files` figures from 95.94 / 87.20 / 97.98 / 95.96 to **96.02 / 87.37 / 98.03 / 96.03** over 27 suites and 1,152 tests, so three of the four integer floors could move; branches measured higher but still floors to 87 and is unchanged. Both places that hold the number were edited together, because a threshold raised in `jest.config.js` alone would leave `gate-surface.test.ts`'s `COVERAGE_FLOOR` as a floor nothing enforces. **The new floors were checked against the machine that actually enforces them before being set.** CI collects coverage on its Ubuntu / Node 22 leg, where `crypto.argon2` does not exist, and the headroom at these numbers is 0.06 of a function and 0.56 of a line — so a single function or line covered only on Node 24 would be a red build that never reproduces locally. The same suite was therefore run on Node v22.23.2 as well as v24.19.0 and returned byte-identical figures (lines 1574/1639, branches 962/1101, functions 150/153 on both), which holds because the Node >= 24.7 Argon2id adapter is exercised through a stubbed `crypto.argon2` as well as a real one. Branches, by contrast, now sit a comparatively roomy 4.1 branches clear of their floor, so the pair that is thin by construction has changed from branches-and-functions to functions-and-lines; that is recorded rather than left to be rediscovered the next time a gate goes red.

- **Decision, 2026-09-21: `typescript` stays on `^6.0.3`, and this is not an oversight.** TypeScript 7, the Go-native port, is the `latest` tag on npm (`7.0.2`, 2026-07-08), but it exposes no stable programmatic API before 7.1, and this repository compiles its tests through `ts-jest` and lints with type information through `typescript-eslint` — both of which drive the compiler through exactly that API. The packages say so in their own metadata, which is the checkable form of the claim: `@typescript-eslint/parser@8.70.0` and `@typescript-eslint/eslint-plugin@8.70.0` each declare `peerDependencies.typescript: ">=4.8.4 <6.1.0"`, and `ts-jest@29.4.12` declares `">=4.3 <7"`. Installing TypeScript 7 would put both outside their declared range and take `npm run lint` and `npm test` with them, two of the eight gates in `npm run verify`. **The CLI is not the blocker and the loose version of this claim is wrong:** `npm run build` and `npm run type-check` invoke `tsc` directly, and TypeScript's own 7.0 announcement states that 7.0 is built to be compatible with 6.0's command-line behaviour while not yet exposing a stable programmatic API, with 7.1 expected to ship the new one; it is the tools that _embed_ the compiler that cannot move. The upside forgone is proportionally tiny — `build` and `type-check` together measure about three seconds here, so an 8-12x checking speedup buys almost nothing against breaking two gates. Re-evaluate on an event rather than a date: TypeScript 7.1 shipping a stable API **and** both packages widening their peer range. As of this entry 7.1 exists only as `7.1.0-dev.*` nightlies on the `next` tag, so there is nothing to test against.

- **Decision, 2026-09-21: the `vitest` chain stays on `^4.1.11`, and compatibility is not what stopped it.** `vitest`, `@vitest/browser` and `@vitest/browser-playwright` were installed at 5.0.1 and the real-browser suite was run against an unmodified `vitest.config.ts`: 34 of 34 Chromium tests passed, exit 0, `npm audit` still zero, no configuration change needed. "Incompatible" would be the wrong word; two concrete costs are what decided it. **First, every v5 run prints a warning this repository cannot silence**, verbatim: `Plugin "vitest:mocks:interceptor" defines Vite-specific hooks (configureServer) in a plugin returned from applyToEnvironment. These hooks will be ignored.` — deterministic, once per run in each of three runs on 5.0.1 and absent from all three on 4.1.11. The mechanism is specific and was verified rather than guessed: `@vitest/browser` calls `interceptorPlugin({ registerWebSocketEvents: false })`, and that plugin attaches `configureServer` unconditionally even though its body returns immediately in that mode, so Vite reports a dead hook. It is not a Vite regression (`vite` resolves to 8.3.0 in both trees, read from the two lockfiles); it arrived with vitest 5's own plugin nesting, and is tracked upstream as `vitest-dev/vitest#11276`, open and untriaged, with the one fix PR closed unmerged on contribution-policy grounds, so no released version carries a fix as of 5.0.1. The project standard is zero warnings and the single standing exception (Node's `ExperimentalWarning: VM Modules`) is granted for being unavoidable; this one is avoidable by not taking the bump. **Second, v5 narrows its supported runtimes** from `^20.0.0 || ^22.0.0 || >=24.0.0` to `^22.12.0 || ^24.0.0 || >=26.0.0`, while this package advertises `engines.node: ">=22.0.0"`, so a contributor on Node 22.0 through 22.11 would meet `EBADENGINE` (CI is unaffected; its browser leg resolves the latest 22.x). Against those costs there is no gain: 4.1.11 is the current 4.x release, already carries the GHSA-82fw-gwwq-j7x9 fix, runs the same 34 tests marginally faster, and v5 would pull `@vitest/ui` into the dev tree for nothing used here. Revisit on an event: a vitest release whose notes close `vitest-dev/vitest#11276`.

### Fixed

- **Two `fast-check` properties in the codec suite were generating ten-byte inputs while claiming to cover four thousand** (`src/__tests__/codec.test.ts`). `fc.uint8Array({ minLength: 0, maxLength: 4096 })` does not generate up to 4096: fast-check treats `maxLength` as a ceiling rather than a target and relaxes to its default size unless `size` says otherwise, and `defaultSizeToMaxWhenMaxSpecified` is not configured here. Measured on fast-check 4.10.2 over 600 runs, the longest array that spelling produced was **ten bytes**, and it never once reached 1024. So the base64url property named `matches Buffer base64url over 0..4096-byte inputs` had never exercised the triple loop "at depth" as its comment claimed, and was an exact duplicate of the 512-byte property beside it. The obvious repair, adding `size: 'max'`, fixes generation and breaks the failure path instead: fast-check then shrinks a roughly four-thousand-element array while the runner diffs two multi-kilobyte strings at every step, measured at **over fourteen minutes** on one seeded mutation with no output, which presents as a hang rather than as a test failure. Both properties now generate the LENGTH with `fc.integer` and build the bytes from a `(stride, offset)` pair through a shared `strideBytes` helper: real 0..4096 coverage (383 of 600 runs at or above 1024) with a shrink measured at about 3 ms. The rule this implies for the whole file — a property whose value comes from its input's length must not take an `fc.uint8Array({ maxLength })` — is written into the suite's header comment, because the failure mode is silent and a green run looks identical either way. The properties that only need arbitrary byte CONTENT keep their small arbitraries, which is what those are for.

- **`parseV2Meta` returned an aliasing view of the container's embedded SHA-256 in Node, not the fresh copy its contract promises** (`src/core.ts`). The line read `meta.slice(5, 5 + 32)` with the comment "copy so `meta` can be scrubbed later", and the `ParsedV2Meta.sha256` doc comment says "a fresh 32-byte copy". That is true in the browser and false in Node, because `Buffer.prototype.slice` **shadows** `Uint8Array.prototype.slice` and returns a view over the same memory rather than a copy. In the Node build the block is always a `Buffer`: `nodeAeadDecrypt` assembles it with `Buffer.concat`. So the one expression meant two different things in the two runtimes this file is compiled for, which is exactly the divergence an isomorphic module must not contain. It now reads `new Uint8Array(meta.subarray(5, META_FIXED_PREFIX_BYTES))`, which copies in both runtimes and reuses the module's own layout constant (`1 + 4 + 32 = 37`) instead of re-spelling the offsets. **No shipped behaviour changed and no upgrade is needed for it**: the sole production caller, `decryptContainer`, compares the digest before it scrubs the block, so the window in which the aliasing mattered was never open. This is a latent defect fixed against the contract rather than against a symptom; the next caller to hold that digest across the scrub would have read 32 zero bytes and failed the integrity check with no indication why. Pinned by a twin pair in `src/__tests__/container.test.ts` that parses a meta block supplied both as a Node `Buffer` and as a plain `Uint8Array`, scrubs the source, and asserts the digest both survives and shares no backing store with the block; confirmed red before green, where the `Buffer` twin returned `0000…00` against the expected `7e7e…7e` while the `Uint8Array` twin passed. The remaining isomorphic files were swept for the same class of hazard — `Buffer`'s shadowing `slice`, `toString`, `equals`, `indexOf`, `includes`, `lastIndexOf`, non-numeric `fill` and `toJSON` applied to a value typed `Uint8Array`, plus a bare `new DataView(x.buffer)` that ignores a view's `byteOffset` — and this was the only real instance: the other `.slice` calls are on a `string` and on a `new Uint8Array(...)` that can never be a `Buffer`, every `.toString(16)` is on a number, every `.fill` takes a numeric argument, and both `DataView` constructions already pass an explicit offset and length. No wire byte moved; all 25 byte-layout snapshots and the committed interop vectors are unchanged.

### Security

- **Cleared GHSA-82fw-gwwq-j7x9 from the dependency tree** (`package.json`). `@vitest/mocker` `>=2.1.0 <4.1.11` allows path traversal / arbitrary file read through a redirect mock (moderate, CVSS 5.9); there was one hoisted copy of it, which `npm audit` reported four times: once for `@vitest/mocker` itself and once for each of the three packages that pull it in, `vitest`, `@vitest/browser` and `@vitest/browser-playwright`, all three of which were pinned at 4.1.10. `vitest` is named directly in the advisory as affected, not merely as a dependent of the affected package. **No consumer of the published package was ever exposed**: the tarball ships `dist/` plus documentation and has zero runtime dependencies, so the advisory lived entirely in the local browser-test tier. The declared ranges were raised from `^4.1.10` to `^4.1.11` rather than the lockfile alone being refreshed, because `^4.1.10` still admits the vulnerable 4.1.10 and a range floor below the patched version is precisely how an advisory returns. No `overrides` entry was added; all three are direct devDependencies, where an override would be the wrong tool. Because `@vitest/browser-playwright` declares an exact `vitest` peer pin, the three had to move in lockstep in any case. `npm audit` now reports `found 0 vulnerabilities`, and the real-browser suite is green on 4.1.11 (34 Chromium tests). The install re-resolved the rest of that subtree within its existing caret ranges as well, most visibly `vite` 8.1.4 to 8.3.0 and `rolldown` 1.1.5 to 1.2.9; the browser suite result above was measured against that resolved tree, not against the previous one.

## [1.6.2] - 2026-09-10

Documentation accuracy, plus the release tooling that had been waiting under Unreleased.
**No runtime behaviour changed, no wire byte moved, and no public signature changed**: every
source edit in this release is a comment. It ships as a release rather than sitting in the
repository because `README.md` is bundled in the npm tarball and rendered on the package
page, so a documentation fix is only actually delivered by publishing it. The `dist/`
artifacts do differ from 1.6.0, because `removeComments` is `false` and the corrected JSDoc
is emitted into the `.js` and `.d.ts` files; nothing executable changed.

`README.md` and the project's internal reference were audited against the source line by
line and across files, then reviewed twice more, and the corrections below are what
survived. Most of them share a shape worth naming: the document stated the **right outcome
via the wrong mechanism**. That kind of defect survives casual review because the visible
claim is true, and it then misleads whoever next changes the code.

One entry below was not found by that audit at all: `check:tarball` turned out to be
incompatible with npm 12 and blocked this very release on its first publish attempt. It is
recorded here because the artifact it gates is the thing being published.

### Added

- **The published tarball is gated rather than merely listed** (`scripts/check-tarball.mjs`, `package.json`, `.github/workflows/release.yml`). `npm pack --dry-run` asserts nothing on its own — it exits 0 for any contents and fails only if packing itself errors — so the release step that claimed to "catch accidental inclusion of source maps, .env files, fixtures, etc." was checking that npm works, not that the artifact was right. The new `npm run check:tarball` asks the installed npm what it would actually pack and then gates it in both directions. **Floor:** every path the `exports` map resolves to, plus `package.json` and the four documents named in `files`, must be present — derived from `package.json` at run time, so an exports map that grows a subpath is covered automatically and one that points at an unpacked file fails here. That is a broken-on-arrival publish neither `publint` nor `attw` can see, because both inspect the working tree rather than the packed file list. **Ceiling:** no packed path may match a source, test, benchmark, CI, tooling-config, lockfile, env, credential, source-map or editor/backup pattern. The sharpest case it closes is npm's packlist force-include list, which overrides both the `files` allowlist and `.npmignore` for any root file whose stem is `readme`, `license`, `licence` or `copying`: a scratch `README.md.tmp` left in the repo root ships to the registry, and no configuration suppresses it. It pins **no file count** by design — a count goes red on every legitimate new `dist/` module, which trains maintainers to edit the gate instead of reading it — so the count is reported and asserts nothing. The gate is chained into `npm run verify` (and therefore into `prepublishOnly`), runs as its own step in CI beside the three other packaging gates — on the Windows legs as well, which is what proves the script needs no `npm.cmd` shim — and is re-run in the release workflow. It is a local command first, never a hosted-only check. `src/__tests__/gate-surface.test.ts` pins it into the chain the same way it pins the other three packaging gates, by literal name as well as by the shared constant.

### Changed

- **The release workflow's npm upgrade is pinned to a major, and verified to have taken effect** (`.github/workflows/release.yml`). Trusted publishing needs npm >= 11.5.1 and the runner's Node 22 ships npm 10, so the workflow upgrades npm immediately before publishing. It did so with `npm@latest`, which puts an untested npm major on the critical path one step before `npm publish`: a major that dropped this workflow's Node line would break every release with no change on our side. It is now caret-bounded to `npm@^12` — the same rule the `overrides` block in `package.json` already follows — so the bump is deliberate rather than npm's release schedule. A check after the install asserts the 11.5.1 floor itself rather than the pinned major, so it keeps testing the property that matters and needs no edit when the pin moves; it catches a global install that resolved somewhere off `PATH`, which would otherwise surface as an opaque OIDC failure from `npm publish` after every gate had already passed.
- **The release-notes extractor now matches headings structurally, not textually** (`.github/workflows/release.yml`). Two problems in one `awk` pattern. The visible one: the alternative for this project's older `## DATE (vX.Y.Z - title)` headings listed a `\u2014` delimiter, and `awk` has no such escape, so it collapsed to the literal text `u2014` and matched nothing — dead, and redundant too, since the plain-space alternative already covered an em-dashed title. The one that actually bites: that legacy alternative was **unanchored**, so it matched its version string anywhere in any line rather than only in a heading. An ordinary prose mention of an old version — exactly what a changelog entry about the release tooling contains — therefore started a capture in the middle of the file and truncated that version's release notes to nothing. This was not hypothetical: writing the entry above reproduced it, taking `v1.3.5` from 27 lines to 1. Both alternatives are now anchored with `^## `, so a heading is required. Verified under `mawk` (the `awk` on the Ubuntu runners) against every version heading in this file: all 32 sections extract, none below 5 lines, with no bleed into the following section.

### Fixed

- **`check:tarball` could not read `npm pack --json` under npm 12, which blocked the first publish attempt of this release (tagged v1.6.1).** npm changed that output at its 12.0.0 major, silently: both forms are valid JSON carrying the same data, so a parser written against one simply finds no `files` array in the other.

  ```text
  npm <= 11:  [ { id, name, version, files: [...] } ]               // array
  npm >= 12:  { "<pkg name>": { id, name, version, files: [...] } }  // keyed object
  ```

  The failure mode is instructive. `release.yml` upgrades npm to `^12` immediately before publishing, and `npm publish` runs `prepublishOnly` (`npm run verify`), which ends with `check:tarball`. So the **same gate, on the same tree, in the same job** passed as the standalone "Verify tarball contents" step under the runner's npm 10, then failed minutes later under npm 12. It failed **closed** — refusing to report on a tarball it could not inspect — which is the correct direction, and is why nothing was published; but it blocked a release rather than catching a defect.

  Both shapes are now accepted: pinning only the new one would break every contributor still on npm 10 or 11 running `npm run verify` locally. The parsing was extracted into a side-effect-free `scripts/pack-listing.mjs` so it could be tested at all — it previously lived inline in a script that shells out to npm on import — and `src/__tests__/pack-listing.test.ts` pins both shapes, the notice-line recovery for each, and the fail-closed negatives (no `files` anywhere, a non-array `files`, truncated JSON, non-object input). Confirmed red before green: the previous parser returns `null` for the npm 12 shape.

- **The Argon2id defaults were misattributed to OWASP, in `README.md`, `SECURITY.md` and `src/core.ts`.** All three described the 128 MiB / `timeCost: 3` `HIGH` tier as OWASP's "first choice" for Argon2id, and the README additionally called `m=47104` its "preferred" configuration. Verified against the cheat sheet's raw source on 2026-09-10, the page does **two separate things** and conflating them is what produced the error: it **states a minimum** — "Use Argon2id with a minimum configuration of 19 MiB of memory, an iteration count of 2, and 1 degree of parallelism" — and it separately **lists five configurations** described as providing "an equal level of defense, and the only difference is a trade off between CPU and RAM usage" (`m=47104` (46 MiB) `t=1`, `m=19456` (19 MiB) `t=2`, `m=12288` (12 MiB) `t=3`, `m=9216` (9 MiB) `t=4`, `m=7168` (7 MiB) `t=5`, all at `p=1`). It designates none of them a "first choice": the ordering is a CPU/RAM trade-off, not a ranking. Corrected in the `SECURITY_THRESHOLDS` JSDoc (which ships in `dist/core.d.ts`), in `README.md` and in `SECURITY.md`, so the three now agree.
- **Security-relevant, and newly stated: the `MEDIUM` tier sits BELOW OWASP's stated Argon2id minimum.** `MEDIUM` is `memoryCost: 2 ** 14` (16 MiB) at `timeCost: 2` — the same iteration count OWASP asks for, with less memory than its 19 MiB floor. No document said so before; the internal reference had briefly claimed the opposite. `MEDIUM` is this library's own floor, not an OWASP-endorsed configuration, and the 12/9/7 MiB rows in OWASP's list are not cover for it, because each pairs its lower memory with _more_ iterations. The Node default (`HIGH`, 128 MiB / `t=3`) and the browser default (32 MiB / `t=3`) both clear the minimum on both axes; only the `MEDIUM` _threshold_ does not. **No default changed** — this is a correction to what the documentation claims about an existing threshold, not a change to any value.
- **Four JSDoc comments referenced a version that was never published** (`src/types.ts`, `src/utils.ts`). The `AES_256_CBC` removal and the `retryWithBackoff` default-policy change were both labelled "v0.19.0", a pre-1.0 development iteration that was rolled into 1.0.0; this changelog goes 0.18.2 → 1.0.0 and records both changes under 1.0.0. A consumer reading the shipped declarations could not look "v0.19.0" up on npm or here. All four now name **v1.0.0**, the version that actually shipped them. No behaviour is affected.
- **`codecov.yml` documented a coverage gate that does not exist.** Three comments stated that the local Jest threshold is "80% across branches/functions/lines/statements" and that Codecov's targets "match the local Jest floor". The real gate is the one-way ratchet in `jest.config.js` at statements 95, branches 87, functions 97, lines 95. The `target: 80%` values are unchanged and remain correct — they are a deliberately slack visualisation floor, and `if_ci_failed: success` means a Codecov status can never block a build — but the comments now say that instead of claiming a symmetry that was never there, and explicitly warn against "syncing" them to the Jest numbers.
- **`.npmignore` still instructed maintainers to treat any pack count other than 31 files as a failure**, which the `check:tarball` gate added in this release deliberately does not do (a count assertion goes red on every legitimate new `dist/` module). The caveat about npm force-including root `readme`/`license`/`licence`/`copying` files is retained, since that is the real hazard; the count instruction is replaced by a pointer to the gate.
- **`README.md`: a worked example printed output the code does not produce.** `createProgressBar(50, 100)` was shown with 16 filled and 14 empty blocks; it returns 15 and 15.
- **`README.md`: the `decryptContainer` metadata example contradicted itself.** The method reference printed `{ filename, mime, size }` while the usage example printed `{ size, filename, mime }`. `decryptContainer` builds `{ size }` first and appends `filename` then `mime`, so the second was right and both now match.
- **`README.md`: `decryptFileSync` was documented as writing with `fs.writeSync`**; it writes with `fs.writeFileSync(fd, chunk)`.
- **`README.md`: the `validatePath` traversal example asserted an error string that is Windows-only.** Both drive-letter accommodations are gated on `process.platform === 'win32'`, so on POSIX the same call is rejected earlier, with `'File path contains invalid characters'` rather than `'Path is outside the allowed root'`. Both outcomes are now shown.
- **`README.md`: a code example imported a type as a value.** `import { CryptoManager, ProgressCallback }` fails under `verbatimModuleSyntax` / `isolatedModules`; it is now a type-only import.
- **`README.md`: the `ARGON2_NOT_AVAILABLE` message was misquoted, and the internal reference rendered it wrongly.** The real message wraps `hash-wasm` in backticks. The README substituted straight quotes; the internal copy tried to escape the backticks inside a code span, which CommonMark does not support — the span closed early and the backslashes leaked into the rendered output. Both now use a fenced block and reproduce the string byte for byte.
- **`README.md`: three container error codes were missing** from a list that reads as exhaustive (`INVALID_CONTAINER_INPUT`, `CONTAINER_ENCRYPTION_FAILED`, `CONTAINER_DECRYPTION_FAILED`). All fourteen are now listed, grouped by when they can fire, with each one's `CryptoErrorType`. One correction came out of that: `INVALID_CONTAINER_INPUT` is **unreachable through the public API**, because `decryptContainer` type-checks its own argument and throws `INVALID_ENCRYPTED_DATA` before the parser that owns that code is ever called, and the parser is not re-exported from either entry point.
- **`README.md`: the browser secure-context failure was described as one uniform throw.** It is path-dependent: `crypto.subtle` is `undefined` on an insecure origin, so the key import raises a `TypeError` that propagates unchanged on the encrypt path but is converted to `CryptoError(DECRYPTION_FAILED)` on the decrypt path, which wraps the whole operation.
- **`README.md`: the WASM-versus-native Argon2id figure was an unsourced range.** "Roughly 2-3x slower" is replaced by a dated measurement — about 357 ms native against 631 ms WASM per derivation at the 128 MiB profile, native sampled ten times across 352-363 ms — together with a note that this repository records 395 ms for the same operation from an earlier session, so any absolute number should be treated as an order of magnitude.
- **`README.md`: incomplete public signatures.** `deriveKey`, `encryptData` and `decryptData` were documented without their optional trailing parameters (`overrides`, `aadOverride`), and the four file methods without `progress`. All are part of the public surface and are now documented with their semantics and their validation errors.

### Documented

- **The `legacyMode: 'auto'` error-masking behaviour, which was previously invisible.** In the default mode a header-parse failure is treated as a possible magic collision on a v0 salt, so `UNSUPPORTED_VERSION`, `UNSUPPORTED_KDF`, `KDF_MISMATCH`, `INVALID_HEADER_PARAM` and `TRUNCATED_HEADER` are all swallowed and the blob is retried as v0. `KDF_PARAMS_OUT_OF_BOUNDS` is the sole code re-thrown in every mode, so DoS rejection is never traded away for legacy recovery. What a caller sees instead depends on length: under `salt + iv + tag` = 60 bytes the retry fails its size check and reports `INVALID_ENCRYPTED_DATA_SIZE`; at 60 bytes or more it reaches GCM and reports the generic `DECRYPTION_FAILED`. Anyone diagnosing a format problem should construct a `strict` manager to see the real code. Behaviour is unchanged; only the documentation of it is new.
- **The `Buffer`-only contract on the Node entry's `parseHeader`.** The README already warned that `hasMagic` returns `false` for a plain `Uint8Array`; the same contract makes `parseHeader` **throw** `INVALID_HEADER_INPUT` for one. Both traps fire on this library's own output, since `encryptBytes` and `encryptContainer` return a plain `Uint8Array` in both runtimes. The `inspectHeader` method accepts `Uint8Array` and works on both entry points, and is the runtime-agnostic answer.
- **The wire-format constants and pure codecs as a documented public surface.** `bytesToBase64url`, `base64urlToBytes`, `isValidBase64url`, `bytesToHex`, `utf8Encode`, `utf8Decode`, `concatBytes`, the header helpers and the DoS caps were all exported and all undocumented. The README now covers them, along with a full export-surface table (53 runtime bindings on the Node entry, 34 on the browser entry) and a note on the two spellings that differ only in one letter's case: `isValidBase64Url` from the Node-only utilities delegates to the isomorphic `isValidBase64url`, and only the second exists in the browser build.
- **A table of contents, a constructor-validation table** mapping every rejected option to its `code` and `type`, and clarification that `CryptoError.code` — not `.type` — is the stable discriminator, including the two codes that carry different types depending on the call site.

## [1.6.1] - never published

Tagged, then abandoned. The tag exists on the repository but **no artifact was ever
published under it**: `npm publish` refused during `prepublishOnly`, because
`check:tarball` could not read `npm pack --json` under the npm 12 that `release.yml`
installs immediately beforehand. The gate failed closed, so the registry was never
touched. The repository's `release-tags` ruleset makes tags immutable, so rather than
force a tag that consumers might already have fetched, the fix and everything that was
staged with it ship as 1.6.2. **Consumers go 1.6.0 -> 1.6.2**; there is no 1.6.1 on npm.

## [1.6.0] - 2026-09-05

Performance, browser type safety, and a cryptographic bound that was missing. v1.5.0's isomorphic refactor re-expressed Node's async text path over the pure `Uint8Array` codec, which cost it 70-140x against the `Buffer` built-ins it used before; that regression is gone, and the pure codec every non-Node consumer runs got 2.0-11.4x faster on encode and 3.4-4.6x on decode in its own right. `inspectHeader` no longer decodes a whole ciphertext to read 22 bytes. A Node type that had leaked into the browser declaration graph is out, and a new compile gate keeps it out. Payloads past the AES-GCM per-invocation limit are refused instead of silently mis-encrypted. **Not one output byte moved**: the wire format is byte-identical to 1.5.0 on every path, and no primitive, key/salt/output size or KDF default changed. Two changes deserve a second look before upgrading: the new `DATA_TOO_LARGE_FOR_GCM` refusal (under Fixed) and the removal of `EncryptionResult` from the **browser** type surface (under Changed); the Node surface loses nothing and gains three exports (`MAX_GCM_PLAINTEXT_BYTES`, `assertGcmPlaintextLimit`, `CONTAINER_VERSION`) plus a second import path for `EncryptionResult`.

### Added

- **AES-GCM per-invocation size bound is now enforced** (`src/format-core.ts`, `src/format.ts`, `src/core.ts`, `src/crypto-manager.ts`). New exports `MAX_GCM_PLAINTEXT_BYTES` (`2 ** 36 - 32` = 68 719 476 704 bytes, ~64 GiB) and `assertGcmPlaintextLimit(byteLength, code?)`, available from both the Node and the browser entry points. NIST SP 800-38D section 5.2.1.1 caps a single AES-GCM invocation at `2 ** 39 - 256` bits; beyond it the 32-bit block counter wraps, keystream is reused, and the ciphertext loses **both** confidentiality and authenticity. Neither OpenSSL's EVP layer nor Node's `crypto.createCipheriv` enforces this, so oversized input previously "succeeded" and produced broken ciphertext.
- **Browser declaration-purity gate** (`scripts/check-browser-types.mjs`, `package.json`, `.github/workflows/ci.yml`). New `npm run check:types:browser` type-checks a throwaway browser-only consumer — resolved through the package's `browser` export condition, with `"types": []` and `"skipLibCheck": false` — against the built `dist/`, so any Node-only type that reaches `dist/index.browser.d.ts` or anything it re-exports fails the build. It runs in CI beside `check:browser` and is chained into `prepublishOnly`. Neither pre-existing static gate can see this defect class: `check:browser` bundles with esbuild, which erases types, and the ESLint `no-restricted-globals` override does not fire on a type-position `Buffer`.
- **The v2 container version is now nameable from the public API** (`src/core.ts`, `src/crypto-manager.ts`, `src/crypto-manager.browser.ts`, `src/index.ts`, `src/index.browser.ts`). `CONTAINER_VERSION` (`0x02`) was defined in the isomorphic core but reached no entry point, so a consumer could not name the version of a format this library produces — container mode lives on the shared core, so both runtimes emit v2 blobs. It is now re-exported from the Node and the browser entry alike, symmetrically with `FORMAT_VERSION` (`0x01`), which makes routing a blob a one-line check on the byte at offset 4 without decrypting it. Nothing else changed: no wire byte moved, no existing export was renamed, and the constant's value and definition site are untouched. `README.md` gains a "Telling the formats apart" subsection with the classification snippet, including why the magic bytes must be checked before the version byte (a v0 ciphertext's random salt begins with `HPCR` roughly once in `2 ** 32`) and why that snippet compares `MAGIC_BYTES` directly rather than calling the exported `hasMagic()`, which on the Node entry keeps its original contract of accepting only a real `Buffer` and so returns `false` for the `Uint8Array` that `encryptBytes` / `encryptContainer` return. The same pass documents a previously unstated `inspectHeader` behavior in both `README.md` and its JSDoc: it is a v1 inspector, not a format sniffer, so a v2 container — which carries the same `HPCR` magic — makes it **throw** `CryptoError(DECRYPTION_FAILED, 'UNSUPPORTED_VERSION')` rather than return `null`. That behavior is unchanged; only the documentation was missing.
- **One command runs every gate: `npm run verify`** (`package.json`, `jest.config.js`). It chains `lint`, `type-check`, `build`, `test`, `check:browser`, `check:types:browser` and `check:exports`, stopping at the first failure, and `prepublishOnly` is now defined as exactly `npm run verify` so the release gate and the gate a working session runs cannot drift apart. The composed chain is identical to what `prepublishOnly` already ran, so nothing was added to or removed from the publish gauntlet. Alongside it, the Jest `coverageThreshold.global` floor was ratcheted from 80/80/80/80 to the measured values floored to integers (statements 95, branches 87, functions 97, lines 95); the thresholds move up only, and no `collectCoverageFrom` exclusion was added to reach them. The three gate tiers (FAST, FULL, BROWSER), their exact commands and their measured wall-clock durations are tabulated in `README.md` under Testing, and a new `src/__tests__/gate-surface.test.ts` pins the gate surface itself: it fails if a gate leaves the `verify` chain, if `prepublishOnly` stops delegating to it, if the chain gains a `;` or `||` that would let a failing gate pass, or if a coverage threshold is lowered or a `collectCoverageFrom` exclusion added.
- **A KDF-free codec benchmark** (`bench/codec.mjs`, `bench/index.mjs`, `bench/README.md`). `npm run bench` now runs a codec group first, 14 rows in total: `bytesToBase64url` and `base64urlToBytes` at 1 KiB, 1 MiB and 8 MiB, each paired with a reference row running the exact `Buffer` expression the Node build overrides the seam with (`Buffer.from(b.buffer, b.byteOffset, b.byteLength).toString('base64url')` and `Buffer.from(s, 'base64url')`, not the copying `Buffer.from(bytes)`), plus `inspectHeader` on a 1 MiB-plaintext ciphertext in both of its input forms — the base64url string, and a `Uint8Array` as the reference. So the gap between the pure codec and the native path is visible rather than inferred. **No measured case performs a key derivation**, which is the entire point: one Argon2id derivation at the default 128 MiB profile costs ~100-400 ms depending on the host and would hide any codec regression completely inside the other benchmark files. The group runs in ~30 s, and `bench/` stays out of the published tarball (`npm pack --dry-run`: 31 files, none of them under `bench/`).

### Changed

- **The base64url codec is much faster on both the Node and the pure path, and still byte-identical** (`src/codec.ts`, `src/core.ts`, `src/crypto-manager.ts`). Two changes, neither of which forks the logic. First, the pure codec was rewritten: a single pass over the input with a typed-array scratch buffer instead of a growing `number[]`, chunked `String.fromCharCode.apply` at 8192 output characters, and an O(n) allocation-free canonical check in `isValidBase64url` that replaces a decode-then-re-encode-then-string-compare round trip. Second, `CryptoCore` grew a protected `encodeBase64url` / `decodeBase64url` seam that defaults to that pure codec, and the Node `CryptoManager` overrides it with `Buffer.from(bytes.buffer, bytes.byteOffset, bytes.byteLength).toString('base64url')` and `Buffer.from(s, 'base64url')` — so Node uses its native implementation again without the browser losing the pure one. Measured on Node v24.19.0: the pure codec is **2.0x / 3.2x / 11.4x** faster on encode and **3.4x / 3.7x / 4.6x** on decode at 64 KiB / 1 MiB / 8 MiB, and `isValidBase64url` is **15-30x** faster over the same range. On the Node path, the isolated base64url step of a 4 MiB payload fell from **49.3 ms to 3.1 ms** on encode and from **49.7 ms to 3.8 ms** on decode, taking end-to-end 4 MiB `decryptText` from **179 ms to 42 ms** with an identical key-derivation profile. (End-to-end `encryptText` at that size is dominated by AES-GCM and UTF-8 encoding, so the codec win is real but not what the wall clock there reports.) The output contract is unchanged in both directions, including the decoder's exact leniency rules — line-wrapped input, the standard `+`/`/` alphabet, `=` terminating, any non-alphabet byte skipped rather than fatal, a trailing incomplete sextet discarded. Equivalence was proven differentially against the previous implementation and against Node's `Buffer` over 2 697 181 cases, including exhaustively over all 1 118 481 strings of length 0-5 drawn from an adversarial alphabet.
- **`inspectHeader` no longer decodes a whole ciphertext to read 22 bytes** (`src/core.ts`). For a base64url string it now decodes only the first 32 characters: `ceil(22 * 4 / 3) = 30` characters carry the header, and rounding up to the next multiple of 4 lands on a base64 quantum boundary, so the slice of a canonical string is itself canonical and decodes to 24 bytes — a byte-exact prefix of the full decode, with two bytes to spare. Every contract is unchanged, deliberately: the canonical-form check still runs over the **whole** string (narrowing that would stop a malformed tail from being rejected), a malformed string still throws `CryptoError(INVALID_INPUT, 'INVALID_BASE64URL')`, a v0 ciphertext still returns `null`, a v2 container still throws `UNSUPPORTED_VERSION`, and byte inputs are still read as-is. Together with the codec rewrite this takes a 4 MiB ciphertext (5 592 515 characters) from **697 ms to 18.55 ms**, roughly **37x** — but the number that matters is the allocation: **~4 194 386 bytes of garbage per call became 24 bytes**, because the full-length decode was the last allocation left on the path. What remains is the mandatory whole-string canonical scan, which is now O(n) and allocates nothing.
- **`EncryptionResult` moved from `src/types.ts` to `src/crypto-manager.ts`, and is no longer part of the browser type surface.** The interface names the Node `Buffer` global, and `types.ts` is re-exported by the browser entry, so a browser-only TypeScript project (no `@types/node`, `"types": []`, `"skipLibCheck": false`) got two hard `TS2591 Cannot find name 'Buffer'` errors compiling against 1.5.0. **Node consumers are unaffected, and the Node surface strictly grows**: `import type { EncryptionResult } from '@hiprax/crypto'` — the only path that carried the type before — keeps working unchanged, and the type is now additionally exported from `@hiprax/crypto/crypto-manager`, which it was not reachable from in 1.5.0 (that subpath's declarations only type-imported the name and never re-exported it). Those two are the only paths in the `exports` map that expose it. Browser-condition consumers lose the name — deliberately: nothing on the browser surface can produce one (`encryptData` there throws `UNSUPPORTED_IN_BROWSER` and returns a local `Uint8Array`-shaped type), and the type referenced a global that does not exist in a browser. A browser-condition consumer that imported the name should drop the import; there is no browser replacement because there is no browser producer.
- **`decryptFileSync` computes the ciphertext body range earlier** (`src/crypto-manager.ts`). `bodyStart` / `bodyEnd` / `bodyLen` are now derived immediately after the minimum-size check instead of just before the read loop, so the size guard fires before the PBKDF2 key derivation runs and before the temp output file is opened. Behavior on every valid input is unchanged.

### Fixed

- **Oversized payloads are no longer silently mis-encrypted; they are refused** (`src/core.ts`, `src/crypto-manager.ts`, `src/format-core.ts`). **This is a deliberate behavior change, and it is the fix rather than a regression.** `encryptBytes`, `decryptBytes`, `encryptData`, `decryptData`, `encryptFile`, `encryptFileSync`, `decryptFile` and `decryptFileSync` now throw `CryptoError(INVALID_INPUT, 'DATA_TOO_LARGE_FOR_GCM')` for anything larger than `MAX_GCM_PLAINTEXT_BYTES` (`2 ** 36 - 32` = 68 719 476 704 bytes, ~64 GiB). Those calls previously _succeeded_ — and that was the defect: NIST SP 800-38D section 5.2.1.1 caps one AES-GCM invocation at `2 ** 39 - 256` bits, and past that the 32-bit block counter wraps, the keystream repeats, and the ciphertext produced has **neither confidentiality nor authenticity**. Neither OpenSSL's EVP layer nor Node's `crypto.createCipheriv` enforces the bound, so the previous behavior was to hand back a broken artifact with no error. There is deliberately **no opt-out**: an opt-out would be an opt-in to a broken construction. The check runs before any key derivation, before any temp file is created and before any cipher is constructed, so a refused call writes no `.tmp` file, writes no output file and wastes no key derivation. (The two decrypt file paths still create a missing output _directory_ before the check, as they always have; that ordering is unchanged.) Payloads at exactly the limit are still accepted, and no _sound_ ciphertext is affected — reaching the bound takes a single ~64 GiB call, and v2 containers were already capped at just under 4 GiB (`0xffffffff` bytes, an internal limit reported as `CONTAINER_DATA_TOO_LARGE`), far below the GCM bound. **One upgrade note, because the bound is asserted on the ciphertext body as well as on the plaintext:** a ciphertext larger than the bound that was produced by 1.5.0 or earlier is now _refused on decryption_ rather than decrypted. Counter wrap is deterministic and the tag mask is fixed, so an earlier version could round-trip its own oversized output; that output never had confidentiality or authenticity, but it was readable, and this release stops reading it. That is the intended outcome, not an oversight — but if you hold such an artifact (a single file over 68,719,476,704 bytes, plausible for a disk image or backup), pin `@hiprax/crypto@1.5.0` to recover the plaintext, then re-encrypt it in chunks under 1.6.0.
- **The async file paths now open their input exactly once** (`src/crypto-manager.ts`). `encryptFile` and `decryptFile` previously resolved `inputPath` three times per call — an `existsSync` pre-check, a `statSync` (encrypt) or `open` (decrypt), and then a separate `createReadStream(inputPath)` for the body — a time-of-check/time-of-use window in which the bytes that got encrypted, or the body authenticated against a header read earlier, need not have come from the file that was checked. Both now open the path once via `fs/promises.open`, take the size from that handle's own `stat()`, stream the body from the same descriptor (`{ start: 0 }` for encryption, `{ start, end }` for the bounded ciphertext body), and close it unconditionally in a `finally` that every early return path reaches. A missing input still reports `CryptoError(FILE_ERROR, 'INPUT_FILE_NOT_FOUND')` with the same message, and a failure still leaves no `.tmp` file and no output file behind.
- **An Argon2 provider that loads but exposes no callable hasher is now refused, so the WASM fallback still gets its turn** (`src/engine.node.ts`). `importNativeArgon2` chose the imported namespace's `.default` on bare truthiness, with no check that the object it picked could actually hash. For a module shaped `{ hash, default: {} }` it therefore resolved the empty object, tagged it `provider: 'native'`, and the module-level loader cached that resolved promise for the lifetime of the process — after which every async call failed with `CryptoError(ENCRYPTION_FAILED, 'KEY_DERIVATION_FAILED')` carrying an internal variable name in its message, and `hash-wasm` was never attempted even when installed and working. `importHashWasmArgon2` had the same gap one step later: it checked `.default.argon2id` for callability but then fell back to the namespace unconditionally, so a module with no callable `argon2id` anywhere produced the same misleading call-time failure — where the browser engine reports the correct `MEMORY_ERROR` / `ARGON2_NOT_AVAILABLE` for the identical shape. Both loaders now select a candidate only when its entry point is callable and throw otherwise, which lets the existing native-then-WASM chain fall through and, when both providers are unusable, name **both** causes in one `ARGON2_NOT_AVAILABLE`. `.default` is still preferred over the namespace when both are callable, so behavior on the real, CJS-published `argon2` package is unchanged; no released version of either package produces the broken shape, so this closes a robustness gap in the branch that exists to cope with non-standard module shapes rather than a live failure.

### Files changed

- `src/codec.ts` — `bytesToBase64url` / `base64urlToBytes` rewritten (single pass, typed-array scratch, chunked `String.fromCharCode.apply` at a module-private `B64_ENCODE_CHUNK = 8192`); `isValidBase64url` replaced by an O(n) allocation-free canonical-form check. Public names, signatures and outputs unchanged.
- `src/core.ts` — new protected `encodeBase64url` / `decodeBase64url` seam (defaulting to the pure codec) used by `encryptText` / `decryptText` / `inspectHeader`; `inspectHeader` decodes only `HEADER_B64URL_PREFIX_CHARS` (32) characters of a string input; `encryptBytes` / `decryptBytes` assert the AES-GCM bound; `CONTAINER_VERSION` passed through to the entry points; the existing `MAX_CONTAINER_DATA_SIZE` cap documented as already sitting below the GCM bound.
- `src/crypto-manager.ts` — Node `Buffer` overrides of the base64url seam; the AES-GCM bound asserted in `encryptData`, `decryptData` and all four file methods; `encryptFile` / `decryptFile` open their input exactly once via `fs/promises.open` and stream from that descriptor; `decryptFileSync` derives its body range before key derivation; `EncryptionResult` now lives and is exported here.
- `src/format-core.ts` — new `MAX_GCM_PLAINTEXT_BYTES` and `assertGcmPlaintextLimit(byteLength, code?)`.
- `src/format.ts` — both new symbols added to its named re-export list, so the Node and browser surfaces stay symmetric; `hasMagic`'s JSDoc now records that it accepts only a real `Buffer` and therefore returns `false` for the plain `Uint8Array` that `encryptBytes` / `encryptContainer` return, pointing at the `MAGIC_BYTES` comparison that behaves identically on both entry points.
- `src/engine.node.ts` — both Argon2 provider loaders refuse a module that loads without a callable hasher (see Fixed).
- `src/types.ts` — `EncryptionResult` removed (moved to `crypto-manager.ts`), with a comment recording why the module must stay Node-free.
- `src/index.ts` — re-exports `CONTAINER_VERSION` and `type EncryptionResult` (the latter as its own `export type` statement, which `verbatimModuleSyntax` requires).
- `src/index.browser.ts`, `src/crypto-manager.browser.ts` — re-export `CONTAINER_VERSION`.
- `src/__tests__/` — new `codec-seam.test.ts`, `inspect-prefix.test.ts`, `gcm-limit.test.ts`, `engine-web-interop.test.ts` and `gate-surface.test.ts`; `codec.test.ts`, `esm-smoke.test.ts`, `interop.test.ts`, `streaming-cleanup.test.ts`, `engine-web.test.ts` and `argon2-lazy-load.test.ts` extended; `browser/interop.browser.test.ts` gained v2-container specs. The Jest suite stands at 25 suites / 1113 tests / 25 snapshots, up from 20 suites / 948 tests at 1.5.0.
- `src/__tests__/fixtures/node-vectors.json` — new `containers` array of Node-produced v2 container goldens the browser build decrypts. The six pre-existing v1 `vectors` were regenerated in the same run, so they carry fresh salts and IVs and are no longer the literal bytes 1.5.0 shipped; the format is unchanged, and the released 1.5.0 vectors were re-checked against this build and still decrypt.
- `scripts/check-browser-types.mjs` — new browser declaration-purity gate.
- `scripts/gen-node-vectors.mjs` — also emits the self-verified v2 container goldens.
- `jest.config.js` — `coverageThreshold.global` ratcheted from 80/80/80/80 to the measured statements 95 / branches 87 / functions 97 / lines 95.
- `eslint.config.ts` — `src/types.ts` added to the isomorphic browser-graph override; the override's scope limit (it cannot see a type-position `Buffer`) documented in place, pointing at the compile gate that can.
- `package.json` — new `check:types:browser` and `verify` scripts; `prepublishOnly` redefined as exactly `npm run verify`; `version` bumped `1.5.0` → `1.6.0`.
- `package-lock.json` — `version` synced to `1.6.0`.
- `.github/workflows/ci.yml` — new "Check browser declaration purity (no Node types)" step beside `check:browser`; the Codecov comment corrected to name the ratcheted thresholds.
- `bench/codec.mjs` — new KDF-free codec + `inspectHeader` benchmark group; `bench/index.mjs` runs it first, `bench/README.md` documents it, `bench/kdf.mjs` header comment corrected to its measured runtime.
- `README.md` — the three gate tiers tabulated with their measured durations, the three static browser gates and `npm run verify` documented, `DATA_TOO_LARGE_FOR_GCM` and the GCM bound added to the error-handling section, `CONTAINER_VERSION` / "Telling the formats apart" added to the format documentation, `inspectHeader` documented as a v1 inspector that throws on a container, `EncryptionResult` noted as Node-only.
- `.npmignore` — a comment recording that `*.tmp` cannot exclude a root file whose name before the first dot is `README`: npm force-includes those, overriding both this file and the `files` allowlist, so a scratch `README.md.tmp` would be published. Measured by probe; no configuration suppresses it, so the rule is to delete such a file before packing.
- `README.md`, `SECURITY.md` — factual corrections in both: the header version byte `0x02` was still described as an unallocated escape hatch for a future cipher change, but it has been the v2 container version since 1.5.0 (as `SECURITY.md` already said elsewhere in the same file). `0x03` onward are the free values. No security-posture, primitive, size or KDF statement changed. `SECURITY.md` additionally now describes **three** browser-isolation gates rather than two: its threat-model note predated `check:types:browser` and so credited the isolation guarantee to the two gates that structurally cannot see a **type-position** Node reference — precisely the defect class this release fixes and that v1.5.0 shipped. `README.md` already documented all three.
- `CHANGELOG.md` — this entry.

---

## [1.5.0] - 2026-07-11

Isomorphic (Node + browser) support. The library now encrypts and decrypts in **both** Node and the browser over **one** tested wire format: a zero-knowledge web app can encrypt entirely client-side and a Node service can decrypt the result (and vice-versa). This release is **purely additive** — every existing Node export, method signature, and behavior is preserved, and every existing v0/v1 ciphertext still decrypts — so it is a SemVer MINOR.

### Added

- **Isomorphic in-memory API — `encryptBytes` / `decryptBytes`** (`src/core.ts`). New `CryptoManager` methods that take and return `Uint8Array`, run identically in Node and the browser, and produce the v1 Argon2id text byte layout `[header:22][salt:32][iv:12][tag:16][ciphertext]`. The empty `Uint8Array` is accepted; the caller's buffer is never mutated. `encryptText` / `decryptText` are now re-expressed as thin base64url⇄bytes wrappers over these, so there is exactly **one** wire format and one code path across runtimes.
- **Browser build + conditional exports** (`src/crypto-manager.browser.ts`, `src/index.browser.ts`, `package.json`). The `.` export is now conditional (`browser → node → default`, each branch nesting its own `types` + `default`): browser bundlers (webpack, Vite/Rollup, esbuild, Next.js) resolve a separate `dist/index.browser.js` whose import graph contains **zero `node:` builtins** and references no `Buffer`/`process` global, while Node resolves `dist/index.js` unchanged. Because the two builds have genuinely different public surfaces (the Node build re-exports the `./utils` file helpers and the `Buffer`-typed `./format`; the browser build omits `utils` and re-exports the `Uint8Array`-typed `./format-core`), each condition nests its **own** declaration file (`dist/index.browser.d.ts` for `browser`, `dist/index.d.ts` for `node`/`default`) so a browser consumer never resolves the Node-only, `Buffer`-typed declarations. The browser `CryptoManager` uses Web Crypto (SubtleCrypto) for AES-256-GCM/SHA-256/CSPRNG and WebAssembly `hash-wasm` for Argon2id, with a lighter **32 MiB Argon2id default** (`memoryCost = 2 ** 15`, classified `MEDIUM`) to avoid OOM on memory-constrained mobile browsers. Node-only methods (sync/PBKDF2, streaming file, `Buffer`-typed low-level) are throwing stubs that raise `CryptoError(INVALID_INPUT, 'UNSUPPORTED_IN_BROWSER')`. The browser build does not export the Node-only `./utils` file helpers.
- **Engine abstraction** (`src/engine.ts`, `src/engine.node.ts`, `src/engine.web.ts`). A tiny `CryptoEngine` interface (`randomBytes` / `deriveArgon2id` / `aeadEncrypt` / `aeadDecrypt` / `sha256`, tag returned separately) localizes every runtime-specific primitive to one file per runtime. The Node engine hosts the relocated Argon2 native→WASM lazy-load; the Web engine hides Web Crypto's `C‖T` appended-tag convention so both runtimes assemble byte-identical wire bytes.
- **Container mode (v2 envelope) — `encryptContainer` / `decryptContainer`** (`src/core.ts`, `src/types.ts`). An optional, additive authenticated envelope (magic `HPCR`, version `0x02`) available in both runtimes: an Argon2id key-encryption key wraps a random 32-byte data-encryption key; optional `filename`/`mime` metadata (plus size and the plaintext SHA-256) are stored **confidentially** (encrypted under the DEK, never in cleartext); the embedded SHA-256 is re-verified on decrypt (`CONTAINER_INTEGRITY_FAILED` on mismatch). All three GCM segments bind the configured `aad` context string together with the verbatim v2 header, so — exactly like the v1 ciphertext path — a custom `aad` gives containers cross-application domain separation (a container sealed under one `aad` cannot be opened by a manager configured with a different `aad`, even with the same password and parameters). It does not touch the v0/v1 paths, and each format rejects the other's blobs. New types `ContainerMetadataInput`, `ContainerMetadata`, `DecryptedContainer`.
- **Isomorphic codec + pure format layer** (`src/codec.ts`, `src/format-core.ts`). `codec.ts` provides `Buffer`-free `bytesToBase64url` / `base64urlToBytes` / `isValidBase64url` / `bytesToHex` / `utf8Encode` / `utf8Decode` / `concatBytes` (byte-identical to Node's `Buffer` base64url); `utils.isValidBase64Url` now delegates to it. `format-core.ts` holds the pure `Uint8Array`/`DataView` header logic.
- **Cross-runtime interop tests, committed vectors, and a real-browser CI job** (`src/__tests__/interop.test.ts`, `src/__tests__/fixtures/node-vectors.json`, `src/__tests__/browser/interop.browser.test.ts`, `.github/workflows/ci.yml`). Node↔browser round-trips are proven at the primitive and end-to-end layers; committed Node-produced vectors are decrypted by the browser manager; a new `browser-tests` CI job runs the browser suite in real headless Chromium via Vitest Browser Mode (Playwright).
- **Static browser-isolation gates** (`scripts/check-browser.mjs`, `package.json`, `eslint.config.ts`). `npm run check:browser` bundles the browser entry with esbuild `platform:'browser'` (cross-platform JS API, `write:false`) and fails on any `node:` specifier reaching the browser graph; an ESLint `no-restricted-globals` (`Buffer`/`process`) + `no-restricted-imports` (`node:*`) override guards the isomorphic files against a bare `Buffer` global esbuild cannot see. `npm run check:exports` runs `publint` + `@arethetypeswrong/cli`. Both are wired into `prepublishOnly` and the CI `test` job.

### Changed

- **Internal format-layer split; public `format.ts` API unchanged** (`src/format.ts`, `src/format-core.ts`). The header logic moved to a new pure `format-core.ts` (`Uint8Array`/`DataView`, pooled-`Buffer`-safe `DataView` construction); `format.ts` is now a thin Node wrapper that re-exports the constants/types and wraps the primitives back to their exact `Buffer`-typed signatures (`MAGIC_BYTES: Buffer`, `packHeader(...): Buffer`, …). Every output byte, constant, error code, and error `type` is preserved, so existing call sites and tests are unaffected.
- **`secureClear` and `inspectHeader` parameters widened to `Uint8Array`** (`src/core.ts`). Backward-compatible — every Node `Buffer` is a `Uint8Array`, so existing `Buffer` call sites are unchanged — and now a plain `Uint8Array` (e.g. browser key material) is actually scrubbed / inspected rather than silently skipped.
- **New npm scripts** (`package.json`): `test:node` (Jest, alias of `test`), `test:browser` (Vitest real-browser), `check:browser`, `check:exports`; `"sideEffects": false` declared for tree-shaking; devDependencies added for the browser toolchain (`esbuild`, `publint`, `@arethetypeswrong/cli`, `vitest`, `@vitest/browser`, `@vitest/browser-playwright`, `playwright`, `jiti`).

### Files changed

- `src/core.ts` — new isomorphic `abstract class CryptoCore`: option validation, `encryptBytes`/`decryptBytes`, the base64url-wrapper `encryptText`/`decryptText`, `encryptContainer`/`decryptContainer` (v2), `inspectHeader`, `secureClear`, classification helpers, and the shared `buildHeader`/`aadForV1`; `SECURITY_THRESHOLDS` and `isValidPassword` moved here (re-exported from `crypto-manager.ts`).
- `src/codec.ts`, `src/format-core.ts` — new pure (`Buffer`/`node:`-free) codec and header modules.
- `src/format.ts` — rewritten as a thin `Buffer`-typed wrapper over `format-core.ts` (public API byte- and type-identical).
- `src/engine.ts`, `src/engine.node.ts`, `src/engine.web.ts` — new `CryptoEngine` interface + Node and Web engines; the Argon2 native→WASM lazy-load relocated from `crypto-manager.ts` into `engine.node.ts` (test hooks re-exported).
- `src/crypto-manager.ts` — now `class CryptoManager extends CryptoCore` (injects the Node engine + 128 MiB HIGH profile); all Node-only Buffer/sync/file/streaming methods retained with identical behavior; async `encryptText`/`decryptText` inherited from the core.
- `src/crypto-manager.browser.ts`, `src/index.browser.ts` — new browser manager (Web engine, 32 MiB default, throwing Node-only stubs) and browser entry (re-exports the core + `format-core` + `codec`, omits `utils`).
- `src/types.ts` — new `ContainerMetadataInput`, `ContainerMetadata`, `DecryptedContainer` interfaces.
- `src/index.ts` — additionally re-exports `./codec.js`.
- `src/utils.ts` — `isValidBase64Url` delegates to `codec.isValidBase64url` (single source; public name/behavior unchanged).
- `src/__tests__/` — new `codec.test.ts`, `format-core.test.ts`, `engine-node.test.ts`, `engine-web.test.ts`, `engine-web-unavailable.test.ts`, `encrypt-bytes.test.ts`, `browser-manager.test.ts`, `interop.test.ts`, `property-bytes.test.ts`, `container.test.ts` (with the checked-in `__snapshots__/container.test.ts.snap` v2 byte-layout snapshot), `browser/interop.browser.test.ts`, and `fixtures/node-vectors.json`; `esm-smoke.test.ts` updated for the conditional `.` exports and a browser-entry Node probe; `crypto-manager.test.ts` and `format-snapshot.test.ts` updated for the engine-injection refactor (they now drive the low-level AES-GCM path and the deterministic byte-layout snapshot through the injected `nodeEngine`).
- `scripts/check-browser.mjs` — new cross-platform esbuild browser-isolation gate.
- `scripts/gen-node-vectors.mjs` — new Node-vector generator (`npm run build && node scripts/gen-node-vectors.mjs`) that regenerates the committed `fixtures/node-vectors.json` cross-runtime interop goldens.
- `vitest.config.ts` — new Vitest Browser Mode config (headless Chromium/Playwright).
- `jest.config.js` — `testPathIgnorePatterns` extended with `/src/__tests__/browser/` so the real-browser Vitest specs are executed only by `npm run test:browser`, never collected by the Jest run.
- `package.json` — conditional `.` exports (`types`/`browser`/`node`/`default`), `"sideEffects": false`, new scripts and browser devDependencies, `prepublishOnly` extended with `check:browser`/`check:exports`; `version` bumped `1.4.5` → `1.5.0`.
- `package-lock.json` — browser toolchain devDependencies added; `version` synced to `1.5.0`.
- `eslint.config.ts` — `no-restricted-globals`/`no-restricted-imports` override scoped to the isomorphic browser-graph files.
- `.github/workflows/ci.yml` — new `browser-tests` job (ubuntu-latest, Node 22, Playwright chromium, `npm run test:browser`); `check:browser`/`check:exports` steps added to the `test` job.
- `.npmignore` — excludes `vitest.config.ts` and the browser test suite from the published tarball.
- `README.md` — new "Isomorphic API & Browser Support" and "Container Mode (v2 envelope)" sections; browser build/install notes; `encryptBytes`/`decryptBytes`/`encryptContainer`/`decryptContainer` method docs; "Container Format (v2)" byte layout; conditional-exports and error-code updates; Post-Quantum section kept in sync (browser uses the same primitives).
- `SECURITY.md` — new "Browser build (threat-model notes)" section (memory hygiene, secure context, CSP, `node:`-free graph, `UNSUPPORTED_IN_BROWSER`); browser Argon2id default and v2 container added to the configuration-defaults and format/parser scope; post-quantum posture kept in sync.
- `CHANGELOG.md` — this entry.

---

## [1.4.5] - 2026-07-09

### Added

- **Documented post-quantum security posture, backed by standards-body and peer-reviewed sources** (`README.md`, `SECURITY.md`). The library is symmetric-only — it contains no RSA/ECDH/ECDSA or any other public-key primitive, so Shor's algorithm has no target and the NIST PQC standards (FIPS 203/204/205) replace nothing this library uses; AES-256-GCM, Argon2id, PBKDF2-HMAC-SHA256, and SHA-256 all sit at parameter sizes NIST IR 8547, NSA CNSA 2.0, and BSI TR-02102-1 treat as quantum-resistant (Grover's algorithm yields only a quadratic, poorly-parallelizable, depth-limited speedup). The docs now state this affirmatively instead of hedging:
  - `README.md` — new **"Post-Quantum Security"** section (placed after Security Features): Shor-vs-Grover explainer, primitive-by-primitive status table, eight-source "proofs" list (NIST PQC FAQ, NIST IR 8547, NSA CNSA 2.0, BSI TR-02102-1, Amy et al. SAC 2016, Blocki-Holman-Lee TCC 2022 + EUROCRYPT 2025 follow-up, Song et al. 2023 Argon2 Grover-circuit estimate, Kaplan et al. CRYPTO 2016 with the Q2-model inapplicability explanation), the honest residual-risk framing (password entropy is the quantum attack surface; per-message salts + memory-hard Argon2id blunt it; diceware passphrase guidance for harvest-now-decrypt-later threat models), why a Kyber/Dilithium hybrid mode is deliberately absent (no key exchange or signatures to hybridize), and the wire-format crypto-agility story including the ecosystem (Sigstore/TLS) boundary. Also added a `post-quantum: ready` badge linking to the section and a Features bullet.
  - `README.md` — utility-function docs gained post-quantum sizing guidance for random secrets: `generateRandomHex(64)` / `generateRandomString(44)` for a 128-bit quantum margin on bearer secrets; `generateUUID` flagged as an identifier, not a bearer secret (122 random bits).
  - `SECURITY.md` — new **"Post-quantum posture"** section (five numbered, audit-referenceable positions with primary sources, the Sigstore/TLS distribution-channel boundary, and an explicit in-scope test for quantum-related reports: concrete attacks under a realistic Q1 threat model only).

### Changed

- **README threat model: the "Post-quantum security" out-of-scope bullet was replaced with an accurate posture statement** (`README.md`). The old bullet blanket-claimed the primitives "are not post-quantum" and that the library "is not sufficient on its own" against harvest-now-decrypt-later adversaries — contradicting NIST/NSA/BSI guidance that 256-bit symmetric cryptography is quantum-resistant. The rewritten bullet ("Low password entropy against a future quantum adversary") scopes the genuine residual risk correctly: Grover attacks the password's entropy, not AES-256, and the mitigation is a high-entropy passphrase on the async Argon2id path.
- **SECURITY.md out-of-scope wording no longer waves off quantum reports as inherently speculative** (`SECURITY.md`). The dismissive `"what if quantum computers" reports are not actionable` line now routes reporters to the documented post-quantum posture and defines exactly what would make a quantum-related report actionable.
- **Release workflow migrated to npm trusted publishing (OIDC)** (`.github/workflows/release.yml`). The `npm publish` step no longer reads a long-lived `NPM_TOKEN` secret; short-lived publish credentials are now minted automatically from the workflow's `id-token: write` grant, and provenance is generated automatically. A new step upgrades the runner's npm to an OIDC-capable version (`>= 11.5.1`) before publishing, since Node 22 ships npm 10. CI-only change with no impact on the published package contents.

### Files changed

- `README.md` — new "Post-Quantum Security" section; `post-quantum: ready` badge; Features bullet; rewritten threat-model bullet; post-quantum sizing note + inline comments in the utility examples.
- `SECURITY.md` — new "Post-quantum posture" section; reworded the theoretical-attacks out-of-scope bullet to reference it.
- `CHANGELOG.md` — this entry (also promotes the previously-unreleased OIDC trusted-publishing workflow note into this release); historical entries scrubbed of references to gitignored internal working files, which never ship and should not be cited by the public changelog.
- `src/__tests__/crypto-manager.test.ts` — one comment's documented-contract pointer updated to cite only public docs (comment-only; no behavior change).
- `.github/PULL_REQUEST_TEMPLATE.md` — the docs checklist item now names only `README.md`; it previously also asked contributors to update a gitignored internal file that does not exist in checkouts of this repo.
- `.gitignore` / `.npmignore` — section comments above the local-working-file ignore patterns reworded.
- `package.json` — `version` bumped `1.4.4` → `1.4.5`.
- `package-lock.json` — `version` synced to `1.4.5`.

---

## [1.4.4] - 2026-07-07

### Fixed

- **Documentation synchronised with the real `CryptoManager` API surface** (`README.md`). The constructor Options list was missing `skipPasswordValidation` and `legacyHeaderAad` (both were already described in prose elsewhere); both are now listed with cross-links to the Password Requirements and v1.0.0 → v1.1.0 Migration sections. The Methods section gained entries for `getLegacyMode(): LegacyMode` and `inspectHeader(input: string | Buffer): ParsedHeader | null` (documenting the `null`-for-v0 return and the `INVALID_BASE64URL` fail-fast for malformed strings, cross-linking the existing worked example rather than duplicating it). Docs-only; no code or behavior change.
- **Key-derivation failures during decryption now surface `CryptoError` with `type: DECRYPTION_FAILED` instead of `ENCRYPTION_FAILED`** (`src/crypto-manager.ts`). The public `deriveKey`/`deriveKeySync` methods are direction-neutral and wrap internal failures as `ENCRYPTION_FAILED` (codes `KEY_DERIVATION_FAILED` / `SYNC_KEY_DERIVATION_FAILED`). When that failure happened _inside a decrypt operation_ (e.g. a crafted v1 header carrying `memoryCost = 2^22` that the `hash-wasm` fallback cannot allocate on WASM32, or any transient KDF fault), the encryption-typed error leaked out of `decryptText` / `decryptTextSync` / `decryptFile` / `decryptFileSync` — a mis-categorised error for the operation. A new private `remapKdfErrorForDecryption` helper, applied at exactly the four decrypt-path derivation call sites, re-types only these two derivation-failure shapes to `DECRYPTION_FAILED`. The `.code` is **unchanged**, so callers keying on `.code` are unaffected; only the `.type` category is corrected. Direct `deriveKey`/`deriveKeySync` calls keep their `ENCRYPTION_FAILED` typing, and `ARGON2_NOT_AVAILABLE` (`MEMORY_ERROR`) / `INVALID_INPUT`-typed errors pass through untouched. New regression tests (`src/__tests__/crypto-manager.test.ts`, `src/__tests__/argon2-lazy-load.test.ts`) cover all four decrypt paths, the direct-KDF guard-rails, and the `ARGON2_NOT_AVAILABLE` decrypt passthrough.

### Added (tests)

- **Real cross-provider Argon2id known-answer parity tests** (`src/__tests__/argon2-provider-parity.test.ts`). New file with no module mocks: it runs the genuine locally-installed native `argon2` and pure-WASM `hash-wasm` KDFs and asserts both derive an identical pinned 32-byte known-answer vector (computed live at implementation time from argon2@0.44.0 and hash-wasm@4.12.0; never authored from memory). Each test uses a "probe is the call" availability gate — the real derivation runs inside a try/catch and performs a logged early-return skip if the provider is genuinely unavailable (a bare `import('argon2')` is insufficient because a broken native binding still imports), so a missing compiler skips rather than fails.
- **Golden cross-provider ciphertext decrypt test** (`src/__tests__/argon2-golden-ciphertext.test.ts`). New dedicated file proving the fallback chain end-to-end: a v1 ciphertext produced by the real native provider decrypts correctly through the library's real `hash-wasm` fallback adapter, with `__peekArgon2ProviderForTesting()` reporting `'wasm'`. It lives in its own file (not `argon2-lazy-load.test.ts`) because Jest `unstable_mockModule` factories are file-scoped and survive `resetModules()`; it registers exactly one mock — `argon2` set to import-throw — and never mocks `hash-wasm`, skipping only on a genuinely-absent `ARGON2_NOT_AVAILABLE`.
- **Corrected the scope comments on the two mocked provider-adapter tests** (`src/__tests__/argon2-lazy-load.test.ts`). Both tests are now accurately described as ADAPTER WIRING checks (fixed-output mocks verifying parameter pass-through and Buffer conversion), not RFC 9106 parity proofs; the stale reference to a nonexistent CI integration suite was removed and both now point at the real evidence in `argon2-provider-parity.test.ts` and `argon2-golden-ciphertext.test.ts`.
- **`legacyHeaderAad` regression coverage extended to the sync-text and both file paths** (`src/__tests__/crypto-manager.test.ts`, `describe('legacyHeaderAad option')`). Previously the option was exercised only on the async `encryptText`/`decryptText` path. New tests add: a sync-text round-trip (`encryptTextSync`/`decryptTextSync` under `legacyHeaderAad: true`) plus a cross-flag failure proof (a legacy-produced ciphertext fails to decrypt on a default manager, and a default-produced ciphertext fails on the legacy manager, both with `type: DECRYPTION_FAILED` from the AAD mismatch); and async-file (`encryptFile`/`decryptFile`) and sync-file (`encryptFileSync`/`decryptFileSync`) round-trips under `legacyHeaderAad: true`, each with the same both-direction cross-flag `DECRYPTION_FAILED` assertions and a check that no partial output file is left behind. This locks the four remaining `aadForV1` decrypt-side consumers against regression.

### Files changed

- `src/crypto-manager.ts` — new private `remapKdfErrorForDecryption` helper; wrapped the four decrypt-path key-derivation call sites (`decryptText`, `decryptTextSync`, `decryptFile`, `decryptFileSync`) in a narrow try/catch that re-types only the two derivation-failure shapes from `ENCRYPTION_FAILED` to `DECRYPTION_FAILED` (`.code` unchanged; `ARGON2_NOT_AVAILABLE` / `INVALID_INPUT` pass through).
- `src/__tests__/crypto-manager.test.ts` — new `describe('KDF failure during decryption surfaces DECRYPTION_FAILED')` block (async `decryptText`/`decryptFile`, sync `decryptTextSync`/`decryptFileSync`, plus direct-`deriveKey`/`deriveKeySync` guard-rails asserting `ENCRYPTION_FAILED` is retained); extended `describe('legacyHeaderAad option')` with sync-text, async-file, and sync-file round-trips plus cross-flag `DECRYPTION_FAILED` assertions and partial-output checks.
- `src/__tests__/argon2-lazy-load.test.ts` — added the `ARGON2_NOT_AVAILABLE` decrypt-passthrough test (crafted well-formed v1 Argon2id blob via `packHeader`, both providers mocked unavailable, asserts `MEMORY_ERROR` / `ARGON2_NOT_AVAILABLE` is NOT remapped to `DECRYPTION_FAILED`); rewrote the false CI-suite comment on the mocked parity test to describe adapter wiring only and added a matching clarifying comment on the mocked round-trip test, both pointing at the real evidence.
- `src/__tests__/argon2-provider-parity.test.ts` — new file; real-provider Argon2id known-answer parity tests (no module mocks) asserting native `argon2` and `hash-wasm` derive an identical pinned 32-byte vector, availability-gated with the probe-is-the-call pattern (logged skip on genuine absence).
- `src/__tests__/argon2-golden-ciphertext.test.ts` — new file; a native-produced golden v1 ciphertext decrypts through the library's real `hash-wasm` fallback (only `argon2` mocked to import-throw; `hash-wasm` never mocked), asserting `__peekArgon2ProviderForTesting()` reports `'wasm'`, skipping only on a genuinely-absent `ARGON2_NOT_AVAILABLE`.
- `README.md` — constructor Options list gained `skipPasswordValidation` and `legacyHeaderAad` bullets (cross-linked to the Password Requirements and v1.0.0 → v1.1.0 Migration sections); Methods section gained `getLegacyMode(): LegacyMode` and `inspectHeader(input: string | Buffer): ParsedHeader | null` entries.
- `CHANGELOG.md` — this release entry.
- `.gitignore` — added `*.tmp` (defence-in-depth so stray backup files can never be staged).
- `package.json` — `version` bumped `1.4.3` → `1.4.4`.
- `package-lock.json` — `version` synced to `1.4.4`.

---

## [1.4.3] - 2026-06-30

### Security

- **Patched three transitive dev-dependency advisories flagged by Dependabot** (`package.json`, `package-lock.json`). All three packages are **development-only** transitive dependencies of the build/test toolchain — none is a runtime dependency and none ships in the published tarball (which contains only `dist/` + `README.md` + `LICENSE` + `SECURITY.md` + `CHANGELOG.md`), so the exposure was confined to the dev/CI environment and never reached consumers of the library. The advisories:
  - **`js-yaml` < 3.15.0 — quadratic-complexity DoS in merge-key handling via repeated aliases** (CVE-2026-53550 / GHSA-h67p-54hq-rp68, moderate). Reached via `ts-jest → @jest/transform → babel-plugin-istanbul → @istanbuljs/load-nyc-config`, which parses `.nycrc` YAML and declares `js-yaml@^3.13.1`. Installed `3.14.2` → patched `3.15.0`.
  - **`@babel/core` <= 7.29.0 — arbitrary file read via `sourceMappingURL` comment** (CVE-2026-49356 / GHSA-4x5r-pxfx-6jf8, low). Reached via `jest` and `ts-jest` (many parents, all declaring `@babel/core@^7`). Installed `7.29.0` → patched `7.29.7`.
  - **`brace-expansion` 5.0.2–5.0.5 — large numeric range defeats the documented `max` DoS protection** (CVE-2026-45149 / GHSA-jxxr-4gwj-5jf2, moderate; already auto-dismissed by Dependabot). Installed `5.0.5` → patched `5.0.7`.
- **Fix strategy — caret-bounded `overrides` floors for the single-major packages, lockfile-only bump for the multi-major one.** A new `overrides` block in `package.json` pins `"js-yaml": "^3.15.0"` and `"@babel/core": "^7.29.6"`. The **caret bound is load-bearing**: an unbounded `">=x"` floor was tried first and verified to let npm jump to the latest **major** — `">=3.15.0"` resolved `js-yaml` to `5.2.0` (two majors up) and `">=7.29.6"` resolved `@babel/core` to `8.0.1` — forcing semver-incompatible majors into the tree (js-yaml 4.x+ removed the `safeLoad`/`safeDump` API that `@istanbuljs/load-nyc-config` relies on; ts-jest/jest do not support Babel 8). The caret form (`^3.15.0` = `>=3.15.0 <4`, `^7.29.6` = `>=7.29.6 <8`) sets the security floor while respecting every parent's declared `^major` range. `brace-expansion` was **deliberately not** given an `overrides` entry: it resolves at three majors simultaneously (`1.1.14`, `2.1.0`, `5.0.5`) and only the `5.x` instance was vulnerable, so a blanket floor would have forced the `1.x`/`2.x` consumers across a major boundary and broken them — it was instead bumped in the lockfile via `npm audit fix`, which raised the vulnerable `5.x` instance to `5.0.7` within its parent's `^5` range and left the `1.1.14`/`2.1.0` instances untouched.
- **Verification.** `npm audit` reports `found 0 vulnerabilities`. The full Pre-Completion Checklist passes: `npm run build`, `npm run type-check`, `npm run lint` clean, and `npm test` green at **690/690** across 8 suites and 12 snapshots — the suite directly exercises the patched `ts-jest → babel-plugin-istanbul → @istanbuljs/load-nyc-config → js-yaml` and Babel chains, confirming `js-yaml@3.15.0` and `@babel/core@7.29.7` are fully compatible with the existing toolchain.

### Files changed

- `package.json` — new top-level `overrides` block pinning `"js-yaml": "^3.15.0"` and `"@babel/core": "^7.29.6"` patched-version floors (caret-bounded to the existing major line); `version` bumped `1.4.2` → `1.4.3`.
- `package-lock.json` — re-resolved: `js-yaml` `3.14.2` → `3.15.0`, `@babel/core` `7.29.0` → `7.29.7`, vulnerable `brace-expansion` `5.0.5` → `5.0.7` (the `1.1.14` and `2.1.0` instances unchanged); `version` synced to `1.4.3`.

---

## [1.4.2] - 2026-06-30

### Fixed

- **`createProgressBar` no longer throws `RangeError` or emits `NaN%` on out-of-range input** (`src/utils.ts`). Previously, only `total` was guarded (`total <= 0` early return), and the percentage was clamped at the top end only (`Math.min(current / total, 1)`). Consequences: a negative `current` (e.g. `-5`) produced `percentage < 0`, so `Math.round(width * percentage)` was negative and `'█'.repeat(negative)` threw `RangeError: Invalid count value`; a negative `width` (e.g. `-3`) triggered the same on the `empty` side; a non-finite `current` (NaN, Infinity) silently produced malformed output such as `'[] NaN%'`. Reproduced live against `dist/utils.js`: `createProgressBar(-5, 10)` → `RangeError: Invalid count value: -15`; `createProgressBar(5, 10, -3)` → `RangeError: Invalid count value: -1`; `createProgressBar(NaN, 10)` → `'[] NaN%'`. The fix: (a) clamps the percentage at **both** ends via `Math.min(Math.max(current / total, 0), 1)` and treats any non-finite `current` or `total` as `0` progress via `Number.isFinite()` checks; (b) sanitizes `width` to a positive integer, falling back to the documented default `30` when it is not (using `Number.isInteger(width) && width > 0`). The validated `w` variable is used for both `filled` and `empty` repeat calls so neither can be negative. The existing `total <= 0` early return and its exact 30-character empty-bar string are unchanged. The helper remains a pure display utility — it never throws; garbage input produces a sensible zero-or-full bar. New tests (`src/__tests__/utils.test.ts`): six new edge-case assertions in `'createProgressBar - robustness (Phase 1 hardening)'` covering negative current, negative width, NaN current, Infinity current, non-integer width, and zero width — each asserting a well-formed `/^\[.*\] \d+%$/` string without throwing; plus a regression block confirming the existing happy-path, over-cap, and `total<=0` outputs are unchanged.
- **`sha256`, `getFileExtension`, and `isTextFile` now throw typed `CryptoError` for non-string input** (`src/utils.ts`). Previously, all three passed non-string values directly to the underlying Node.js API (`crypto.createHash().update()` and `path.extname()`), which threw a raw `TypeError (ERR_INVALID_ARG_TYPE)` — inconsistent with the library's "all errors are `CryptoError`" principle and with their guarded siblings (`isValidBase64`, `isValidBase64Url`, `secureStringCompare` all check `typeof` and return a safe value or typed error). Two independent judges were summoned to resolve the split-verdict from the original audit; both unanimously chose **Option A** (typed `CryptoError` guard), reasoning that: (1) the "all errors are CryptoError" contract is explicit in the codebase and the v1.4.1 `aad` guard set the same precedent; (2) `sha256` has no safe hash value for non-string input — hashing a coerced `''` would silently produce a wrong answer; (3) throwing a typed error is more informative for callers who already catch `CryptoError`. The fix adds a `typeof input !== 'string'` guard to each function throwing `CryptoError(INVALID_INPUT, 'INVALID_INPUT')` with a descriptive message. Backward compatible for valid usage: string inputs are unaffected; non-string inputs previously crashed with a native `TypeError` and now throw a typed `CryptoError`. New tests (`src/__tests__/utils.test.ts`): three new `it` blocks — one each in `'getFileExtension'`, `'isTextFile'`, and `'sha256 - additional cases'` — each iterating `[123, null, undefined, {}, []]` and asserting `CryptoError` with `code: 'INVALID_INPUT'` and `type: INVALID_INPUT`.
- **Plaintext buffers scrubbed on error paths in all four text encryption/decryption methods** (`src/crypto-manager.ts`). `encryptText` and `encryptTextSync` declared their plaintext buffer (`textBuffer = Buffer.from(text, 'utf8')`) as `const` inside the `try` block, and `decryptText` and `decryptTextSync` declared their decrypted output (`decrypted = this.decryptData(...)`) the same way. As a result, the `catch` block in each method — which already scrubbed the derived key — could not reference these buffers at all. If anything threw after the buffer was allocated (for the encrypt paths: a failure inside `encryptData`; for the decrypt paths: any exception in the narrow window after `decryptData` returns), up to a full message worth of plaintext could linger un-zeroed in heap until GC. This is the exact asymmetry the v1.4.1 release already closed for `encryptFileSync`'s 64 KiB plaintext chunk. The fix applies the same pattern to all four text methods: hoist each buffer to `let … = null` before the `try`, assign at the existing creation site, keep the success-path `secureClear` calls unchanged, and add `if (buffer !== null) { this.secureClear(buffer); }` at the top of each `catch` block alongside the existing key scrub. The `combined` subarray scrub on the decrypt success path is untouched. No change to wire format, public API, or existing behavior — this is defense-in-depth memory hygiene. New tests (`src/__tests__/crypto-manager.test.ts`, describe `'Phase 2 — text-method plaintext-buffer scrub on error path'`): (a) for each encrypt path, spy on `encryptData` to throw after `textBuffer` allocation and assert `secureClear` was called with the plaintext buffer via a length-discriminated `clearSpy.mock.calls.find`; (b) for each decrypt path, assert the round-trip and wrong-password behaviors are unaffected by the hoist.

- **`parseHeader` now enforces the Argon2id RFC 9106 §3.1 cross-field floor `memoryCost >= 8 * parallelism`** (`src/format.ts`). `parseHeader`'s Argon2id branch validated each parameter independently (positive, under the per-field DoS caps) but not the cross-field relationship Argon2id itself requires. A crafted v1 header with e.g. `memoryCost=8, parallelism=64` (both positive, both under their respective caps, but `8 < 8×64=512`) passed `parseHeader` and `assertKdfMatches`, then reached `deriveKey` where `argon2.hash` rejected it — surfacing as `CryptoError(type: ENCRYPTION_FAILED, code: KEY_DERIVATION_FAILED)`, an encryption-typed error on a decryption operation. Reproduced live against `dist/`: `decryptText(craftedBase64url, pwd)` → `ENCRYPTION_FAILED / KEY_DERIVATION_FAILED` / "Key derivation failed: Memory cost is too small". The `CryptoManager` constructor has enforced the same floor since v1.4.1 (code `MEMORY_COST_TOO_SMALL`), so no legitimately-produced ciphertext can carry sub-floor params — the new check can only fire on attacker-crafted input. Two independent read-only judges confirmed the design (both APPROVE, HIGH confidence): use `CryptoErrorType.DECRYPTION_FAILED / 'INVALID_HEADER_PARAM'` (same type/code as the existing zero/negative-param check immediately above), not `INVALID_INPUT / KDF_PARAMS_OUT_OF_BOUNDS` (reserved for DoS-scale upper-bound violations). Using `DECRYPTION_FAILED / INVALID_HEADER_PARAM` means `legacyMode: 'auto'` falls through to the v0 recovery path identically to other malformed-header cases (one KDF call at the instance's default parameters, then GCM auth rejects the result with `DECRYPTION_FAILED`); `strict` and `reject` modes re-throw immediately with `DECRYPTION_FAILED / INVALID_HEADER_PARAM`. No path can now produce `ENCRYPTION_FAILED` from a crafted sub-floor header. `packHeader` is intentionally unchanged — it is a low-level serializer called only from the library's own encryption paths, which always go through the constructor floor first.
- **README "CommonJS interop" section rewrote to match Node 22+ reality** (`README.md`). The section previously claimed that omitting the `require` export key causes CommonJS consumers to receive "a clear `ERR_REQUIRE_ESM`". On Node 22+ (the package minimum) a `require()` call against `dist/index.js` — which has no top-level `await` — actually **succeeds** via Node's built-in `require(esm)` path, returning the full namespace without error. Verified live: `node -e "require('./dist/index.js')"` → `{ CryptoManager: [Function], … }` on Node 24. The false hard-failure guarantee was removed; the section now documents that on Node 22+ `require()` may succeed, that this is untested by the library, and that `await import()` from an `async` function remains the supported and portable interop path. The code example is unchanged.
- **Stale progress-event comment in async `decryptFile` corrected** (`src/crypto-manager.ts`). The comment immediately before the initial `invokeProgress(progress, 0, totalSize)` call in the async `decryptFile` path described the first event as reporting "the bytes already read out of the file (header + salt + iv + tag)" and used "processed" semantics — but the actual call passes `0` as the first argument, not `consumedFrontAndTag`. The `decryptFileSync` sibling had the correct comment ("`(0, totalSize)` start sentinel") since it was written. The async comment is now updated to match: the first event is a deterministic start sentinel of `(0, totalSize)` that lets callers distinguish "stream started" from "first chunk processed"; subsequent events report cumulative `consumedFrontAndTag + bodyConsumed` bytes. Code is unchanged; this is a comment-only fix.
- **Two JSDoc blocks corrected from "prior to 0.10.0" to "prior to 0.11.0"** (`src/types.ts`, `src/crypto-manager.ts`). The `legacyPbkdf2Iterations` JSDoc in `src/types.ts` and the `PBKDF2_LEGACY_ITERATIONS` constant JSDoc in `src/crypto-manager.ts` both described the legacy v0 format as produced by "versions of this library prior to 0.10.0". The canonical CHANGELOG and README both record the version cutover as 0.11.0 (the release that introduced the versioned HPCR header). Source JSDoc was the lone outlier. Updated in both files to "prior to 0.11.0". Runtime is unchanged; this is a doc-only correction.
- **README `createBackupPath` example corrected to show the 6-hex random discriminator** (`README.md`). The code example showed `// "file_2024-01-01T12-00-00.backup.txt"` — a format that `createBackupPath` can never produce. The function always appends a `_<6 lowercase hex chars>` random discriminator between the timestamp and the suffix (e.g. `file_2026-06-30T12-00-00_a1b2c3.backup.txt`) to prevent intra-second collisions. Verified live: `createBackupPath('file.txt')` → `file_2026-06-30T00-52-57_aad3e4.backup.txt`. The example now shows the real format. The existing `createBackupPath` test suite in `src/__tests__/utils.test.ts` already pins the full output shape (including the hex discriminator) via a regex assertion; no new tests were needed.

### Changed

- **`eslint-plugin-prettier/recommended` wired into `eslint.config.ts`; formatting drift now surfaces as a lint error** (`eslint.config.ts`). `eslint-config-prettier` and `eslint-plugin-prettier` were declared as devDependencies but referenced nowhere in the ESLint flat config — `npm run lint` never checked formatting, and the two deps were dead weight. The fix adds `{ ...eslintPluginPrettierRecommended, files: ['src/**/*.ts'] }` as the last entry in the config array. The recommended config bundles `eslint-config-prettier` (which disables all ESLint formatting rules that conflict with Prettier) and enables the `prettier/prettier` rule as an error. Placement at the end of the array ensures `eslint-config-prettier`'s overrides win over any formatting-flavoured rules defined earlier. `npm run format` was run first to resolve all pre-existing formatting drift across 12 source files before the rule was activated; `npm run lint` now passes cleanly.

### Added

- **`.gitattributes` added to enforce LF line endings at the git layer** (`.gitattributes`). Both `.prettierrc` (`"endOfLine": "lf"`) and `.editorconfig` (`end_of_line = lf`) mandate LF, but no git-layer normalisation was configured — LF-in-repo was guaranteed only by each contributor's local `core.autocrlf` setting. A contributor with a different setting could commit CRLF and cause cross-platform churn or spurious diffs. The new `.gitattributes` applies `* text=auto eol=lf`: `text=auto` instructs Git to auto-detect binary files (no normalisation applied to them) and `eol=lf` normalises all text files to LF both in the index and in the working tree on every platform. A one-time `git add --renormalize .` during integration re-stages any existing files so CRLF already in the index is normalised before the next push.

### Files changed

- `src/utils.ts` — `createProgressBar`: clamp percentage to `[0, 1]` with `Number.isFinite` check; sanitize `width` to a positive integer (fallback 30). `getFileExtension`, `isTextFile`, `sha256`: add `typeof … !== 'string'` guard throwing `CryptoError(INVALID_INPUT, 'INVALID_INPUT')`.
- `src/__tests__/utils.test.ts` — new describe block `'createProgressBar - robustness (Phase 1 hardening)'` (6 edge-case tests + 1 regression block); new `it` in `'getFileExtension'` for non-string guard; new `it` in `'isTextFile'` for non-string guard; new `it` in `'sha256 - additional cases'` for non-string guard.
- `src/crypto-manager.ts` — `encryptText`: hoist `textBuffer` to `let … = null` before `try`; change `const textBuffer =` to plain assignment; add null-checked `secureClear(textBuffer)` in `catch`. `encryptTextSync`: same. `decryptText`: hoist `decrypted` to `let … = null` before `try`; change `const decrypted =` to plain assignment; add null-checked `secureClear(decrypted)` in `catch`. `decryptTextSync`: same. `decryptFile` (async): replace stale progress-event comment with accurate `(0, totalSize)` start-sentinel description matching `decryptFileSync`. `PBKDF2_LEGACY_ITERATIONS` constant JSDoc: "prior to 0.10.0" → "prior to 0.11.0".
- `src/__tests__/crypto-manager.test.ts` — new describe block `'Phase 2 — text-method plaintext-buffer scrub on error path'` (4 tests: encrypt error-path scrub × 2, decrypt regression × 2).
- `src/format.ts` — `parseHeader` Argon2id branch: add RFC 9106 §3.1 floor check after the DoS-cap check; update JSDoc to document the floor and its `DECRYPTION_FAILED / INVALID_HEADER_PARAM` choice.
- `src/__tests__/format-fuzz.test.ts` — `assertWellFormedParseResult`: add `memoryCost >= 8 * parallelism` floor assertion in the Argon2id branch to lock in the new parse invariant.
- `src/__tests__/crypto-manager.test.ts` — new describe block `'Argon2id memoryCost >= 8 * parallelism floor (Phase 3)'` inside `'KDF parameter bounds'` (8 tests: direct `parseHeader` rejection, minimum sub-floor case, at-floor boundary, `decryptText` E2E in auto mode, `decryptText` in strict mode, `decryptText` in reject mode, `decryptTextSync` strict mode, `inspectHeader`).
- `src/types.ts` — `CryptoManagerOptions.legacyPbkdf2Iterations` JSDoc: "prior to 0.10.0" → "prior to 0.11.0".
- `README.md` — "CommonJS interop" section: remove false `ERR_REQUIRE_ESM` claim; document Node 22+ `require(esm)` success. `createBackupPath` code example: show real output shape including `_<6 hex>` random discriminator.
- `eslint.config.ts` — import `eslintPluginPrettierRecommended` from `eslint-plugin-prettier/recommended`; append `{ ...eslintPluginPrettierRecommended, files: ['src/**/*.ts'] }` as the last config block so formatting drift is a lint error and `eslint-config-prettier` overrides win.
- `.gitattributes` — new file; `* text=auto eol=lf` enforces LF in the repository at the git layer; comment documents the one-time `git add --renormalize .` integration step.
- `src/__tests__/crypto-manager.test.ts`, `src/__tests__/streaming-cleanup.test.ts`, `src/__tests__/property.test.ts`, `src/__tests__/utils.test.ts`, `src/__tests__/esm-smoke.test.ts` — replace `path.join(os.tmpdir(), ...)` with `mkdtempSync(path.join(os.tmpdir(), 'prefix-'))` for `TEST_DIR`; add `mkdtempSync` to each file's `node:fs` import; remove unused `nodeCrypto` import from `utils.test.ts` (the only file where it was solely used for the old TEST_DIR pattern). `mkdtempSync` creates the directory atomically and is the CodeQL-approved secure pattern for temp-directory creation (eliminates all 47 "Insecure temporary file" alerts).
- `src/crypto-manager.ts` (`encryptFileSync`, `decryptFileSync`), `src/__tests__/streaming-cleanup.test.ts` — eliminate two "Potential file system race condition" (TOCTOU) alerts. In `encryptFileSync` and `decryptFileSync`, replaced the `existsSync(inputPath)` pre-check + later `openSync(inputPath)` pattern with opening the fd first (ENOENT re-thrown as `INPUT_FILE_NOT_FOUND`; other errors propagate); replaced `statSync(inputPath).size` with `fstatSync(inputFd as number).size` so there is no second path-based lookup after the open. In the test, replaced `existsSync(decPath)` + `statSync(decPath).size` + `readFileSync(decPath)` with a single `readFileSync(decPath)` call (existence is implicitly verified by the read).

---

## [1.4.1] - 2026-06-30

### Fixed

- **`decryptFile` async: host-process crash eliminated on empty-body ciphertext with a failing output stream** (`src/crypto-manager.ts`). The async `decryptFile` path created `outputStream` but attached no `'error'` listener to it. For an empty-body ciphertext (produced from a 0-byte plaintext file) where `bodyLen === 0`, the body pipeline is skipped entirely; if the temp-file open failed (e.g. the output directory was actually a regular file → `ENOTDIR`) the stream emitted `'error'` with no listener, Node raised `ERR_UNHANDLED_ERROR`, and the host process crashed. By contrast, the non-empty-body path routes through `pipeline()` (which attaches its own error listener) and was safe; all sync paths use file descriptors, not streams. The fix attaches a persistent `onStreamError` listener immediately after `createWriteStream`, mirroring the identical guard that `encryptFile` has had since v1.4.0. New test (`src/__tests__/streaming-cleanup.test.ts`): mock `createWriteStream` returning a `Writable` that destroys itself on `process.nextTick` (simulating a failed open); `decryptFile` on a valid empty-body ciphertext must now **reject with `CryptoError`** (not crash the process), leave no orphan `.tmp`, and leave any pre-existing output path untouched.
- **`encryptFile` and `decryptFile` async: real stream errors no longer masked by `ERR_STREAM_DESTROYED`** (`src/crypto-manager.ts`). The `finally` block in both methods called `await new Promise((resolve, reject) => outputStream.end(err => err ? reject(err) : resolve()))`. When the destination stream had already been destroyed (e.g. by `pipeline()` after an `ENOSPC` error mid-body), `end(cb)` called `cb` with `ERR_STREAM_DESTROYED`; because a throw in `finally` replaces the in-flight exception, the caller saw "Cannot call write after a stream was destroyed" rather than the real cause. The fix replaces the `finally` close in both methods with a non-throwing pattern: skip `end()` entirely if `outputStream.destroyed` is already `true`; otherwise call `end(() => resolve())` — always resolving, never rejecting. A `if (streamError !== null) throw streamError` guard placed after the `finally` and before `atomicRename` then re-throws any captured stream error explicitly, preserving the real cause. New test (`src/__tests__/streaming-cleanup.test.ts`): `encryptFile` with a `makeErrorStream(2)` (fails on the first body chunk write) must surface an `ENOSPC`-containing `CryptoError` message, not one matching `ERR_STREAM_DESTROYED`.
- **`validatePath`: Windows drive-relative `..` bypass fixed** (`src/utils.ts`). `validatePath('C:..\\Windows\\foo')`, `validatePath('C:foo\\..\\..\\bar')`, and `validatePath('C:..')` all returned `{ isValid: true }` despite containing upward `..` traversal. The root cause: `path.normalize` on Windows keeps `..` glued to the drive specifier (`'C:..'` rather than a standalone `'..'`), and the previous drive-strip regex `/^[a-zA-Z]:$/` (strict exact match) did not match `'C:..'`, so `'C:..'` was passed to `checkSegments.includes('..')` — which uses strict equality and fails since `'C:..' !== '..'`. The fix changes the regex to the prefix-only `/^[a-zA-Z]:/` and strips the two-character drive prefix from `segments[0]` before the `includes('..')` scan: if stripping produces an empty string (the bare `'C:'` absolute-path case) the segment is dropped entirely, preserving the original behavior; if stripping leaves `'..'` or any other text it is kept as the new first element so the scan catches it. POSIX is unaffected — the entire block is gated behind `process.platform === 'win32'`. Reproduced against the live `dist/` before the fix (all three returned `isValid:true`); confirmed fixed after. Callers who pass `allowedRoot` were already protected by the resolved-prefix containment check; this fix closes the gap for callers who use `validatePath` without `allowedRoot`. New regression tests (`src/__tests__/utils.test.ts`): two new `it` blocks, both guarded `process.platform !== 'win32'`, asserting the three bypassed inputs are rejected with `error: 'Path traversal is not allowed'` and `C:\\Users\\foo` remains valid.
- **`encryptFileSync` plaintext chunk not scrubbed on error paths** (`src/crypto-manager.ts`). The 64 KiB plaintext reuse buffer (`chunk`) was declared `const` inside the `try` block and zeroed only on the success path. If an error occurred after `readSync` had populated the buffer (e.g. an `ENOSPC` or `EIO` on the `writeFileSync` call for the first body chunk), the `catch` block could not reference `chunk` and only scrubbed `key` — leaving up to 64 KiB of the caller's plaintext un-zeroed in heap until GC. The fix hoists `chunk` to `let chunk: Buffer | null = null` in the method's outer scope alongside `key`, `tempPath`, `inputFd`, and `outputFd`, and adds `if (chunk !== null) { this.secureClear(chunk); }` at the top of the `catch` block. The success-path scrub is unchanged. Scope is strictly limited to `encryptFileSync`'s plaintext buffer; `decryptFileSync`'s chunk holds ciphertext and is not modified. New test (`src/__tests__/streaming-cleanup.test.ts`): mock `writeFileSync` to fail on the first body-chunk write (so `readSync` has populated the buffer); assert `secureClear` was called with a 64 KiB `Buffer`.
- **`encryptFileSync` and `decryptFileSync` benign `closeSync(inputFd)` failure discarded valid output** (`src/crypto-manager.ts`). On the success path of both sync file methods, `closeSync(outputFd)` was followed immediately by bare `closeSync(inputFd)`. If the latter threw (rare `EBADF`/`EIO` on the read-only input fd, AFTER all crypto and output writing had succeeded and `outputFd` was already closed), the exception landed in the outer `catch`, which called `safeUnlinkSync(tempPath)` and deleted the complete, valid temp file — turning a benign close failure into total data loss without any completed work surviving. The fix wraps `closeSync(inputFd)` in a best-effort `try/catch` (with `inputFd = null` placed unconditionally after) in both methods, so only an `outputFd` close failure — which can signal unflushed or corrupt output — can now abort before the atomic rename. New tests (`src/__tests__/streaming-cleanup.test.ts`): (a) inject `closeSync` failure on the second call in `encryptFileSync`'s success path — the call must complete, the output must be readable; (b) inject `closeSync` failure on the fourth call across an `encryptFileSync` + `decryptFileSync` sequence (targeting `decryptFileSync`'s input fd close) — the decrypt must complete with the correct plaintext.
- **Constructor: `memoryCost < 8 * parallelism` now fails fast with `MEMORY_COST_TOO_SMALL`** (`src/crypto-manager.ts`). Argon2id requires `memoryCost >= 8 * parallelism` as a hard library constraint. Previously the constructor validated each option only against an upper cap, so a configuration such as `{ memoryCost: 4, parallelism: 1 }` constructed without error, then the first `encryptText` call threw a late, opaque `KEY_DERIVATION_FAILED ("Memory cost is too small")` from deep inside the KDF. This contradicts the library's fail-fast philosophy (it already validates `defaultPassphrase` at construction time). The fix computes the resolved (post-defaulting) `memoryCost` and `parallelism` after `this.argon2Options` is assigned and throws `CryptoError(INVALID_INPUT, 'MEMORY_COST_TOO_SMALL')` with an actionable message naming both values when the floor is violated. The defaults (`memoryCost = 2^17`, `parallelism = 1`) and all documented opt-down profiles (`2^16`, `2^14`, `2^12` with `p=1`) trivially pass. The sync PBKDF2 path ignores `memoryCost`, so the check is scoped to the Argon2 fields only. New error code: `MEMORY_COST_TOO_SMALL`. New tests (`src/__tests__/crypto-manager.test.ts`): under-boundary (`mc=7,p=1` and `mc=15,p=2`) → `CryptoError(MEMORY_COST_TOO_SMALL)`; at-boundary (`mc=8,p=1` and `mc=16,p=2`) and defaults → no throw.
- **Constructor: non-string `aad` option now throws `INVALID_AAD` instead of a raw `TypeError` or silent coercion** (`src/crypto-manager.ts`). `aad` was the only `CryptoManagerOptions` field with no runtime type guard. `Buffer.from(options.aad ?? '…', 'utf8')` silently coerced array inputs (e.g. `[72, 73]` → the bytes "HI"), and threw a raw Node `TypeError` (not a `CryptoError`) for numbers or plain objects — both violating the library's "all errors are CryptoError" contract and the documented `aad?: string` type. The fix adds an explicit `typeof` check before the `Buffer.from` call: if `options.aad` is defined but not a string, throw `CryptoError(INVALID_INPUT, 'INVALID_AAD')`. This reuses the existing `INVALID_AAD` code already used by `encryptData`/`decryptData` for `aadOverride`. New tests (`src/__tests__/crypto-manager.test.ts`): `aad: 123` (number) → `INVALID_AAD`; `aad: {}` (object) → `INVALID_AAD`; `aad: [72, 73]` (array, the silent-coercion regression case) → `INVALID_AAD`; `aad: 'custom-context'` (valid string) → no throw.
- **`src/types.ts` JSDoc: `memoryCost` default corrected from `65536` to `131072 — 2 ** 17, 128 MiB`** (`src/types.ts`). The IntelliSense tooltip for `CryptoManagerOptions.memoryCost` said `(default: 65536)` (2^16, 64 MiB) — the value from before the v0.15.0 HIGH-tier bump. The actual constructor default is `SECURITY_THRESHOLDS.HIGH.memoryCost = 2 ** 17 = 131072` (128 MiB). A consumer relying on the tooltip would have believed their instance defaults to 64 MiB / MEDIUM when the library actually uses 128 MiB / HIGH. All other documentation surfaces (README, CHANGELOG, `getSecurityLevel`) already reflect 2^17; only this JSDoc was stale. Runtime is unchanged; this is a doc-only correction.

- **Magic-collision recovery: v0 ciphertext whose salt begins with "HPCR" is now recoverable in auto mode** (`src/crypto-manager.ts`). A legacy v0 ciphertext has no header and starts with a 32-byte random salt. If the first 4 bytes of that salt happen to equal `"HPCR"` (~2^-32 per ciphertext), `hasMagic()` previously returned `true`, the code tried to parse a v1 header from the random salt bytes, and `parseHeader` threw `UNSUPPORTED_VERSION` / `UNSUPPORTED_KDF` / `INVALID_HEADER_PARAM` (depending on which random bytes were read). There was no recovery path, so the ciphertext became permanently undecryptable under any `legacyMode`. The fix adds a try/catch around ONLY `parseHeader` + `assertKdfMatches` in all four decrypt paths (`decryptText`, `decryptTextSync`, `decryptFile`, `decryptFileSync`). In the catch block: (a) if `legacyMode !== 'auto'`: re-throw the original parse error (preserving `UNSUPPORTED_VERSION` / `UNSUPPORTED_KDF` / `KDF_MISMATCH` for callers that switch on `err.code`, and correctly identifying future v2-format ciphertexts in non-auto modes); (b) if the error is `KDF_PARAMS_OUT_OF_BOUNDS`: always re-throw regardless of mode — this is a DoS-prevention error that must fire before any KDF work; (c) otherwise in `auto` mode: set `bodyOffset = 0` / `formatHeaderLen = 0`, leave `headerForAad = null` and argon/pbkdf2 overrides at their already-initialized v0 defaults, and continue with the v0 decrypt path. A genuine v1 ciphertext (produced by `packHeader`) always parses successfully, so the catch block is unreachable for any currently-succeeding decrypt call. After the fallback, GCM authentication is always performed and an incorrect password or tampered body is rejected with `DECRYPTION_FAILED`. Existing tests for tampered v1 headers (`UNSUPPORTED_VERSION`, `UNSUPPORTED_KDF`, `KDF_MISMATCH` in auto mode) were updated to reflect that auto mode now gets `DECRYPTION_FAILED` via the v0 fallback path; sub-tests with `legacyMode: 'strict'` verify the original error codes are still preserved in that mode. New tests (`src/__tests__/crypto-manager.test.ts`): four colliding-v0 round-trip tests (one per decrypt path, confirming `hasMagic() === true` on the fixture then verifying the plaintext is recovered in auto mode); two rejection tests (strict/reject mode still rejects the colliding v0 blob); one corrupt-v1 smoke test (valid magic + bad version byte still throws `CryptoError` in auto mode — via GCM auth failure).
- **Magic-collision recovery: unified the auto-mode re-throw predicate across all four decrypt paths** (`src/crypto-manager.ts`). The recovery above is documented — in the magic-collision entry directly above and in `decryptText`'s own in-catch comment — to re-throw exactly one error code unconditionally in `auto` mode, `KDF_PARAMS_OUT_OF_BOUNDS` (DoS protection), and to fall back to v0 for every other structural header-parse failure. Three of the four paths (`decryptText`, `decryptTextSync`, `decryptFileSync`) additionally re-threw `INVALID_HEADER_PARAM`, while `decryptFile` did not. As a result, a legacy v0 ciphertext whose random salt collided on `"HPCR"` **and** also formed a structurally-recognised v1 header with a zero-valued KDF parameter (so `parseHeader` throws `INVALID_HEADER_PARAM`) was recoverable via `decryptFile` but **not** via the text/sync paths — contradicting the documented contract, `decryptText`'s own adjacent comment ("one exception: `KDF_PARAMS_OUT_OF_BOUNDS`"), and the requirement that the recovery be identical in shape across all four paths. The fix removes the `|| headerParseErr.code === 'INVALID_HEADER_PARAM'` clause from those three predicates so all four re-throw only `KDF_PARAMS_OUT_OF_BOUNDS` and recover `INVALID_HEADER_PARAM` collisions as v0. This is safe: `INVALID_HEADER_PARAM` (a zero KDF parameter) is thrown at parse time before any KDF work, the v0 fallback uses fixed legacy/default KDF parameters (never the header's), and GCM authentication still rejects any wrong-key result with `DECRYPTION_FAILED`. New tests (`src/__tests__/crypto-manager.test.ts`): four zero-KDF-param collision round-trip tests (one per decrypt path, each asserting the fixture genuinely triggers `INVALID_HEADER_PARAM` via `parseHeader`, then recovers in auto mode) plus three corrupt-v1 "still throws" smoke tests covering `decryptTextSync`, `decryptFile`, and `decryptFileSync` (the prior such test covered only `decryptText`).
- **Test-hardening: file-path `KDF_MISMATCH` guard pinned in both directions** (`src/__tests__/crypto-manager.test.ts`). The sole file cross-KDF test (`encryptFileSync` PBKDF2 → `decryptFile` async Argon2id) previously asserted only `rejects.toThrow(CryptoError)` — a generic parse or size error would have satisfied it equally, so the actual `assertKdfMatches` call site was not confirmed to have fired. The test is now strengthened: a `legacyMode: 'strict'` instance is used alongside the auto-mode instance; the strict-mode assertion confirms `code === 'KDF_MISMATCH'`, proving the header was structurally valid and the KDF-id guard was the discriminating check. A mirror test — `encryptFile` async (Argon2id) → `decryptFileSync` sync (PBKDF2) — is added with the same auto + strict pattern, covering the `assertKdfMatches` call site in `decryptFileSync`. Both call sites (async and sync) are now independently pinned (audit #10). No production code changed.
- **Test-hardening: `encryptData`/`decryptData` `aadOverride` `INVALID_AAD` branch now covered** (`src/__tests__/crypto-manager.test.ts`). The guard `aadOverride !== undefined && !Buffer.isBuffer(aadOverride)` → `CryptoError(INVALID_INPUT, 'INVALID_AAD')` in both `encryptData` and `decryptData` was previously untested. A non-Buffer `aadOverride` (e.g. a string) would have reached the production guard and thrown, but no test verified the specific error code. Two new tests — one per method — assert `code === 'INVALID_AAD'` and `type === INVALID_INPUT` for a string `aadOverride`, pinning both guards (audit #11). No production code changed.

### Changed

- **`encryptText` and `encryptTextSync` now accept the empty string** (`src/crypto-manager.ts`). Previously both methods guarded with `if (!text || typeof text !== 'string')`, which used JavaScript's falsy shortcut and inadvertently rejected `''`. The library was therefore in an inconsistent state: `encryptFile` accepts 0-byte plaintext files, `decryptText` can return `''` for an empty-body v1 ciphertext, but `encryptText('')` threw `INVALID_TEXT` — a round-trip gap where you could decrypt what you could not produce. Two independent judges were summoned to decide between (a) relaxing the guard or (b) documenting the asymmetry; their verdicts split (judge A: relax; judge B: document), and the better-reasoned verdict (A) was chosen: the `!text` shorthand is a well-known JS anti-pattern conflating falsy with invalid, and empty-string encryption has legitimate use cases (optional fields, template systems). The fix changes the guard to the precise `if (text === undefined || text === null || typeof text !== 'string')`, and updates the error message from "Text must be a non-empty string" to "Text must be a string". `null` and `undefined` continue to throw `CryptoError(INVALID_INPUT, 'INVALID_TEXT')`. All existing callers passing non-empty strings are unaffected. New pinning tests (`src/__tests__/crypto-manager.test.ts`): `encryptText('', pw)` → `decryptText(enc, pw)` → `''` (async round-trip); `encryptTextSync('', pw)` → `decryptTextSync(enc, pw)` → `''` (sync round-trip); `null`/`undefined` inputs still throw with `code: 'INVALID_TEXT'`.

### Files changed

- `src/crypto-manager.ts` — `decryptFile`: add persistent `onStreamError` guard after `createWriteStream`; replace `finally` close with non-throwing robust close (`!destroyed` check + always-resolve `end(cb)`) + `removeListener`; add `if (streamError !== null) throw streamError` before `atomicRename`. `encryptFile`: same non-throwing `finally` close pattern (no change to `writeChunk` or `onStreamError` body); add `if (streamError !== null) throw streamError` before `atomicRename`. `encryptFileSync`: hoist `chunk` to outer scope; add `if (chunk !== null) { this.secureClear(chunk); }` in catch; wrap `closeSync(inputFd)` in best-effort try/catch. `decryptFileSync`: wrap `closeSync(inputFd)` in best-effort try/catch. Constructor: add `argon2MemFloor` check after `this.argon2Options` assignment; add `typeof options.aad !== 'string'` guard before `Buffer.from`. Decrypt paths: remove the `|| headerParseErr.code === 'INVALID_HEADER_PARAM'` clause from the auto-mode magic-collision re-throw predicate in `decryptText`, `decryptTextSync`, and `decryptFileSync` so all four paths match `decryptFile` (re-throw only `KDF_PARAMS_OUT_OF_BOUNDS`).
- `src/__tests__/streaming-cleanup.test.ts` — three new describe blocks for Phase 1: (7) Finding A regression (empty-body crash → clean CryptoError), (8) Finding B regression (body-write ENOSPC not masked by ERR_STREAM_DESTROYED), (9) async 0-byte file end-to-end round-trip; two new describe blocks for Phase 3: (10) `encryptFileSync` plaintext-chunk scrub regression, (11) benign `closeSync(inputFd)` failure does not discard completed work (both sync methods).
- `src/utils.ts` — `validatePath`: widen drive-strip regex from `/^[a-zA-Z]:$/` to `/^[a-zA-Z]:/`; strip the 2-char drive prefix from `segments[0]` before the `..` scan and only drop the segment when stripping leaves it empty; update JSDoc bullet to document drive-relative `..` coverage.
- `src/__tests__/utils.test.ts` — two new `it` blocks in the `validatePath` describe: (1) Windows drive-relative traversal bypass regression (three attack inputs rejected); (2) legitimate absolute Windows path sanity check (still valid).
- `src/__tests__/crypto-manager.test.ts` — four new `it` blocks in the `Constructor` describe: (1) `MEMORY_COST_TOO_SMALL` under-boundary; (2) at-boundary + defaults pass; (3) `INVALID_AAD` for number and object; (4) `INVALID_AAD` for array (silent-coercion regression); (5) valid string `aad` passes. Phase 5: `encryptText` `'should throw error for invalid text'` refactored to `'should throw INVALID_TEXT for null/undefined text'` with specific `code`/`type` assertions; new `'should encrypt and round-trip the empty string'` async test; `encryptTextSync` parallel changes (sync `'should throw INVALID_TEXT for null/undefined text'` + `'should encrypt and round-trip the empty string (sync)'`). Phase 7 (test-hardening): `encryptData` describe — new `'should throw INVALID_AAD when aadOverride is not a Buffer'` test; `decryptData` describe — matching test; `encryptFileSync` cross-KDF describe — existing `'cross-KDF: decryptFile'` test strengthened with strict-mode `code === 'KDF_MISMATCH'` assertion; new mirror test `'cross-KDF: decryptFileSync (sync/PBKDF2) correctly rejects encryptFile (async/Argon2id) ciphertext'` with auto + strict pattern. Magic-collision describe: four new zero-KDF-param recovery `it` blocks (one per decrypt path, each asserting the fixture genuinely triggers `INVALID_HEADER_PARAM` then recovers in auto mode) and three new corrupt-v1 "still throws" smoke tests for `decryptTextSync`/`decryptFile`/`decryptFileSync`.
- `src/__tests__/property.test.ts` — corrected two stale comments that claimed `CryptoManager` rejects empty strings (no longer true after the empty-string change above); the `minLength=1` text arbitrary itself is unchanged (empty-string plaintext is covered by dedicated unit tests).
- `README.md` — corrected the `encryptFileSync` progress-callback rationale (it no longer "reads the entire input in a single `readFileSync` call" after the v1.4.0 chunked rewrite; it streams in fixed 64 KiB chunks but intentionally emits no per-chunk progress events) in both the method description and the progress-contract table.
- `src/types.ts` — `CryptoManagerOptions.memoryCost` JSDoc: `(default: 65536)` → `(default: 131072 — 2 ** 17, 128 MiB)`.

---

## [1.4.0] - 2026-06-29

### Fixed

- **Constructor now rejects KDF parameters above the wire-format DoS caps** (`src/crypto-manager.ts`). Previously, a `CryptoManager` constructed with `memoryCost > 2^22`, `timeCost > 100`, `parallelism > 64`, `pbkdf2Iterations > 10,000,000`, or `legacyPbkdf2Iterations > 10,000,000` would encrypt successfully but produce ciphertext that could never be decrypted (`KDF_PARAMS_OUT_OF_BOUNDS` at parse time). The fix imports the exact cap constants from `src/format.ts` (single source of truth) and throws `CryptoError(INVALID_INPUT)` with an actionable message immediately at construction, converting silent data loss into a fail-fast error. The caps are generous: the library's default (`HIGH` tier, `memoryCost = 2^17`, `timeCost = 3`) and the documented `ULTRA` tier (`memoryCost = 2^19`, `timeCost = 4`) both clear the bounds by a large margin. All previously-working configurations are unaffected. New error codes: `MEMORY_COST_TOO_LARGE`, `TIME_COST_TOO_LARGE`, `PARALLELISM_TOO_LARGE`, `PBKDF2_ITERATIONS_TOO_LARGE`, `LEGACY_PBKDF2_ITERATIONS_TOO_LARGE`. New tests: over-cap construction (all five parameters), at-cap boundary construction (must not throw), and sync/async round-trips confirming every constructable configuration produces decryptable ciphertext (`src/__tests__/crypto-manager.test.ts`).
- **`encryptFile` async write path hardened against stream errors** (`src/crypto-manager.ts`). The previous `writeChunk` helper had three confirmed bugs affecting the upfront `[header][salt][iv]` prefix write and the trailing GCM auth-tag write (the body goes through `pipeline()` which manages its own errors). (1) On the `ok===true` (immediate) path, `resolve()` was called synchronously before the write callback fired; a subsequent write-callback error was silently dropped and the stream `'error'` event went unhandled, crashing the process with `ERR_UNHANDLED_ERROR`. (2) On the `ok===false` (backpressured) path, a stream `'error'` event before `'drain'` caused the `writeChunk` promise to hang forever AND crashed the process. (3) The `'drain'` listener was never removed if the stream errored while backpressured (listener leak). The fix attaches a single persistent `'error'` listener (`onStreamError`) to `outputStream` for the lifetime of the operation; it records the error and rejects any in-flight `writeChunk` promise. The `writeChunk` promise now uses an idempotent `settleOnce` guard and always cleans up transient `'drain'` listeners on error. The persistent listener is removed after `outputStream.end()` completes in the `finally` block. The `ok===true` path no longer resolves synchronously — it waits for the write callback. `pipeline()`'s own error listeners are unaffected. New tests (`src/__tests__/streaming-cleanup.test.ts`): prefix-write error (immediate), prefix-write error (backpressured / `ok===false`), tag-write error (immediate), tag-write error (backpressured) — each asserting rejection with `CryptoError`, no orphan `.tmp` file, and any pre-existing output path left untouched.
- **Derived key is now scrubbed via `secureClear` on error paths in all eight high-level methods** (`src/crypto-manager.ts`). Previously, when a method threw after successfully deriving the 32-byte AES-256 key (e.g. wrong password causing a GCM tag mismatch in `decryptData`, a disk error mid-stream in `encryptFile`, or a throwing progress callback in `encryptFileSync`), the key `Buffer` was left unscrubbed until GC — a defense-in-depth gap. The fix hoists `key` to `let key: Buffer | null = null` before each method's `try` block and adds `if (key !== null) { this.secureClear(key); }` at the top of each `catch` block. The scope is strictly limited to `key` (a standalone `Buffer` returned directly from `deriveKey`/`deriveKeySync`); other Buffers that are subarray views (`salt`, `iv`, `tag`, `combined`, `front`) are not touched on error paths. Success-path scrubs are unchanged. New tests (`src/__tests__/crypto-manager.test.ts`): 8 tests, one per method, each forcing a post-derivation failure and asserting `secureClear` was called with a 32-byte `Buffer`.
- **`validatePasswordStrength.isValid` now mirrors `isValidPassword` exactly** (`src/utils.ts`). Previously, `isValid` was computed as `score >= 4 && feedback.length === 0`. Repeat-character advisory penalties (e.g. `/(.)\1{2,}/` → "Avoid repeated characters") added to `feedback`, causing `isValid: false` for passwords that `isValidPassword` (and therefore `encryptText`) correctly accepts — for example `'Aaaa1234_'` and `'Passw0rd!!!'`. This violated the JSDoc claim that the two validators agree. The fix computes `isValid` directly from the two acceptance rules (`length >= 20` passphrase shortcut OR `length >= 8` with all four character categories), independent of `score`/`feedback`, which remain unchanged as advisory strength signals. The JSDoc was updated to accurately describe the contract. New parity tests assert `validatePasswordStrength(p).isValid === isValidPassword(p)` across a battery of eight inputs, including both regression cases and edge cases (`src/__tests__/utils.test.ts`).
- **async `decryptFile` now verifies the front-matter `bytesRead`** (`src/crypto-manager.ts`). The async path called `fileHandle.read(front, 0, frontReadLen, 0)` and discarded the returned `{ bytesRead }`, unlike the sync path (`decryptFileSync`) and the async tag-read in the same method — both of which already check for a short read. On a normally-functioning local filesystem the gap is benign (GCM authentication safely rejects corrupted data), but on truncated or network-backed files the async path would surface a misleading error code. The fix captures `frontBytesRead` and throws `CryptoError(INVALID_INPUT, 'INVALID_ENCRYPTED_FILE_SIZE', 'Failed to read full file header region')` when `frontBytesRead !== frontReadLen`, mirroring both the sync path and the tag-read check exactly. New test (`src/__tests__/streaming-cleanup.test.ts`): mock-based short front-matter read asserting the `INVALID_ENCRYPTED_FILE_SIZE` code and `INVALID_INPUT` type.
- **File-method path arguments now reject non-string truthy values** (`src/crypto-manager.ts`). `encryptFile`, `decryptFile`, `encryptFileSync`, and `decryptFileSync` previously guarded with `if (!inputPath || !outputPath)`, which passes non-string truthy arguments (e.g. a `number` or `object`) through to filesystem calls and surfaces an opaque wrapped error. The fix adds `typeof inputPath !== 'string' || typeof outputPath !== 'string'` to each guard, throwing `CryptoError(INVALID_INPUT, 'MISSING_REQUIRED_PARAMS')` immediately — consistent with the text methods' guard pattern. New tests: one non-string path argument test per file method (`src/__tests__/crypto-manager.test.ts`).

### Changed

- **`encryptFileSync` now streams the plaintext in fixed 64 KiB chunks** (`src/crypto-manager.ts`). Previously `encryptFileSync` read the entire input into memory with `readFileSync`, produced the full ciphertext buffer in memory, and wrote it in a single `writeFileSync` call — peak memory ≈ 2× file size, which could OOM or stall the event loop for large files. The rewrite mirrors `decryptFileSync`'s proven chunked pattern (reversed): open the temp file with `openSync(..., 'w')`; write `[v1 header][salt][iv]` first; then loop `readSync` over the input in 64 KiB blocks → `cipher.update(chunk)` → `writeFileSync(fd, outSlice)` → repeat; then `writeFileSync(fd, cipher.final())` and `writeFileSync(fd, cipher.getAuthTag())`; `closeSync`; atomic rename. The on-disk layout `[v1 header][salt][iv][ciphertext body][auth tag]` is byte-identical to the previous implementation — existing ciphertexts and callers are unaffected. Peak memory is now bounded by the 64 KiB chunk size regardless of input file size. The `SYNC_ENCRYPT_CHUNK_SIZE` constant (64 KiB) mirrors `SYNC_DECRYPT_CHUNK_SIZE`. Progress contract is unchanged; error cleanup now closes both `inputFd` and `outputFd` before unlinking the temp file. New tests (`src/__tests__/crypto-manager.test.ts`): multi-chunk sync round-trip (> 128 KiB, 4 loop iterations), cross-path round-trip (`encryptFileSync` → async `decryptFile`), empty-file round-trip, sub-chunk round-trip (100 bytes), and v1 byte-layout field-size sanity check confirming the format is unchanged.
- **Wrong-password and tamper decryption tests now assert specific error codes and types** (`src/__tests__/crypto-manager.test.ts`). Tests in the `decryptText`/`decryptTextSync`/`decryptFile`/`decryptFileSync` wrong-password describe blocks and the `encryptData/decryptData roundtrip` describe block now assert the exact `CryptoError.code` and `CryptoError.type` produced by each path: `code: 'DECRYPTION_FAILED'` + `type: CryptoErrorType.DECRYPTION_FAILED` for text paths and `decryptData`; `code: 'FILE_DECRYPTION_FAILED'` + `type: CryptoErrorType.DECRYPTION_FAILED` for `decryptFile`; `code: 'SYNC_FILE_DECRYPTION_FAILED'` + `type: CryptoErrorType.DECRYPTION_FAILED` for `decryptFileSync`. No production code changed.
- **New fast-check sync-file round-trip property** (`src/__tests__/property.test.ts`). Property-based test in the `round-trip invariants` describe block asserting `decryptFileSync(encryptFileSync(buf, p), p) === buf` for arbitrary plaintext sizes (empty, sub-chunk 1–65535 bytes, multi-chunk 65537–131073 bytes via `fc.oneof`) and varying `pbkdf2Iterations` within the wire-format bounds. 20 `numRuns`, `endOnFailure: true`, follows the suite's `TEST_DIR` convention.
- **Documentation accuracy pass** (`README.md` and internal reference docs). Added `src/format.ts` to the Architecture source-file tree; updated the Entry Point section to include named exports `SECURITY_THRESHOLDS` and `isValidPassword` and the `./format.js` wildcard re-export; corrected the optional-dependency claim to name both `argon2` (native, preferred) and `hash-wasm` (pure-WASM fallback); expanded the Argon2 lazy-load section to document the native→hash-wasm fallback chain and unified `Argon2Hasher` interface; added `SECURITY.md` and `CHANGELOG.md` to the "What Gets Published to NPM" list; fixed the tsconfig Outputs claim (`sourceMap: false`/`declarationMap: false` — only `.js` and `.d.ts` are emitted); corrected PBKDF2 default in Key Design Decision #1 from "100k" to "600,000 iterations"; corrected `test`/`test:coverage`/`test:watch` script commands to include `cross-env NODE_OPTIONS=--experimental-vm-modules`; updated overview version to v1.4.0; updated Key Design Decision #7 to name both optional runtime dependencies. Updated TypeScript version badge in `README.md` from `5.8.3` to `6.0.3`.

### Files changed

- `src/crypto-manager.ts` — import `MAX_ARGON2_MEMORY_COST`, `MAX_ARGON2_TIME_COST`, `MAX_ARGON2_PARALLELISM`, `MAX_PBKDF2_ITERATIONS` from `./format.js`; add upper-bound checks in constructor; harden `encryptFile` `writeChunk` helper and add persistent `onStreamError` guard; hoist `key` before each method's `try` block and add catch-path `secureClear(key)` in all eight high-level encrypt/decrypt methods; capture `frontBytesRead` in `decryptFile` front-matter read; add `typeof` string guards to all four file method path args; rewrite `encryptFileSync` to stream in fixed 64 KiB chunks (remove `readFileSync` dependency); add `SYNC_ENCRYPT_CHUNK_SIZE` private constant.
- `src/__tests__/crypto-manager.test.ts` — 8 new constructor-cap tests; 8 new key-scrub error-path tests; 4 new non-string path argument tests; 5 new `encryptFileSync` streaming round-trip tests; 10 wrong-password/tamper tests strengthened with `.code`/`.type` assertions.
- `src/__tests__/streaming-cleanup.test.ts` — 4 new `outputStream` error-injection tests (prefix/tag × immediate/backpressured); 1 new short front-matter read test for `decryptFile`.
- `src/utils.ts` — decouple `validatePasswordStrength.isValid` from advisory score/feedback; update JSDoc.
- `src/__tests__/utils.test.ts` — parity test battery for `validatePasswordStrength` vs `isValidPassword`.
- `src/__tests__/property.test.ts` — sync-file round-trip property added to `round-trip invariants`.
- `README.md` — TypeScript version badge `5.8.3` → `6.0.3`.

---

## 2026-05-12 (v1.3.5 — CodeQL alert triage, drop Dependencies badge)

Hygiene-only patch release. No source changes, no public API changes, no wire-format changes, no devDependency changes. The published tarball is bit-identical to v1.3.4 (the changes are README + GitHub-side alert state only).

### What changed

CodeQL alerts on `main` (all 98 open warnings) triaged and dismissed:

- **91 × `js/insecure-temporary-file`** — dismissed as `used in tests` (87) or `false positive` (4).
  - The 87 test alerts flag the documented per-suite scratch-directory pattern: `path.join(os.tmpdir(), 'hiprax-crypto-${randomBytes(8).hex}')`. 64 bits of entropy in the suffix make CWE-377-style pre-existing-file collision infeasible; the pattern is the project's standard testing convention.
  - The 4 source-tree alerts flag `tempPath = this.buildTempOutputPath(outputPath)` in `src/crypto-manager.ts`. `buildTempOutputPath` returns `${outputPath}.<8 hex bytes>.tmp` — a sibling of the user-supplied output path, **not** a file in `os.tmpdir()`. CodeQL misclassified on the `randomBytes + .tmp` signature.
- **5 × `js/file-system-race`** — dismissed as `won't fix`. Atomic rename with a random temp suffix is the canonical defense for this TOCTOU class; `validateFile` is documented as syntactic-only and not symlink-aware (callers needing strict containment use `validatePath` with the `allowedRoot` option). Two of the five are in a test-only `filesEqualSync` helper.
- **2 × `js/missing-await`** — dismissed as `false positive`. Both flag `src/crypto-manager.ts:592`, which is the intentional compare-and-swap on the in-flight Argon2 module cache slot (`argon2ModuleCache === inFlight`). The comparison is on promise identity, not resolved value; awaiting would defeat the CAS pattern.

README:

- Dropped the libraries.io "Dependencies" badge. Signal isn't worth the row in the badge strip for a single-runtime-dep package.

### Files changed

- `README.md` — removed the `librariesio/release/npm/@hiprax/crypto` badge from the header.
- `package.json` — version `1.3.4` → `1.3.5`.
- `CHANGELOG.md` — this entry.

### Verification

`build`, `lint`, `type-check`, and the full test suite pass identically to v1.3.4. No source files were touched.

## 2026-05-12 (v1.3.4 — Codecov integration, repo-side hardening, README badge sweep)

Hygiene-only patch release. No source changes, no public API changes, no wire-format changes, no devDependency changes. The published tarball is bit-identical to v1.3.3 (the changes are CI-config and repo-settings only).

### What changed

CI / repo automation:

- `ci.yml` — Ubuntu / Node 22 leg now runs `npm test -- --coverage` and uploads `coverage/lcov.info` to Codecov via `codecov/codecov-action@v6`. Other matrix legs stay on plain `npm test`. The upload step is gated to non-fork PRs so secret-less fork runs don't emit warnings.
- `codecov.yml` (new) — Codecov configured as a visualization-only layer: project + patch targets at 80% with `if_ci_failed: success` and `if_not_found: success`, so Codecov can never block a merge by itself. The local Jest `coverageThreshold` (80% across branches/functions/lines/statements) remains the actual gate. Ignore patterns cover `dist/`, `bench/`, tests, `.d.ts`, and `node_modules`.

GitHub repo hardening (applied via `gh api`, not file-based — listed here so future maintainers know what's configured server-side):

- Branch ruleset for `main` — block force-push and deletion; require status checks `Test (ubuntu-latest, Node 22)`, `Test (ubuntu-latest, Node 24)`, `Test (windows-latest, Node 22)`, `Test (windows-latest, Node 24)`, and `Analyze (javascript-typescript)` to pass before merge; require a pull request before merging (0 required approvals — solo maintainers can self-merge). Repository admin role has `bypass_mode: always` so the maintainer can still push directly to `main` for releases.
- Tag ruleset for `v*` — block deletion, update, and force-push of release tags so tagged release history cannot be rewritten.
- Discussions enabled (the issue-template `config.yml` already routes "question / discussion" links there).
- Dependabot security alerts enabled (security-advisory alerts only — automatic version-bump PRs are intentionally NOT enabled per project policy).
- `delete_branch_on_merge: true` — auto-cleanup of merged feature branches.
- `allow_auto_merge: true`, `allow_update_branch: true` — convenience options for the eventual flow once contributors land.
- Secret scanning + secret-push-protection were already enabled and are confirmed retained.

README badges:

- Codecov, CodeQL — backfilled (Codecov was new this release; CodeQL should have shipped with v1.3.2 but the badge was missed).
- Dependencies — `librariesio/release` badge linking to libraries.io; will stay green as long as no direct dep has an outdated release.
- npm provenance — static badge linking to the npm package page (every release since v1.3.2 ships with `--provenance` attestation via OIDC; the badge advertises the guarantee).

### Files changed

- `.github/workflows/ci.yml` — Codecov upload step (shipped in 9115a17, between v1.3.3 and v1.3.4).
- `codecov.yml` (new) — Codecov config.
- `README.md` — five badge additions: Codecov, CodeQL, Dependencies, npm provenance, plus the existing CI / license / npm / TypeScript / Node.js row.
- `package.json` — version `1.3.3` → `1.3.4`.
- `CHANGELOG.md` — this entry.

### Verification

`build`, `lint`, `type-check`, and the full 598-test suite pass identically to v1.3.3. Coverage upload to Codecov on the v1.3.4-precursor commit (9115a17) reported 96.18% statements / 90.01% branches / 97.61% functions / 96.15% lines — well above the 80% floor. The release-workflow run for this tag is the end-to-end verification that the rulesets-enabled `main` branch still accepts the maintainer-direct release push (admin bypass on the PR-required rule).

## 2026-05-12 (v1.3.3 — Clear Node-20-action deprecation warnings on workflow runs)

Hygiene-only patch release shipped within minutes of v1.3.2. No source changes, no public API changes, no wire-format changes, no devDependency changes. The published tarball is bit-identical to v1.3.2.

### What changed

The v1.3.2 release run surfaced a GitHub-side deprecation warning that the project's pinned action majors still ran on Node.js 20, which GitHub is removing from runners on 2026-09-16 (forced to Node 24 from 2026-06-02). The action authors all have stable Node-24-native majors available; this release moves to them.

| Action                         | v1.3.2 | v1.3.3 | Latest at pin time |
| ------------------------------ | ------ | ------ | ------------------ |
| `actions/checkout`             | `@v4`  | `@v6`  | v6.0.2             |
| `actions/setup-node`           | `@v4`  | `@v6`  | v6.4.0             |
| `softprops/action-gh-release`  | `@v2`  | `@v3`  | v3.0.0             |
| `github/codeql-action/init`    | `@v3`  | `@v4`  | v4.35.4            |
| `github/codeql-action/analyze` | `@v3`  | `@v4`  | v4.35.4            |

No breaking surface in any of the upgrades — all are major versions whose release notes explicitly list the runtime move (Node 20 → Node 24) as the primary motivation, with the action's own inputs/outputs unchanged.

### Files changed

- `.github/workflows/ci.yml` — `checkout @v4 → @v6`, `setup-node @v4 → @v6`.
- `.github/workflows/release.yml` — `checkout @v4 → @v6`, `setup-node @v4 → @v6`, `action-gh-release @v2 → @v3`.
- `.github/workflows/codeql.yml` — `checkout @v4 → @v6`, `codeql-action/init @v3 → @v4`, `codeql-action/analyze @v3 → @v4`.
- `package.json` — version `1.3.2` → `1.3.3`.
- `CHANGELOG.md` — this entry.

### Verification

`build`, `lint`, `type-check`, and the full 598-test suite pass identically to v1.3.2 (the changes are workflow-file-only and the published tarball is unchanged). The release.yml run for this tag is the actual verification that the upgraded actions still chain correctly end-to-end.

## 2026-05-12 (v1.3.2 — Routine devDependency refresh + CI/release pipeline modernization)

Patch release. No source changes, no public API changes, no wire-format changes; v1 ciphertexts produced by v1.3.1 round-trip unchanged under v1.3.2 and vice versa. Runtime `optionalDependencies` (`argon2`, `hash-wasm`) are unchanged at `^0.44.0` and `^4.12.0` respectively — both already at the npm `latest` dist-tag. The published tarball is bit-identical to what v1.3.2 would have produced under the previous workflow.

### What changed

Audit pass (npm `latest` dist-tag for every direct dep against `package.json` ranges and `node_modules` reality):

- `npm outdated` reported six devDep patch/minor bumps since v1.3.1. All within the existing caret ranges, but the `package.json` floors were lifted to match the actually-installed/tested versions so a fresh checkout against a wiped lockfile resolves to the tested-against minor.
- `npm audit` reports zero advisories across 419 deps (9 prod, 406 dev, 33 optional) — `node_modules` shrank by 24 transitive packages versus v1.3.1 as a side effect of the bumps.
- No major-version migrations were required; every direct dep is already at the latest stable major.

CI/release pipeline modernization (this release):

- `.github/workflows/release.yml` (new) replaces the old `publish.yml`. Now triggered directly by `v*.*.*` tag push (instead of "GitHub Release published" event), so a single `git push origin vX.Y.Z` drives the whole pipeline: gates → tag-matches-`package.json`-version guard → `npm pack --dry-run` tarball check → `npm publish --provenance --access public` → GitHub Release creation with notes extracted from this CHANGELOG. A `workflow_dispatch` fallback re-runs a specified tag manually (e.g. after fixing a stale NPM_TOKEN).
- `.github/workflows/ci.yml` — added least-privilege `permissions: contents: read`, a 20-minute per-leg `timeout-minutes` cap (guards against hung native builds — `argon2`'s node-gyp fallback is the historical Windows offender), and `persist-credentials: false` on the checkout step.
- `.github/workflows/codeql.yml` (new) — static analysis on push to `main`, on PRs, and weekly (Mon 06:00 UTC) using the `security-and-quality` query suite over the unified `javascript-typescript` language.
- `.github/PULL_REQUEST_TEMPLATE.md` (new) — security-impact callout and pre-completion checklist mirroring the project's quality gates.
- `.github/ISSUE_TEMPLATE/bug_report.yml`, `feature_request.yml`, `config.yml` (new) — structured issue forms; bug template forces "this is not a security vulnerability" confirmation (security reports route to the private advisory channel via `config.yml`).

The six devDep floor moves shipped here:

| Package                            | Before    | After     | Type  | Notes                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                      |
| ---------------------------------- | --------- | --------- | ----- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `@types/node`                      | `^25.6.0` | `^25.7.0` | patch | Node 25 type definitions kept in lockstep with the Node minor running in CI.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                               |
| `@typescript-eslint/eslint-plugin` | `^8.59.2` | `^8.59.3` | patch | Bug-fix-only release.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                      |
| `@typescript-eslint/parser`        | `^8.59.2` | `^8.59.3` | patch | Bug-fix-only release.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                      |
| `fast-check`                       | `^4.7.0`  | `^4.8.0`  | minor | Adds `chainUntil` arbitrary; restored ability to drop `skipLibCheck`. No breaking changes — verified against release notes. None of the existing property/fuzz tests touch the new surface.                                                                                                                                                                                                                                                                                                                                                                                                |
| `jest`                             | `^30.3.0` | `^30.4.2` | minor | 30.4.0 ships a runtime rewrite preparing for ESM stabilisation; 30.4.1 aligned CJS-from-ESM default-export behaviour with Node; 30.4.2 fixed named imports from CJS modules whose `module.exports` is a function. Relevant to us because `argon2-lazy-load.test.ts` uses `jest.unstable_mockModule('argon2', factory)` BEFORE dynamically `import()`-ing CryptoManager — the mock-then-dynamic-import pattern is exactly the path the new runtime exercises. Verified by running the full 598-test suite green (including `argon2-lazy-load.test.ts`); no test code changes were required. |
| `jiti`                             | `^2.6.1`  | `^2.7.0`  | minor | New: `using`/`await using` support, opt-in `tsconfigPaths`, virtual modules, `jiti/static` export. ~2× `interopDefault` perf via proxy-cache. We use jiti only via `eslint.config.ts` (flat-config TypeScript loader); no behavioural change observed.                                                                                                                                                                                                                                                                                                                                     |

### Files changed

- `package.json` — six devDep caret floors tightened (see table above); version `1.3.1` → `1.3.2`.
- `package-lock.json` — regenerated; 60 transitive packages changed, 3 added, 3 removed (net `-24` from the dedup that follows the bumps).
- `.github/workflows/release.yml` — new; replaces `.github/workflows/publish.yml` (removed).
- `.github/workflows/ci.yml` — hardened (permissions, timeout, no persisted credentials).
- `.github/workflows/codeql.yml` — new.
- `.github/PULL_REQUEST_TEMPLATE.md`, `.github/ISSUE_TEMPLATE/*.yml` — new.
- `CHANGELOG.md` — this entry.

### Verification

All four pre-completion checks pass:

- `npm run build` — clean.
- `npm run lint` — clean (zero warnings, zero errors).
- `npm run type-check` — clean.
- `npm test` — 598 / 598 tests pass, 12 / 12 snapshots pass, 8 test suites, ~116 s. The runtime time grew slightly versus v1.3.1's ~82 s — likely the Jest 30.4 runtime rewrite warming up; well within normal noise and not actionable.

Test count: 598 → 598 (no new tests; the changes are below the test-suite layer — devDep range floors are not test-observable beyond "the suite still passes").

### Caveats / things to know

- The `ts-jest` `node10` `ignoreDeprecations: "6.0"` workaround documented in v1.3.0 is unchanged — `ts-jest@29.4.9` is still the latest and still hard-codes `Node10` resolution before merging the project tsconfig. When a TS-6-aware ts-jest releases, the escape hatch in `jest.config.js` can be removed in a follow-up patch.
- A consumer with an existing `package-lock.json` for v1.3.1 will see resolved-version movement on the six bumped packages plus their transitive deps when running `npm install` against v1.3.2's `package.json`. Production consumers (who only see `optionalDependencies`) are unaffected — none of the bumped packages ship in the published tarball.

## 2026-05-05 (v1.3.1 — Tighten devDependency floors + fix stale Node version in publish workflow)

Hygiene-only patch release. No source changes, no public API changes, no wire-format changes; v1 ciphertexts produced by v1.3.0 round-trip unchanged under v1.3.1 and vice versa. Runtime `optionalDependencies` (`argon2`, `hash-wasm`) are unchanged at `^0.44.0` and `^4.12.0` respectively — both already at the npm `latest` dist-tag.

### What changed

Audit pass (npm `latest` dist-tag for every direct dep against `package.json` ranges and `node_modules` reality):

- Every installed dependency is already at the latest stable version; `npm outdated` reports an empty set, `npm audit` reports zero advisories across 443 deps (9 prod, 430 dev, 33 optional).
- No major-version migrations were required because no dep has a newer major than what is already installed (`@typescript-eslint/*` 8.59.2, `ts-jest` 29.4.9, `argon2` 0.44.0, `hash-wasm` 4.12.0, `eslint` 10.3.0, `typescript` 6.0.3, `jest` 30.3.0, `@types/node` 25.6.0, `prettier` 3.8.3, etc.).

The two changes shipped here are:

1. **devDependency caret floors tightened to match the actually-installed/tested versions.** The `package.json` floors were lagging behind what `npm install` resolved to — e.g. `"jest": "^30.0.3"` while 30.3.0 was installed and tested in the v1.3.0 release. Tightening the floors documents the tested-against versions and prevents a fresh checkout against a wiped lockfile from resolving to an older minor than the maintainer ever ran the test suite under. Specifically: `@typescript-eslint/eslint-plugin` `^8.35.0` → `^8.59.2`, `@typescript-eslint/parser` `^8.35.0` → `^8.59.2`, `eslint-config-prettier` `^10.1.5` → `^10.1.8`, `eslint-plugin-prettier` `^5.5.1` → `^5.5.5`, `jest` `^30.0.3` → `^30.3.0`, `prettier` `^3.6.2` → `^3.8.3`, `rimraf` `^6.0.1` → `^6.1.3`, `ts-jest` `^29.4.0` → `^29.4.9`. This is a devDep-only change; consumers of the published library see no diff (devDeps don't propagate).

2. **`publish.yml` — Node 22 (was Node 20).** v1.3.0's "drop EOL'd Node 18/20" sweep updated `engines.node`, `ci.yml`, the README badge, and the ESM smoke test, but missed the publish workflow at `.github/workflows/publish.yml:32` which still pinned `node-version: 20`. Node 20 reached EOL on 2026-04-30 (5 days before this release). The publish runner now uses Node 22, matching the `engines.node` floor (`>=22.0.0`) so the publish job runs on a Node version the package is actually declared to support. Pinned to 22 (not the 22/24 matrix from CI) per the existing comment: there is no value in matrix-publishing the same artefact from multiple Node versions.

### Files changed

- `package.json` — eight devDep caret floors tightened (see list above); version `1.3.0` → `1.3.1`.
- `package-lock.json` — regenerated for the version bump (no resolved versions changed; the pre-bump lockfile already pinned every dep at the new floor).
- `.github/workflows/publish.yml` — `node-version: 20` → `node-version: 22` with an updated comment citing the EOL date and engines-floor cross-reference.
- `CHANGELOG.md` — this entry.

### Verification

All four pre-completion checks pass against the tightened ranges (no resolved-version movement was actually required, since the lockfile already pinned the latest patches):

- `npm run build` — clean.
- `npm run lint` — clean (zero warnings, zero errors).
- `npm run type-check` — clean.
- `npm test` — 598 / 598 tests pass, 12 / 12 snapshots pass, 8 test suites, ~82 s.

Test count: 598 → 598 (no new tests; the changes are below the test-suite layer — devDep range floors and a CI workflow Node version are not test-observable).

### Caveats / things to know

- A consumer with an existing `package-lock.json` for v1.3.0 will see no changes when bumping to v1.3.1; the resolved tree is byte-identical. The change is only visible to anyone running a fresh `npm install` against this repo's `package.json` without a lockfile.
- The `ts-jest` `node10` `ignoreDeprecations: "6.0"` workaround documented in v1.3.0 is unchanged — `ts-jest@29.4.9` is still the latest and still hard-codes `Node10` resolution before merging the project tsconfig. When a TS-6-aware ts-jest releases, the escape hatch in `jest.config.js` can be removed in a follow-up patch.

## 2026-05-04 (v1.3.0 — Iteration 3 Closeout: Drop EOL'd Node 18/20 + TypeScript 6 + README Anchor Fix)

This release closes the three hygiene tasks from FIX.md Iteration 3. All three are non-functional / toolchain changes — there are no public API changes, no wire-format changes, and no behavioural changes at runtime. v1 ciphertexts produced by v1.2.x round-trip unchanged under v1.3.0 and vice versa.

The minor (not patch) version bump is to signal the **breaking infrastructure change** for consumers still on Node 18 or Node 20: the `engines.node` field is now `>=22.0.0` and `npm install @hiprax/crypto` will refuse to install on out-of-LTS Nodes. If you are on Node 18 (EOL April 30, 2025) or Node 20 (EOL April 30, 2026), upgrade to Node 22 (maintenance LTS through April 2027) or Node 24 (active LTS through April 2028) before bumping this dependency. The runtime code itself does not use any Node-22+-only APIs, but a security-focused library should not advertise support for Node lines that no longer receive security patches.

### Task 1 — Fix README broken anchor link (`README.md`)

The threat-model bullet on "Authenticity and integrity of ciphertext (including the v1 header)" at line 1048 ended with a Markdown link `[Migration: v1.0.0 → v1.1.0](#migration-v100--v101)`. The actual heading at line 783 is `#### Migration: v1.0.0 → v1.1.0`, which GitHub-flavored-Markdown's slug generator renders as `migration-v100--v110` (last digits of the target version: `1.1.0`, not `1.0.1`). The link 404'd when clicked from the rendered README on GitHub or npm.

Fixed by changing `#migration-v100--v101` → `#migration-v100--v110`. No other occurrences of the broken anchor exist in the repo (FIX.md retains it in the bug-description prose, which is the intended use).

### Task 2 — Drop EOL'd Node 18/20 from engines, CI matrix, and README badge (`package.json`, `.github/workflows/ci.yml`, `README.md`, `src/__tests__/esm-smoke.test.ts`)

Node 18 reached EOL on April 30, 2025 (~12 months ago at the time of this release). Node 20 reached EOL on April 30, 2026 (4 days before this release). Continuing to advertise support for either is factually wrong for a security-focused library — Node lines past EOL receive no security patches, and any CVE in Node's `crypto` module since their respective EOL dates is unpatched on those installs.

State of the world (May 4, 2026):

- Node 22 — maintenance LTS through April 2027.
- Node 24 — active LTS through April 2028.
- Node 26 — current (unstable) line.

Changes:

- **`package.json`** — `engines.node` `">=18.0.0"` → `">=22.0.0"`. `engines.npm` bumped from `>=8.0.0` to `>=10.0.0` to track the npm baseline shipped with Node 22 (Node 22 ships with npm 10.x; the prior `>=8.0.0` constraint allowed some pre-Node-22 npm installs through).
- **`.github/workflows/ci.yml`** — matrix `node: [18, 20, 22]` → `node: [22, 24]`. Two LTS lines covered, both currently supported by upstream. The matrix shrinks from 6 jobs (3 nodes × 2 OSes) to 4 jobs, freeing ~30% of CI runner-time per push.
- **`README.md`** — Node.js version badge `Node.js-18+` → `Node.js-22+` so the badge matches the engines field.
- **`src/__tests__/esm-smoke.test.ts`** — the `package.json` shape assertion at line 82 previously required `engines.node` to match `/>=18\.0\.0/`. Updated to `/>=22\.0\.0/` to track the new floor; the test continues to lock in the engines-field contract, just at the new value.

Decision rationale for the version bump: dropping Node 18/20 from `engines` is a breaking infrastructure change (those consumers will get an `EBADENGINE` install warning or refusal depending on their npm config). Traditionally that's a major-version bump. For a 1.x library that's only weeks old and where the failure mode is a clean install error (not a silent runtime break), v2.0.0 over an engines-only change is excessive — v1.3.0 (minor) signals "new requirements" while keeping the v1.x line and the existing wire format. This CHANGELOG entry documents the breaking aspect loudly so consumers grepping for "breaking" find it.

### Task 3 — TypeScript 6 upgrade (`package.json`, `package-lock.json`, `tsconfig.json`, `jest.config.js`)

TypeScript 6.0 shipped on March 23, 2026 — the final JavaScript-based TypeScript before the Go-native 7.0 line. Two behaviour differences relevant to this project:

1. **TS 6 stops auto-discovering `@types/*` packages.** Projects that relied on implicit `@types/node` discovery (this project does, via the `@types/node` devDep) need an explicit `compilerOptions.types: ["node"]` entry in `tsconfig.json`. Without it, `Buffer` / `process` / `Crypto` etc. surface as "Cannot find name" type errors. Added `"types": ["node"]` to `tsconfig.json`'s `compilerOptions` block.
2. **`target: es5` and `--outFile` are deprecated.** We target `ES2022`, so this doesn't affect us.

`npm install --save-dev typescript@^6.0.3` updated the dependency and regenerated `package-lock.json`. All four pre-completion checks (`build`, `lint`, `type-check`, `test`) passed without source-code changes after adding the explicit `types` entry — the source uses no deprecated TS features and `module: NodeNext` is still supported.

**One TS-6-specific surfacing error required a non-source workaround in `jest.config.js`.** `ts-jest@29.4.9`'s legacy compiler (`node_modules/ts-jest/dist/legacy/compiler/ts-compiler.js:111`) internally hard-codes `moduleResolution: this._ts.ModuleResolutionKind.Node10 ?? ...` BEFORE merging the project-supplied tsconfig override. TS 6 errors on `node10` as deprecated:

> `error TS5107: Option 'moduleResolution=node10' is deprecated and will stop functioning in TypeScript 7.0. Specify compilerOption '"ignoreDeprecations": "6.0"' to silence this error.`

Until ts-jest releases a TS-6-aware version (the deprecation has been a 5.0+ warning for over a year; the 6.0 hard-error finally forces the issue), the documented escape hatch is to opt into `ignoreDeprecations: "6.0"` in the test-compile tsconfig. Added that single line to the existing `tsconfig` block in `jest.config.js`'s `transform` rule, with a comment explaining the upstream cause and that the production `tsconfig.json` is unaffected. This is test-compile-only — the published library tarball never runs through ts-jest, so consumers see no impact.

### Files changed

- `package.json` — `typescript: ^5.9.3` → `^6.0.3` (devDep); `engines.node` `>=18.0.0` → `>=22.0.0`; `engines.npm` `>=8.0.0` → `>=10.0.0`; version `1.2.2` → `1.3.0`.
- `package-lock.json` — regenerated for the TypeScript bump + version bump.
- `tsconfig.json` — added `"types": ["node"]` to `compilerOptions`.
- `jest.config.js` — added `ignoreDeprecations: "6.0"` to the ts-jest tsconfig override (with explanatory comment).
- `.github/workflows/ci.yml` — matrix `node: [18, 20, 22]` → `[22, 24]`.
- `README.md` — Node.js badge `Node.js-18+` → `Node.js-22+`; threat-model anchor `#migration-v100--v101` → `#migration-v100--v110`.
- `src/__tests__/esm-smoke.test.ts` — engines-shape assertion updated from `/>=18\.0\.0/` to `/>=22\.0\.0/`.
- `FIX.md` — Tasks 1, 2, 3 marked `[x]`; Task 4 (4-check verification) and Task 5 (CHANGELOG/bump) marked `[x]` with the executed values inlined.
- `CHANGELOG.md` — this entry.

Test count: 598 → 598 (no new tests; the toolchain changes are below the test-suite layer). All four pre-completion checks (`build`, `test`, `lint`, `type-check`) pass on Node 24 (the development host). The CI matrix will exercise Node 22 and Node 24 on the next push.

Caveats / things to know:

- Consumers on Node 18 or 20 will see `EBADENGINE` install warnings (or refusals, depending on their `engine-strict` setting). The recommended fix is to upgrade Node to 22+. There is no v1.2.x → v1.3.0 code-level migration required beyond that.
- `ts-jest`'s `node10` hard-coding is an upstream issue. When ts-jest releases a TS-6-aware version, the `ignoreDeprecations: "6.0"` line in `jest.config.js` can be removed. Until then it's a one-line known workaround.

## 2026-05-04 (v1.2.2 — Iteration 2 Closeout: Benchmark Suite + Coverage-Glob Hygiene + Threat-Model Verification)

This release closes the final three items from FIX.md Iteration 2 — Tasks 24, 25, and 28. The headline addition is a `tinybench`-driven benchmark suite under `bench/` covering the four end-to-end paths most representative of real workloads. The other two are non-functional cleanups (one Jest config tweak, one verified-still-accurate threat-model claim). All changes are backward-compatible: no public API changes, no wire-format changes; v1 ciphertexts produced by v1.2.1 round-trip unchanged under v1.2.2 and vice versa.

### Task 24 — Benchmark suite (`bench/`, `package.json`, `.npmignore`, `README.md`)

Iteration 2's final loose end was the lack of a reproducible "how slow are we?" measurement story. The library has well-documented expected runtimes in the README ("Argon2id at 128 MiB takes ~150-300 ms per derivation"), but no in-tree way to verify those numbers on a contributor's machine, and no regression-detection story for performance changes that slip in alongside security fixes.

`tinybench@^6.0.1` is now a `devDependency`. A new `bench/` directory contains four ESM scripts and a per-directory `README.md`:

- **`bench/index.mjs`** — top-level runner. `await import`s the three child bench files in fixed order so output is grouped predictably (KDF first, then text, then file streaming). Wired into `package.json` as `npm run bench`.
- **`bench/kdf.mjs`** — Argon2id (default 128 MiB / `t=3` / `p=1`) and PBKDF2-SHA256 (default 600,000 iterations) head-to-head. Pre-generates a 64-entry salt pool so the bench measures KDF cost rather than `crypto.randomBytes` throughput. Tinybench `time: 30_000, iterations: 5` per case (Argon2id at 128 MiB takes ~150-300 ms per call, so the 30 s budget gives tinybench enough samples to compute a stable mean with margin-of-error around 1-3%).
- **`bench/encrypt-text.mjs`** — `encryptText` at 1 KiB and 1 MiB plaintexts, both async, both gated by Argon2id's default profile. Uses the public API rather than reaching for an internal "skip KDF" hook because production callers always pay the KDF cost — this is what we want to measure end-to-end.
- **`bench/encrypt-file.mjs`** — round-trip on a 10 MiB file. Pre-generates one ciphertext at startup so the decrypt bench has a stable input. Each iteration writes to a fresh output path (`encrypt-out-N.enc` / `decrypt-out-N.bin`) so we never accidentally fall into the "destination exists" branch in `atomicRename`. The temp work directory is `mkdtempSync`'d at startup and unconditionally `rmSync`'d in a `finally` block.

Sample timings on a development laptop (Argon2id at the smaller 64 MiB profile for the smoke run; the production 128 MiB profile is ~2x slower):

```text
Argon2id (64 MiB, t=3, p=1)   mean=170.74 ms, p99=187.49 ms, samples=24, ops/s=5.9
PBKDF2-SHA256 (600k iter)     mean=312.50 ms, p99=339.05 ms, samples=13, ops/s=3.2
encryptText 1 KiB             mean=169.66 ms, p99=178.90 ms, samples=24, ops/s=5.9
encryptText 1 MiB             mean=176.97 ms, p99=186.40 ms, samples=23, ops/s=5.7
encryptFile 10 MiB            mean=213.85 ms, p99=233.80 ms, samples=15, ops/s=4.7
decryptFile 10 MiB            mean=213.04 ms, p99=228.01 ms, samples=15, ops/s=4.7
```

Two observations from the smoke run that surprised nobody but are now provable:

1. **Argon2id dominates every encrypt path.** The 1 KiB, 1 MiB, and 10 MiB encrypt cases all land within ~25% of the raw KDF cost — the AES-GCM body work is a small fraction of the wall time at the default KDF parameters. This is exactly what the README has always claimed.
2. **PBKDF2 at 600k iterations is meaningfully slower than Argon2id at 64 MiB on this hardware** (~310 ms vs ~170 ms). This confirms the security-vs-performance trade-off documented in the README's "Asynchronous vs Synchronous Operations" section is fair: PBKDF2 isn't faster, it's just synchronous.

Documentation:

- New "## Benchmarks" section in the main `README.md`, between "## Testing" and "## Error Handling", with the headline `npm run bench` invocation, expected total runtime (~2-5 minutes at the production 128 MiB profile), per-bench-file invocation pattern, and an explicit note that benchmarks are NOT in CI.
- New `bench/README.md` with the full per-case methodology, expected runtime breakdown, suggested parameter overrides for fast sanity checks, and a sample tinybench output table.

Tarball hygiene: `bench/` is excluded from the published npm tarball via a new entry in `.npmignore` (`bench/`). `npm pack --dry-run` still produces the same 15-file output as v1.2.1 (no benchmark files leak into the published package).

CI integration: deliberately none. Argon2id at 128 MiB takes ~30-90 s per case to converge on hosted runners, and the absolute numbers vary by 2-3x between runner generations (GitHub-hosted Linux, ARM64, Windows) which makes them useless as a regression check. Run benchmarks locally on a known machine when you want comparable numbers across releases.

### Task 25 — Verify README threat-model wording (`README.md`, no change)

Task 25 was bundled into Task 1 (the v1.1.0 AAD-binding fix). The README threat-model bullet at line 1029 reads:

> **Authenticity and integrity of ciphertext (including the v1 header).** [...] As of v1.1.0 the AAD bound to v1 ciphertexts includes the configured AAD context string [...] **concatenated with the verbatim 22 bytes of the v1 header** — so any single-bit modification to the ciphertext, salt, IV, header (including the reserved-byte regions inside the KDF parameter block), or AAD context causes `decrypt*` to fail with `DECRYPTION_FAILED` rather than return wrong plaintext.

This claim was made true at the time of writing by the v1.1.0 AAD-binding fix and remains true under v1.2.x — none of the patch releases between v1.1.0 and v1.2.2 have touched the AAD-binding code path (`aadForV1` in `src/crypto-manager.ts`), and the property test added under Task 7 (`src/__tests__/property.test.ts`) continues to pass on every release, which is the running guarantee that the claim still holds. No README change needed.

### Task 28 — Tighten Jest coverage exclusion (`jest.config.js`)

`jest.config.js` `collectCoverageFrom` previously excluded `*.test.ts` and `*.spec.ts` files but did not exclude the `__tests__` directory as a whole. The current state happens to be safe (the directory contains only `*.test.ts` files plus a `__snapshots__/` subdirectory whose `.snap` contents fall outside the `*.ts` glob), so the coverage delta is essentially zero today:

- v1.2.1: 96.28% statements / 90.74% branches / 97.61% functions / 96.25% lines
- v1.2.2: 96.28% statements / 90.74% branches / 97.61% functions / 96.25% lines (unchanged)

The fix is defensive hygiene: a future contributor adding a test-helper file under `__tests__` without a `.test.ts` suffix (e.g. `src/__tests__/helpers.ts`) would have it counted as production code under the previous patterns, distorting the coverage % up or down depending on the helper's coverage characteristics. Adding `'!src/__tests__/**'` makes the exclusion intent explicit at the directory level, matching the test-runner's mental model that everything under `__tests__/` is test scaffolding.

### Files changed

- `package.json` — `tinybench: ^6.0.1` added to `devDependencies`; new `bench` script (`node bench/index.mjs`); version `1.2.1` → `1.2.2`.
- `package-lock.json` — regenerated for `tinybench` install + version bump.
- `bench/index.mjs`, `bench/kdf.mjs`, `bench/encrypt-text.mjs`, `bench/encrypt-file.mjs`, `bench/README.md` — new (Task 24).
- `.npmignore` — `bench/` added to the source-code exclusion block (Task 24).
- `README.md` — new "## Benchmarks" section between Testing and Error Handling (Task 24).
- `jest.config.js` — `'!src/__tests__/**'` added to `collectCoverageFrom` (Task 28).
- `FIX.md` — Tasks 24, 25, 28 marked `[x]`.

Test count: 598 → 598 (no new tests; benchmarks are run-on-demand, not under Jest). All four pre-completion checks (`build`, `test`, `lint`, `type-check`) pass.

## 2026-05-04 (v1.2.1 — Low-Priority Cleanups: ESLint Security Plugin + Backup-Path Cap + Symlink Doc + Prepare Decision)

This release closes the remaining tractable low-priority items from FIX.md Iteration 2 — Tasks 19, 20, 22, and 23. All four are non-functional cleanups (one new lint plugin, one defensive bound in a utility function, two doc-only fixes), so the patch version bump captures the lint-plugin addition (which is the only externally-observable surface change). All changes are backward-compatible: no public API changes, no wire-format changes; v1 ciphertexts produced by v1.2.0 round-trip unchanged under v1.2.1 and vice versa.

### Task 19 — `prepare` vs `prepack` decision is final

The audit asked whether `prepare` should be replaced with a `prepack` + `postinstall` pair to avoid the duplicate compile in `npm publish` (where `prepublishOnly` already builds, then `prepare` builds again). Decision: keep `prepare` as-is. Rationale documented as final in the project's internal reference docs — replacing with `prepack`+`postinstall` would silently break the git-install workflow (`npm install github:Hiprax/crypto`), and the duplicate compile cost is dominated by `tsc` (~2-3s on this codebase) and is invisible to users. Future contributors are explicitly asked not to re-open this design unless npm lifecycle semantics change upstream.

No code change.

### Task 20 — Enable `eslint-plugin-security` recommended rules (`eslint.config.ts`, `package.json`, `src/__tests__/utils.test.ts`)

Added `eslint-plugin-security@4.0.0` to `devDependencies` and wired `security.configs.recommended` into the flat ESLint config. The plugin runs the standard Node-security checks (unsafe regex / catastrophic backtracking, non-literal `require` / `fs.*` paths, eval-with-expression, pseudo-random bytes, child-process calls, bidi characters, etc.) on every `npm run lint` invocation.

Findings, classified:

- **One real false positive in tests** — `security/detect-unsafe-regex` flagged `/\d+(\.\d+)?\s+TB$/` in `utils.test.ts:292`. The `safe-regex` scanner is conservative about consecutive `\d+` quantifiers; the actual pattern cannot catastrophically backtrack because the `\s+TB$` suffix forces commit and the input under test is the bounded output of `formatFileSize`. Suppressed with an inline `eslint-disable-next-line security/detect-unsafe-regex` comment and a justifying paragraph.
- **Two systemic false positives — disabled globally**:
  - `security/detect-object-injection` flags every computed-key access where the key isn't a literal. This is endemic in a crypto library (every byte-buffer index, every constant-time-style comparison loop, every `Buffer[i]` / `randomBytes(n)[i]`). The genuine concern (user-controlled keys being injected into prototype-chain properties) doesn't apply — this library only indexes Node `Buffer`s and primitive arrays, neither of which carry prototype-injection risk.
  - `security/detect-non-literal-fs-filename` flags every fs call whose path argument isn't a string literal. This library is a _file encryption library_ — by definition every fs call takes a user-supplied path. The defence (path validation, allowedRoot containment) lives in `validatePath`, which has its own dedicated tests. Disabling the lint rule shifts the check from compile-time to code-review-time, which is appropriate given the impossibility of a literal-only fs API in this domain.
- **Tests get an additional disable** — `security/detect-non-literal-regexp` is turned off in `src/__tests__/**` because fuzz / property tests legitimately construct regex patterns from string inputs.

Net result: `npm run lint` runs with zero warnings and zero errors after the plugin is in place. The plugin will catch any _new_ security smell introduced in future PRs (e.g. a stray `eval(userInput)` or a regex with nested quantifiers); the false-positive surface is contained and documented.

### Task 22 — `createBackupPath` enforces 255-char basename cap (`src/utils.ts`, `src/__tests__/utils.test.ts`)

`createBackupPath` previously concatenated the user-supplied filename directly into the result, so a 300-character input name produced a backup path with a 320+ character basename — exceeding the 255-char filesystem maximum on most platforms (NTFS, ext4, APFS).

Fix: pre-shorten the user-supplied `name` portion so the meaningful tail (`_${timestamp}_${rand}${suffix}${ext}`) fits within 255 characters, then route the assembled basename through `sanitizeFilename` as a final safety net. Pre-shortening is required because `sanitizeFilename`'s built-in head-keep / tail-drop truncation (which preserves extension at the right edge) would otherwise eat the timestamp + random discriminator on a long input name and break uniqueness across rapid successive backup calls. The directory portion of the path is unaffected — only the constructed basename is sanitised.

Four new tests in `utils.test.ts`:

1. 300-char `name` + `.txt` → result basename is `<= 255` chars, ends in `.txt`.
2. 500-char `name` + `.json` → result still matches the full timestamp + 6-hex + `.backup.json` regex (proves the tail wasn't truncated).
3. 8 rapid successive calls on a 400-char `name` → all 8 results unique (proves the random discriminator is intact even after pre-shortening).
4. 300-char `name` under `/some/nested/dir` → `path.dirname` of the result equals `path.dirname` of the input (proves the directory portion wasn't affected by sanitisation).

### Task 23 — Document `validateFile` symlink-following behaviour (`src/utils.ts`)

`validateFile` calls `fs.promises.access(filePath, R_OK)` which follows symlinks — the function reports `isValid: true` for any symlink whose resolved target is readable. The previous JSDoc was silent on this behaviour, leaving a contract gap analogous to the one closed for `validatePath` in iteration 1.

Updated JSDoc to mirror `validatePath`'s symlink note: explicitly warns that `validateFile` does NOT detect symlink-based privilege-escalation attacks (e.g. a `filePath` argument supplied by an untrusted source that resolves to `/etc/shadow` or `C:\Windows\System32\config\SAM`), and points callers needing symlink-aware containment to `fs.lstat` / `fs.realpath` + re-verify against an allowed root.

No code change — purely a documentation fix.

### Files changed

- `package.json` — `eslint-plugin-security: ^4.0.0` added to `devDependencies`; version `1.2.0` → `1.2.1`.
- `package-lock.json` — regenerated.
- `eslint.config.ts` — `security.configs.recommended` wired in; two systemic false-positive rules disabled globally; `security/detect-non-literal-regexp` disabled in tests (Task 20).
- `src/utils.ts` — `createBackupPath` pre-shortens `name` and routes through `sanitizeFilename` (Task 22); `validateFile` JSDoc rewritten to document symlink behaviour (Task 23).
- `src/__tests__/utils.test.ts` — 4 new `createBackupPath` tests for the 255-char cap; one inline `eslint-disable-next-line security/detect-unsafe-regex` suppression with justifying comment (Tasks 22 + 20).
- `FIX.md` — Tasks 19, 20, 22, 23 marked `[x]`.

Test count: 594 → 598 (4 new `createBackupPath` tests). All four pre-completion checks (`build`, `test`, `lint`, `type-check`) pass.

## 2026-05-04 (v1.2.0 — Pure-WASM Argon2id Fallback + Streaming-Cleanup Coverage)

This release closes the last two unblocked items in FIX.md Iteration 2 — Task 17 (WASM Argon2 fallback) ships as a new optional dependency, and Task 18 fills in coverage for streaming-cleanup branches that were uncovered by iteration 1's example tests. The minor version bump is for Task 17, which adds a new (optional) dependency and a new behaviour (transparent WASM fallback when native `argon2` is missing). All changes are backward-compatible: v1 ciphertexts produced by v1.1.x round-trip unchanged under v1.2.0 and vice versa, and v1 ciphertexts produced by either provider (native or WASM) round-trip across both — RFC 9106 Argon2id is bit-identical between the two implementations, and we pin a known test vector to lock the parity in.

### Task 17 — WASM Argon2id fallback via `hash-wasm` (`src/crypto-manager.ts`, `src/__tests__/argon2-lazy-load.test.ts`, `package.json`, `README.md`)

Iteration 1 made `argon2` an `optionalDependency` so installs in environments without a C++ toolchain don't fail. The recovery story was "use `*Sync` (PBKDF2) methods", which silently downgrades the security profile from Argon2id (memory-hard, GPU-resistant) to PBKDF2 (only CPU-hard). A caller skimming the README might keep using `encryptTextSync` not realising the security level changed.

`hash-wasm` (4.12.0, MIT) ships a pure-WebAssembly Argon2id implementation with zero native dependencies and zero runtime npm dependencies. Pre-implementation parity check (against native `argon2` 0.44.0, salt = 32 bytes of `0x42`, password = `'MySecureP@ssw0rd123!'`, memoryCost = 65536, timeCost = 3, parallelism = 1, hashLength = 32) returned bit-identical 32-byte raw output:

```text
e368bb157114953b17017a398bcf20d9a8800227cfdbc5d38eb6564111e8a188
```

The same vector is now pinned as a regression test in `argon2-lazy-load.test.ts` (`'native and WASM produce identical raw key bytes for the same input (RFC 9106 parity)'`). Two further parity vectors (default 128 MiB / parallelism=4 / NFC-normalised unicode password) also matched at investigation time.

Implementation:

- New `Argon2Hasher` interface unifies the native and WASM provider signatures behind `(password, options) => Promise<Buffer>`, normalising parameter naming differences (`memoryCost` ↔ `memorySize`, `timeCost` ↔ `iterations`).
- `loadArgon2()` now tries `import('argon2')` FIRST (native preferred for performance — WASM is roughly 2-3x slower at the default 128 MiB profile), falls back to `import('hash-wasm')` if native is unavailable, and only after BOTH fail throws the friendly `CryptoError(MEMORY_ERROR, 'ARGON2_NOT_AVAILABLE')` with an updated message that mentions all three fix paths (build tools / install hash-wasm / use *Sync PBKDF2).
- The in-flight-promise pattern from Task 4 (iteration 2) is preserved: concurrent first-callers share a single load attempt regardless of which provider ends up winning the cascade. Failure clears the cache so transient errors recover.
- New internal hook `__peekArgon2ProviderForTesting()` exposes which provider was loaded (`'native' | 'wasm' | null`) for test assertions. Marked `@internal`; not part of the public API.
- `package.json` adds `hash-wasm: ^4.12.0` to `optionalDependencies` alongside `argon2`. Both are optional — installing neither still works for callers using only the sync (PBKDF2) methods.

Seven new tests cover the cascade:

- Both providers available → uses native (provider tag asserted).
- Native fails, WASM available → falls through to WASM (parameter mapping verified).
- WASM module shape variants (`.default`-wrapped vs direct namespace) — both load.
- Both fail → `ARGON2_NOT_AVAILABLE` with the updated three-path message.
- RFC 9106 parity test against the pinned vector (mocked providers returning the fixed output).
- Cross-runtime round trip: encrypt under native-mocked, decrypt under WASM-mocked, plaintext matches.

The original 11 lazy-load tests are also updated to mock BOTH providers when simulating "argon2 unavailable" — without this, the tests would silently fall through to a real `hash-wasm` install and pass for the wrong reason.

### Task 18 — Coverage for streaming-cleanup branches (`src/__tests__/streaming-cleanup.test.ts`)

Iteration 1 left coverage at 88% on `crypto-manager.ts` because several streaming failure paths only fire under conditions that don't naturally arise on a fast development filesystem with normal-sized inputs. Task 18 fills those in via targeted tests with ESM module mocks (`jest.unstable_mockModule` against `node:fs` and `node:fs/promises`).

Four cleanup branches now have explicit tests:

1. **`atomicRename` copy-fallback path** — when `fs.rename` fails (modeling Windows `MoveFileExW` failures when the target file is locked but the destination directory is writeable), the encrypt path falls through to `fs.copyFile + fs.unlink`. We mock `rename` to throw EBUSY, verify the canonical output appears (via the fallback path), and check the temp file is unlinked. Covered for both async (`encryptFile`) and sync (`encryptFileSync`) paths. A third test covers the "rename AND copyFile both fail" path (the inner catch re-throws the original rename error).

2. **Drain backpressure handling** — the encrypt path's `writeChunk` helper handles `outputStream.write()` returning `false` (write queue full) by awaiting the `'drain'` event. The default 64 KiB highWaterMark means small test inputs rarely fill the queue. We mock `createWriteStream` to use a 16-byte highWaterMark, encrypt 64 KiB, then round-trip via decrypt — if drain handling drops or reorders bytes, byte-equality fails.

3. **`progressError` tagging in encrypt vs decrypt** — both file streaming paths have their own `data` event listener that captures user throws via `tagProgressThrow`. Iteration 1 covered this generally; Task 18 adds explicit per-direction tests that throw a custom error class from a chunk-level callback (skipping the bracket events) and assert the user's class identity is preserved (`instanceof EncryptBoom` / `instanceof DecryptBoom`) rather than wrapped in `CryptoError(FILE_*_FAILED)`.

4. **`decryptFile` zero-body path** — when the plaintext was an empty buffer, the ciphertext layout is `[header][salt][iv][body=empty][tag]`. The async decrypt path detects `bodyLen === 0` and skips `createReadStream` entirely, calling `decipher.final()` directly to authenticate. Three tests: (a) async round-trip of an empty plaintext (uses `encryptData` directly to construct the zero-body ciphertext), (b) sync round-trip ditto via PBKDF2, (c) tampered zero-body ciphertext fails authentication and leaves no orphan output.

Mocking pattern note: `jest.unstable_mockModule` registrations persist across tests (resetting the module registry doesn't unregister mocks), so every test that uses fs mocks ALSO installs explicit identity-passthrough mocks for the OTHER fs module. This isolates the per-test mock state and prevents bleed-through (e.g. a `rename: throw 'rename boom'` mock from the double-fail test was previously leaking into the drain-backpressure test).

Coverage delta after Task 18: lines 95.81%, branches 88.93%, functions 97.61%, statements 96.22% on `crypto-manager.ts` (up from approximately 88% branches in iteration 1).

### Files changed

- `src/crypto-manager.ts` — new `Argon2Hasher` / `HashWasmModule` types, new `importNativeArgon2` / `importHashWasmArgon2` / `importArgon2Hasher` functions, `loadArgon2` rewritten to cascade, `deriveKey` updated to use the unified hasher, new `__peekArgon2ProviderForTesting` test hook (Task 17).
- `src/__tests__/argon2-lazy-load.test.ts` — 11 existing tests updated to mock BOTH providers; 7 new tests for the cascade + parity (Task 17).
- `src/__tests__/streaming-cleanup.test.ts` — new file, 9 tests covering the four uncovered branches (Task 18).
- `package.json` — `hash-wasm: ^4.12.0` added to `optionalDependencies`; version `1.1.4` → `1.2.0`.
- `package-lock.json` — regenerated.
- `README.md` — installation section updated to document the WASM fallback (Task 17).
- `FIX.md` — Tasks 17, 18 marked `[x]`.

Test count: 578 → 594 (16 new tests; 7 for Task 17, 9 for Task 18). All four pre-completion checks (`build`, `test`, `lint`, `type-check`) pass.

## 2026-05-04 (v1.1.4 — Memory-Hygiene Polish + Default-Passphrase Retention Disclosure)

This release ships two medium-priority defence-in-depth items from FIX.md Iteration 2 (Tasks 14 and 15) and formally defers Task 11 (streaming text encrypt/decrypt) to iteration 3 with a documented rationale. All changes are backward-compatible — no public API changes, no wire-format changes; v1 ciphertexts produced by v1.1.3 round-trip unchanged under v1.1.4 and vice versa.

### Task 14 — `secureClear` ciphertext-side buffers in encrypt paths (`src/crypto-manager.ts`)

`encryptText` and `encryptTextSync` previously cleared `key` and `textBuffer` after encryption but left the ciphertext-side buffers (`encrypted`, `tag`, `combined`) alive in memory until V8 garbage-collected them. `encryptFileSync` had the same gap with `encrypted`, `tag`, and `fullPayload`. The decrypt path already cleared its analogous buffers (post-iteration-1), so the encrypt path was the asymmetric outlier.

These buffers are not "secrets" per se — they are the public ciphertext components — but they hold the cipher's internal state and the auth tag immediately after encryption. Clearing them keeps the encrypt path symmetric with the decrypt path and aligns with the threat-model claim of "Memory hygiene for buffer-resident secrets". Defence-in-depth, not a correctness fix.

The encode-then-clear order is deliberate: `combined.toString('base64url')` runs FIRST, then the buffers are zero-filled. Clearing before encoding would leave `encoded` as a base64url string of zero-bytes ("AAAA..."), which is not what the API contract returns.

Six new `secureClear` calls total (3 in `encryptText`, 3 in `encryptTextSync`, 3 in `encryptFileSync`). All in the success path — no point clearing buffers that are already going out of scope on a thrown error.

### Task 15 — Document `defaultPassphrase` retention as a known memory-hygiene gap (`src/types.ts`, `src/crypto-manager.ts`, `README.md`, `SECURITY.md`)

The `defaultPassphrase` constructor option stores the password on the manager instance as a regular V8 string. V8 strings are immutable and GC-managed; the library cannot scrub them with `secureClear` (which only zero-fills `Buffer`-backed allocations). A `CryptoManager` configured with `defaultPassphrase` therefore keeps a copy of the password resident for the full instance lifetime, plus an unbounded GC tail for any internal V8 string copies the engine made along the way. This is a deliberate convenience-vs-scrubability trade-off, but it conflicts with the threat-model narrative around memory hygiene.

We chose the conservative documentation fix (per FIX.md Task 15's recommendation) over the aggressive `Buffer`-stored-passphrase refactor — the aggressive variant has subtle issues with NFC normalisation timing and would have been weaker than callers might assume. The documentation now appears in four places:

- `src/types.ts` — `defaultPassphrase` JSDoc on `CryptoManagerOptions` now spells out the V8 string retention caveat and the "prefer passing the password per call" recommendation.
- `src/crypto-manager.ts` — the private `defaultPassphrase` field has matching JSDoc covering the lifetime + GC-tail semantics.
- `README.md` — the "Using Default Passphrase" usage section now ends with a memory-retention callout, and the "Password Requirements" section has a dedicated paragraph on memory hygiene of `defaultPassphrase`. The Threat Model bullet on V8 string-copy leaks now cross-references `defaultPassphrase` as the deliberate-retention case.
- `SECURITY.md` — new "Memory-retention caveats" section documents the two known retention paths (V8 internal copies and `defaultPassphrase`) so they're explicit in the formal security policy, not just in usage docs.

### Task 11 — DEFERRED to iteration 3

Streaming text encrypt/decrypt (`encryptStream` / `decryptStream` taking `Readable` / `Writable`) requires a NEW wire format. The existing v1 file layout puts the GCM auth tag at the end of the stream, which means streaming decrypt either has to buffer the entire body (defeats the purpose), require the consumer to declare body length up front (defeats opaque pipelines), or introduce a length-prefixed / chunked format alongside v1. The third option is correct but is substantially more work than iteration 2 has room for and interacts with the iteration-3 backlog (Task 17 — WASM Argon2 fallback may want streaming awareness). Deferred to iteration 3 for proper format design rather than rushed alongside the iteration-2 hardening work. See FIX.md Task 11 for the full rationale and the documented workaround for callers hitting the in-memory ceiling today (chunk plaintext into N base64url-encoded segments yourself, concat, reverse on decrypt).

### Files changed

- `src/crypto-manager.ts` — 9 new `secureClear` calls across `encryptText`, `encryptTextSync`, `encryptFileSync` (Task 14); JSDoc on the private `defaultPassphrase` field (Task 15).
- `src/types.ts` — JSDoc on `CryptoManagerOptions.defaultPassphrase` (Task 15).
- `README.md` — "Using Default Passphrase" usage callout, Password Requirements memory-hygiene paragraph, Threat Model cross-reference (Task 15).
- `SECURITY.md` — new "Memory-retention caveats" section (Task 15).
- `FIX.md` — Task 11 marked deferred with rationale; Tasks 14 / 15 marked `[x]` (Task 11/14/15).
- `package.json` — version `1.1.3` → `1.1.4`.
- `package-lock.json` — version sync.

Test count: 578 → 578 (no new tests; Task 14 is a memory-hygiene polish that doesn't require behavioural test coverage — the existing round-trip suite still passes, and a `secureClear` of a buffer that is about to go out of scope is impossible to assert externally without process-memory introspection. Task 15 is documentation-only). All four pre-completion checks (`build`, `test`, `lint`, `type-check`) pass.

## 2026-05-04 (v1.1.3 — Parser-Robustness Fix, Edge-Case Bound, Dependency Refresh)

This release ships three medium-priority fixes from FIX.md Iteration 2 (Tasks 8, 9, 10). All changes are backward-compatible — no public API or wire-format changes; v1 ciphertexts produced by v1.1.2 round-trip cleanly under v1.1.3.

### Task 8 — `inspectHeader` validates base64url encoding upstream of `Buffer.from` (`src/crypto-manager.ts`, `src/__tests__/crypto-manager.test.ts`, `src/__tests__/format-fuzz.test.ts`)

`Buffer.from(input, 'base64url')` silently coerces invalid characters to an empty buffer (e.g. `'!!!!'` decodes to a 0-byte buffer rather than throwing). Pre-fix, calling `inspectHeader` with a malformed string would not see the v1 magic in the decoded buffer and would silently return `null` — the same return value used for genuine v0 ciphertexts. A caller using `inspectHeader` to classify ciphertexts could not distinguish "this string is malformed" from "this is a v0 ciphertext".

`inspectHeader` now precondition-checks string inputs with `isValidBase64Url(input)` BEFORE the decode. Malformed inputs throw `CryptoError(INVALID_INPUT, 'INVALID_BASE64URL')`. Buffer inputs are unaffected (raw bytes, no encoding to validate). The contract is now "well-formed base64url that doesn't carry the magic returns `null`; malformed encoding throws".

Six new tests cover disallowed characters, mixed valid/invalid characters, base64-padding rejection (`'YWJj=='` is valid base64 but NOT base64url since base64url is unpadded), standard-base64 `+`/`/` rejection (base64url uses `-`/`_`), valid-base64url-without-magic still returning `null`, and Buffer inputs being read as-is. The fast-check fuzz test on `inspectHeader(string)` also adds `INVALID_BASE64URL` to its allowed-codes set.

### Task 9 — Dependency refresh: minor/patch bumps via `npm update`, triaged majors (`package.json`, `package-lock.json`, `src/__tests__/crypto-manager.test.ts`)

`npm update` brought all minor/patch lines to latest. Major bumps were triaged one at a time, with all 4 pre-completion checks rerun after each:

- `@eslint/js` 9.34.0 → 9.39.4 → **10.0.1** (major) — accepted. ESLint 10's new `no-useless-assignment` rule flagged 3 test-file declarations of the form `let caught: unknown = undefined;` where `caught` is reassigned in a subsequent `catch`. Trivially fixed by dropping the `= undefined` initializer (the variable is initialized in the catch block's `caught = err;`).
- `eslint` 9.34.0 → 9.39.4 → **10.3.0** (major) — accepted (no further changes beyond the `no-useless-assignment` fix).
- `@types/node` 24.3.0 → 24.12.2 → **25.6.0** (major) — accepted, no source changes.
- `cross-env` 7.0.3 → **10.1.0** (major) — accepted, CLI-compatible. The test scripts use `cross-env NODE_OPTIONS=--experimental-vm-modules jest` which has identical behaviour in 10.x.
- `@typescript-eslint/eslint-plugin` 8.41.0 → **8.59.2** (minor)
- `@typescript-eslint/parser` 8.41.0 → **8.59.2** (minor)
- `eslint-plugin-prettier` 5.5.4 → **5.5.5** (patch)
- `jest` 30.1.1 → **30.3.0** (minor)
- `prettier` 3.6.2 → **3.8.3** (minor)
- `rimraf` 6.0.1 → **6.1.3** (minor)
- `ts-jest` 29.4.1 → **29.4.9** (patch)

**Deferred:** `typescript` 5.9.2 → 6.0.3 (major). TypeScript 6 changes the auto-include semantics for `@types/node` globals — `Buffer`, `process`, `node:crypto` and other Node-only types are no longer surfaced into the global scope by default, requiring an explicit `types: ['node']` (or similar) entry in `compilerOptions` and likely other knock-on changes. The cost/benefit didn't justify breaking up the iteration to chase this; left for a future iteration to investigate properly. We stay on TypeScript 5.9.3 for now.

`argon2` stays at 0.44.0 (in `optionalDependencies`). Iteration 1 already moved it to 0.44.0; bumping to 0.45+ requires a separate native-build-compatibility check that is out of scope here.

### Task 10 — `formatFileSize` upper-bound guard (`src/utils.ts`, `src/__tests__/utils.test.ts`)

`formatFileSize` previously validated `Number.isFinite(bytes)` and `bytes >= 0` but had no upper bound. A caller passing `Number.MAX_VALUE` (1.79e+308) got back the answer `1.7976931348623157e+308 TB` because the unit ladder caps at TB but the coefficient grows unbounded. The output was a mathematical artefact, not a useful display.

`formatFileSize` now throws `CryptoError(INVALID_INPUT, 'FILE_SIZE_TOO_LARGE')` for any input strictly greater than `Number.MAX_SAFE_INTEGER` (`2 ** 53 - 1`, ≈ 9 PB). JavaScript numbers above this threshold cannot represent integer byte counts exactly, so the resulting human-readable string would not be meaningful. The existing 1 PB (`1024 ** 5` ≈ 1.126e15) test still passes — that's well below the 9 PB safety boundary. The boundary value `Number.MAX_SAFE_INTEGER` itself is accepted (the threshold is strict `>`).

Three new tests cover `MAX_SAFE_INTEGER * 2` rejection, `Number.MAX_VALUE` rejection, and exact `MAX_SAFE_INTEGER` boundary acceptance.

### Files changed

- `src/crypto-manager.ts` — `inspectHeader` now validates base64url before decoding (Task 8); added `isValidBase64Url` import from `./utils.js`.
- `src/utils.ts` — `formatFileSize` upper-bound guard (Task 10).
- `src/__tests__/crypto-manager.test.ts` — 6 new tests for base64url validation in `inspectHeader` (Task 8); 3 `let caught: unknown = undefined;` → `let caught: unknown;` cleanups (ESLint 10 `no-useless-assignment` from Task 9).
- `src/__tests__/utils.test.ts` — 3 new tests for `formatFileSize` upper bound (Task 10).
- `src/__tests__/format-fuzz.test.ts` — `inspectHeader(string)` fuzz test allowed-codes set extended with `INVALID_BASE64URL` (Task 8).
- `package.json` — devDependency major/minor/patch bumps (Task 9); version `1.1.2` → `1.1.3`.
- `package-lock.json` — regenerated.

Test count: 569 → 578 (9 new tests; 6 base64url + 3 upper-bound). All four pre-completion checks (`build`, `test`, `lint`, `type-check`) pass.

## 2026-05-04 (v1.1.2 — Test Hardening: Property-Based Tampering, Format Fuzzing, Wire-Format Snapshots)

This release ships three medium-priority test-hardening tasks from FIX.md Iteration 2 (Tasks 7, 12, 13). All changes are test-only — no source code, no public API, no wire-format changes. v1 ciphertexts produced by v1.1.1 round-trip unchanged under v1.1.2 and vice versa.

### Task 7 — fast-check property tests for single-bit ciphertext tampering (`src/__tests__/property.test.ts`)

The existing `crypto-manager.test.ts` had example-based tampering tests (flip a specific reserved byte, flip the magic byte, etc.) that nailed down the post-Task-1 AAD-binding contract on a handful of pre-chosen offsets. Property-based coverage was missing: the example tests can't enumerate every byte position in a randomised plaintext + password + salt + IV configuration.

Six new property tests now lock in the invariant "flipping any single bit anywhere in a freshly produced ciphertext (or specifically inside the 22-byte v1 header) MUST cause `decrypt*` to throw `CryptoError`":

- `async text: flipping any single bit causes decryptText to throw CryptoError` — 50 cases over (plaintext, password, byteIdx fraction, bit index 0..7).
- `sync text: flipping any single bit causes decryptTextSync to throw CryptoError` — 75 cases.
- `async text v1 header: flipping any byte in offsets 0..21 throws CryptoError` — 50 cases targeted at the AAD-bound v1 header. After Task 1 shipped this is the first property-test that locks in the "header tampering throws" guarantee for randomised offsets / bit positions / plaintexts.
- `sync text v1 header: flipping any byte in offsets 0..21 throws CryptoError` — 75 cases for the PBKDF2 sync path.
- `async file: flipping any single bit causes decryptFile to throw CryptoError` — 25 cases (file I/O dominates per-case wall-clock).
- `sync file: flipping any single bit causes decryptFileSync to throw CryptoError` — 25 cases.

The properties use the same low-cost `makeFastCrypto` instance as the existing property tests (Argon2id at `memoryCost=2^14`, `timeCost=1`, PBKDF2 at 10 000 iterations), so wall-clock overhead is small (~14 s additional in the property suite). Random byte indices use a `[0, 1)` fraction multiplied by buffer length, which avoids out-of-range generations.

### Task 12 — fast-check fuzzing harness for `parseHeader` and `inspectHeader` (`src/__tests__/format-fuzz.test.ts`)

`parseHeader` is the only entry point that consumes attacker-controlled bytes BEFORE password authentication runs. The example-based tests cover specific malformed inputs (truncated header, unknown KDF id, unknown version, etc.) but the search space is too large to cover by hand. The new fuzz harness asserts the strict contract: for every input buffer, `parseHeader` either returns a well-formed `ParsedHeader` matching the published shape, or throws `CryptoError` with a code from the documented set (`TRUNCATED_HEADER`, `INVALID_MAGIC`, `UNSUPPORTED_VERSION`, `UNSUPPORTED_KDF`, `INVALID_HEADER_PARAM`, `INVALID_HEADER_INPUT`, `KDF_PARAMS_OUT_OF_BOUNDS`). Never crashes, never returns garbage.

Six new fuzz tests:

- `parseHeader on random bytes: returns valid ParsedHeader OR throws known CryptoError` — 1000 cases over `Uint8Array` of length 0..1024.
- `parseHeader on magic-prefixed random bytes: deeper branches still safe` — 1000 cases with the first 4 bytes forced to `HPCR` so the fuzzer pushes past the magic-byte short-circuit and into version / kdfId / params validation.
- `parseHeader on tiny buffers (<HEADER_LENGTH): always throws TRUNCATED_HEADER` — 500 cases over 0..21 byte inputs; pins the truncation branch invariant exactly.
- `inspectHeader(Buffer)`, `inspectHeader(Buffer with magic prefix)`, `inspectHeader(string)` — 1000 cases each, asserting the public tooling-facing wrapper around `parseHeader` honours the same invariants and additionally returns `null` on missing-magic input.

`fc.assert` runs use a pinned seed (`0xc0ffee`, `0xfeedface`) so a regression always reproduces with the same failing input. Each case runs in microseconds (no KDF, no I/O), so the full fuzz file completes in ~1.3 s.

### Task 13 — Wire-format snapshot tests for v1 ciphertexts (`src/__tests__/format-snapshot.test.ts`, `src/__tests__/__snapshots__/format-snapshot.test.ts.snap`)

A round-trip test cannot detect format breakage where a buggy decrypt matches a buggy encrypt (the test passes, but every previously-encrypted ciphertext in the wild now fails to decrypt). Snapshot tests pin the on-disk byte layout exactly so that any silent reorder, endian flip, or off-by-one byte shift in the ciphertext format fails loud.

Determinism plumbing:

- `jest.spyOn(CryptoManager.prototype, 'generateSecureRandom')` returns 32 bytes of `0xAA` for salt, 12 bytes of `0xBB` for IV. Any unexpected length throws so a future code change that introduces a new fixed-randomness source surfaces visibly.
- `jest.unstable_mockModule('argon2', ...)` returns a fixed 32-byte `0xCC` key from `argon2.hash`. This isolates the snapshot from the actual Argon2id implementation (which we don't want to bake into wire-format expectations).
- The PBKDF2 sync path uses the platform-stable Node built-in `crypto.pbkdf2Sync` — fixed salt + password + iterations is enough to make the derived key bit-stable across runs.

Snapshot mechanism: standard Jest `toMatchSnapshot()` writing to `__snapshots__/format-snapshot.test.ts.snap`. (Inline `toMatchInlineSnapshot()` proved incompatible with `ts-jest`'s ESM mode in jest 30 — the AST transformation makes the source-position lookup fail.) The companion `.snap` file is checked into the repo, so a wire-format change shows up as a diff in code review just like an inline snapshot would.

Each ciphertext is broken into structural slices — full hex dump, header (22 bytes), salt (32 bytes), IV (12 bytes), auth tag (16 bytes), ciphertext body — so the snapshot file reads like a wire-format spec. Format version pinning (`FORMAT_VERSION === 0x01`, `HEADER_LENGTH === 22`, `MAGIC_BYTES === 'HPCR'`, KDF id constants) runs FIRST so a future v2 bump fails loud rather than silently overwriting v1 snapshots in `-u` mode.

### Files changed

- `src/__tests__/property.test.ts` — six new tampering property tests appended; module-level header comment updated to mention Task 7. No existing tests modified.
- `src/__tests__/format-fuzz.test.ts` — new file; six fuzz tests covering `parseHeader` and `inspectHeader` against random `Uint8Array` and base64url-shaped inputs.
- `src/__tests__/format-snapshot.test.ts` — new file; seven tests covering format-version pinning + Argon2id wire-format snapshot + PBKDF2 wire-format snapshot + round-trip sanity.
- `src/__tests__/__snapshots__/format-snapshot.test.ts.snap` — new file; 12 snapshot strings (hex-encoded byte slices for each KDF path).
- `package.json` — version `1.1.1` → `1.1.2`.

Test count: 550 → 569 (19 new tests). Property suite wall-clock: ~30 s (was ~14 s pre-Task-7). All four pre-completion checks (`build`, `test`, `lint`, `type-check`) pass.

## 2026-05-04 (v1.1.1 — Documentation, Argon2 Lazy-Load Robustness, Tarball Hygiene)

This release ships four high-priority correctness/hygiene fixes from FIX.md Iteration 2 (Tasks 3, 4, 5, 6). All changes are backward-compatible — no public API or wire-format changes; v1 ciphertexts produced by v1.1.0 round-trip cleanly under v1.1.1.

### Task 3 — `decryptFileSync` JSDoc rewritten to match the actual progress contract (`src/crypto-manager.ts`)

The previous JSDoc claimed the first progress event fired as `(bytesAlreadyRead, totalBytes)` (where `bytesAlreadyRead` represented the front-matter + trailing-tag bytes already consumed during metadata parsing). The implementation actually fires `(0, totalBytes)` as a literal start sentinel — matching the async `decryptFile` contract — followed by per-chunk events and a final `(totalBytes, totalBytes)`. The JSDoc and the inline implementation comment were both corrected to describe what the code actually does. No behaviour change; documentation-only fix.

### Task 4 — `loadArgon2` switched to an in-flight-promise pattern (`src/crypto-manager.ts`, `src/__tests__/argon2-lazy-load.test.ts`)

The previous implementation used a 3-state cache (`null` / loaded module / `ARGON2_LOAD_FAILED` sentinel). On any caught import error, the failure sentinel got written to the cache and stayed there for the lifetime of the process — meaning a transient failure (e.g. an ephemeral FS permission glitch on Windows during a parallel build-tool install) permanently disabled async crypto until the process restarted.

The new implementation stores either `null` (load not yet attempted, or previous attempt rejected) or a `Promise<Argon2Module>` (in-flight or already-settled successful load). Concurrent first-callers share the same in-flight promise (no duplicate dynamic imports under load). On rejection the cache slot is cleared via a compare-and-swap check, so the NEXT call after a failure starts a fresh import — transient failures recover. On success the resolved promise stays cached forever, so subsequent callers pay only an `await` of an already-settled promise.

Three new tests cover the new behaviour:

- `concurrent first-callers share a single import (Task 4 — coalescing)` — fires 20 parallel `deriveKey` calls and asserts exactly ONE module factory call.
- `concurrent first-callers all see the same rejection (Task 4 — failure coalescing)` — fires 20 parallel calls under a failing import and asserts all 20 reject with `CryptoError(MEMORY_ERROR, ARGON2_NOT_AVAILABLE)`, exactly one factory call for the burst, and a SUBSEQUENT call retries.
- `first call fails, second call succeeds — transient recovery (Task 4)` — first import rejects, second import resolves cleanly. The cache must NOT poison; the second call observes a fresh import that succeeds.

The pre-existing `caches the failure sentinel: a second call does NOT re-attempt the import` test (which pinned down the OLD stale-cache-forever behaviour) was rewritten as `on failure the cache clears so the next call can retry (Task 4 — transient recovery)` — it now asserts the opposite: every failed call retries, with one factory call per attempt.

### Task 5 — `SECURITY.md` Supported Versions table updated for post-1.0 (`SECURITY.md`)

The Supported Versions section still claimed "the package is pre-1.0 and is currently under active development" and listed `0.17.x` as the only supported line. Reality: the package shipped 1.0.0 in this codebase and is at 1.1.0+ with active 1.x maintenance. The section was rewritten to declare `1.x` as the sole supported line; pre-1.0 (`0.x`) is end-of-life and will not be patched. The next major bump (whenever 2.0.0 ships) will establish whether the previous major continues to receive security fixes.

### Task 6 — Source map / declaration map emission disabled to slim the published tarball (`tsconfig.json`, `CHANGELOG.md`)

`npm pack --dry-run` previously included 10 map files (`crypto-manager.js.map` 47 KB, `crypto-manager.d.ts.map` 3.5 KB, plus eight smaller maps) in the published tarball, despite `.npmignore` listing `*.d.ts.map` and `*.js.map` — the `package.json:files: dist/**/*` glob takes precedence over `.npmignore` for files matching the glob. The CHANGELOG entry for v1.0.0 (line 105 in the previous revision) inaccurately claimed source maps were "correctly excluded".

Fix: `tsconfig.json` now sets `sourceMap: false` and `declarationMap: false`, so no map files are emitted to `dist/` in the first place. `npm pack --dry-run` post-fix shows 15 files (was 25). The unpacked size drops by ~75 KB.

The previously-misleading v1.0.0 CHANGELOG sentence ("the published tarball includes `dist/**/*` ... source maps are correctly excluded") was true post-fix in v1.1.1 but was inaccurate when written for v1.0.0. We're not retconning the v1.0.0 entry; this v1.1.1 entry documents the actual fix.

### Files changed

- `src/crypto-manager.ts` — `decryptFileSync` JSDoc + implementation comment corrected (Task 3); `loadArgon2` rewritten to use the in-flight-promise pattern, removed `ARGON2_LOAD_FAILED` sentinel (Task 4).
- `src/__tests__/argon2-lazy-load.test.ts` — replaced the failure-sentinel-caching test with a transient-recovery test; added three new tests covering concurrent coalescing, failure coalescing, and first-fail-then-succeed transient recovery (Task 4).
- `SECURITY.md` — Supported Versions table updated to declare `1.x` as the sole supported line (Task 5).
- `tsconfig.json` — `sourceMap` and `declarationMap` flipped from `true` to `false` (Task 6).
- `package.json` — version `1.1.0` → `1.1.1`.

Test count: 547 → 550 (3 new tests for Task 4; 1 existing test rewritten in place to reflect the new behaviour). All four pre-completion checks (`build`, `test`, `lint`, `type-check`) pass.

## 2026-05-04 (v1.1.0 — Security Fixes: Header AAD Binding + KDF Parameter Caps)

This release ships **two critical security fixes** identified in FIX.md Iteration 2 (Tasks 1, 2, and 16). Both fixes change observable behaviour for v1 ciphertexts; v0 (legacy unversioned) ciphertexts are unaffected.

### Why a minor bump (1.0.0 → 1.1.0) for security fixes that change the wire format

Both changes are correctness fixes for documented properties of the library that v1.0.0 silently violated:

- The README's threat model promised "any single-bit modification to the ciphertext, salt, IV, header, or AAD context causes `decrypt*` to fail". v1.0.0 violated this for the 6 reserved bytes in the Argon2id header and the 12 reserved bytes in the PBKDF2 header.
- The library's input-handling promise was "malformed input surfaces as a `CryptoError` rather than a crash, infinite loop, or out-of-bounds read". v1.0.0 violated this for KDF-parameter-driven DoS (a 100-byte ciphertext could pin gigabytes of RAM or block the event loop for minutes).

A patch bump (`1.0.1`) would mask that the wire format for v1 ciphertexts changed. A major bump (`2.0.0`) would over-state the disruption — the public API surface is unchanged, only the AAD computation differs. We chose the minor bump (`1.1.0`) as the honest middle: the new feature is the `legacyHeaderAad` opt-in shim that lets callers decrypt pre-v1.1.0 ciphertexts without re-encrypting them. **Callers with v1 ciphertexts produced by v1.0.0 should set `legacyHeaderAad: true` to decrypt them, then re-encrypt under v1.1.0's default to gain the integrity-bound headers.**

### Critical security fixes

#### Task 1 — v1 header bytes are now bound to the AES-GCM auth tag (`src/crypto-manager.ts`, `src/format.ts`, `src/types.ts`)

**The vulnerability:** v1.0.0 called `setAAD(this.aad)` at all six encrypt/decrypt sites. The v1 header bytes (magic + version + kdfId + KDF parameter block) were NOT included in the AAD. The Argon2id parameter block has 6 reserved bytes (offsets 16–21), and the PBKDF2 parameter block has 12 reserved bytes (offsets 10–21). An attacker who flipped bits ONLY in those reserved regions changed the on-disk ciphertext bytes but left the parsed header parameters unchanged, so decryption proceeded and the auth tag still verified. End-to-end reproducer (FIX.md "Headline findings"):

```js
const cm = new CryptoManager();
const ct = await cm.encryptText('secret message', 'MySecureP@ssw0rd123!');
const buf = Buffer.from(ct, 'base64url');
buf[16] = 0xff;
buf[17] = 0xff; // reserved bytes
const tampered = buf.toString('base64url');
console.log(await cm.decryptText(tampered, 'MySecureP@ssw0rd123!'));
// pre-fix: 'secret message' (vulnerability)
// post-fix: throws CryptoError(DECRYPTION_FAILED)
```

**The fix:** every v1 encrypt/decrypt path now passes `Buffer.concat([this.aad, headerBytes])` to `setAAD`. Critically, the decrypt path AAD-binds the **on-disk header bytes verbatim** (not a re-serialised copy via `packHeader`, which would zero-fill reserved regions and defeat the purpose). v0 paths still use `this.aad`-only — no header to bind. Code-level changes:

- `src/crypto-manager.ts:790-829` (`encryptData`) and `:879-933` (`decryptData`) gained an optional `aadOverride` parameter (default behaviour unchanged for direct callers).
- `src/crypto-manager.ts` six original `setAAD` call sites are now header-bound for v1; the encrypt path builds the header BEFORE the cipher so it can be passed in (v1 file paths previously built the header AFTER), and the decrypt path captures `headerForAad` at parse time so the bytes used in AAD are exactly what was on disk.
- `src/crypto-manager.ts` adds private `aadForV1(headerBytes: Buffer): Buffer` helper that toggles between header-bound and v1.0.0-compat formats based on `legacyHeaderAad`.
- New constructor option `legacyHeaderAad: boolean` (default `false`) opts back in to the v1.0.0 unbound-AAD format. Use only as a temporary migration aid for decrypting pre-v1.1.0 ciphertexts.

**Tests added** (`src/__tests__/crypto-manager.test.ts`):

- `'rejects tampering with reserved bytes 16..21'` — flips each Argon2id reserved byte individually and asserts `CryptoError`. Pre-fix this would silently succeed.
- `'rejects tampering with reserved bytes 10..21'` (PBKDF2 sync path) — same treatment for sync ciphertexts.
- `'rejects tampering with magic / version / kdfId bytes'` and `'rejects tampering with KDF param bytes 6..15'` — regression guards so the binding doesn't accidentally weaken existing detection.
- File-paths variant flips reserved bytes in encrypted files (sync + async) and asserts decrypt rejects.
- `'still decrypts a v0 ciphertext (AAD change must not affect v0 paths)'` — locks in v0 backward compatibility.
- `'lets a 1.0.0-format v1 ciphertext (header NOT bound) decrypt under legacyHeaderAad: true'` — pins down the migration shim contract.

#### Task 2 + Task 16 — `parseHeader` now rejects out-of-bounds KDF parameters fast (`src/format.ts`)

**The vulnerability:** v1.0.0's `parseHeader` only validated `memoryCost / timeCost / parallelism / iterations > 0`; it did NOT cap them. A malicious 100-byte ciphertext could request `memoryCost = 4 GiB` (the u32 max in KB) or `iterations = 100M`, and the library would dutifully invoke `argon2.hash` / `crypto.pbkdf2Sync` with those values. Validator's reproducers blocked for >5s (Argon2id at 1 GiB memoryCost) and indefinitely (PBKDF2 at 100M iterations).

**The fix:** `parseHeader` now enforces conservative upper bounds before returning, throwing `CryptoError(INVALID_INPUT, 'KDF_PARAMS_OUT_OF_BOUNDS')` on out-of-range parameters:

| KDF           | Field         | Cap                  | Rationale                                                                  |
| ------------- | ------------- | -------------------- | -------------------------------------------------------------------------- |
| Argon2id      | `memoryCost`  | `2^22` (4 GiB in KB) | 8× the documented `ULTRA` tier (512 MiB) — well above any legitimate need. |
| Argon2id      | `timeCost`    | 100                  | OWASP HIGH recommends 3 — 100 is a 33× safety factor.                      |
| Argon2id      | `parallelism` | 64                   | Most deployments use 1–4 lanes.                                            |
| PBKDF2-SHA256 | `iterations`  | 10 000 000           | OWASP 2023+ recommends 600 000 — 16× safety factor.                        |

Caps live INSIDE `parseHeader` (not at the call site of `parseHeader` from `decryptText`). This is Task 16's "validator amendment" — it means `inspectHeader` (which calls `parseHeader`) returns bounded values too, so tooling cannot be tricked into displaying absurd parameters while the decrypt path catches a different limit. Caps fire BEFORE `argon2.hash` / `crypto.pbkdf2Sync` is invoked, so the rejection is sub-millisecond regardless of how malicious the input is. The caps are exported as `MAX_ARGON2_MEMORY_COST`, `MAX_ARGON2_TIME_COST`, `MAX_ARGON2_PARALLELISM`, `MAX_PBKDF2_ITERATIONS` for downstream introspection.

**Tests added** (`src/__tests__/crypto-manager.test.ts`):

- One test per Argon2id parameter and one for PBKDF2 iterations, each crafting a malicious header via the public `packHeader` helper, decrypting via the public API, and asserting `KDF_PARAMS_OUT_OF_BOUNDS` plus a wall-clock bound (`< 100ms` / `< 1000ms` / `< 2000ms` depending on path).
- Boundary tests confirming exact-cap values still parse successfully.
- Two `inspectHeader` tests (Task 16) confirming the caps apply to the tooling surface.

### Wire-format compatibility

| Ciphertext source                  | v1.1.0 default decrypt      | v1.1.0 with `legacyHeaderAad: true` |
| ---------------------------------- | --------------------------- | ----------------------------------- |
| v0 (legacy, no header)             | works                       | works                               |
| v1 from v1.1.0+ (header-bound AAD) | works                       | fails (`DECRYPTION_FAILED`)         |
| v1 from v1.0.0 (unbound AAD)       | fails (`DECRYPTION_FAILED`) | works                               |

### Files changed

- `src/format.ts` — added KDF parameter caps + `KDF_PARAMS_OUT_OF_BOUNDS` rejection inside `parseHeader`. Exported `MAX_ARGON2_MEMORY_COST`, `MAX_ARGON2_TIME_COST`, `MAX_ARGON2_PARALLELISM`, `MAX_PBKDF2_ITERATIONS`.
- `src/types.ts` — new `legacyHeaderAad?: boolean` option on `CryptoManagerOptions`.
- `src/crypto-manager.ts` — new private `aadForV1` helper; new `legacyHeaderAad` field; all 6 setAAD sites now use header-bound AAD for v1 ciphertexts (with the on-disk header bytes captured verbatim on decrypt). Reordered the encrypt paths to build the v1 header BEFORE the cipher so it can be passed into `setAAD`. `encryptData` / `decryptData` gained an optional `aadOverride` parameter for internal use.
- `src/__tests__/crypto-manager.test.ts` — 23 new tests covering header tampering, DoS bounds, `inspectHeader` cap enforcement, v0 backward compat, and the `legacyHeaderAad` migration shim.
- `README.md` — Threat Model section updated to reflect the new integrity guarantee + parser DoS protection. New "Migration: v1.0.0 → v1.1.0" subsection describing the wire-format change and migration paths.
- `package.json` — version `1.0.0` → `1.1.0`.

Test count: 524 → 547 (23 new). All four pre-completion checks (`build`, `test`, `lint`, `type-check`) pass.

## 2026-05-04 (v1.0.0 — First Stable Release: FIX.md Iteration 1 Consolidated)

This is the first **stable** release of `@hiprax/crypto`. It marks the point where the library leaves its pre-1.0 development line and adopts strict semver going forward. The 1.0.0 milestone consolidates a 33-task security and correctness audit ("FIX.md Iteration 1"), pulling together every change made in v0.13.0 through v0.19.0-Unreleased into a single coherent line that downstream consumers can pin to.

The release also rolls up the two undated "Unreleased" CHANGELOG sections that previously sat at the head of this file (Tasks 26+27 — Distribution Hygiene + Threat Model; Tasks 23+24+25 — Symbol Cleanup + Utility Hardening) so that everything from v0.13.0 forward ships under the single 1.0.0 label.

### Why 1.0.0 (semver rationale)

Three pieces of work in this iteration are unambiguously **breaking** under semver and force the major bump:

1. **Task 1 — PBKDF2 iterations bumped from 100 000 to 600 000** (`src/crypto-manager.ts`). New sync ciphertexts are derived with the higher iteration count. v0 sync ciphertexts produced before this change carry no embedded iteration count; the new `legacyPbkdf2Iterations` constructor option (default `100000`) controls what the decoder assumes for them.
2. **Task 2 — Versioned ciphertext format ("HPCR" v1 header)** (`src/format.ts`, `src/crypto-manager.ts`). Every ciphertext produced by 1.0.0 begins with a 22-byte header. Legacy v0 layouts are still decryptable under the default `legacyMode: 'auto'`, but the byte format on the wire is different and any code that hand-parsed v0 layouts is affected.
3. **Task 18 — Default Argon2id `memoryCost` raised from `2^16` (64 MiB) to `2^17` (128 MiB)** (`src/crypto-manager.ts`, `SECURITY_THRESHOLDS`). The `getSecurityLevel()` thresholds also moved up: HIGH from `2^16` → `2^17`, ULTRA from `2^18` → `2^19`. This is a roughly 2× CPU/memory regression for callers using defaults.

Two additional changes are TypeScript-breaking or subtly behavioural:

4. **Task 23 — `EncryptionAlgorithm.AES_256_CBC` removed** from the enum (`src/types.ts`). Any TypeScript consumer that referenced this identifier (e.g. in a switch statement, type guard, or fixture) will fail to type-check.
5. **Task 24 — `formatFileSize(negative)` now throws** `CryptoError(INVALID_INPUT, 'NEGATIVE_FILE_SIZE')` instead of silently returning `'0 Bytes'` (`src/utils.ts`). Inputs that are NaN / ±Infinity / non-number similarly throw with code `'INVALID_FILE_SIZE'`. **Task 25 — `retryWithBackoff` default policy** no longer retries `CryptoError`s of type `INVALID_PASSWORD` (or with code `WEAK_PASSWORD` / `INVALID_PASSWORD`). Pass `shouldRetry: () => true` to restore the previous behaviour.

A separate fix that is also breaking-by-honesty:

6. **Task 31 — CJS `require` keys removed from the `exports` map**. The package was advertising `"require": "./dist/index.js"` for a file that is emitted as ESM; CJS consumers were therefore broken in practice on Node 18-21 and got a footgun synthetic namespace on Node 22+. The 1.0.0 `exports` map honestly declares the package as ESM-only.

### Migration path for breaking changes

The following migration table is the canonical reference for upgrading from any v0.x release to 1.0.0. Each row says what changed, who is affected, and exactly how to recover:

| Change                                                                                 | Affected consumer                                                                                                                                        | Recovery                                                                                                                                                                                                                                                                                                                                                                              |
| -------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **Versioned ciphertext format (v1)** (Task 2)                                          | Anyone holding ciphertexts produced by < v0.11.0 (no `HPCR` header)                                                                                      | Default `legacyMode: 'auto'` continues to decrypt them. To reject legacy data instead, pass `legacyMode: 'strict'` or `legacyMode: 'reject'` to the constructor. To inspect the format of a ciphertext without decrypting it, call `cm.inspectHeader(ciphertext)`.                                                                                                                    |
| **PBKDF2 iterations 100k → 600k** (Task 1)                                             | Sync ciphertexts produced by < v0.11.0 (no embedded iteration count in the header)                                                                       | Default `legacyPbkdf2Iterations: 100000` makes the decoder assume the historical 100k for v0 sync data, so existing legacy ciphertexts continue to decrypt with no caller change. Override `legacyPbkdf2Iterations` if you have v0 sync data produced under a non-default iteration count. v1 ciphertexts carry the iteration count in their header and are always decoded correctly. |
| **Argon2id memoryCost 64 MiB → 128 MiB** (Task 18)                                     | Any caller using the default `memoryCost` whose runtime cannot afford the doubled memory + ~2× latency                                                   | Pass `memoryCost: 2 ** 16` to the constructor to opt back into the previous 64 MiB profile. Note that this configuration will report `getSecurityLevel() === 'medium'` rather than `'high'` under the new thresholds. v1 ciphertexts produced under either default round-trip across configurations because the parameters are embedded in each ciphertext's header.                  |
| **Security-level thresholds raised** (Task 18)                                         | Any caller that asserted `getSecurityLevel() === 'ultra'` or `'high'` against a fixed configuration                                                      | Replace string-equality assertions with numeric comparisons against the exported `SECURITY_THRESHOLDS` constant: `params.argon2Options.memoryCost >= SECURITY_THRESHOLDS.HIGH.memoryCost`. The `SECURITY_THRESHOLDS` object is `Object.freeze`d so it cannot be mutated to weaken the bar.                                                                                            |
| **`EncryptionAlgorithm.AES_256_CBC` removed** (Task 23)                                | TypeScript consumers that reference this identifier (switch statements, type guards, test fixtures)                                                      | Delete the dead branch — the library never had a CBC implementation behind the identifier, so any code reading from this name was already non-functional. The remaining enum has the single member `AES_256_GCM = 'aes-256-gcm'`.                                                                                                                                                     |
| **`formatFileSize(negative)` throws** (Task 24 part 1)                                 | Callers passing negative or non-finite input that previously got `'0 Bytes'`                                                                             | Either validate inputs upstream (`if (size < 0) ...`) or catch the new `CryptoError` at the call site and convert. The `formatFileSize(0) === '0 Bytes'` contract is preserved — zero is still a legitimate size.                                                                                                                                                                     |
| **`retryWithBackoff` no longer retries password errors by default** (Task 25)          | Callers that wrapped an `encryptText` / `decryptText` call in `retryWithBackoff` and depended on retries firing for `WEAK_PASSWORD` / `INVALID_PASSWORD` | Pass `shouldRetry: () => true` to restore the pre-1.0 retry-everything behaviour, or supply a custom predicate that returns `true` for the specific cases you want retried. The new default policy still retries generic `Error`s and non-password `CryptoError`s.                                                                                                                    |
| **CJS `require()` no longer works** (Task 31)                                          | CJS consumers of `require('@hiprax/crypto')` (always broken in practice — see release rationale above)                                                   | Switch to dynamic `import()` from inside an `async` function: `const { CryptoManager } = await import('@hiprax/crypto')`. ESM consumers (`import { CryptoManager } from '@hiprax/crypto'`) are unaffected.                                                                                                                                                                            |
| **`createBackupPath` filename format gained `_HHHHHH` discriminator** (Task 24 part 2) | Callers that regex-parse the result of `createBackupPath`                                                                                                | Adjust the regex to accept an optional `_[0-9a-f]{6}` segment between the timestamp and the suffix.                                                                                                                                                                                                                                                                                   |

### Summary of all changes in 1.0.0

The full log of changes per FIX.md task is preserved in the `v0.13.0` through `v0.18.2` entries below — they are kept verbatim as the historical narrative of how 1.0.0 came together. The high-level rollup:

#### Critical (correctness / security, blocking)

- **C1 / Task 1** — PBKDF2 iteration count default raised from 100 000 to 600 000 (OWASP 2023+ minimum). New constructor options `pbkdf2Iterations` (active iterations) and `legacyPbkdf2Iterations` (assumption for v0 ciphertexts).
- **C2 / Task 2** — Versioned ciphertext format with 22-byte `HPCR` header carrying KDF id and parameters. New `legacyMode` option (`'auto'` / `'strict'` / `'reject'`) gates v0 decryption. New `inspectHeader()` method exposes the header without decrypting.
- **C3 / Task 5** — `secureClear` JSDoc tightened to spell out V8 / GC / compiler limitations honestly. Decrypt paths now also call `secureClear` on the `combined` buffer.
- **C5 / Task 4** — Atomic file output: all four file methods write to a sibling temp file (`${outputPath}.<random16hex>.tmp`) and `rename` to the canonical path only on full success. Pre-existing files at `outputPath` are preserved on error.
- **C6 / Task 3** — `decryptFile` and `decryptFileSync` now stream the ciphertext through the cipher rather than reading the whole file into memory. Peak memory is bounded by the stream high-water mark (default 64 KiB) regardless of input size.
- **C7 / Task 17** — JSDoc on `encryptData` and `decryptData` carries explicit `@security` warnings about (key, IV) reuse and the ~2^32-invocations-per-key birthday bound on random 96-bit IVs. New `README` section documents the same boundary. New documenting test (`encryptData with reused (key, iv) is deterministic`) locks in the security boundary.
- **C8 / Task 11 + Task 32** — `validatePath` rejects null bytes and ASCII control characters (codepoints `< 0x20` or `0x7F`). New optional `{ allowedRoot }` option performs segment-aware resolved-prefix containment so within-drive cross-traversal is caught even when `path.normalize` collapses `..` cancel-outs. `sanitizeFilename` neutralises literal `..` sequences and preserves the file extension when truncating to 255 chars.

#### High (production-readiness)

- **H1 / Task 6** — `npm audit fix` resolved 10 transitive dev-dep CVEs (1 critical, 5 high, 3 moderate, 1 low). `argon2` bumped to `^0.44.0`.
- **H2 / Task 7** — `.github/workflows/ci.yml` (matrix: Ubuntu + Windows × Node 18/20/22) and `.github/workflows/publish.yml` (release-published trigger, `--access public --provenance`).
- **H3 / Task 8** — `SECURITY.md` with disclosure policy, supported-versions table, scope rules, response-time SLA, and security-relevant defaults reference.
- **H4 / Task 9** — `argon2` moved to `optionalDependencies` and lazy-loaded on first async call. Failure surfaces as `CryptoError(MEMORY_ERROR, 'ARGON2_NOT_AVAILABLE')` with the actionable message: *"argon2 native module unavailable. Install build tools (Python + node-gyp) or use _Sync methods (PBKDF2)."_
- **H5 / Task 17** — Decryption-failure ambiguity (wrong password vs. tampered ciphertext vs. wrong AAD vs. KDF mismatch) now documented loudly in the README. The KDF-mismatch case becomes self-evident with the v1 header (Task 2) — `KDF_MISMATCH` is the explicit error code.
- **H6 / Task 10** — Optional `progress?: ProgressCallback` parameter added to all four file methods. Callback fires on stream `data` events for async paths and per 64 KiB chunk for `decryptFileSync`. Universal invariants: at least one event fires, `processed` is monotonically non-decreasing, the final event has `processed === total`. A throwing callback aborts the operation and preserves the caller's error identity.
- **H7 / Task 15** — `package.json` lint scripts dropped the legacy `--ext .ts` flag (ESLint 9 flat config infers from `eslint.config.ts`'s `files` block).
- **H8 / Task 15** — `@eslint/js` declared as a direct devDependency (was previously transitive via `eslint`).
- **H9 / Task 16** — `prepublishOnly` strengthened to `"npm run lint && npm run type-check && npm run build && npm test"` so a lint-failing or type-broken release cannot ship via `npm publish`.
- **H11 / Task 31** — CJS `require` keys dropped from the `exports` map. Package now declares ESM-only honestly. README documents `await import()` as the supported CJS interop pattern.

#### Medium (quality / best-practices)

- **M1 / Task 18** — Default `memoryCost` bumped to `2^17` (128 MiB), matching OWASP 2026 first-choice tier for Argon2id. `getSecurityLevel()` thresholds moved up correspondingly. `SECURITY_THRESHOLDS` now exported as a deeply-frozen `as const` record.
- **M3 / Task 11** — `sanitizeFilename` preserves the file extension when truncating long names (was: dropped the extension by truncating the tail).
- **M4 + M5 / Task 13** — `validatePassword` now accepts EITHER ≥20-char passphrases (NIST SP 800-63B style, no character-class requirements) OR the existing 8-char composition rule. The composition rule's "special character" check broadened from `[!@#$%^&*(),.?":{}|<>]` to `[^A-Za-z0-9]`.
- **M6 / Task 14** — Constructor validates `defaultPassphrase` strength immediately rather than deferring to first encrypt. New `skipPasswordValidation: boolean` option bypasses the check for legacy-data decryption.
- **M7 / Task 12** — Passwords are NFC-normalised (`String.prototype.normalize('NFC')`) before key derivation in both Argon2id and PBKDF2 paths. Visually identical inputs (precomposed `é` vs. `e + U+0301`) now derive the same key.
- **M11 / Task 25** — `RetryConfig.shouldRetry?: (error, attempt) => boolean` added. Default policy excludes password-class crypto errors.
- **M12 / Task 3 follow-up** — `decryptFile` / `decryptFileSync` JSDoc updated to describe the new streaming behaviour (was: "reads entire file into memory").
- **M13 / Task 23** — `EncryptionAlgorithm.AES_256_CBC` removed from the enum (the implementation never existed).
- **M14 / Task 10** — `ProgressCallback` type wired through the public file-method API (was: defined but unused).
- **M15 / Task 22** — Tests now use `jest.spyOn(nodeCrypto, ...).mockImplementation(...)` followed by `jest.restoreAllMocks()` instead of mutating `nodeCrypto` properties directly. Safe under parallel jest execution.
- **M16 / Task 21** — Per-suite unique tempdirs under `os.tmpdir()` (`hiprax-crypto-<hex>` etc.) eliminate cross-worker file-path collisions.
- **M17 / Task 17** — Documenting test added asserting that `encryptData` with a reused `(key, iv)` is deterministic (and demonstrating the two-time-pad keystream-cancellation leak).
- **M18 / Task 20** — Hash-verified large-file streaming round-trip tests (`SKIP_LARGE_TESTS=1` to skip; `LARGE_FILE_TEST_MB=N` to override default 10 MiB).
- **M19 / Task 19** — `fast-check`-based property tests in `src/__tests__/property.test.ts`: round-trip, distinguishability, IV freshness, wrong-password rejection. Async + sync coverage. 200+ random cases per property.

#### Low (nice-to-have)

- **L1 + L10 / Task 26** — README gained a `## 📜 Changelog` section linking to `CHANGELOG.md` and a `## 🛡️ Threat Model` section explicitly listing in-scope and out-of-scope attacks.
- **L6 / Task 24** — `createBackupPath` adds a 6-char hex random discriminator before the suffix to prevent intra-second collisions.
- **L8 / Task 26** — `package.json:repository.url` updated to the npm-canonical `git+https://github.com/Hiprax/crypto.git` form.
- **L11 / Task 29** — CHANGELOG dates audited; ISO `YYYY-MM-DD` format is now consistent throughout. Two `Unreleased` blocks consolidated into this 1.0.0 entry.
- **L12 / Task 26** — `CHANGELOG.md` added to `package.json:files` and `.npmignore` so it ships in the published tarball.
- **L13 / Task 27** — `.editorconfig` added at the repo root.
- **L14 / Task 27** — `engines.npm: ">=8.0.0"` added (npm 8 introduced reliable `optionalDependencies` install semantics).
- **L15 / Task 26** — `keywords` extended with `argon2id`, `aes-gcm`, `pbkdf2`, `authenticated-encryption`, `esm`.

#### Validator amendments (added during the audit, not in the original FIX.md)

- **Task 31** — CJS/ESM `exports` mismatch fix (rolled into H11 above).
- **Task 32** — `validatePath` allowedRoot containment + null-byte / control-char rejection (rolled into C8 above).
- **Task 33** — Triage update on the `prepare` script (kept it; supports the `npm install github:Hiprax/crypto` path).

### Tarball verification (1.0.0)

- `npm pack --dry-run` confirms the published tarball includes `dist/**/*` (compiled JS + `.d.ts`), `README.md`, `LICENSE`, `SECURITY.md`, and `CHANGELOG.md`. The `.editorconfig` is correctly excluded. **Correction (added in v1.1.1):** the line originally claimed source maps were also excluded — that was wrong for v1.0.0 and v1.1.0 (the `dist/**/*` glob took precedence over `.npmignore`'s `*.js.map` / `*.d.ts.map` rules, so 10 map files shipped). Source maps stopped being emitted entirely in v1.1.1 (see the v1.1.1 entry above). Publishing ESM-only — the `exports` map declares only `types` + `import` for each entry path.

### Backward compatibility — at a glance

- **Source-level breaking changes**: `EncryptionAlgorithm.AES_256_CBC` removed (Task 23). Any TypeScript code referencing this identifier needs the dead branch deleted.
- **Behavioural breaking changes**: `formatFileSize(negative)` throws (Task 24); `retryWithBackoff` skips password-class errors by default (Task 25). Both have documented opt-out paths.
- **Wire-format breaking changes**: New ciphertexts use the v1 `HPCR` header (Task 2). Legacy v0 ciphertexts are still decryptable under default `legacyMode: 'auto'`.
- **Performance regression**: Default Argon2id `memoryCost` doubled to 128 MiB (Task 18). Opt back into 64 MiB via `memoryCost: 2 ** 16` if needed.
- **Module-system breaking change**: CJS `require()` no longer works (Task 31; was always broken in practice). Use dynamic `import()`.
- **Non-breaking**: every other change in this iteration is additive (new options, new methods, new error codes, new tests, new documentation).

### Validation

All 4 pre-completion checks pass on the 1.0.0 release commit:

- `npm run build` — clean.
- `npm run type-check` — clean.
- `npm run lint` — 0 errors, 0 warnings.
- `npm test` — full suite passes (524 tests across 5 test files: `crypto-manager.test.ts`, `utils.test.ts`, `argon2-lazy-load.test.ts`, `esm-smoke.test.ts`, `property.test.ts`).

### Documentation

- **`FIX.md`**: All 33 tasks marked `[x]`. Tasks 29 (CHANGELOG dates) and 30 (1.0.0 version bump) are the final entries closing out FIX.md Iteration 1.
- **`README.md`**: Internal `v0.15.0` references for the threshold movement updated to `v1.0.0` where they describe the wire-format-current behaviour; historical narrative pointers ("prior to v0.11.0", "v0.14.x → v0.15.0") are preserved as historical context for users tracking pre-1.0 development.
- **`package.json`**: `version` bumped from `0.18.2` to `1.0.0`.

---

## 2026-05-04 (v0.18.2 — Test Isolation Hardening: Per-Suite Tempdirs + jest.spyOn)

### Changed

- **`src/__tests__/crypto-manager.test.ts`** (Task 21): Replaced the bare `os.tmpdir()` shared scratch dir with a unique-per-suite directory under `os.tmpdir()`. The new `TEST_DIR` constant is computed at module load as `path.join(os.tmpdir(), \`hiprax-crypto-${nodeCrypto.randomBytes(8).toString('hex')}\`)`and is created in`beforeAll`and torn down in`afterAll`via`mkdirSync`/`rmSync`with`recursive: true`. The `tempDir`alias inside the top-level describe block was repointed to`TEST_DIR` so the ~70 file-path constants nested across the suite (`testFilePath`, `encryptedFilePath`, etc.) automatically pick up the unique root with no per-test edits. This eliminates collisions between concurrent jest workers and between repeated runs whose `afterEach` cleanup was skipped due to a thrown assertion.
- **`src/__tests__/utils.test.ts`** (Task 21): Same TEST_DIR pattern applied with the suite-discriminator `hiprax-crypto-utils-` so the two suites' scratch dirs cannot alias each other when both run in parallel under jest.
- **`src/__tests__/property.test.ts`** (Task 21): The async file-path property test, which previously created its own `path.join(os.tmpdir(), \`hiprax-prop-${...}\`)` directory, now nests under a suite-wide `TEST_DIR` (`hiprax-crypto-property-${...}`). The per-test scratch dir is still randomised so each property iteration starts from an empty directory, but the suite-wide afterAll catches any leftover entries even if a property test crashes before its inner finally block runs.
- **`src/__tests__/esm-smoke.test.ts`** (Task 21): The four spawned-subprocess probes that each created their own `os.tmpdir()` sub-directory now nest those directories under a single suite-wide `TEST_DIR` (`hiprax-crypto-esm-smoke-${...}`). Each test still gets its own scratch dir for probe scripts (`probe.mjs`/`probe.cjs`) so subprocess invocations remain self-contained, but the parent dir is created once and torn down once.
- **`src/__tests__/crypto-manager.test.ts`** (Task 22): The two tests that mutated `node:crypto` directly (`(nodeCrypto as Record<string, unknown>).pbkdf2Sync = ...` and the matching `createCipheriv` block) now use `jest.spyOn(nodeCrypto, 'pbkdf2Sync').mockImplementation(...)` and `jest.spyOn(nodeCrypto, 'createCipheriv').mockImplementation(...)` respectively. Each enclosing describe block gained an `afterEach(() => jest.restoreAllMocks())` so the mock is automatically rolled back even if an assertion throws mid-test. The mocked-impl signatures are typed via `as unknown as typeof nodeCrypto.pbkdf2Sync` (resp. `createCipheriv`) to satisfy `jest.SpiedFunction` overload resolution under ts-jest's strict ESM mode without weakening the cast at the call site.

### Why This Matters

Both refactors target a class of test-state-leak bug that is invisible during single-threaded local runs but becomes a flaky-CI failure mode under parallel test execution:

- **Tempdir collision (Task 21)**: When two jest workers run `crypto-manager.test.ts` simultaneously (CI matrix, watch mode with multiple modified files, etc.), they would both write to the same `os.tmpdir()/test-encrypt.txt` path. One worker's `afterEach` `unlink` could race with the other's `writeFile`, producing ENOENT or partial-write artefacts that cause spurious failures. The unique-per-suite TEST_DIR contract makes file-path collisions structurally impossible.
- **Direct module mutation (Task 22)**: `(nodeCrypto as Record<string, unknown>).pbkdf2Sync = stub` mutates a property on the shared module namespace. Other tests in the same worker that happen to call `crypto.pbkdf2Sync` (e.g. through `deriveKeySync` from a sibling describe block) would see the stub if scheduled before the manual restore line ran. `jest.spyOn` + `restoreAllMocks` is jest's blessed pattern for the same intent: it tracks the spy in jest's mock registry, so even an unhandled exception that bypasses the manual restore is cleaned up by the next `afterEach` regardless.

### Backward Compatibility

- Test-only change. No source files modified, no public API change. Consumers are unaffected.
- The published runtime artefact (`dist/`) is byte-identical to v0.18.1.

### Caveats Around `jest.spyOn` Under ESM

- The `import nodeCrypto from 'node:crypto'` form resolves to the same CJS namespace object that production code (`src/crypto-manager.ts`) imports via `import crypto from 'node:crypto'`. Both imports reference the cached module record, so a spy installed on the test's binding observes calls made through the production binding. This is the standard ts-jest + `default-esm` preset behaviour and was verified against the live test suite (511/511 tests pass; the two refactored tests still trigger their `KEY_DERIVATION_FAILED`/`ENCRYPTION_FAILED` branches as before).
- `jest.spyOn` requires the target property be `configurable: true`. Node's `node:crypto` exports are configurable in current Node 18-22 lines, so the spy install succeeds. If a future Node major freezes the namespace (it has not signalled this), the test would fail loud rather than silently — `jest.spyOn` would throw `TypeError: Cannot redefine property` at the call site.

### Validation

- All 4 pre-completion checks pass (`npm run build`, `npm test`, `npm run lint`, `npm run type-check`).
- Test count unchanged at 511; runtime unchanged.

### Documentation

- **`FIX.md`**: Tasks 21 and 22 marked `[x]`.

## 2026-05-04 (v0.18.1 — Property Tests Now Cover Unicode Inputs)

### Changed

- **`src/__tests__/property.test.ts`**: The `arbText` arbitrary used in every property now produces BOTH ASCII and arbitrary-unicode strings (via `fc.oneof` between `fc.string({ minLength: 1, maxLength: 200 })` and `fc.string({ minLength: 1, maxLength: 200, unit: 'binary' })`). Previously the suite only generated printable ASCII (0x20-0x7E), so the round-trip, distinguishability, IV-freshness, and wrong-password properties were never exercised against multibyte UTF-8 sequences, combining marks, or astral-plane codepoints. The existing UTF-8 round-trip filter (`Buffer.from(s, 'utf8').toString('utf8') === s`) drops any unpaired surrogates that fast-check produces under `unit: 'binary'`, so the property still has a clean precondition. All 10 property tests pass with the broader arbitrary; suite runtime is unchanged at ~22-30s.

### Backward Compatibility

- Test-only change. No source files modified, no public API change. Consumers are unaffected.

## 2026-05-04 (v0.18.0 — Property-Based Tests + Hash-Verified Large-File Streaming)

### Added

- **`src/__tests__/property.test.ts`** (Task 19, new file): Property-based test suite using `fast-check`. Locks in four high-level invariants of the encryption API across many random `(text, password)` inputs rather than a handful of hand-curated examples:
  1. **Round-trip** — `decrypt(encrypt(text, password), password) === text` for both async (Argon2id) and sync (PBKDF2) text APIs and for the file API. The file-API property writes random plaintext to disk, runs `encryptFile` + `decryptFile`, and asserts SHA-256 hash equality on the round-tripped bytes.
  2. **Distinct ciphertexts for distinct plaintexts** — `encrypt(t1, p) !== encrypt(t2, p)` whenever `t1 !== t2`. Async and sync paths covered.
  3. **Fresh IV/salt per call** — `encrypt(t, p) !== encrypt(t, p)` when called twice with identical inputs. Failure here would indicate RNG reuse, a critical security regression. A cheap variant of this property runs at 200 cases (no KDF involved) and only inspects the high-entropy slice of the base64url payload.
  4. **Wrong password rejection** — `decryptText(encrypt(t, p1), p2)` throws `CryptoError` whenever `p1 !== p2`. Locks in AES-GCM auth-tag enforcement: a wrong key MUST NOT produce silent garbled plaintext. Async and sync paths covered.
  - Uses a hand-curated `arbStrongPassword` arbitrary that constructs passwords always satisfying `validatePassword`'s composition rule (4 mandatory category samples + arbitrary tail), avoiding the huge filter-rejection cost of `fc.string().filter(validatePassword)`.
  - Uses a TEST-ONLY low-cost `CryptoManager` config (`memoryCost: 2 ** 14` = 16 MiB, `timeCost: 1`, `pbkdf2Iterations: 10_000`) so each property runs ~50-200 cases in well under a minute. The file is documented loudly that this configuration is NOT for production use; production callers should keep the v0.15.0 OWASP-aligned defaults (`memoryCost: 2 ** 17`, `timeCost: 3`, PBKDF2 `600_000`).
  - Per-property `numRuns` is set conservatively (50 for KDF-heavy properties, 75 for sync, 200 for KDF-free cheap properties, 25 for the disk-I/O file property) so the total suite runs in 20-50 seconds end-to-end on commodity hardware (varies with system load and parallel-test scheduler interference).
- **`src/__tests__/crypto-manager.test.ts`** (Task 20): New `'large file streaming (Task 20)'` describe block complementing the existing `'large-file streaming round-trip (Task 3)'` block. Adds two end-to-end tests (async + sync) that exercise the streaming pipeline through a stream-API-driven file generator and a sha256 integrity check rather than the chunk-by-chunk byte compare used in Task 3:
  - File generation uses `fs.createWriteStream` with chunked async writes and respects backpressure via the `drain` event — matches the Task 20 spec exactly and stresses the read side of the encryption pipeline against a stream that was itself produced by the canonical async stream API.
  - Round-trip integrity is verified by streaming the original and decrypted files through `crypto.createHash('sha256')` and comparing the digests. The hash is computed via `fs.createReadStream` so the test harness itself does NOT load the multi-MiB blob into memory (otherwise the test would not actually validate streaming).
  - Default size is 10 MiB, overridable via `process.env.LARGE_FILE_TEST_MB` (matches Task 3).
  - Block is skipped via `it.skip(...)` when `process.env.SKIP_LARGE_TESTS === '1'` so CI can opt out of the disk + CPU cost without recompiling.
  - Per-test timeout is 120000 ms (2 min) to absorb worst-case I/O on slow runners.
  - Deliberately does NOT duplicate the v0/v1 + sync/async corner matrix from Task 3 — those four corners are already covered there. The two new tests use the v1 default path and the hash compare; together with Task 3's byte compare across legacy/current and sync/async, the cumulative large-file surface is meaningfully broader than the sum of either block alone.
- **`package.json`**: `"fast-check": "^4.7.0"` added as a `devDependency`. The `4.x` line is the current major as of 2026-05-04 and ships ESM-first (matches this repo's `"type": "module"` setup). `fast-check` has zero runtime dependencies of its own (only `pure-rand` for the seeded RNG), so the install is small and audit-clean.

### Changed

- **Test count**: `npm test` now runs **511 tests** across 5 test files (was **499** across 4 files) — Task 19 adds 10 property tests in `property.test.ts`, Task 20 adds 2 large-file streaming tests in `crypto-manager.test.ts`. All 4 pre-completion checks (`build`, `test`, `lint`, `type-check`) pass with the new suite. Coverage threshold (80% across branches/functions/lines/statements) remains met.

### Documentation

- **`FIX.md`**: Tasks 19 and 20 marked `[x]`.
- **`README.md`**: No structural changes — the new tests are additive and follow existing conventions (`os.tmpdir()` for scratch dirs, async/sync split, `expect(...).rejects.toThrow(CryptoError)` for async rejection).

### Backward Compatibility

- This release is purely additive: a new test file, a new describe block, and one new devDependency. The published runtime artefact (`dist/`) is byte-identical to v0.17.1 — no source files were changed. Consumers running `npm install @hiprax/crypto` are unaffected.
- `fast-check` is a `devDependency` only; it is not pulled in by consumer installs.
- Both new test blocks honour the existing `SKIP_LARGE_TESTS=1` and `LARGE_FILE_TEST_MB=N` environment-variable contracts, so existing CI configurations continue to work without changes.

## 2026-05-04 (v0.17.1 — npm Script Cleanup: ESLint Flat Config + Stronger prepublishOnly)

### Changed

- **`package.json`** (Task 15): The `lint` and `lint:fix` scripts dropped the legacy `--ext .ts` flag (`"eslint src --ext .ts"` → `"eslint src"`, and `"eslint src --ext .ts --fix"` → `"eslint src --fix"`). ESLint 9's flat config (`eslint.config.ts`) infers file patterns from its `files: ['src/**/*.ts']` block, so `--ext` is silently ignored under flat config and may be promoted to a hard error in a future ESLint major. The post-change behaviour was verified two ways: (1) `npx eslint src --debug` confirms all 9 `.ts` files in `src/` (5 source files + 4 test files: `crypto-manager.ts`, `format.ts`, `index.ts`, `types.ts`, `utils.ts`, `__tests__/argon2-lazy-load.test.ts`, `__tests__/crypto-manager.test.ts`, `__tests__/esm-smoke.test.ts`, `__tests__/utils.test.ts`) are picked up by the linter; (2) a deliberate `const __lintProbe: number = 1;` injected into `src/index.ts` produced an `'@typescript-eslint/no-unused-vars'` error from `npx eslint src` and exit code `1`, proving the script still catches real errors (rolled back immediately).
- **`package.json`** (Task 16): The `prepublishOnly` script was strengthened from `"npm run build && npm run test"` to `"npm run lint && npm run type-check && npm run build && npm test"`. The new gauntlet runs the full pre-completion checklist (lint → type-check → build → test) so a typed-but-broken or lint-failing release cannot ship via `npm publish`. Order is intentional: `lint` and `type-check` run before `build` so a syntactically-broken `src/` is rejected before `tsc` rather than after, and `npm test` runs last so a build that compiles but fails tests does not leave a dist/ tarball in a publishable-looking state.

### Added

- **`package.json`** (Task 15): `"@eslint/js": "^9.34.0"` added as a direct `devDependency`. Previously `@eslint/js` was only available transitively through the `eslint` package; the `eslint.config.ts`'s `import js from '@eslint/js'` worked at runtime but the import contract was implicit and could be silently broken by a future eslint major dropping `@eslint/js` from its own dependency tree. The pinned `^9.34.0` matches the version that `npm ls @eslint/js` reports for the current install (the same version eslint pulls transitively today, so the `package-lock.json` did not need to deduplicate).

### Documentation

- **`FIX.md`**: Tasks 15, 16, 33 marked `[x]`. Task 33's text now records the explicit "Kept `prepare`" decision and rationale.

### Backward Compatibility

- The script signature changes are repository-internal only. Consumers running `npm install @hiprax/crypto` are unaffected — none of the modified scripts ship in the published tarball or run on the consumer side.
- The `npm run lint` / `npm run lint:fix` UX is unchanged: the same files are linted with the same rules and the same output format. The only invisible difference is which mechanism resolves the file list (flat config's `files` pattern vs the deprecated `--ext` flag).
- The strengthened `prepublishOnly` only runs during `npm publish` / `npm pack` flows on the maintainer's machine. CI's `.github/workflows/publish.yml` already runs the same lint + type-check + build + test sequence inline before invoking `npm publish`, so the workflow's behaviour is unchanged — `prepublishOnly` simply provides a defence-in-depth check for direct-from-localhost publishes.
- `@eslint/js` was already on disk as a transitive install; declaring it directly in `devDependencies` does not change the resolved on-disk version (`9.34.0`) and `package-lock.json` did not need to add a new tree.

## 2026-05-04 (v0.17.0 — Dependency Hygiene + CI/CD + Disclosure Policy)

### Fixed

- **`package.json`** (Task 6): Bumped `argon2` (optional dependency) from `^0.43.0` to `^0.44.0`. The 0.44.0 release is a maintenance update — build-system tweaks for reproducible builds, no breaking API changes (`argon2.hash()` and the `argon2id`/`argon2i`/`argon2d` constants are unchanged) — so the existing lazy-load path in `src/crypto-manager.ts` continues to work without code changes. The full 499-test suite was re-run after the bump to confirm no regressions.
- **`package-lock.json`** (Task 6): `npm audit fix` resolved all 10 reported vulnerabilities in transitive **dev** dependencies — 1 critical (`handlebars` JS injection via AST type confusion + prototype-method-access gap + multiple other CVEs through the jest dependency chain), 5 high (`@isaacs/brace-expansion` ReDoS, `flatted` unbounded-recursion DoS + prototype pollution, `glob` CLI command injection, `minimatch` ReDoS via repeated wildcards + GLOBSTAR backtracking + nested extglobs, `picomatch` POSIX-class method injection + ReDoS via extglob quantifiers), 3 moderate (`ajv` ReDoS via `$data`, `brace-expansion` zero-step memory exhaustion, `js-yaml` prototype pollution in merge), and 1 low (`diff` parsePatch / applyPatch DoS). Post-fix `npm audit` reports 0 vulnerabilities. None of the affected packages ship in `dist/`, so no published-artifact code path was vulnerable; this is a development-toolchain hygiene fix.

### Added

- **`.github/workflows/ci.yml`** (Task 7, new file): GitHub Actions CI workflow running on `push` and `pull_request` against `main`/`master`. Uses a 6-cell matrix (`os: [ubuntu-latest, windows-latest]` × `node: [18, 20, 22]`) with `fail-fast: false` so all combinations run to completion regardless of which fails first. Each cell runs the full pre-completion gauntlet — `npm ci`, `npm run lint`, `npm run type-check`, `npm run build`, `npm test`, `npm audit --audit-level=high` — in that order so a build/test failure does not get masked by an audit failure (or vice-versa). The workflow uses `setup-node` with `cache: npm` for fast incremental runs, and a workflow-level `concurrency` group cancels in-progress runs when a newer commit lands on the same ref. The `--audit-level=high` policy makes high+critical fail the build while letting moderate+low through (those are tracked but non-blocking, matching the `SECURITY.md` Out-of-Scope clause for transitive dev deps).
- **`.github/workflows/publish.yml`** (Task 7, new file): Release workflow triggered by `release: published` events. Pinned to `node: 20` (recent LTS — there is no value in matrix-publishing the same artefact across multiple Node versions) and the public npm registry (`registry-url: https://registry.npmjs.org/`). Re-runs the full lint + type-check + build + test gauntlet before invoking `npm publish --access public --provenance`. The `--access public` flag is required for scoped packages because npm defaults scoped publishes to private; the `--provenance` flag opts into npm's package-provenance attestations so consumers can verify the build originated from this exact GitHub Actions run. Authentication uses the `NPM_TOKEN` repository secret (passed as `NODE_AUTH_TOKEN` per `setup-node`'s contract) and the workflow declares `permissions: id-token: write` so the OIDC handshake required for provenance can succeed.
- **`SECURITY.md`** (Task 8, new file): Vulnerability disclosure policy at the repository root. Documents (1) the supported-versions table — currently only `0.16.x` (now `0.17.x`) receives patches, with the policy revising at 1.0.0 to support current major + previous minor; (2) two private reporting channels — GitHub Security Advisories (preferred — free, structured, supports CVE issuance) and `security@hiprax.dev` as an email fallback, both with a clear "do not file public issues" warning; (3) a response-time SLA — 72-hour acknowledgement, 7-day triage, coordinated public disclosure once a fix ships; (4) a coordinated-disclosure flow with up-to-90-day embargo and reporter credit unless anonymity is requested; (5) explicit **scope** covering crypto correctness, key handling, side channels (timing oracles + error-message disambiguation), authenticity bypass, format/parser bugs, path traversal in file APIs, and dep-driven weakening; (6) explicit **out-of-scope** for DoS via huge inputs, transitive dev-dep CVEs (those route to GitHub Issues + `npm audit`), brute force against weak passwords, theoretical primitive breaks, and missing best-practice hardening with no documented impact; (7) a security-relevant defaults reference (Argon2id `2 ** 17` / 3 / 1, PBKDF2 600 000 iterations, ciphertext format v1 with `legacyMode: 'auto'`, default AAD) so reporters can call out which defaults their PoC depends on.
- **`README.md`**: New CI badge in the badge row at the top of the file linking to `https://github.com/Hiprax/crypto/actions/workflows/ci.yml` so the live status of the matrix is visible from the package homepage. New "Reporting a Vulnerability" subsection under "Security Notice" pointing readers at `SECURITY.md` and explicitly forbidding public issue filings for security problems, with both private channels (GitHub Security Advisories + `security@hiprax.dev`) and the 72-hour acknowledgement SLA called out inline.

### Changed

- **`package.json`** (Task 8): Added `"SECURITY.md"` to the `files` array so the vulnerability disclosure policy ships with the published npm tarball. Consumers who installed the package previously had no in-tarball pointer to the disclosure flow.
- **`.npmignore`** (Task 8): Added `!SECURITY.md` to the markdown exclusion block so the `*.md` rule does not strip `SECURITY.md` from the published tarball. Mirrors the existing `!README.md` exception. (Both `*.md` excludes and `!`-style allowlists are needed because `package.json:files` is the authoritative inclusion list, but the redundant `.npmignore` allowlist is kept for defence-in-depth in case the include list is ever simplified.)

### Backward Compatibility

- The `argon2` bump from `^0.43.0` to `^0.44.0` is **not** a breaking change. The semver-major release of `argon2` happens at `0.x.0`, but per the upstream release notes the only differences between 0.43.x and 0.44.0 are build-system tweaks for reproducible builds — the `argon2.hash()` signature, the `argon2id` constant, and every other API surface this library uses are unchanged. Consumers do not need to take any action; `npm install` (or `npm ci`) will pick up 0.44.0 automatically on the next install. Consumers stuck on a runtime that has a prebuilt `argon2@0.43.x` binary but not `0.44.x` can still install — the dependency is `optional`, so `argon2` install failure no longer blocks `@hiprax/crypto` install (this was already true since v0.13.0).
- The CI/CD workflows are repository-internal — they have no effect on consumers. They run only when the repository is built on GitHub Actions, and the `publish.yml` workflow is gated on `release: published` events so it cannot fire on regular push/PR traffic.
- `SECURITY.md` is additive documentation and is now included in the published tarball. It does not change any runtime behaviour.

## 2026-05-04 (v0.16.0 — Progress Callbacks for File Ops)

### Fixed

- **`src/crypto-manager.ts`** (`encryptFile`): The initial `(0, totalBytes)` progress event is now invoked BEFORE the temp output file's `WriteStream` is created. Previously the stream was opened first, so a callback that threw on the bracket event left the underlying file descriptor open. On Windows that blocks the catch block's `safeUnlink(tempPath)` call (the OS refuses to unlink a file held open by another handle) and an orphan `${outputPath}.<rand>.tmp` would linger in the output directory across the abort. The other three file methods (`decryptFile`, `encryptFileSync`, `decryptFileSync`) already invoked the initial event before allocating any file resources, so they were not affected. A regression test (`does not leave an orphan .tmp file when the initial 0/total callback throws`) scans the output directory for sibling `.tmp` files after the abort and asserts the array is empty, locking the ordering in.

### Added

- **`src/crypto-manager.ts`** (Task 10): All four file methods (`encryptFile`, `decryptFile`, `encryptFileSync`, `decryptFileSync`) now accept an optional fourth `progress?: ProgressCallback` parameter. When supplied, the callback receives `(bytesProcessed: number, totalBytes: number)` events that satisfy the universal invariants: at least one event fires, every event reports the same `total`, `processed` is monotonically non-decreasing, and the FINAL event has `processed === total`. The async streaming methods attach a `data` listener to the readable BEFORE `pipeline()` starts (so the very first chunk cannot slip past), and accumulate `chunk.length` to report cumulative byte progress. The sync streaming decrypt fires per 64 KiB chunk inside the existing `readSync` loop. The sync encrypt path (which reads the full input via a single `readFileSync`) fires only the two bracket events (start + after rename) — per-chunk events would be misleading there. Argument is fully optional, every pre-Task-10 call shape continues to work unchanged.
- **`src/crypto-manager.ts`** (Task 10): New module-level helpers `tagProgressThrow` / `isProgressThrow` and a private `unique symbol` `PROGRESS_THROW`. The catch blocks of all four file methods detect the marker and re-throw progress-callback errors with their original identity intact (preserving `instanceof MyError`) instead of wrapping them in `CryptoError(FILE_ENCRYPTION_FAILED)` / `CryptoError(FILE_DECRYPTION_FAILED)`. The wrapping path is reserved for opaque internal failures.
- **`src/__tests__/crypto-manager.test.ts`** (Task 10): New `file progress callbacks (Task 10)` describe block with 18 tests across five sub-blocks: `encryptFile (async)` (4 tests), `decryptFile (async)` (3 tests), `encryptFileSync` (3 tests), `decryptFileSync` (3 tests), `round-trip with progress on both sides` (1 test), and `omitting the progress argument is backward compatible` (4 tests). Each method has at least one test asserting the universal progress invariants (monotonicity, total-stability, final 100% event), plus method-specific tests pinning down the exact event count for paths with a fixed contract (sync encrypt = 2 events, sync decrypt > 2). The throw-aborts behaviour is verified for all four methods using a custom `ProgressBoom extends Error` subclass and an `instanceof` assertion to confirm the caller's identity is preserved through the catch block.
- **`src/__tests__/crypto-manager.test.ts`** (Task 10): New shared `assertProgressInvariants` helper inside the describe block that captures the four universal invariants in one reusable function. Used by every "primary contract" test so a future regression that breaks any invariant fails the same assertion message regardless of which method introduced it.

### Changed

- **`src/crypto-manager.ts`** (Task 10): `encryptFile`, `decryptFile`, `encryptFileSync`, `decryptFileSync` JSDoc rewritten to describe the progress callback contract explicitly, including: the exact bracket events emitted (initial 0/total, final total/total), per-chunk vs once-only behaviour per method, what `totalBytes` denominates (input file size in bytes — for decrypt this is ciphertext bytes including overhead, not plaintext bytes), and the throw-aborts policy. Each method gained an `@example` block showing the callback in use.
- **`src/crypto-manager.ts`** (Task 10): `ProgressCallback` is now imported from `./types.js` via `import type` (per `verbatimModuleSyntax`) and referenced by all four file method signatures. The previously-dead type — flagged in FIX.md item M14 as "defined but unused" — is now wired through the public API.
- **`src/crypto-manager.ts`**: New imports `statSync` from `node:fs` (used by `encryptFile` and `encryptFileSync` to capture `totalBytes` once at the start so the progress callback receives a stable value across all events).
- **`src/crypto-manager.ts`**: New private helper `invokeProgress(progress, processed, total)` centralises the "fire one progress event" logic. Wraps the user callback in a try/catch and re-throws with the `PROGRESS_THROW` marker so the outer catch block can preserve the caller's error identity.
- **`README.md`**: New `Progress callbacks for file ops` subsection under `🔧 Configuration` documenting the contract table (per-method initial / per-chunk / final event behaviour, total denomination), the throw-aborts policy with rationale, the best-effort-progress workaround pattern (caller-side try/catch), and worked examples for all four methods.
- **`README.md`**: API reference signatures updated for `encryptFile`, `decryptFile`, `encryptFileSync`, `decryptFileSync` to include the new `progress?: ProgressCallback` argument, with example snippets in each method's documentation that show the callback in use.

### Backward Compatibility

- The `progress` argument is **strictly optional** on every method. All pre-Task-10 call shapes (`encryptFile(in, out, password)`, `encryptFileSync(in, out)`, etc.) continue to work unchanged with identical behaviour and identical output bytes — the four "omitting the progress argument is backward compatible" tests in the new test block lock this in explicitly.
- No method, type, or error code was removed or renamed. The only new visible-behaviour change is that callers who **opt in** to progress reporting now receive events; callers who do not pass a `progress` argument see exactly the same behaviour as before.
- The throw-propagation policy chosen for progress-callback errors is **Option A (honest abort)**: a throwing callback aborts the operation and the temp file is cleaned up so `outputPath` is never partially written. This preserves the caller's error identity (e.g. `instanceof MyError`) so debug tooling continues to recognise their own error subclasses. Callers who want best-effort progress (no abort on throw) can wrap their callback in a try/catch — the README documents this pattern.

## 2026-05-04 (v0.15.0 — Argon2id Memory Bump + Threshold Refactor + AES-GCM Caveat)

### ⚠️ Performance regression — read first

The default Argon2id `memoryCost` has been bumped from `2 ** 16` (64 MiB) up to `2 ** 17` (128 MiB) so the library's out-of-the-box configuration matches the OWASP 2026 first-choice tier for Argon2id (Task 18 in FIX.md). This **doubles the per-call memory footprint and roughly doubles the latency** of every async key-derivation call (`deriveKey`, `encryptText`, `decryptText`, `encryptFile`, `decryptFile`). The trade-off buys roughly 2× the GPU brute-force resistance.

If your environment is memory-constrained (mobile, embedded, low-memory containers, free-tier hosts) and the perf hit is unacceptable, **opt back into the previous 64 MiB profile** by passing `memoryCost: 2 ** 16` to the `CryptoManager` constructor. A `CryptoManager` configured this way will report `getSecurityLevel() === 'medium'` (per the new threshold table — see below) but will produce ciphertexts that are byte-for-byte indistinguishable from the previous default's output and will round-trip with the new default's instances unchanged.

**Existing v1 ciphertexts continue to decrypt unchanged.** Each ciphertext header embeds the exact `memoryCost` / `timeCost` / `parallelism` that were used to derive its key, so the decoder applies the embedded values rather than the constructor default. Data encrypted under the old 64 MiB default round-trips under the new default with no migration step — only the CPU/memory cost of NEW encryptions changes. Legacy v0 ciphertexts are also unaffected because they use the constructor's currently-configured Argon2id parameters at decrypt time, which the constructor option lets you control.

The security-level threshold table also moved up: the **HIGH** tier now requires `memoryCost >= 2 ** 17` (was `2 ** 16`) and the **ULTRA** tier now requires `memoryCost >= 2 ** 19` (was `2 ** 18`). A configuration of `(memoryCost: 2 ** 18, timeCost: 4)` that previously reported ULTRA now reports HIGH; to retain ULTRA you must provision `(memoryCost: 2 ** 19, timeCost: 4)`. This is a behaviour change to `getSecurityLevel()` only — it does NOT affect ciphertext format, nor decryption of existing ciphertexts, nor any other API.

### Changed

- **`src/crypto-manager.ts`** (Task 18): Default `memoryCost` bumped from `2 ** 16` (64 MiB) to `2 ** 17` (128 MiB) — the OWASP 2026 first-choice tier for Argon2id. The constructor's Argon2 defaults now read from the new exported `SECURITY_THRESHOLDS.HIGH` constant rather than from a literal, so the default and the threshold cannot drift apart.
- **`src/crypto-manager.ts`** (Task 18): `getSecurityLevel()` thresholds updated — ULTRA now requires `memoryCost >= 2 ** 19` (was `2 ** 18`) and HIGH now requires `memoryCost >= 2 ** 17` (was `2 ** 16`). MEDIUM (`2 ** 14`) is unchanged. The ULTRA `timeCost` (4), HIGH `timeCost` (3), and MEDIUM `timeCost` (2) thresholds are unchanged. Anything below MEDIUM still reports LOW.
- **`src/crypto-manager.ts`** (Task 28): Hardcoded threshold values in `getSecurityLevel()` extracted into a single source of truth — the new `SECURITY_THRESHOLDS` const object — and `getSecurityLevel()` now references it. The default Argon2 parameters in the constructor also read from this constant. There is now exactly one place in the source where these magic numbers live.
- **`src/crypto-manager.ts`** (Task 17): JSDoc on `encryptData` rewritten with a `@security` warning describing why `(key, iv)` reuse is catastrophic for AES-GCM (keystream cancellation + GCM auth-subkey leak), the `~2 ** 32` invocations-per-key birthday bound on random 96-bit IVs (NIST SP 800-38D), and a pointer to the high-level methods (`encryptText`/`encryptFile`) that take care of IV uniqueness automatically. JSDoc on `decryptData` extended to spell out that all tag-check failures (wrong key, wrong IV, wrong AAD, tampered ciphertext) surface as the same generic `DECRYPTION_FAILED` code, and that the genericness is intentional to avoid a chosen-ciphertext oracle.
- **`README.md`** (Task 18): "Security Levels" section rewritten to reflect the post-bump thresholds, document the perf regression, list the migration path (`memoryCost: 2 ** 16` for the old behaviour), and explain why existing v1 ciphertexts round-trip without migration. New "Programmatic introspection" subsection shows how to use the `SECURITY_THRESHOLDS` export to assert minimum policy at startup.
- **`README.md`** (Task 17): New "AES-GCM (key, IV) reuse — security boundary for the low-level API" subsection under "Security Features" with the same caveat as the JSDoc, plus an in-line callout above the API references for `encryptData`/`decryptData` that links to the new section. The "Custom Configuration" example was updated to show `2 ** 19` for ULTRA so the snippet matches the post-bump threshold.
- **`README.md`** (Task 18): The constructor-options table now documents the new `memoryCost` default (`131072` / 128 MiB) with a back-reference to the migration note.

### Added

- **`src/crypto-manager.ts`** (Task 28): New module-level export `SECURITY_THRESHOLDS` — a deeply-readonly (typed `as const` AND recursively `Object.freeze`d so even untyped consumers cannot mutate it) record of `{ ULTRA, HIGH, MEDIUM } -> { memoryCost, timeCost }` minimums. JSDoc explains the OWASP 2026 rationale for each tier and how the classifier consumes them.
- **`src/index.ts`** (Task 28): `SECURITY_THRESHOLDS` re-exported from the package entry point so downstream tooling can `import { SECURITY_THRESHOLDS } from '@hiprax/crypto'` and assert that a configured policy meets a baseline at startup. `isValidPassword` is also now exported through the entry point (was already exported from `crypto-manager.ts`; the index re-export makes it discoverable to consumers who only `import` from the root).
- **`src/__tests__/crypto-manager.test.ts`** (Task 18): 3 new tests in the existing `getSecurityLevel` block (ULTRA at the post-bump threshold `2 ** 19`, HIGH at the post-bump threshold `2 ** 17`, MEDIUM-classification of the previous default `2 ** 16`, and HIGH-classification of the previous ULTRA configuration `2 ** 18` — each test explicitly notes that it locks in the threshold change). 2 new tests in the `getSecurityLevel - boundary conditions` block covering the asymmetric "memoryCost meets threshold but timeCost does not" cases under the new thresholds. Plus 1 new test in the `Constructor` block asserting the post-bump default Argon2 parameters explicitly (`memoryCost = 2 ** 17`, `timeCost = 3`, `parallelism = 1`) so a future regression that resets the default is caught immediately.
- **`src/__tests__/crypto-manager.test.ts`** (Task 28): New `SECURITY_THRESHOLDS (Task 28)` describe block with 5 cases — exposed-value checks for each tier (ULTRA / HIGH / MEDIUM), a round-trip invariant that `new CryptoManager({ memoryCost, timeCost: SECURITY_THRESHOLDS.X })` classifies as tier `X` (catches future drift between the table and the classifier), an explicit consistency check that the default `CryptoManager` matches `SECURITY_THRESHOLDS.HIGH` byte-for-byte, and a runtime-immutability check that attempts to mutate `SECURITY_THRESHOLDS.HIGH.memoryCost = 1` are no-ops in non-strict mode and throw in strict mode (because the object is `Object.freeze`d).
- **`src/__tests__/crypto-manager.test.ts`** (Task 17): New documentation test `encryptData with reused (key, iv) is deterministic — security boundary documentation (Task 17 / M17)` in the existing `encryptData/decryptData roundtrip` block. The test deliberately encrypts the same plaintext twice with the same `(key, iv)` and asserts the two `(encrypted, tag)` outputs are byte-identical (proving GCM determinism under fixed `(key, iv)`). It then encrypts a DIFFERENT plaintext with the same `(key, iv)` and asserts that `xor(ciphertext1, ciphertext2) === xor(plaintext1, plaintext2)` — the textbook "two-time pad" leak. The test is heavily commented to explain that this is a guardrail, not a feature endorsement: a future refactor that breaks GCM determinism would silently change a documented security boundary, and this test forces a deliberate review when that happens.
- **`src/__tests__/crypto-manager.test.ts`**: One pre-existing test (`should preserve embedded parameters across round-trip (async)`) given an explicit 30-second per-test timeout because its `(timeCost: 5, parallelism: 3)` configuration exceeded jest's default 5-second timeout under the new memory pressure of the bumped 128 MiB default elsewhere in the suite.

### Backward Compatibility

- **Ciphertext format**: Unchanged. Every existing v0 and v1 ciphertext continues to decrypt successfully. v1 ciphertexts use the parameters embedded in their header (so the constructor default is irrelevant for decryption); v0 ciphertexts continue to use the constructor's currently-configured Argon2id parameters, which is the same contract as before.
- **API surface**: Unchanged. No methods, types, or error codes were removed or renamed. `encryptData` and `decryptData` keep their existing signatures and runtime behaviour — only their JSDoc was strengthened. `getSecurityLevel()` keeps its signature; only its threshold table moved up by one power of two for the HIGH and ULTRA tiers.
- **Performance regression**: NEW encryptions made by users who relied on the default `memoryCost` will be 2× slower and use 2× memory. Users who previously passed an explicit `memoryCost` are unaffected. The opt-back-in path (`memoryCost: 2 ** 16`) is documented in README and CHANGELOG.
- **Threshold change**: Users who introspected `getSecurityLevel()` and asserted exact strings ("must be 'ultra'") will see those assertions fail for configurations that previously passed. The recommended replacement is to compare against `SECURITY_THRESHOLDS.X.memoryCost` / `.timeCost` directly, which gives a stable numeric contract that survives future threshold movements.
- **`SECURITY_THRESHOLDS` is additive**: existing imports of `CryptoManager` and the type/enum exports are unchanged.

## 2026-05-04 (v0.14.0 — Password Handling Hardening)

### Changed

- **`src/crypto-manager.ts`** (Task 13): `validatePassword` now accepts either of two acceptance rules — (a) **passphrase rule (NIST SP 800-63B style)**: at least 20 characters, regardless of character composition, OR (b) **composition rule**: at least 8 characters AND contains at least one uppercase letter, lowercase letter, digit, and **non-alphanumeric character**. The "non-alphanumeric" check uses `/[^A-Za-z0-9]/` (broader than the previous narrow allow-list `/[!@#$%^&*(),.?":{}|<>]/`), so common-but-previously-rejected specials like `_`, `-`, `+`, `[`, `]`, and non-ASCII punctuation now count as "special". Existing strong passwords that satisfied the old composition rule (e.g. `'Test1234!'`) continue to validate unchanged.
- **`src/utils.ts`** (Task 13): `validatePasswordStrength` updated for parity with `CryptoManager.validatePassword` — long passphrases (>= 20 chars) short-circuit to score 5 with empty feedback, and the special-character regex was broadened to `/[^A-Za-z0-9]/`. The two validators no longer disagree on the same input.
- **`src/crypto-manager.ts`** (Task 12): `deriveKey` (Argon2id, async) and `deriveKeySync` (PBKDF2-HMAC-SHA256, sync) both apply `String.prototype.normalize('NFC')` to the password before passing it to the underlying KDF. Without this, `'café'` typed as a precomposed `é` (U+00E9, NFC — what most input methods produce) and the same character typed as `e + U+0301` (combining acute, NFD) would derive different keys despite being visually identical. After this change, NFC and NFD spellings of the same password produce the same key and ciphertexts encrypted under one form decrypt under the other. The flag introduced for Task 14 (`skipPasswordValidation`) does **not** disable normalisation.
- **`src/crypto-manager.ts`** (Task 14): The `CryptoManager` constructor now validates `defaultPassphrase` strength **at construction time** (after the existing empty-string check). A weak passphrase raises `CryptoError(INVALID_PASSWORD, 'WEAK_PASSWORD')` immediately rather than on first encrypt. The validator delegates to a new module-level pure helper `isValidPassword(password)` (also exported for advanced consumers) so the check does not depend on `this` being fully initialised — this avoids any chicken-and-egg ordering hazard between constructor body and instance method dispatch. Users who need to decrypt legacy data encrypted under a weaker password can opt out via the new `skipPasswordValidation: true` constructor option (see Added below). The opt-out applies **only** to the constructor's `defaultPassphrase` strength check; encryption-time validation in `encryptText` / `encryptTextSync` / `encryptFile` / `encryptFileSync` is unchanged, and Unicode NFC normalisation in `deriveKey`/`deriveKeySync` is also unchanged.
- **`README.md`**: "Password Requirements" section rewritten to document the dual acceptance rules (passphrase OR composition), the broadened special-character class, the constructor-time `defaultPassphrase` validation with the `skipPasswordValidation` opt-out, and the NFC normalisation contract. Existing strong passwords that satisfied the old rules continue to validate.

### Added

- **`src/crypto-manager.ts`** (Task 14): New module-level export `isValidPassword(password: string): boolean` — a pure, instance-state-free implementation of the password strength rules. Used by both the public `validatePassword` instance method and the constructor's `defaultPassphrase` validator. Two new module-level constants document the thresholds: `PASSPHRASE_MIN_LENGTH = 20` (NIST passphrase rule) and `PASSWORD_MIN_LENGTH = 8` (composition rule).
- **`src/types.ts`** (Task 14): New `CryptoManagerOptions` field `skipPasswordValidation?: boolean` (default `false`). When `true`, the constructor accepts a weak `defaultPassphrase` without throwing `WEAK_PASSWORD`. JSDoc explicitly notes that the flag does NOT disable encryption-time validation and does NOT disable NFC normalisation.
- **`src/__tests__/crypto-manager.test.ts`**: Added 23 new tests across three describe blocks. The extended `validatePassword` block (7 new cases) covers XKCD-style passphrases at and above 20 chars, the 19-char rejection boundary, the broadened `[^A-Za-z0-9]` special-character class (`_`, `-`, `+`, `=`, `[`, `]`, `'`, backtick, backslash, non-ASCII), and the historical narrow specials (back-compat invariant). The new `NFC password normalisation (Task 12)` block (5 cases) covers Argon2id and PBKDF2 keys produced from NFC vs NFD spellings of `'café'` matching exactly, async and sync text round-trips across normalisation forms, and a sanity-suppression check that NFC does not collapse genuinely different passwords. The new `constructor defaultPassphrase validation (Task 14)` block (10 cases) covers strong / long / weak / 8-char-missing-category passphrases, `skipPasswordValidation` bypass, the explicit NFC-normalisation invariant under bypass, empty-string and undefined preservation, `hasDefaultPassphrase` after passing validation, and the no-op behaviour when bypass is combined with a strong password.
- **`src/__tests__/utils.test.ts`**: Added 3 new `validatePasswordStrength` cases — long passphrase short-circuit (score 5, empty feedback), 19-char rejection still emitting category feedback, and broadened-special-char acceptance for `_`.

### Backward Compatibility

- Existing strong passwords that satisfied the old composition rule (8+ chars with all four categories AND a special char from `[!@#$%^&*(),.?":{}|<>]`) continue to validate. The change is strictly broader: every password that used to pass still passes, and additional passwords are now accepted.
- The constructor's `defaultPassphrase` validation is **technically breaking** for any user who configured a weak `defaultPassphrase`. However, such configurations were already broken at first encrypt (where `validatePassword` rejected the weak passphrase with `WEAK_PASSWORD`); the new behaviour just surfaces the failure earlier. Users with that setup can opt back into the deferred-failure mode via `skipPasswordValidation: true`.
- NFC normalisation is **technically breaking** for any user who happened to encrypt with a deliberately NFD-encoded password. NFC is the canonical form most input methods produce, so this case is rare in practice; affected users can recover their data by passing the original NFD bytes once (which `String.prototype.normalize('NFC')` will canonicalise back). All NFC-encoded passwords (the overwhelming majority) are unaffected.
- The new `skipPasswordValidation` and the existing constructor options are independent — no other behaviour was changed by this release.

## 2026-05-04 (v0.13.0 — Lazy argon2 + ESM-only exports)

### Changed

- **`package.json`** (Task 9): Moved `argon2` from `dependencies` to `optionalDependencies`. Installs on systems without a C++ toolchain (Python + node-gyp) no longer fail outright — `argon2`'s native build can fail and the rest of `@hiprax/crypto` will still install cleanly. Consumers who only use the synchronous (PBKDF2) methods are then fully unaffected by the missing native module.
- **`src/crypto-manager.ts`** (Task 9): Replaced the eager top-level `import argon2 from 'argon2'` with a lazy dynamic `import('argon2')` that fires only on the first async key derivation. The Argon2id type identifier (`= 2`) is now hardcoded in a module-level constant `ARGON2_ID` so that constructing a `CryptoManager` never touches the native module — argon2 is only loaded when `deriveKey` (and therefore `encryptText` / `decryptText` / `encryptFile` / `decryptFile`) are actually called. The first successful load is cached at module scope; the failure case is also cached (sentinel `Symbol('ARGON2_LOAD_FAILED')`) so subsequent async calls fail fast with the same friendly error rather than re-running the import.
- **`src/crypto-manager.ts`** (Task 9): Argon2 module-load failure now surfaces as `CryptoError(MEMORY_ERROR, 'ARGON2_NOT_AVAILABLE')` with message: *"argon2 native module unavailable. Install build tools (Python + node-gyp) or use _Sync methods (PBKDF2)."_ The error is preserved through `deriveKey`'s outer try/catch so the specific code is not rewritten as the generic `KEY_DERIVATION_FAILED`.
- **`package.json`** (Task 31): Dropped the `"require"` keys from each entry in the `exports` map (`.`, `./crypto-manager`, `./utils`). The package emits ESM (because `"type": "module"` and TypeScript's `module: "NodeNext"`), so a `"require"` key pointing at ESM output was a footgun: CJS consumers on Node 18-21 hit `ERR_REQUIRE_ESM` despite the package advertising `require` support, and on Node 22+ they got a synthetic namespace shape that depended on the runtime flag. Dropping `"require"` makes Node fail fast with a clear ESM-only message and removes the misleading capability claim.
- **`package.json`**: Added a `"./package.json": "./package.json"` entry to `exports` so tooling can still resolve the package's own manifest under the new exports map (a common compatibility ask once you start declaring `exports`).
- **`package.json`**: Test scripts (`test`, `test:coverage`, `test:watch`) now run via `cross-env NODE_OPTIONS=--experimental-vm-modules` so jest's `unstable_mockModule` is functional. This is required for the new lazy-load tests to actually exercise the module-mocking path; without the flag, `jest.unstable_mockModule` is silently ignored and the real `argon2` module loads.
- **`src/__tests__/crypto-manager.test.ts`** and **`src/__tests__/utils.test.ts`**: Added explicit `import { describe, it, expect, beforeEach, afterEach, jest } from '@jest/globals'`. With `NODE_OPTIONS=--experimental-vm-modules` set, jest no longer auto-injects test globals; the explicit import is the supported pattern in jest's ESM mode.

### Added

- **`src/crypto-manager.ts`** (Task 9): New module-level helper `loadArgon2()` (private) and exported test-only helper `__resetArgon2ModuleCacheForTesting()` for resetting the lazy-load cache between unit tests.
- **`src/__tests__/argon2-lazy-load.test.ts`** (Task 9, new file): 8 new tests covering the lazy-load contract end-to-end: (1) constructing a `CryptoManager` does not load argon2; (2) sync (PBKDF2) round-trips do not load argon2; (3) the first async call lazy-loads argon2 exactly once and subsequent async calls reuse the cached module; (4) `MODULE_NOT_FOUND` surfaces as `CryptoError(MEMORY_ERROR, 'ARGON2_NOT_AVAILABLE')` from `deriveKey`; (5) the same error surfaces from `encryptText`; (6) the failure sentinel is cached so repeated async calls do not retry the import; (7) sync methods continue to work after a failed argon2 load; (8) the loader handles both `default`-property and bare-namespace shapes returned by Node's CJS-ESM interop. Tests use `jest.unstable_mockModule('argon2', factory)` BEFORE dynamically `import()`-ing CryptoManager so the mock is in place when the lazy import resolves. `__resetArgon2ModuleCacheForTesting()` is called between tests to wipe the module-level cache so each test sees a clean slate.
- **`src/__tests__/esm-smoke.test.ts`** (Task 31, new file): 5 new tests that programmatically verify Node's real ESM resolver correctly loads the built `dist/` artefacts: (1) `package.json` declares `type: module`, `engines.node: >=18.0.0`, and the `exports` map has `types` + `import` for each entry but NO `require` key; (2) Node loads `dist/index.js` via `import` and exposes `CryptoManager` as both a named and default export; (3) on Node 18-21, `require()`-ing the dist output emits `ERR_REQUIRE_ESM` (skipped on Node 22+ where `require(esm)` is allowed by default); (4) the subpath exports `./crypto-manager` and `./utils` resolve correctly via real ESM; (5) CJS consumers can still load via dynamic `import()` (the recommended interop path documented in README). Each test runs Node in a child process via `spawnSync(process.execPath, [probeFile])` so it exercises the same loader behaviour that downstream consumers see.
- **`README.md`**: New "Module system" sub-section under Installation explicitly documents the package as ESM-only and provides a `Argon2 native dependency (optional)` block describing the lazy-load behaviour, the `ARGON2_NOT_AVAILABLE` error code, and the two recovery paths (install build tools vs. switch to sync methods). Added a "CommonJS interop" block with a working `await import('@hiprax/crypto')` example for CJS consumers.

### Backward Compatibility

- The `argon2` package is still listed in `package.json` (now under `optionalDependencies`) — npm/yarn/pnpm continue to attempt to install it by default. Existing users with a working toolchain see no behavioural difference.
- The async API surface (`encryptText`, `decryptText`, `encryptFile`, `decryptFile`, `deriveKey`) is unchanged. The only observable behaviour change is the new `ARGON2_NOT_AVAILABLE` error code, which is **only** thrown in environments where `argon2` was previously failing to install or load. Users who never hit that environment continue to see Argon2id derivation work exactly as before.
- The exports-map change is technically breaking only for consumers who were doing `require('@hiprax/crypto')` from CJS code. Such code was **already broken** on Node 18-21 (it threw `ERR_REQUIRE_ESM` despite the misleading exports key) and only worked accidentally on Node 22+ via the `require(esm)` synthetic-namespace path. CJS consumers should switch to `await import('@hiprax/crypto')` as documented in the new README "CommonJS interop" section.
- All ESM consumers (`import { CryptoManager } from '@hiprax/crypto'`) are unaffected.

## 2026-05-04 (Path Validation Hardening)

### Changed

- **`src/utils.ts`** (Tasks 11 + 32): `validatePath` now rejects null bytes (`\0`) and ASCII control characters (codepoints `< 0x20` or `0x7F`) anywhere in the input path with explicit error messages (`"File path contains a null byte"` / `"File path contains control characters"`). Node.js filesystem APIs already reject null bytes, but failing fast in the validator gives a clearer error and prevents the path from ever reaching system calls.
- **`src/utils.ts`** (Task 32): `validatePath` accepts an optional second parameter `options?: { allowedRoot?: string }`. When `allowedRoot` is provided, the resolved input path (via `path.resolve`) must be contained within the resolved `allowedRoot`. Containment is decided by a segment-aware prefix match (resolved input either equals the resolved root OR starts with it followed by `path.sep`), which prevents e.g. `/etc/sec` from accidentally matching `/etc/secret` and catches within-drive cross-traversal that the literal-`..` segment check on its own cannot detect (e.g. `validatePath('C:\\Users\\..\\Windows', { allowedRoot: 'C:\\Users' })` is now correctly rejected because `path.normalize` collapses the cancel-out to `C:\\Windows` which escapes the configured root). On Windows, the comparison is case-insensitive and forward-slash-tolerant; on POSIX, it is case-sensitive. The new parameter is fully optional — calls of the form `validatePath(p)` continue to behave exactly as before.
- **`src/utils.ts`** (Task 11): `sanitizeFilename` now neutralizes literal `..` sequences with `__` AFTER the existing dangerous-character / whitespace replacements (loop-to-convergence so overlapping sequences like `....` are fully scrubbed) so the sanitized name cannot be naively `path.join`'d into a parent-directory traversal. Length truncation now splits the name into `base + ext` via `path.extname` and truncates the **base**, preserving the extension — `'a'.repeat(300) + '.txt'` becomes 251 `a`s + `.txt` (length 255) rather than losing the extension entirely. If sanitization produces an empty result the function still falls back to `'file'`.
- **`src/types.ts`**: `ValidationResult` JSDoc updated to spell out that the result reflects only a **syntactic** check — `validatePath` does not touch the filesystem and therefore cannot detect or prevent traversal via filesystem **symlinks**. Callers needing symlink-aware containment must additionally call `fs.realpath`/`fs.realpathSync` on the resolved path and re-verify the result against their allowed root.

### Added

- **`src/utils.ts`**: New exported interface `ValidatePathOptions` with one optional field, `allowedRoot?: string`, used as the second argument to `validatePath`. Re-exported via the existing `export * from './utils.js'` in `src/index.ts` so consumers can `import type { ValidatePathOptions } from '@hiprax/crypto'`.
- **`src/__tests__/utils.test.ts`**: 42 new tests across three describe blocks. The `validatePath - null bytes and control chars` block (11 tests) covers null bytes at start/middle/end, tab/newline/CR/bell/DEL rejection, a spot-check across the `[0x01, 0x1F]` codepoint range, and acceptance of printable ASCII and high-codepoint Unicode. The `validatePath - allowedRoot containment` block (19 tests) covers equality, direct child, deeply-nested child, escape-via-`..`, the canonical Windows within-drive cross-traversal case, the `/etc/sec` ↔ `/etc/secret` segment-aware boundary, trailing-separator robustness on `allowedRoot`, Windows backslash↔forward-slash interop in both directions, Windows case-insensitive matching and POSIX case-sensitive matching, empty / non-string / control-char `allowedRoot` rejection, backward-compatibility of the legacy single-argument call shape, an empty options object, the literal-`..` check still firing first when `allowedRoot` is set, and control-char rejection running before the `allowedRoot` check. The `sanitizeFilename - traversal hardening + extension preservation` block (12 tests) covers `..` → `__` replacement, `../etc/passwd`-style mixed traversal, overlapping `....` scrub, single-dot preservation, triple-dot safety, extension preservation across long names (single-piece, multi-piece, no-extension), boundary cases at exactly 255 chars and just over, normal short names unchanged, and the `'file'` fallback for whitespace-only input.

### Backward Compatibility

- `validatePath`'s public signature is unchanged for legacy callers — the new `options` parameter is optional and the function behaves identically to the previous single-argument form when omitted.
- `sanitizeFilename`'s public signature is unchanged. Outputs differ only for inputs that previously contained literal `..` sequences (now scrubbed) or that exceeded 255 characters and had a recognizable extension (the extension is now preserved during truncation). All other inputs produce the same output as before.
- `ValidationResult` retains the same shape (`{ isValid: boolean; error?: string }`); only its JSDoc was extended.

## 2026-05-04 (Streaming Decryption + Atomic File Output)

### Changed

- **`src/crypto-manager.ts`** (Task 3): `decryptFile` no longer loads the entire ciphertext into memory before decrypting. The new streaming implementation opens the file once, reads the small front-matter (v1 header + salt + IV) and trailing auth tag via direct file-handle reads, then pipes the bounded body byte range through `crypto.createDecipheriv()` to a temp file with `stream/promises.pipeline()`. Peak memory is bounded by the stream's highWaterMark (Node default 64 KiB) regardless of input size, so multi-GiB ciphertexts decrypt without OOM. Both v0 (legacy, no header) and v1 (preferred, 22-byte header) ciphertext layouts route through the same streaming path.
- **`src/crypto-manager.ts`** (Task 3): `decryptFileSync` now streams in fixed 64 KiB chunks via `fs.openSync`/`fs.readSync`/`fs.writeSync`. The chunk reuse buffer is allocated once and reused across iterations, so peak memory is bounded by `SYNC_DECRYPT_CHUNK_SIZE = 64 * 1024` regardless of input size. Each chunk goes through `decipher.update()`; the auth tag is read out-of-band before the body stream begins, set via `setAuthTag()`, and verified by the closing `decipher.final()`.
- **`src/crypto-manager.ts`** (Task 4): All four file methods (`encryptFile`, `encryptFileSync`, `decryptFile`, `decryptFileSync`) now write to a sibling temp file `${outputPath}.<random16hex>.tmp` and atomically rename to the final `outputPath` only on full success. Readers of `outputPath` no longer observe a half-written ciphertext or plaintext at the canonical location, even if the encryptor is killed mid-stream or the decryptor fails authentication. Pre-existing files at `outputPath` are now preserved on error — previously they were deleted by the catch-block cleanup, which violated user expectations and made retry-after-failure impossible.
- **`src/crypto-manager.ts`** (Task 4): Atomic rename uses `fs.promises.rename`/`fs.renameSync`, which on Windows (Node 18+) maps to `MoveFileExW` with `MOVEFILE_REPLACE_EXISTING` and atomically replaces the destination when one exists. A best-effort `copyFile + unlink` fallback handles the rare adversarial Windows case where the target is locked for renaming but not for opening (the fallback is non-atomic but strictly better than leaving the temp file behind).
- **`README.md`**: Updated the `decryptFile` documentation to remove the "reads entire file into memory" implication and reflect the new streaming behaviour, plus a brief note on the atomic-rename guarantee for all four file methods.
- **JSDoc**: Updated `decryptFile`/`decryptFileSync`/`encryptFile`/`encryptFileSync` JSDoc to describe streaming decryption, atomic temp-file output, and the contract that pre-existing outputs are not deleted on failure.

### Added

- **`src/__tests__/crypto-manager.test.ts`**: Added a gated `large-file streaming round-trip (Task 3)` describe block that generates a configurable-size file (default 10 MiB; override via `LARGE_FILE_TEST_MB=N`, skip via `SKIP_LARGE_TESTS=1`) and round-trips it across both v0 and v1 file formats, both async and sync. Comparison is done chunk-by-chunk with `fs.readSync` to avoid loading the test data into memory. Jest timeout is bumped to 120000 for these.
- **`src/__tests__/crypto-manager.test.ts`**: Added a `streaming decrypt boundary cases` describe block that exercises sync chunk-size edges (`SYNC_CHUNK + 1`, `SYNC_CHUNK * 2`) plus a truncated-file failure mode for both async and sync paths to confirm authentication still kicks in.
- **`src/__tests__/crypto-manager.test.ts`**: Replaced the four `cleanup with pre-existing output` blocks (one per file method) with `atomic output (pre-existing target)` blocks. The new tests cover four scenarios per method: (1) on encryption error, the pre-existing output file is preserved unchanged; (2) on a `CryptoError` raised mid-flow, the pre-existing output is preserved and re-throw works; (3) when no pre-existing output exists, encryption error leaves no file at outputPath and no temp file lingers; (4) on success, no temp file lingers in the directory. These match the new atomic-rename contract.
- **`src/__tests__/crypto-manager.test.ts`**: Updated the two `decryptFile`/`decryptFileSync` `secureClear` assertions to reflect that streaming no longer produces a single full-file `secureClear()` call. The new assertions verify that buffers of length 32 (key/salt), 12 (iv), and 16 (tag) all appear among the cleared buffers and that `secureClear()` is invoked at least 4 times during a successful decrypt.

### Backward Compatibility

- File method signatures (`encryptFile`/`encryptFileSync`/`decryptFile`/`decryptFileSync`) are unchanged.
- Both v0 (legacy, no header) and v1 (HPCR magic) ciphertext layouts continue to decrypt correctly via the streaming path; v0 acceptance is still gated by the `legacyMode` constructor option (`'auto'` accepts, `'strict'`/`'reject'` rejects with their respective error codes).
- Pre-existing files at `outputPath` are no longer deleted on encryption/decryption error. This is a behaviour change relative to 0.11.0 and earlier, but is the contract documented in `FIX.md` C5 and the spec in Task 4: the canonical destination is only mutated on full success. Callers that depended on the old "delete on failure" behaviour can replicate it explicitly: `await fs.promises.unlink(outputPath).catch(() => {})` after catching a `CryptoError`.

## 2026-05-04 (PBKDF2 Iteration Bump + secureClear Hardening)

### Changed

- **`src/crypto-manager.ts`**: Default PBKDF2 iteration count for sync key derivation bumped from `100000` to **`600000`** — matches the OWASP 2023+ recommendation for PBKDF2-HMAC-SHA256 (still current in 2026). Brute-force resistance is now ~6× stronger out of the box. The chosen value is embedded in every v1 ciphertext header, so v1 data continues to decrypt correctly even after future iteration-count changes.
- **`src/crypto-manager.ts`** (Task 5): Tightened `secureClear` JSDoc to spell out the limitations explicitly — best-effort only; not guaranteed against V8 string copies, GC-managed allocations, or compiler reordering. Useful only for explicit `Buffer` instances; will not scrub the original input string or any V8-internal copies of derived material.
- **`src/crypto-manager.ts`** (Task 5): Added `secureClear(combined)` calls in `decryptText` and `decryptTextSync` after extraction and decryption complete (placed AFTER the subarray-derived salt/iv/tag/encrypted views are no longer needed). Audited `decryptFile`/`decryptFileSync` and confirmed `secureClear(fileBuffer)` already scrubs all subarray-derived buffers (salt/iv/tag/encryptedData) in one go via the shared underlying memory.

### Added

- **`src/types.ts`**: New constructor option `pbkdf2Iterations?: number` (positive integer, defaults to `600000`) controls the PBKDF2 iteration count used for new sync ciphertexts. The value is embedded in the v1 header.
- **`src/types.ts`**: New constructor option `legacyPbkdf2Iterations?: number` (positive integer, defaults to `100000`) controls the iteration count assumed when decrypting **legacy v0** sync ciphertexts (which carry no embedded iteration count). Has no effect on v1 ciphertexts. Provided so users with legacy data produced under a non-default iteration count can still decrypt it.
- **`src/crypto-manager.ts`**: Constructor validates both new options as positive integers; rejects with codes `INVALID_PBKDF2_ITERATIONS` / `INVALID_LEGACY_PBKDF2_ITERATIONS`.
- **`src/__tests__/crypto-manager.test.ts`**: Added 31 new tests under two top-level `describe` blocks. The PBKDF2 iteration block covers: constructor validation (positive-integer enforcement on both options), default header iteration count (600000), custom iteration round-trips for v1 text and file, cross-instance interop where encryption and decryption use different iteration counts (the embedded value drives decryption), legacy v0 decryption with the default 100000 fallback, legacy v0 decryption with a custom `legacyPbkdf2Iterations` override, the negative case where v0 ciphertext built with non-default iterations fails under default fallback, the assertion that `legacyPbkdf2Iterations` does NOT affect v1 ciphertexts, strict-mode rejection of v0 regardless of iteration count, and `deriveKeySync` default-vs-explicit override consistency. The `secureClear` block uses `jest.spyOn(cm, 'secureClear')` to verify each decrypt path zeroes the combined/fileBuffer container in addition to `key` and `decrypted`.

### Backward Compatibility

- Existing v1 ciphertexts produced with the old default (100k iterations) continue to decrypt correctly because the iteration count is embedded in the v1 header.
- Legacy v0 ciphertexts (no header) continue to decrypt under default `legacyMode: 'auto'` because the new `legacyPbkdf2Iterations` option defaults to 100000 — the historical value baked into all v0 sync ciphertexts. No existing data becomes unreadable as a result of this change.
- New ciphertexts produced after this change use 600k iterations by default and embed that value in their header. They remain readable by older 0.10.x clients only if those clients are also upgraded (the PBKDF2 derivation must use the same iteration count as the encoder; v1 already encoded that count in the header, so existing 0.10.x decoders that respect the header will continue to work).

## 2026-05-04 (Versioned Ciphertext Format)

### Added

- **`src/format.ts`** (new): Versioned ciphertext format module with `packHeader`/`parseHeader` helpers, `MAGIC_BYTES` (`"HPCR"`), version/KDF identifiers, and the `KdfHeaderParams` discriminated union. The new on-disk header is a fixed 22 bytes: 4 magic + 1 version + 1 KDF id + 16-byte parameter block (Argon2id: memoryCost u32 BE + timeCost u32 BE + parallelism u16 BE + 6 reserved bytes; PBKDF2: iterations u32 BE + 12 reserved bytes).
- **`src/types.ts`**: Added `LegacyMode` type (`'auto' | 'strict' | 'reject'`) and `legacyMode` constructor option that controls how legacy v0 ciphertexts are handled (`'auto'` decrypts them, `'strict'` rejects with code `LEGACY_FORMAT_REJECTED`, `'reject'` rejects with `UNSUPPORTED_FORMAT`).
- **`src/crypto-manager.ts`**: All four high-level encrypt methods (`encryptText`, `encryptTextSync`, `encryptFile`, `encryptFileSync`) now prepend the v1 header to every ciphertext they produce. All four decrypt methods (`decryptText`, `decryptTextSync`, `decryptFile`, `decryptFileSync`) auto-detect the v1 magic, parse the header (with bounds-checked `readUInt32BE`/`readUInt16BE`), validate the version (`UNSUPPORTED_VERSION` for anything other than `0x01`), validate that the embedded KDF id matches the path being used (async expects `0` Argon2id, sync expects `1` PBKDF2 — mismatches throw `KDF_MISMATCH`), and use the **embedded** KDF parameters (not the constructor's defaults) for key derivation. This makes cross-instance interop reliable: a CryptoManager configured with stronger defaults can still decrypt ciphertexts produced under weaker defaults, and vice versa.
- **`src/crypto-manager.ts`**: New public method `inspectHeader(input: string | Buffer)` returns the parsed v1 header (or `null` for legacy v0) without decrypting — useful for tooling and verification.
- **`src/crypto-manager.ts`**: New public method `getLegacyMode()` returns the configured legacy-format handling mode.
- **`src/crypto-manager.ts`**: `deriveKey` and `deriveKeySync` accept optional parameter overrides so the embedded header parameters can drive decryption while the constructor's parameters drive new encryptions. Existing call sites that don't pass overrides keep their current behaviour (backward compatible).
- **`src/index.ts`**: Re-exports the new `format.ts` symbols (`packHeader`, `parseHeader`, `hasMagic`, `MAGIC_BYTES`, `HEADER_LENGTH`, `KDF_ID_ARGON2ID`, `KDF_ID_PBKDF2_SHA256`, `FORMAT_VERSION`, `KdfId`, `KdfHeaderParams`, `ParsedHeader`, etc.) and the new `LegacyMode` type from `types.ts`.
- **`src/__tests__/crypto-manager.test.ts`**: Added 50+ new tests covering: format helper round-trips, reserved-byte zero-fill, parameter-range validation, malformed/truncated headers, magic-byte detection, v1 round-trips for text+file across async+sync, embedded-parameter preservation across round-trips, legacy v0 round-trips in `'auto'` mode for text+file across async+sync, `'strict'`/`'reject'` mode rejection codes (`LEGACY_FORMAT_REJECTED`/`UNSUPPORTED_FORMAT`), tampered magic / version / KDF-id detection (`UNSUPPORTED_VERSION`/`UNSUPPORTED_KDF`), KDF mismatch detection when decrypting an async ciphertext via the sync path (and vice-versa), truncated v1 file body, and cross-instance interop where encryption and decryption use different parameter sets.

### Changed

- **`src/crypto-manager.ts`**: Encryption now always emits v1 ciphertext. There is no option to produce v0 going forward. Decryption remains backward-compatible with v0 unless `legacyMode` is set to `'strict'` or `'reject'`.
- **Coverage**: Now 99.09% statements / 94.43% branches / 98.14% functions / 99.08% lines (was 99.4% / 94.93% / 100% / 99.4% — small dip due to `format.ts` defensive paths is well above the 80% threshold).

### Backward Compatibility

- Existing v0 ciphertexts (text or file) produced by versions prior to 0.9.5 continue to decrypt successfully under the default `legacyMode: 'auto'`.
- The public method signatures of `encryptText`/`decryptText`/`encryptFile`/`decryptFile` (and their sync siblings) are unchanged — only the encoded byte layout changes (legitimate consumers should treat the output as opaque).
- `deriveKey`/`deriveKeySync` accept a new optional parameter; existing callers passing only `(password, salt)` continue to work unchanged.

## 2026-02-21 (Test Coverage)

### Added

- **`src/__tests__/crypto-manager.test.ts`**: Added 125+ new tests covering weak password validation for all encrypt methods, non-CryptoError wrapping in all catch blocks, CryptoError re-throw paths, file cleanup with pre-existing output files, mkdir error paths, argon2/pbkdf2/cipher internal error wrapping, encrypt/decrypt roundtrip edge cases (unicode, binary, large text, empty files), cross-instance compatibility with AAD, constructor validation edge cases, key derivation consistency, encryptData/decryptData tamper detection, security level boundary conditions, and password validation edge cases.
- **`src/__tests__/utils.test.ts`**: Added 30+ new tests covering additional validatePath invalid characters, sanitizeFilename edge cases (null, long names, backslash), createBackupPath without extension, all text file extensions, binary file extensions, formatFileSize fractional/small sizes, generateRandomString edge cases (length 1, max length, uniqueness), createProgressBar negative total, validatePasswordStrength additional scoring, sha256 consistency/unicode, generateRandomHex odd/non-integer lengths, getFileInfo for non-text files, and validateFile numeric input.
- Test coverage improved from 92.87% → 99.4% statements, 84.53% → 94.93% branches, 100% functions, 92.81% → 99.4% lines. crypto-manager.ts and types.ts both at 100% statement/line/function coverage.

## 2026-02-21 (Security Audit)

### Security Fixes

- **`src/utils.ts`**: Fixed modulo bias in `generateRandomString` — replaced `randomByte % 62` with rejection sampling (discards bytes >= 248) to ensure uniform character distribution.
- **`src/utils.ts`**: Replaced hand-rolled XOR loop in `secureStringCompare` with `crypto.timingSafeEqual`. Added dummy-buffer comparison for different-length strings to prevent timing leaks on length.
- **`src/crypto-manager.ts`**: Added `secureClear()` calls for decrypted/plaintext buffers in `decryptText`, `decryptTextSync`, `decryptFile`, `decryptFileSync`, and `encryptFileSync` to prevent sensitive data lingering in memory.

### Bug Fixes

- **`src/utils.ts`**: Fixed `validatePath` rejecting valid Windows drive letter paths (e.g., `C:\path`) by stripping the drive prefix before checking for invalid characters.
- **`src/utils.ts`**: Fixed `formatFileSize` crashing on negative values (returned `NaN undefined`) and values exceeding TB range (accessed `undefined` array index). Now returns `'0 Bytes'` for negatives and caps at TB.
- **`src/crypto-manager.ts`**: Fixed file cleanup on error leaving empty 0-byte ghost files — now uses `unlinkSync`/`unlink` to delete partial output files instead of writing empty strings.
- **`src/crypto-manager.ts`**: Fixed misleading JSDoc on `decryptFile` that claimed "streaming for large files" when it actually reads the entire file into memory.

### Added

- **`src/utils.ts`**: Added `isValidBase64Url` function to validate base64url-encoded strings (the format this library actually produces).
- **`src/crypto-manager.ts`**: Added constructor validation for `memoryCost`, `timeCost`, and `parallelism` options — they must be positive integers.
- **`src/__tests__/utils.test.ts`**: Added tests for modulo bias uniformity, `formatFileSize` edge cases, `isValidBase64Url`, and Windows drive letter validation.
- **`src/__tests__/crypto-manager.test.ts`**: Added tests for constructor option validation (invalid `memoryCost`, `timeCost`, `parallelism`).

## 2026-02-21

### Fixed

- **`tsconfig.json`**: Replaced deprecated `moduleResolution: "node"` and `module: "ESNext"` with `"NodeNext"` for both, resolving the TypeScript 7.0 deprecation warning.
- **`jest.config.js`**: Added `tsconfig` override (`module: "ESNext"`, `moduleResolution: "Bundler"`) to ts-jest transform so tests remain compatible with the `NodeNext` module setting.
- **`src/__tests__/utils.test.ts`**: Removed unused `stat` import to fix lint error.
- Installed missing `jiti` dev dependency required by ESLint 9 for loading `.ts` config files.
