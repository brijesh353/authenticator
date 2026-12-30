# Authenticator Code

A Chrome extension (Manifest V3) that generates two-factor codes and lets you add
accounts by **screenshot** — capture the tab showing a QR code, paste a Windows
snip, or drop in an image file, and the QR is decoded locally.

It runs in Chrome's **side panel**, not a popup, so it stays open while you
click through the page you are importing from.

Everything runs on your machine. The extension has no host permissions by
default, makes no network requests, and nothing is ever uploaded.

## Install (unpacked)

1. Open `chrome://extensions`.
2. Turn on **Developer mode** (top right).
3. Click **Load unpacked** and select this folder.
4. Pin the extension; clicking its toolbar icon opens the side panel.

Needs Chrome 116 or newer (for the side panel API).

## Adding accounts

| Way in | How |
| --- | --- |
| Screenshot the current tab | Open the panel on the page showing the QR code → **Screenshot this tab & scan**. |
| Paste a snip | `Win`+`Shift`+`S` to snip, then `Ctrl`+`V` in the add screen. The panel survives the snipping tool, so no need to open a tab first. |
| Image files | **Choose image files…**, or drop them onto the drop zone. Several at once is fine — drop all of an export's QR screenshots together and every account arrives in one pass. |
| Right-click a QR image on a page | **Scan QR code with Authenticator Code** in the context menu. |
| Type the key | **Enter a key manually** at the bottom of the add screen. |

### Multi-part exports

Because the panel stays open, a Google Authenticator export split across
several QR codes goes: **screenshot → Next → Screenshot the next QR code →
Next → … → Add selected**. The blue capture button stays on screen under the
preview, so you never have to leave the add screen between parts. If a capture
comes back identical to the previous one (a page mid-transition), it waits and
retries, and says so if the page really has not moved on.

**Scan whole image** only appears once you have dragged a crop box — it
re-reads the screenshot already on screen rather than taking a new one, so it
stays out of the way during a multi-part import.
Found accounts accumulate in one list across screenshots (duplicates are
collapsed), the status line tracks progress — "Scanned 2 of 3 QR codes … scan
the remaining 1 too" — and goes quiet once every part is in.

If the code sits in a busy page, drag a box around just the QR code and it is
re-scanned from that region. Google Authenticator export codes
(`otpauth-migration://`) are supported, so one screenshot can import many
accounts at once.

### How many codes fit in one image

| | |
| --- | --- |
| QR codes read per image | up to 8 |
| Accounts per QR code | no limit in the extension - Google Authenticator itself puts **10 accounts per export QR**. A screenshot of one code can therefore only ever yield 10 accounts; the rest live in the other codes, so getting all of them means getting every code in front of the scanner (together in one image, several images at once, or one at a time - they accumulate either way) |
| Image size | scans are capped at 12 megapixels per pass; larger photos are scanned downscaled |

A single image holding several QR codes is handled: the whole image is tried
first (fast path, ~60 ms), and because jsQR returns nothing when several codes
share one image, a sliding window then sweeps the image to isolate them one at
a time (~2 s for three codes). Screenshotting all of a Google Authenticator
export's QR codes together therefore imports every account in one go — verified
with a 3-code / 25-account export.

When only part of a multi-QR export is scanned, the status line says how many
codes are still missing; when all parts are present it stays quiet. Accounts
you already have are flagged and left unchecked.

## Using codes

- Click a row or its code to copy it.
- The ring counts down the current 30-second window and turns amber in the last 5 seconds.
- Counter-based (HOTP) accounts get a ↻ button to advance to the next code.
- ✎ renames an account, 🗑 deletes it (click twice to confirm).

## Passphrase and auto-lock

By default accounts live unencrypted in `chrome.storage.local`, like most
authenticator extensions. Set a passphrase in **Settings** and the account list
is encrypted with AES-256-GCM using a PBKDF2-SHA256 key (310,000 iterations).
The derived key is cached in `chrome.storage.session`, which is memory-only and
cleared when Chrome restarts; auto-lock clears it sooner (default 15 minutes).

Forgetting the passphrase means the accounts cannot be recovered — export a
backup first.

## Auto backup (Chrome Sync)

**Settings → Auto backup** mirrors your accounts into `chrome.storage.sync`
after every change — adding, renaming or deleting an account, or advancing an
HOTP counter. Sign into Chrome on another machine, install the extension, and
**Restore from Chrome Sync** brings them back. A machine that restores starts
backing up itself, so every machine keeps the copy current.

It works with or without a passphrase, and **what gets stored differs sharply**:

| Passphrase | What Chrome Sync holds | Restoring |
| --- | --- | --- |
| **Set** | The AES-256-GCM ciphertext already held locally, plus the PBKDF2 salt and iteration count. An opaque blob — no secret, issuer or account name. | Asks for the passphrase |
| **Not set** | The account list as JSON. **Readable: anyone with access to your Google account can read your 2FA secrets.** | One click, nothing to type |

The Settings card always states which of the two is in the cloud right now, and
warns in amber while the copy is readable. It reports the state of the *stored*
copy, not of your local vault — the two differ between changing the passphrase
and the next backup running.

Changing the passphrase rewrites the backup in the other mode on the next
change: set one and the readable copy is replaced by ciphertext; remove it and
the ciphertext is replaced by readable JSON.

Sync caps one item at 8 KB and the whole area at 100 KB, so the payload is
split across numbered chunks and reassembled on restore. That fits roughly
**250–300 accounts**; beyond it the backup stops and says so, and the
downloadable encrypted backup takes over. A failed backup never costs you the
change that triggered it — the account is saved locally either way.

Turning auto backup off, or erasing all accounts, deletes the copy held in
Chrome Sync.

> One catch for unpacked installs: `chrome.storage.sync` is keyed per extension
> ID, and an unpacked extension's ID comes from its folder path. A second
> machine therefore sees an empty backup unless the extension sits at the same
> path, or the manifest carries a fixed `key`.

## Backup

**Settings → Backup → Download encrypted backup** writes a
`*.encrypted.json` file whose account list is encrypted with AES-256-GCM under
a PBKDF2-SHA256 key (310,000 iterations, fresh 16-byte salt and 12-byte IV per
file) derived from the **backup passphrase** you type there. Nothing readable
survives in the file — not a secret, not an issuer, not an account name — only
the format header, the KDF parameters and how many accounts it holds. That
passphrase is separate from the one that locks the extension, and there is no
recovery if you lose it.

To restore, put the same passphrase in the **Backup passphrase** field and use
**Import from file…** (or paste the file into the box). A wrong passphrase is
reported as such rather than silently importing nothing, and because AES-GCM is
authenticated, a file altered by even one bit is rejected too.

Under **Plain-text exports** the older formats remain: `otpauth://` URIs (which
any other authenticator can read) and plain JSON. Those hold your secrets
unencrypted — use them to migrate to another app, then delete them.

Imports accept all of these plus `otpauth-migration://` links, and skip
accounts you already have.

## Permissions

| Permission | Why |
| --- | --- |
| `storage` | Saves accounts and settings locally, and — only when you switch auto backup on — mirrors the encrypted blob into Chrome Sync. |
| `activeTab` | Lets **Screenshot this tab** capture the visible tab, only after you click the extension. |
| `scripting` | Reads an image you right-clicked, inside that page. |
| `contextMenus` | Adds the "Scan QR code" entry on images. |
| `sidePanel` | Opens the UI in the side panel. |
| `<all_urls>` | **Optional, never requested at install.** See below. |

No host permission is granted by default, so the extension cannot read pages on
its own. `activeTab` covers screenshots of the tab you invoked it on, but Chrome
drops that grant the moment the page navigates — which an export wizard does on
every "Next". When that happens the panel says so and offers **Allow screenshots
on any site**, which requests `<all_urls>` at runtime and resumes the import
where it left off.

Declining costs nothing: clicking the toolbar icon re-arms `activeTab` (it
closes and reopens the panel, but accounts found so far are kept in session
storage and restored), or paste the images instead, which needs no permission
at all.

Chrome itself blocks tab captures on `chrome://` pages and the Web Store — open
the QR code on a normal page, or paste an image instead.

## Layout

```
manifest.json      MV3 manifest
app.html/.css/.js  the side panel (?view=panel) and the same UI in a tab (?view=tab)
background.js      service worker: side-panel behaviour, image context-menu entry
lib/base32.js      RFC 4648 base32
lib/totp.js        HOTP (RFC 4226) / TOTP (RFC 6238) via Web Crypto
lib/otpauth.js     otpauth:// parsing, building, normalising
lib/migration.js   Google Authenticator otpauth-migration:// protobuf decoder
lib/qrscan.js      multi-scale, multi-code QR scanning of an image or region
lib/vault.js       storage, AES-GCM encryption, lock state
lib/backup.js      passphrase-encrypted backup files (AES-256-GCM + PBKDF2)
lib/syncbackup.js  chunked mirror of the encrypted vault in chrome.storage.sync
lib/jsQR.js        jsQR 1.4.0, vendored (Apache-2.0, see lib/jsQR.LICENSE.txt)
```

Every file in the repository ships with the extension — load the folder as-is,
or zip it for distribution.

## Standards

The generator was written against the published test vectors: RFC 4648 base32,
all 10 RFC 4226 HOTP vectors and all 18 RFC 6238 TOTP vectors across
SHA1/SHA256/SHA512. Accounts interoperate through `otpauth://` URIs and Google
Authenticator's `otpauth-migration://` export format.

## Licence

MIT — see [LICENSE](LICENSE).

The bundled QR decoder, `lib/jsQR.js`, is [jsQR](https://github.com/cozmo/jsQR)
1.4.0 by Cosmo Wolfe, used under the Apache License 2.0; its licence text is
kept alongside it in `lib/jsQR.LICENSE.txt`.
