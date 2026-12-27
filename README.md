> **🚧 PRE-ALPHA SOFTWARE:** This project is in active early development, unstable, and intended for personal use. Expect bugs, breaking changes, missing safeguards, and possible data loss. Backward compatibility and upgrade paths are not guaranteed. Use at your own risk.

# foostore

This is an humble Go tool for text and binary document encryption. The default backend is a KeePass database (`.kdbx`, password plus optional key file).

The original backend (`geheim`) stores AES-256-CBC encrypted `.index`/`.data` pairs in a Git repository, with a static initialization vector derived from a user input PIN and no authentication tag (equal plaintext prefixes give equal ciphertext, and tampering goes undetected). It is therefore **read-only and deprecated**: with `--backend geheim` (or `"backend": "geheim"` in the config) you can still read, search, export, open and migrate (`ls`, `search`, `cat`/`get`, `paste`, `export`, `pathexport`, `open`, `attachments`, `status`, `sync`, `shred`, `migrate-kdbx`), but every command that would encrypt or write geheim data (`new`/`add`, `import`, `import_r`, `attach`, `edit`, `mv`, `rm`, `commit`, `reset`, `fullcommit`, and the picker's edit and delete actions) is refused with an error. Copy an existing geheim store into KeePass with `foostore --backend geheim migrate-kdbx` and use the keepass backend from then on.

This is for my own use. So the documentation here may be lacking. But feel free to try out yourself or ask!

## Features

* Works on MacOS, Linux and on Android via Termux.
* Encrypts and stores any type of documents and files (text, binary, etc). Meant for smaller files, such as text, PDFs, etc.
* All documents are stored in a Git repository.
* All file names are encrypted as well and kept in encrypted indices in the same Git repository.
* The indices are searchable through `fzf`, the fuzzy finder.
* The Git repository can be synchronized with N remote Git repositories (e.g. to two separate VMs for geo-redundancy).
* Text entries are created and edited using Helix (or any other `$EDITOR`); new entries start from a template with a generated password.
* Clipboard support for MacOS and Linux (`wl-copy`, `xclip`, `xsel` or `gpaste-client`), copying exactly one field (password, user, URL, TOTP code) and clearing it again after a delay.
* TOTP codes from the standard KeePass `otp` attribute.
* Interactive `foostore` shell with vi line editing, quoting and entry-name tab completion.
* Can import and export documuments in batches.
* Can shred exported data again.

## Everyday Use

```bash
foostore                      # interactive shell; empty Enter opens the fuzzy picker
foostore new web/github       # $EDITOR opens a template with a generated password; :wq creates it
foostore new                  # same, but pick the group in fzf and type the title
echo 's3cret' | foostore add web/github    # no terminal: stdin is the entry (bare line = password)
foostore paste github         # copy the password; fzf asks if several entries match
foostore user github          # copy the user name (url: the URL, otp: the TOTP code)
foostore edit github          # edit Password/User/URL/OTP/Notes in $EDITOR
foostore mv web/github dev/github
foostore rm web/github        # asks y/n; anything but y (or end of input) keeps it and exits 1
foostore rm --yes '^web/github$'  # no prompt (also -y); the term must select exactly one entry, so anchor it
foostore gen 32               # print a random password (-c copies it, -n without symbols)
foostore help paste           # usage of one command
```

Search terms are regular expressions. `search`, `cat`, `export` and `pathexport` act on every match; `paste`, `user`, `url`, `otp`, `edit`, `open`, `mv` and `rm` act on exactly one entry. A term that equals an entry name selects that entry even if longer names also match; otherwise several matches open the fuzzy picker (or are an error when there is no terminal). No command treats a missing term as "all entries". `rm --yes` never opens the picker: an ambiguous term is an error even on a terminal. Anchor its term (`^Group/Title$`): an unanchored `a/x` silently selects `a/x2` once `a/x` is gone.

`new`/`add` never overwrites an existing entry. `import` stores files that are not in the `Password:`/`User:`/`URL:`/`Notes:` text format as an attachment on a new entry, byte for byte.

The KeePass file is re-read whenever it changed on disk (for example after `sync`), and a write is refused rather than overwriting a file that changed underneath. `edit` and `open` shred their plaintext export when they are done.

Config additions in `~/.config/foostore.json`: `password_length` (default 20) and `clipboard_clear_seconds` (default 45, `0` disables; not available with the history manager `gpaste-client`).

In the shell, **Ctrl-]** enters vi normal mode (`h j k l w b e 0 $ x r dd dw cc cw I A`, `i`/`a` to insert); a bare Esc is unreliable in terminals. Quote names with spaces (`cat "Bank/My Account"`). Ctrl-C drops the current line, Ctrl-D exits.

## Address book

Run `foostore contacts` or type `contacts` in the shell. Type to filter the
fzf picker, press Enter to view, Alt-N to create, Alt-E to edit, Alt-D to
delete, or Esc to cancel. Without a terminal, `contacts` lists the book.
The password picker and password commands exclude contacts.

```bash
foostore contacts new "Ada Bell"
foostore contacts list
foostore contacts search "Main Street"
foostore contacts show "Ada Bell"
foostore contacts edit "Ada Bell"
foostore contacts rm "Ada Bell"
```

Names are unique within the book. Show, edit and delete use exact names,
ignoring case. Search matches literal text in any field, including notes.
Deletion requires confirmation. Scripts can use `contacts rm --yes NAME`.

New and edit open the configured editor. Leave the file unchanged or empty
it to cancel. Change Name to rename a contact. Repeat Email, Phone and
Address for multiple values. Notes comes last and can span multiple lines.
The editor file is shredded on exit. Piped input only replaces the fields
supplied. An empty value clears that field.

```bash
foostore contacts new <<'CONTACT'
Name: Kai Green
Company: Example
Email: kai@example.org
Phone: +1 202 555 0100
Phone: +1 202 555 0101
Address: 10 Main Street
URL: https://example.org
Notes:
Call in the afternoon.
CONTACT
printf 'Company: Example Labs\n' | foostore contacts edit "Kai Green"
```

KeePass stores contacts in the top-level `Address Book` group. Each has
`Foostore.Type=contact/v1` and a stable `Foostore.UID`. Existing passwords
in that group remain ordinary entries. Keep contacts in this group when
using other KeePass clients.

### CardDAV sync

Add these keys to `~/.config/foostore.json`, using your full HTTPS address
book collection URL with a trailing slash and the exact KeePass login path.

```json
{
  "carddav_url": "https://dav.example.org/alex/contacts/",
  "carddav_entry": "Services/Radicale"
}
```

The login uses the entry's UserName and Password. For migrated entries
with credentials in Notes, set `carddav_user` to select exactly one
`username:password` line instead.

```bash
foostore contacts sync --dry-run
foostore contacts sync
```

Sync covers the entire book in both directions. The first run uploads
local-only contacts and downloads remote-only contacts. Identical contacts
are linked. For matching names, missing fields can be filled automatically
when a UID, phone or email matches and no values disagree. Use distinct
display names for different people. Duplicate display names on the server
must be disambiguated there.

Subsequent runs compare both sides with the last synced version in KeePass.
One-sided edits propagate automatically. When both sides change or either
side deletes a card, choose **l** for local, **r** for remote, **m** for
merge, or **s** to skip. Selecting the deleted side deletes the remaining
copy. Merge opens both versions as comments above one editable result in
the same editor. Leave the result unchanged to skip. Non-interactive sync
leaves conflicts and deletions pending and exits nonzero.

KeePass saves the local changes and sync state together. CardDAV writes
are conditional on the server version and happen per card. After an
interruption, rerun sync to reconcile any completed writes. The separate
`foostore sync` command still handles Git only.

## Machine-Facing Read (`foostore read`)

For automation, foostore offers a separate read command that is exact, raw, and non-interactive. It is defined for the KeePass backend only (the legacy geheim CBC store is not supported for machine reads) and it never prompts, opens a shell, uses fzf, touches the clipboard, exports files, or syncs git:

```bash
foostore read --field Password --exact --raw --non-interactive Vault/api-token
foostore read Vault/Blob/blob.bin      # attachment references need no --field
foostore --kdbx-path /srv/gonf.kdbx read --timeout 10s --field Password Vault/api-token
```

The reference is the exact entry identity: the group names below the database's top-level group (whatever it is called), then the entry title (`Group/Title`; the same string `ls` shows). Unlike `ls` nothing is dropped or renamed — unnamed groups stay part of the path, and entries with an empty title have no addressable identity. An attachment is selected by its reference form (`Group/Title/name`). It is compared byte for byte with no trimming or path cleaning. A relative structural respelling (`./Vault/x`, `Vault//x`) that Cleans onto a single stored identity is a usage error (exit `2`); the same Clean onto an ambiguous identity is exit `5` (`ErrAmbiguous`, same class as the canonical spelling). Absolute or still-traversing forms (`/Vault/x`, `../Vault/x`, bare `..` when absent) are also usage (exit `2`) via the absolute/traversal arm, whether or not something is stored under a cleaned spelling. An absent identity containing literal spaces or backslashes is not-found (exit `4`). Flags take non-empty values only (an empty value is usually an unset shell variable and never selects a default), and may precede the command word in any order (a flag directly followed by the word `read` is refused before the command word — an unquoted unset shell variable produces that shape — so put such flags after the command, e.g. `foostore read --field read Vault/x`). Use `--` before a reference that starts with `-` (a reference literally spelled `--help` needs `--`); sole `--help` prints usage on stdout with exit `0`; sole `-h` is a usage error (exit `2`, usage on stderr). Entry references require `--field NAME` (e.g. `--field Password`, `--field UserName`); attachment references reject `--field`. Stdout carries only the requested bytes — trailing newlines and binary content are preserved byte for byte. Ambiguous identities (duplicate titles in one group, duplicate attachment names, or an entry with two fields of the requested name) are rejected instead of guessed.

Exit codes: `0` ok; `1` unexpected failure, timeout or signal cancellation; `2` usage; `4` not found (the only code automation may suppress); `5` ambiguous identity; `6` locked or unusable credentials; `7` corrupt store; `8` store I/O error (including an unreadable or malformed `~/.config/foostore.json` — a machine read never falls back to default settings). `--timeout` (default `30s`) bounds the whole read — waiting for the credential source, the KDF and the final stdout write (a consumer that stops reading can leave a prefix of the bytes behind, which the non-zero exit code marks as not the requested value); SIGINT/SIGTERM cancel at any of those points; diagnostics never contain secret bytes.

Credentials resolve non-interactively, in priority order:

1. `FOOSTORE_READ_PASSPHRASE_FD` — an inherited file descriptor carrying the passphrase (preferred for unattended machines; the secret travels through a kernel pipe, not the environment). The writer must close its end — the passphrase is everything up to end-of-file, at most 1 MiB. Exactly one trailing line terminator is stripped. Descriptors 1 and 2, non-numeric or non-canonical numbers, and descriptors that are not an inherited pipe, socket or regular file (close-on-exec descriptors, which the process opened itself, are never read) are refused; the descriptor is consumed and closed.
2. `kdbx_pass_file` — an explicit local tradeoff that must be set in the config file itself (the built-in `~/.master.pass` default is never used for machine reads); machine reads require a regular file owned by the current user with no group or world permission bits (`0600` and the stricter `0400` both pass), checked on the very handle that is then read (at most 1 MiB). All trailing CR and LF characters are stripped, matching interactive unlock. A missing, lax, foreign-owned or empty file fails loudly. The same rules apply to `kdbx_key_file`, and an empty key file is refused rather than ignored.

The descriptor source and the ownership/permission checks are Unix mechanisms: on other platforms (Windows) `FOOSTORE_READ_PASSPHRASE_FD` is refused and `kdbx_pass_file` is used without the owner-only checks, which have no equivalent there.

There is deliberately no `$PIN` or prompt fallback for machine reads: environment variables leak to child processes and `/proc/<pid>/environ`, and a prompt would block automation. A truncated or damaged store is reported as corrupt (`7`), never as a crash, and a store with more than one top-level group is refused as corrupt rather than answering not-found for entries that exist. Attachments come back byte for byte in KDBX 3.1 and KDBX 4 stores (base64-looking content is not decoded, padding is not appended); a damaged attachment payload is an error, never partial bytes. Reads need a resolvable home directory for `~/.config/foostore.json` — there is no shared-temp-directory fallback. A consumer that closes stdout early gets exit `8`, not a SIGPIPE death.

Unknown backend names fail instead of silently falling through to the legacy backend.

## Machine-Facing Write (`foostore write`)

The counterpart of `read`: it sets exactly one field of one entry, without an editor, prompt, fzf, export or git. It shares `read`'s reference rules, credential sources (`FOOSTORE_READ_PASSPHRASE_FD`, `kdbx_pass_file`; no `$PIN`), `--timeout`, KeePass-only restriction and exit codes.

```bash
foostore gen 32 | foostore write --field Password --exact --non-interactive -- Vault/api-token
printf 'alice\n' | foostore write --field UserName --create Vault/new-login
FOOSTORE_WRITE_VALUE_FD=3 foostore write --field Notes Vault/api-token 3< notes.txt
```

`--field` is required and is one of `Password`, `UserName`, `URL`, `Notes`, `OTP` (an empty `OTP` removes the attribute); every other field, attachment and custom attribute is kept. The value is read byte for byte from stdin, or from the descriptor named by `FOOSTORE_WRITE_VALUE_FD`, up to 1 MiB; exactly one trailing `\n` is stripped, nothing else. A terminal is refused as the value source. A missing entry is exit `4` unless `--create` is given, which creates it for a canonical reference (one that `ls` would show unchanged, not below an existing entry). An attachment reference, an unwritable field name or a respelled reference is a usage error (`2`); a duplicated identity is `5`. A store that changed on disk since it was opened is never overwritten (exit `1`, repeat the write).

## Password Management Skill

The [foostore-passwords skill](skills/foostore-passwords/SKILL.md) explains how to
add, retrieve, and edit passwords. It requires explicit invocation as
`$foostore-passwords`; automatic invocation is disabled through
[`policy.allow_implicit_invocation`](https://learn.chatgpt.com/docs/build-skills).
To install it for local Codex use, run from this repository's root:

```sh
mkdir -p ~/.agents/skills
ln -s "$(pwd)/skills/foostore-passwords" ~/.agents/skills/foostore-passwords
```

## Fish Shell Integration

Tab completion and a `ge` shortcut wrapper are provided for the [fish shell](https://fishshell.com/).

### Install

Source the integration script once to activate it for the current session, or add the line to `~/.config/fish/config.fish` for permanent activation:

```fish
foostore fish | source
```

### Usage

```bash
# Tab-complete foostore subcommands
foostore <TAB>

# ge wrapper: no arguments → interactive shell
ge

# ge wrapper: bare term → treated as search
ge mypassword        # same as: foostore search mypassword

# ge wrapper: explicit commands pass through
ge cat mypassword
ge import file.txt backup/
```

In the fish shell (outside the `foostore` shell, where it always works), entry-name completion is gated on the `PIN` environment variable to avoid interactive PIN prompts during tab completion:

```fish
set -x PIN yourpin   # enable entry completion for this session
ge <TAB>
set -e PIN           # clear when done
```

## Interactive Picker UX

In interactive shell mode (`foostore` with no arguments), pressing `Enter` on an empty line opens an enhanced fuzzy picker.

- `Enter`: select entry (updates `last`)
- `Alt-T` / `Ctrl-T`: `cat` selected entry
- `Alt-Y` / `Ctrl-Y`: copy the password
- `Alt-U`: copy the user name
- `Alt-L`: copy the URL
- `Alt-O` / `Ctrl-O`: `open` selected entry
- `Alt-E` / `Ctrl-E`: `edit` selected entry (refused on the read-only geheim backend)
- `Alt-N`: create a new entry
- `Alt-D`: delete the selected entry (asks for confirmation)
- `Esc`: cancel picker

The list and preview show the entry name, its type and, for KeePass entries, user name and URL, which are also searchable. Secret content is never shown in the picker.

Optional picker customization:

```bash
# presets: bold (default), clean, neon, mono
export FOOSTORE_TUI_THEME=clean

# append raw extra fzf options
export FOOSTORE_FZF_OPTS="--cycle --no-mouse"
```

PIN entry uses masked feedback (`*`) and vi-style line editing.
