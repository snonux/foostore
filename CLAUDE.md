# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## What this is

`foostore` is a Go CLI for storing secrets (text and files). The default backend is a KeePass `.kdbx` database. The legacy `geheim` backend (AES-256-CBC with a static PIN-derived IV and no MAC, stored as encrypted `.index`/`.data` pairs with SHA-256-hashed paths in a Git repository) is **read-only**: reads, exports and `migrate-kdbx` work, every write returns `store.ErrReadOnly`. The tool is designed for personal use on macOS, Linux, Android (Termux), and Windows.

## Building and running

```bash
mage          # build (produces ./foostore)
mage install  # install to $GOPATH/bin (default ~/go/bin)
mage test     # run all tests
mage vet      # run go vet
```

Or run directly after building:

```bash
./foostore [command] [args]
```

## Testing

```bash
go test ./...
```

Table-driven unit tests exist for all internal packages.

## Fish shell integration

```bash
# Print the fish integration script and source it in the current session:
foostore fish | source

# Or add to ~/.config/fish/config.fish for permanent activation:
foostore fish | source   # add this line to the file
```

## Configuration

Config is read from `~/.config/foostore.json` at startup (merged over defaults). Key fields:
- `backend`: `keepass` (default) or `geheim` (legacy, read-only)
- `kdbx_path`, `kdbx_pass_file`, `kdbx_key_file`: KeePass database, optional passphrase file and key file
- `export_dir`: Temporary directory for decrypted exports and editor templates (default: `~/.foostore-export`)
- `edit_cmd`: Editor used by `new` and `edit` (default: `$EDITOR`, falling back to `vi`); may carry arguments
- `password_length`: length of generated passwords (default 20)
- `clipboard_clear_seconds`: clear the clipboard after a copy (default 45, 0 = off)
- `sync_repos`: List of git remote names to push/pull when syncing
- geheim only: `data_dir` (default `~/git/foostoredb`), `key_file` (default `~/.foostore.key`)

The passphrase (`$PIN`, `kdbx_pass_file`, or a prompt) unlocks the KeePass database. For geheim the PIN derives the AES IV; the key comes from `key_file`.

## Architecture

```
cmd/foostore/main.go   – thin entry point: -version flag, signal context, calls cli.Run
internal/version/      – Version constant
internal/config/       – load ~/.config/foostore.json, merge over defaults
internal/crypto/       – AES-256-CBC encrypt/decrypt (byte-identical to Ruby reference; Encrypt is test-only now)
internal/git/          – git subprocess wrappers; NoOp (kdbx outside a repo) and ReadOnly (geheim: refuses commit/reset/fullcommit)
internal/store/        – read-only geheim store: walk/search/decrypt/export over .index+.data pairs; writes return ErrReadOnly
internal/store/storetest/ – test-only writer for geheim fixtures (never import from production code)
internal/keepass/      – default KeePass backend (read/write)
internal/migrate/      – geheim → KeePass migration (migrate-kdbx)
internal/clipboard/    – copy one value to the OS clipboard (pbcopy, wl-copy, xclip, xsel, gpaste-client); detached auto-clear helper
internal/pwgen/        – crypto/rand password generator
internal/picker/       – fzf wrapper: entry picker with action keys, query mode for the group picker
internal/shell/        – readline shell: library vi mode (Ctrl-] = Esc), tab completion, history dedup, prompts
internal/cli/          – command dispatch, interactive shell loop, new-entry flow, single-entry resolution
```

Data storage (legacy geheim only): every entry is a pair of files in `data_dir`:
- `<sha256(dir)>/<sha256(name)>.index` – encrypted human-readable description/filename
- `<sha256(dir)>/<sha256(name)>.data`  – encrypted file content

Search (`WalkIndexes`) decrypts every `.index` file and regex-matches against the description. `fzf` is used for interactive fuzzy selection.

## Key design constraints

- Encryption key and IV are initialised once per process from the key file and PIN (`internal/crypto.Cipher`).
- Commit messages are intentionally generic ("Changing stuff, not telling what in commit history") to avoid leaking metadata into git history.
- Binary vs text detection in `Index.IsBinary()` is extension-based; known text extensions (`.txt`, `.README`, `.conf`, `.csv`, `.md`) are whitelisted. KeePass backends set `BinaryKnown` on attachment entries so parent paths containing `.txt` are still treated as binary.
- **Attachments (KeePass backend):** parent text entry plus virtual path `parent/filename`. Use `attach FILE PARENT [NAME] [force]` or `import FILE parent/name [force]` to add; `attachments ENTRY` to list; `export`, `open`, and `rm` use the virtual path.
- The `shred` command (GNU coreutils) is used when available; falls back to `rm -Pfv`.
- AES-256-CBC implementation is byte-identical to the original Ruby `geheim.rb` so existing encrypted databases remain readable.
- **Descriptions (KeePass):** `Group/Sub/Title`, relative to the database's top-level group whatever it is called. `walkEntries` (listing) and `findGroup`/`EnsureGroup` (writing) must agree on this; lookups use the non-creating `findGroup`/`findEntry`.
- **One entry vs many:** `search`/`cat`/`export` act on every regex match; everything that reads a secret into the clipboard or changes data goes through `CLI.resolveOne` and then `exactTerm` (anchored, quoted). Never pass a picked description back as a raw regex.
- **Entry text format:** `keepass.Fields` / `FormatFields` / `ParseFields` (Password, User, URL, optional OTP, Notes). All text-entry writes go through `applyFields`; free text goes through `FieldsFromText` so input is never dropped. `new`/`add` use `Create`, which refuses existing entries.
- **Stale file guard:** the kdbx is held in memory; `save` returns `keepass.ErrChangedOnDisk` if the file changed, and the CLI calls `reloadIfChanged` before every command and after sync/reset/fullcommit.
- **Plaintext on disk:** anything written to `export_dir` by `new`, `edit` or `open` is shredded with `shredQuietly` on every return path.
- Capabilities only KeePass has (create, fields, rename, otp, reload) are optional interfaces in `internal/cli/cli_caps.go`, not part of `backend.Backend`.
- The geheim backend is read-only by construction: `store.Store` depends only on a `Decryptor` and has no git client; `Add`/`Import`/`ImportRecursive`/`Remove`, `Search(ActionEdit)` and the `LoadData` WriteBack return `store.ErrReadOnly`; the CLI wraps the geheim repo in `git.ReadOnly`. Do not reintroduce geheim write paths; new writes go to KeePass.
