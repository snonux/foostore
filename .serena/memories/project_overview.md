# foostore Project Overview

## Purpose
Go CLI for AES-256-CBC encryption of files and text. Secrets stored in a git repo with SHA-256-hashed filenames and encrypted indices. Byte-identical to original Ruby `geheim.rb` implementation.

## Tech Stack
- Go 1.24, minimal dependencies (ergochat/readline, magefile/mage)
- Mage build system
- Fish shell integration

## Structure
```
cmd/foostore/main.go    – thin entry point
internal/version/       – version constant
internal/config/        – ~/.config/foostore.json loading
internal/crypto/        – AES-256-CBC encrypt/decrypt
internal/git/           – git subprocess wrappers
internal/store/         – secret store (store.go, index.go, data.go)
internal/clipboard/     – OS clipboard paste
internal/shell/         – readline shell with vi mode
internal/cli/           – command dispatch, shell loop
```

## Key Commands
- `mage` / `mage build` – build
- `mage test` / `go test ./...` – run tests
- `mage vet` – go vet
- `mage install` – install to $GOPATH/bin
