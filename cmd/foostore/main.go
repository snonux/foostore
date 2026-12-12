// main is the thin entry point for the foostore binary.
// It handles the backend-free invocations (-version, fish, the clipboard
// helper), sets up a signal-cancellable context,
// initialises the CLI, and exits with the code returned by Run.
// All command logic lives in internal/cli.
package main

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"git.buetow.org/foostore/internal/cli"
	"git.buetow.org/foostore/internal/clipboard"
	"git.buetow.org/foostore/internal/version"
)

func main() {
	args := os.Args[1:]

	if ec, handled := runWithoutBackend(args); handled {
		os.Exit(ec)
	}

	// Cancel the context on SIGINT or SIGTERM so that long-running operations
	// (fzf, external editors, machine reads) terminate gracefully rather than
	// being killed hard.
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	// Short-circuit the machine-facing "write" and "read" subcommands before
	// any interactive initialisation; see runMachineCommand.
	if ec, handled := runMachineCommand(ctx, args); handled {
		os.Exit(ec)
	}

	// Pass all args to the CLI. New parses --backend and --kdbx-path from them
	// to select the backend at init time; Run strips those flags before dispatch.
	c, err := cli.New(ctx, args)
	if err != nil {
		fmt.Fprintf(os.Stderr, "FATAL %v\n", err)
		os.Exit(3)
	}

	os.Exit(c.Run(ctx, args))
}

// runWithoutBackend handles the invocations that must not initialise a
// backend (no passphrase prompt, no KDF cost). It returns the exit code and
// whether it handled args.
func runWithoutBackend(args []string) (int, bool) {
	if len(args) != 1 {
		return 0, false
	}
	switch args[0] {
	case "-version", "--version":
		// Checked manually rather than with flag.Parse(), which would reject
		// the flags the CLI dispatcher handles itself (--backend, --kdbx-path).
		fmt.Println(version.Version)
	case "fish":
		// The fish integration script is static. Skipping cli.New avoids the
		// KeePass Argon2 KDF cost (~1.8s) on every interactive fish startup
		// that sources `foostore fish | source`.
		binaryPath, err := os.Executable()
		if err != nil {
			binaryPath = "foostore"
		}
		fmt.Print(cli.FishIntegrationScript(binaryPath))
	case clipboard.ClearHelperArg:
		// Hidden helper mode: the clipboard auto-clear re-executes this
		// binary (see clipboard.scheduleClear); its job arrives on stdin.
		return clipboard.RunClearHelper(os.Stdin), true
	default:
		return 0, false
	}
	return 0, true
}

// runMachineRead runs the machine-facing "read" command and returns its exit
// code. It must bypass the interactive CLI initialisation entirely so that no
// prompt, shell, clipboard, fzf, or git sync can be inherited, and so its
// distinct exit codes survive. The command is detected after any flags (see
// cli.MachineReadArgs), so a flag-first or mis-ordered invocation cannot fall
// through into the interactive initialisation. invocationErr is a usage
// problem MachineReadArgs already found.
func runMachineRead(ctx context.Context, readArgs []string, invocationErr error) int {
	if invocationErr != nil {
		fmt.Fprintf(os.Stderr, "foostore read: %v\n", invocationErr)
		return cli.ReadExitUsage
	}
	// A consumer that closes its end early must get the documented I/O exit
	// code, not a SIGPIPE death: with SIGPIPE ignored the stdout write fails
	// with EPIPE instead.
	signal.Ignore(syscall.SIGPIPE)
	return cli.Read(ctx, readArgs)
}

// runMachineCommand runs args as the machine-facing write or read command
// when it is one, returning its exit code and whether it handled args. write
// is detected first so read's flag inference (--field alone means read)
// cannot turn a mis-ordered write into a read.
func runMachineCommand(ctx context.Context, args []string) (int, bool) {
	if writeArgs, isWrite, err := cli.MachineWriteArgs(args); isWrite {
		return runMachineWrite(ctx, writeArgs, err), true
	}
	if readArgs, isRead, err := cli.MachineReadArgs(args); isRead {
		return runMachineRead(ctx, readArgs, err), true
	}
	return 0, false
}

// runMachineWrite runs the machine-facing "write" command and returns its exit
// code, bypassing the interactive CLI initialisation like runMachineRead.
// invocationErr is a usage problem MachineWriteArgs already found.
func runMachineWrite(ctx context.Context, writeArgs []string, invocationErr error) int {
	if invocationErr != nil {
		fmt.Fprintf(os.Stderr, "foostore write: %v\n", invocationErr)
		return cli.ReadExitUsage
	}
	return cli.Write(ctx, writeArgs)
}
