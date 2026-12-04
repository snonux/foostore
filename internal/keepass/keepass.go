package keepass

import (
	"context"
	"errors"
	"fmt"
	"os"
	"regexp"
	"time"

	gokeepasslib "github.com/tobischo/gokeepasslib/v3"

	"github.com/snonux/foostore/internal/backend"
	"github.com/snonux/foostore/internal/config"
	"github.com/snonux/foostore/internal/store"
)

// Backend implements backend.Backend for a KeePass (.kdbx) database. It is
// the default, fully writable backend. The database is decrypted into memory
// at construction time; every write re-encodes and atomically replaces the
// file (see save).
type Backend struct {
	cfg        *config.Config
	db         *gokeepasslib.Database
	dbPath     string
	regexCache map[string]*regexp.Regexp
	// loaded is the on-disk identity (mtime+size) of the file the in-memory
	// database corresponds to. save refuses to write when the file no longer
	// matches it, so a `sync` or another client cannot be silently clobbered.
	loaded fileStamp
}

// fileStamp identifies one on-disk version of the database file.
type fileStamp struct {
	modTime time.Time
	size    int64
}

// stampOf reads the current stamp of path.
func stampOf(path string) (fileStamp, error) {
	fi, err := os.Stat(path)
	if err != nil {
		return fileStamp{}, err
	}
	return fileStamp{modTime: fi.ModTime(), size: fi.Size()}, nil
}

// ErrChangedOnDisk is returned by a write when the database file was replaced
// since it was loaded (for example by `sync`). Nothing is written; Reload
// picks up the new file.
var ErrChangedOnDisk = errors.New("keepass: database file changed on disk since it was loaded; nothing was saved (reload and retry)")

// Compile-time assertion: *Backend must satisfy backend.Backend.
var _ backend.Backend = (*Backend)(nil)

// New opens the KeePass database at cfg.KDBXPath using the supplied password
// and optional key-file bytes. The database is fully decrypted and held in
// memory; the file is closed immediately after loading.
//
// Pass a non-nil keyFileData only when cfg.KDBXKeyFile is non-empty; otherwise
// pass nil to use password-only credentials.
func New(cfg *config.Config, password string, keyFileData []byte) (b *Backend, err error) {
	// gokeepasslib panics on some truncated or damaged files (for example a
	// KDBX 3.1 payload whose length is not a whole number of cipher blocks).
	// A partial write is the most realistic corruption, so it must surface as
	// a classified error instead of killing the process.
	defer func() {
		if r := recover(); r != nil {
			b, err = nil, classifyOpenError(fmt.Errorf("decoding kdbx %q: decoder panic: %v", cfg.KDBXPath, r))
		}
	}()

	creds, err := buildCredentials(password, keyFileData)
	if err != nil {
		// Unusable credential material (for example an unparsable key file)
		// is a locked-class failure for machine consumers. The library error
		// is deliberately dropped: it can quote the offending key-file byte.
		return nil, fmt.Errorf("%w: the key file content could not be used to build credentials", ErrLocked)
	}

	db, err := openDatabase(cfg.KDBXPath, creds)
	if err != nil {
		// Classify the failure onto the machine-facing sentinel classes
		// (ErrLocked, ErrCorrupt, ErrIO) so the machine-facing read command
		// can map it onto distinct exit codes; interactive paths see the
		// same message with the class as a prefix.
		return nil, classifyOpenError(err)
	}

	// The stamp is taken after decoding; a file swapped in between is caught
	// conservatively by the next ChangedOnDisk check only if it differs again,
	// which is the best a stat-based check can do.
	stamp, err := stampOf(cfg.KDBXPath)
	if err != nil {
		return nil, classifyOpenError(fmt.Errorf("opening kdbx %q: %w", cfg.KDBXPath, err))
	}
	return &Backend{
		cfg:        cfg,
		db:         db,
		dbPath:     cfg.KDBXPath,
		regexCache: make(map[string]*regexp.Regexp),
		loaded:     stamp,
	}, nil
}

// ChangedOnDisk reports whether the database file differs from the version
// held in memory. A file that cannot be stat'ed counts as changed.
func (b *Backend) ChangedOnDisk() bool {
	now, err := stampOf(b.dbPath)
	return err != nil || !now.modTime.Equal(b.loaded.modTime) || now.size != b.loaded.size
}

// Reload replaces the in-memory database with the file's current content,
// reusing the credentials of the open database. The CLI calls it after git
// operations that may have rewritten the file and whenever ChangedOnDisk
// reports a change. On failure the previous in-memory state is kept.
func (b *Backend) Reload() (err error) {
	// Same decoder-panic guard as New.
	defer func() {
		if r := recover(); r != nil {
			err = classifyOpenError(fmt.Errorf("decoding kdbx %q: decoder panic: %v", b.dbPath, r))
		}
	}()
	db, err := openDatabase(b.dbPath, b.db.Credentials)
	if err != nil {
		return classifyOpenError(err)
	}
	stamp, err := stampOf(b.dbPath)
	if err != nil {
		return fmt.Errorf("keepass reload: %w", err)
	}
	b.db, b.loaded = db, stamp
	return nil
}

// buildCredentials returns the appropriate gokeepasslib credentials pointer.
// When keyFileData is non-empty a combined password+keyfile credential is used;
// otherwise a password-only credential is returned.
func buildCredentials(password string, keyFileData []byte) (*gokeepasslib.DBCredentials, error) {
	if len(keyFileData) > 0 {
		return gokeepasslib.NewPasswordAndKeyDataCredentials(password, keyFileData)
	}
	return gokeepasslib.NewPasswordCredentials(password), nil
}

// openDatabase opens, decodes, and unlocks a KeePass database from the given
// path using the supplied credentials.
func openDatabase(path string, creds *gokeepasslib.DBCredentials) (*gokeepasslib.Database, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("opening kdbx %q: %w", path, err)
	}
	defer f.Close()

	db := gokeepasslib.NewDatabase()
	db.Credentials = creds
	if err := gokeepasslib.NewDecoder(f).Decode(db); err != nil {
		return nil, fmt.Errorf("decoding kdbx %q: %w", path, err)
	}
	if err := db.UnlockProtectedEntries(); err != nil {
		return nil, fmt.Errorf("unlocking kdbx %q: %w", path, err)
	}
	ensureRootGroup(db)
	return db, nil
}

// ensureRootGroup guarantees that the database has a Content, Root, and at
// least one top-level group so that all navigation helpers can assume a valid
// tree structure.
func ensureRootGroup(db *gokeepasslib.Database) {
	if db.Content == nil {
		db.Content = gokeepasslib.NewContent()
	}
	if db.Content.Root == nil {
		db.Content.Root = gokeepasslib.NewRootData()
	}
	if len(db.Content.Root.Groups) == 0 {
		root := gokeepasslib.NewGroup()
		root.Name = "Root"
		db.Content.Root.Groups = append(db.Content.Root.Groups, root)
	}
}

// root returns the single top-level KeePass group that acts as the tree root.
func (b *Backend) root() *gokeepasslib.Group {
	return &b.db.Content.Root.Groups[0]
}

// WalkIndexes iterates over every virtual entry in the database whose
// description matches searchTerm (empty matches all) and calls fn for each.
func (b *Backend) WalkIndexes(ctx context.Context, searchTerm string, fn func(*store.Index) error) error {
	regex, err := b.compileRegex(searchTerm)
	if err != nil {
		return err
	}

	for _, ve := range walkEntries(b.root()) {
		if searchTerm != "" && !regex.MatchString(ve.description) {
			continue
		}
		if err := fn(ve.toIndex()); err != nil {
			return err
		}
	}
	return nil
}

// compileRegex returns a cached compiled regexp for the given search term.
func (b *Backend) compileRegex(searchTerm string) (*regexp.Regexp, error) {
	if r, ok := b.regexCache[searchTerm]; ok {
		return r, nil
	}
	r, err := regexp.Compile(searchTerm)
	if err != nil {
		return nil, fmt.Errorf("invalid search term %q: %w", searchTerm, err)
	}
	b.regexCache[searchTerm] = r
	return r, nil
}

// LoadData builds a *store.Data for the given index entry. For text entries
// the Content is the formatted Password/User/URL/Notes block; for binary
// attachment entries the Content is the raw attachment bytes.
//
// WriteBack is populated so that edits via ReimportAfterExport parse the
// updated text back into KeePass fields and persist the database.
func (b *Backend) LoadData(ctx context.Context, idx *store.Index) (*store.Data, error) {
	for _, ve := range walkEntries(b.root()) {
		if ve.description != idx.Description {
			continue
		}
		return b.virtualEntryToData(ctx, &ve)
	}
	return nil, fmt.Errorf("keepass: entry %q not found", idx.Description)
}

// virtualEntryToData converts a resolved virtualEntry into a *store.Data.
func (b *Backend) virtualEntryToData(ctx context.Context, ve *virtualEntry) (*store.Data, error) {
	if ve.isBinary {
		return b.binaryData(ve)
	}
	return b.textData(ve)
}

// textData builds a *store.Data for a text (non-attachment) virtual entry.
func (b *Backend) textData(ve *virtualEntry) (*store.Data, error) {
	d := &store.Data{Content: FormatFields(entryFields(ve.entry), false)}
	d.WriteBack = b.makeWriteBack(ve.description)
	return d, nil
}

// binaryData builds a *store.Data for a binary attachment virtual entry.
// It resolves the BinaryReference against the database-level binaries store
// and returns the decompressed content bytes.
func (b *Backend) binaryData(ve *virtualEntry) (*store.Data, error) {
	for _, binRef := range ve.entry.Binaries {
		if attachmentDisplayName(binRef.Name) != ve.attachmentName {
			continue
		}
		bin := binRef.Find(b.db)
		if bin == nil {
			return nil, fmt.Errorf("keepass: binary ID %d not found in db", binRef.Value.ID)
		}
		content, err := bin.GetContentBytes()
		if err != nil {
			return nil, fmt.Errorf("keepass: reading attachment %q: %w", ve.attachmentName, err)
		}
		return &store.Data{Content: content}, nil
	}
	return nil, fmt.Errorf("keepass: attachment %q not found on entry %q", ve.attachmentName, ve.description)
}

// makeWriteBack returns a WriteBack function that parses edited text back
// into KeePass fields and saves the database. It goes through addTextEntry so
// an edit and an Add write entries identically.
func (b *Backend) makeWriteBack(description string) func([]byte) error {
	return func(newContent []byte) error {
		return b.addTextEntry(description, ParseFields(string(newContent)))
	}
}

// save locks protected entries and atomically replaces the database file.
// It refuses with ErrChangedOnDisk when the file is no longer the version that
// was loaded: the in-memory change is then NOT persisted, and the caller must
// Reload (dropping it) and redo the operation.
func (b *Backend) save() error {
	if b.ChangedOnDisk() {
		return ErrChangedOnDisk
	}
	if err := b.db.LockProtectedEntries(); err != nil {
		return fmt.Errorf("keepass: locking entries: %w", err)
	}
	defer func() {
		// Re-unlock so in-memory state stays usable after a save.
		_ = b.db.UnlockProtectedEntries()
	}()
	if err := AtomicSave(b.db, b.dbPath); err != nil {
		return err
	}
	stamp, err := stampOf(b.dbPath)
	if err != nil {
		return fmt.Errorf("keepass: stat after save: %w", err)
	}
	b.loaded = stamp
	return nil
}

// AtomicSave encodes db to a temporary file then renames it over dbPath,
// ensuring the database file is never left in a partial state. The data is
// fsynced before the rename so a crash cannot leave a renamed-but-empty file.
// The file is closed exactly once via the explicit close below; no defer is
// used to avoid double-close on the already-closed file handle.
// Exported so that cli.kdbxStore.Save() can reuse the same pattern without
// duplicating the tmp→rename logic.
func AtomicSave(db *gokeepasslib.Database, dbPath string) error {
	tmpPath := dbPath + ".tmp"
	out, err := os.OpenFile(tmpPath, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return fmt.Errorf("keepass: creating tmp file %q: %w", tmpPath, err)
	}

	if err := gokeepasslib.NewEncoder(out).Encode(db); err != nil {
		_ = out.Close()
		return fmt.Errorf("keepass: encoding to %q: %w", tmpPath, err)
	}
	if err := out.Sync(); err != nil {
		_ = out.Close()
		return fmt.Errorf("keepass: syncing tmp file %q: %w", tmpPath, err)
	}
	if err := out.Close(); err != nil {
		return fmt.Errorf("keepass: closing tmp file %q: %w", tmpPath, err)
	}
	if err := os.Rename(tmpPath, dbPath); err != nil {
		return fmt.Errorf("keepass: replacing db %q: %w", dbPath, err)
	}
	return nil
}
