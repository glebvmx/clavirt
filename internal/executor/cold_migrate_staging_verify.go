package executor

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"syscall"

	"github.com/glebvmx/clavirt/internal/importvm"
	"github.com/glebvmx/clavirt/internal/store"
)

// Read-only revalidation of a journal-selected ready attempt. A marker by itself
// never authorizes reuse, and no missing/corrupt attempt is silently regenerated.
func verifyMigrationStaging(ctx context.Context, root, opID string, b store.MigrationBinding, p importvm.Preview, r ColdMigrateStagingReceipt) error {
	if err := r.Validate(opID, b); err != nil {
		return err
	}
	if !filepath.IsAbs(root) || filepath.Clean(root) != root || root == "/" || filepath.Dir(r.Directory) != filepath.Join(root, migrationPrivateStaging) {
		return migrationOwnershipError("staging storage root changed")
	}
	var plan ColdMigratePlan
	if err := json.Unmarshal(b.Plan, &plan); err != nil {
		return err
	}
	fingerprint := p.Fingerprint
	p.Fingerprint = ""
	raw, err := json.Marshal(p)
	p.Fingerprint = fingerprint
	if err != nil || shaText(string(raw)) != fingerprint || fingerprint != plan.SourceFingerprint || !p.Supported || p.State != "shutoff" {
		return migrationOwnershipError("staging replay source inventory changed")
	}
	rootFile, err := openMigrationPath(root, true)
	if err != nil {
		return err
	}
	st, err := rootFile.Stat()
	_ = rootFile.Close()
	if err != nil || st.Mode().Perm()&0022 != 0 || !migrationTrustedOwner(st) {
		return migrationOwnershipError("staging replay root is not trusted")
	}
	for _, path := range []string{filepath.Dir(r.Directory), r.Directory} {
		f, err := openMigrationPath(path, true)
		if err != nil {
			return err
		}
		st, err := f.Stat()
		_ = f.Close()
		if err != nil {
			return err
		}
		if err = privateStagingFile(st, true); err != nil {
			return err
		}
	}
	expected := map[string]bool{"STAGING.json": true}
	ns, err := r.Manifest.NamespaceKey(opID)
	if err != nil {
		return err
	}
	for _, file := range r.Manifest.Files {
		name, err := ColdMigrateDestinationObject(b.VmID, ns, file.Rel)
		if err != nil {
			return err
		}
		expected[name] = true
		path := filepath.Join(r.Directory, name)
		f, err := openMigrationPath(path, false)
		if err != nil {
			return err
		}
		st, err := f.Stat()
		_ = f.Close()
		if err != nil {
			return err
		}
		if err = privateStagingFile(st, false); err != nil {
			return err
		}
		sum, size, err := hashMigrationFile(ctx, path, nil)
		if err != nil {
			return err
		}
		if size != file.Size || sum != file.SHA256 {
			return migrationOwnershipError("sealed staging bytes changed")
		}
	}
	d, err := openMigrationPath(r.Directory, true)
	if err != nil {
		return err
	}
	entries, err := d.ReadDir(-1)
	_ = d.Close()
	if err != nil {
		return err
	}
	if len(entries) != len(expected) {
		return migrationOwnershipError("staging contains unexpected objects")
	}
	for _, entry := range entries {
		if !expected[entry.Name()] {
			return migrationOwnershipError("staging contains a foreign object")
		}
	}
	f, err := openMigrationPath(filepath.Join(r.Directory, "STAGING.json"), false)
	if err != nil {
		return err
	}
	defer f.Close()
	st, err = f.Stat()
	if err != nil {
		return err
	}
	if err = privateStagingFile(st, false); err != nil {
		return err
	}
	if st.Size() > 2<<20 {
		return fmt.Errorf("local staging receipt exceeds size limit")
	}
	ready, err := io.ReadAll(io.LimitReader(migrationContextReader{ctx, f}, (2<<20)+1))
	if err != nil {
		return err
	}
	want, err := json.Marshal(r)
	if err != nil {
		return err
	}
	if string(ready) != string(want) {
		return migrationOwnershipError("local ready receipt differs from journal")
	}
	facts := map[string]importvm.File{}
	for _, fact := range p.Files {
		facts[fact.Path] = fact
	}
	for _, file := range plan.Files {
		fact, ok := facts[file.SourceAbs]
		if !ok {
			return migrationOwnershipError("source file fact disappeared")
		}
		sum, _, err := hashMigrationFile(ctx, file.SourceAbs, &fact)
		if err != nil {
			return err
		}
		if sum != r.SourceSHA256[file.DestRel] {
			return migrationOwnershipError("source bytes differ from sealed staging")
		}
	}
	return ctx.Err()
}

func privateStagingFile(st os.FileInfo, directory bool) error {
	native, ok := st.Sys().(*syscall.Stat_t)
	mode := os.FileMode(0600)
	if directory {
		mode = 0700
	}
	if !ok || int(native.Uid) != os.Geteuid() || st.Mode().Perm() != mode || st.IsDir() != directory || (!directory && (!st.Mode().IsRegular() || native.Nlink != 1)) {
		return migrationOwnershipError("staging object is not private/owned")
	}
	return nil
}
