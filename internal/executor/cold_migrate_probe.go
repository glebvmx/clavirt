package executor

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/glebvmx/clavirt/internal/domain"
	"github.com/glebvmx/clavirt/internal/policy"
)

// ColdMigrateDestCapacityOK reports whether destRoot has at least needBytes free.
// needBytes<=0 → require only that destRoot exists as a directory (no size claim).
func ColdMigrateDestCapacityOK(destRoot string, needBytes int64) (bool, error) {
	root := strings.TrimSpace(destRoot)
	if root == "" {
		return false, &policy.Error{
			Code:    domain.CodePolicyDeny,
			Message: "cold migrate DestRoot empty for capacity probe",
			Details: map[string]any{"reason": string(ColdMigrateRefuseDestCapacity)},
		}
	}
	if err := os.MkdirAll(root, 0o755); err != nil {
		return false, err
	}
	var st syscall.Statfs_t
	if err := syscall.Statfs(root, &st); err != nil {
		return false, err
	}
	// Fail-closed: unavailable block size → not OK.
	if st.Bsize <= 0 {
		return false, nil
	}
	free := int64(st.Bavail) * int64(st.Bsize)
	if needBytes <= 0 {
		return free > 0, nil
	}
	return free >= needBytes, nil
}

// ColdMigrateDestPathCollision is true when dest VM dir already has committed objects
// (not merely empty owned staging). Fail-closed if path is a symlink.
func ColdMigrateDestPathCollision(destRoot, destNode, vmID string) (bool, error) {
	if strings.Contains(destNode, "..") || strings.Contains(vmID, "..") ||
		strings.Contains(destNode, "/") || strings.Contains(vmID, "/") {
		return true, &policy.Error{Code: domain.CodeUsage, Message: "dest_node/vm_id path escape refused"}
	}
	dir := filepath.Join(destRoot, destNode, vmID)
	fi, err := os.Lstat(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return false, nil
		}
		return true, err
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return true, &policy.Error{
			Code:    domain.CodePolicyDeny,
			Message: "dest vm dir is symlink",
			Details: map[string]any{"path": dir, "reason": string(ColdMigrateRefuseDestCollision)},
		}
	}
	if !fi.IsDir() {
		return true, nil
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return true, err
	}
	for _, e := range entries {
		name := e.Name()
		if name == coldMigrateStagingDir {
			continue // owned staging alone is resume, not collision
		}
		return true, nil
	}
	return false, nil
}

// ColdMigrateExclusiveLockHeld is true if another cold_migrate op is incomplete
// for a different operation id (one-active). Same opID (resume) is not a lock.
func ColdMigrateExclusiveLockHeld(incomplete []domain.Operation, selfOpID string) bool {
	for _, op := range incomplete {
		if op.OpType != domain.OpColdMigrate && op.OpType != domain.OpColdMigrateRollback {
			continue
		}
		if op.Status != domain.OpRunning && op.Status != domain.OpPending && op.Status != domain.OpBlocked {
			continue
		}
		if selfOpID != "" && op.OperationID == selfOpID {
			continue
		}
		return true
	}
	return false
}
