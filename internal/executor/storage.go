package executor

import (
	"sync"

	"github.com/glebvmx/clavirt/internal/domain"
	"github.com/glebvmx/clavirt/internal/policy"
)

// StorageAdmission is optional create-time capacity check (G4 storage admission).
// Nil means admit (unit/journal paths without a provisioner quota stand).
type StorageAdmission interface {
	AssertCanAllocate(sizeGB int, name string) error
}

// DenyStorage always refuses allocate — ENOSPC/storage_full qualification without host I/O.
type DenyStorage struct {
	Code    domain.Code
	Message string
}

func (d DenyStorage) AssertCanAllocate(sizeGB int, name string) error {
	code := d.Code
	if code == "" {
		code = domain.CodeStorageFull
	}
	msg := d.Message
	if msg == "" {
		msg = "ENOSPC: no space left for allocate"
	}
	return &policy.Error{
		Code:    code,
		Message: msg,
		Details: map[string]any{"size_gb": sizeGB, "name": name},
	}
}

// BoundedBudget is an in-process disposable quota (lab/G6).
// It never fills the shared /ssd pool — only tracks admitted GB in this process.
type BoundedBudget struct {
	BudgetGB float64

	mu     sync.Mutex
	UsedGB float64
}

func (b *BoundedBudget) AssertCanAllocate(sizeGB int, name string) error {
	if b == nil {
		return nil
	}
	if sizeGB <= 0 {
		return &policy.Error{Code: domain.CodeUsage, Message: "size_gb must be positive"}
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	remaining := b.BudgetGB - b.UsedGB
	need := float64(sizeGB)
	if need > remaining {
		return &policy.Error{
			Code:    domain.CodeStorageFull,
			Message: "disposable storage budget exhausted",
			Details: map[string]any{
				"budget_gb": b.BudgetGB, "used_gb": b.UsedGB,
				"requested_gb": sizeGB, "remaining_gb": remaining,
				"name": name, "scope": "bounded_disposable",
			},
		}
	}
	b.UsedGB += need
	return nil
}
