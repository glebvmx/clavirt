package executor

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"sync"
	"time"

	"github.com/glebvmx/clavirt/internal/domain"
	"github.com/glebvmx/clavirt/internal/provisioner"
	"github.com/glebvmx/clavirt/internal/store"
)

type ProjectSSHBackend interface {
	GuestSSHKeys(domain.VmRecord, []string, bool) ([]string, error)
}

type ProjectSSHAccess struct {
	Backend   ProjectSSHBackend
	Allowed   []string
	Authority string
	sync.Mutex
	wake     chan struct{}
	observed map[string]sshReceipt
}
type sshReceipt struct {
	uuid    string
	version int
	policy  int
	ok      bool
}

func NewProjectSSHAccess(b ProjectSSHBackend, allowed []string, authority string) *ProjectSSHAccess {
	return &ProjectSSHAccess{Backend: b, Allowed: slices.Clone(allowed), Authority: authority, wake: make(chan struct{}, 1), observed: make(map[string]sshReceipt)}
}

func (e *Executor) ProjectSSHSeed(individual []string) ([]string, error) {
	p, err := e.Store.ProjectSSH()
	if err != nil {
		return nil, err
	}
	if _, err = provisioner.ProjectSSHKeys(p.Keys, e.SSHAccess.Allowed); err != nil {
		return nil, err
	}
	return provisioner.ProjectSSHSeed(individual, p.Keys, p.Retired, "clavirt-"+e.SSHAccess.Authority)
}

func (e *Executor) ChangeProjectSSH(version int, keys []string) error {
	a := e.SSHAccess
	canonical, err := provisioner.ProjectSSHKeys(keys, a.Allowed)
	if err != nil {
		return err
	}
	a.Lock()
	defer a.Unlock()
	if _, err = e.Store.SetProjectSSH(version, canonical); err != nil {
		return err
	}
	select {
	case a.wake <- struct{}{}:
	default:
	}
	return nil
}

func (e *Executor) ProjectSSHStatus() (map[string]any, error) {
	a := e.SSHAccess
	a.Lock()
	defer a.Unlock()
	p, err := e.Store.ProjectSSH()
	if err != nil {
		return nil, err
	}
	vms, err := e.Store.ListVMs()
	if err != nil {
		return nil, err
	}
	hosts := map[string]string{}
	ready := true
	for _, v := range vms {
		if v.State == domain.VmDestroyed {
			continue
		}
		if v.State != domain.VmActive {
			hosts[v.VmID] = "deferred"
			continue
		}
		status := "pending"
		if o := a.observed[v.VmID]; o.policy == p.Version && o.uuid == v.LibvirtUUID && o.version == v.Version {
			if o.ok {
				status = "verified"
			} else {
				status = "unavailable"
			}
		}
		if status != "verified" {
			ready = false
		}
		hosts[v.VmID] = status
	}
	return map[string]any{"authority": a.Authority, "user": "ansible", "version": p.Version, "keys": p.Keys, "guests": hosts, "ready": ready}, nil
}

// Run after owner activation. No writes on GET, no SSH fallback. Each target
// is observed afresh after a lost response or restart.
func (e *Executor) RunProjectSSH(ctx context.Context) {
	tick := time.NewTicker(30 * time.Second)
	defer tick.Stop()
	for {
		e.reconcileProjectSSH(ctx)
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		case <-e.SSHAccess.wake:
		}
	}
}

func (e *Executor) reconcileProjectSSH(ctx context.Context) {
	a := e.SSHAccess
	p, err := e.Store.ProjectSSH()
	if err != nil || p.Version == 0 {
		return
	}
	if _, err = provisioner.ProjectSSHKeys(p.Keys, a.Allowed); err != nil {
		return
	}
	vms, err := e.Store.ListVMs()
	if err != nil {
		return
	}
	for _, v := range vms {
		if ctx.Err() != nil {
			return
		}
		if v.State != domain.VmActive {
			continue
		}
		unlock, err := e.ProjectNetwork.LockProjectNetwork(ctx)
		if err != nil {
			return
		}
		a.Lock()
		now, err := e.Store.ProjectSSH()
		if err != nil || now.Version != p.Version {
			a.Unlock()
			unlock()
			return
		}
		err = e.reconcileSSHGuest(ctx, v, p)
		a.observed[v.VmID] = sshReceipt{v.LibvirtUUID, v.Version, p.Version, err == nil}
		a.Unlock()
		unlock()
	}
}

func (e *Executor) reconcileSSHGuest(ctx context.Context, v domain.VmRecord, p store.ProjectSSH) error {
	a := e.SSHAccess
	guard := func() error {
		current, err := e.Store.GetVM(v.VmID)
		if err != nil || ctx.Err() != nil || v.LibvirtUUID == "" || current.LibvirtUUID != v.LibvirtUUID || current.Name != v.Name || current.Version != v.Version || current.State != domain.VmActive {
			return fmt.Errorf("changed SSH guest")
		}
		fence, err := e.Store.FencingOpID(v.VmID)
		if err != nil || fence != "" {
			return fmt.Errorf("busy SSH guest")
		}
		return nil
	}
	if err := guard(); err != nil {
		return err
	}
	current, err := a.Backend.GuestSSHKeys(v, nil, false)
	if err != nil {
		return err
	}
	marker := "clavirt-" + a.Authority
	var seed []string
	add, remove, err := provisioner.SSHChanges(current, p.Keys, p.Retired, nil, marker)
	if err != nil {
		// Only migrate an exact unrestricted line from this VM's successful
		// create intent. Imported guests and manual entries require review.
		ops, next, lookupErr := e.Store.ListOperations(v.VmID, "succeeded", "create", "", 1)
		if lookupErr != nil || len(ops) != 1 || next != "" {
			return err
		}
		var intent struct {
			Keys []string `json:"ssh_authorized_keys"`
		}
		if json.Unmarshal([]byte(ops[0].Payload), &intent) != nil {
			return err
		}
		seed = intent.Keys
		add, remove, err = provisioner.SSHChanges(current, p.Keys, p.Retired, seed, marker)
		if err != nil {
			return err
		}
	}
	if len(add)+len(remove) == 0 {
		return guard()
	}
	id, err := e.Store.BeginProjectAudit("terraform", "operator", "reconcile_ssh")
	if err != nil {
		return err
	}
	code := 503
	defer func() {
		_ = e.Store.FinishProjectAudit(id, code, fmt.Sprintf("ssh-%d-%s-v%d", p.Version, v.VmID, v.Version))
	}()
	for i, change := range [][]string{add, remove} {
		if len(change) == 0 {
			continue
		}
		if err := guard(); err != nil {
			return err
		}
		if _, err = a.Backend.GuestSSHKeys(v, change, i == 1); err != nil {
			return err
		}
		after, err := a.Backend.GuestSSHKeys(v, nil, false)
		if err != nil {
			return err
		}
		for _, line := range current {
			if i == 1 && slices.Contains(change, line) {
				continue
			}
			if !slices.Contains(after, line) {
				return fmt.Errorf("unrelated SSH entry changed")
			}
		}
		current = after
		left, stale, err := provisioner.SSHChanges(current, p.Keys, p.Retired, seed, marker)
		if err != nil || len(left) > 0 || i == 1 && len(stale) > 0 || i == 0 && !slices.Equal(stale, remove) {
			return fmt.Errorf("SSH readback differs")
		}
	}
	if err := guard(); err != nil {
		return err
	}
	code = 200
	return nil
}
