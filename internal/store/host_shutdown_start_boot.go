package store

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"

	"github.com/glebvmx/clavirt/internal/domain"
	"github.com/glebvmx/clavirt/internal/policy"
)

// RecordHostShutdownStartBoot binds a start intent to the host boot before any
// operation can be dispatched. Existing unbound intents are never upgraded by
// inference: their original dispatch boot is unknown.
func (s *Store) RecordHostShutdownStartBoot(checkpoint HostShutdownCheckpoint, before domain.VmRecord, bootID string) error {
	if !checkpoint.valid() || checkpoint.Finished() || bootID == "" || bootID == checkpoint.BootID {
		return fmt.Errorf("invalid host shutdown start boot")
	}
	member := false
	for _, vm := range checkpoint.VMs {
		if reflect.DeepEqual(vm, before) && vm.State == domain.VmActive {
			member = true
			break
		}
	}
	if !member {
		return fmt.Errorf("VM outside host shutdown checkpoint")
	}
	token := domain.HostShutdownOperationToken(checkpoint.Authority, checkpoint.OperationScope(), before.VmID, "start")
	key := "host_shutdown_start_boot:" + token
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.db.Exec(`BEGIN IMMEDIATE`); err != nil {
		return err
	}
	defer s.db.Exec(`ROLLBACK`)
	var raw, schema string
	expected, err := json.Marshal(checkpoint)
	if err != nil {
		return err
	}
	if err = s.db.QueryRow(`SELECT value FROM schema_meta WHERE key=?`, hostShutdownCheckpointKey).Scan(&raw); err != nil || raw != string(expected) {
		return fmt.Errorf("host shutdown checkpoint changed")
	}
	if err = s.db.QueryRow(`SELECT value FROM schema_meta WHERE key='schema_version'`).Scan(&schema); err != nil || schema != fmt.Sprint(checkpoint.schemaVersion()) {
		return fmt.Errorf("host shutdown schema fence changed")
	}
	var recorded string
	err = s.db.QueryRow(`SELECT value FROM schema_meta WHERE key=?`, key).Scan(&recorded)
	if err == nil {
		if recorded != bootID {
			return fmt.Errorf("original start belongs to another host boot")
		}
		return nil
	}
	if err != sql.ErrNoRows {
		return err
	}
	_, err = s.getOperationByClientTokenLocked(token)
	var missing *policy.Error
	if err == nil {
		return fmt.Errorf("original start boot identity missing")
	}
	if !errors.As(err, &missing) || missing.Code != domain.CodeNotFound {
		return err
	}
	current, err := s.getVMLocked(before.VmID)
	if err != nil {
		return err
	}
	expectedVM := before
	expectedVM.State, expectedVM.Version = domain.VmStopped, before.Version+1
	if !reflect.DeepEqual(current, expectedVM) {
		return fmt.Errorf("VM changed before recording start boot")
	}
	var fence sql.NullString
	if err := s.db.QueryRow(`SELECT fencing_op_id FROM vms WHERE vm_id=?`, before.VmID).Scan(&fence); err != nil {
		return err
	}
	if fence.Valid && fence.String != "" {
		return fmt.Errorf("VM is fenced before recording start boot")
	}
	if _, err := s.db.Exec(`INSERT INTO schema_meta(key,value) VALUES(?,?)`, key, bootID); err != nil {
		return err
	}
	return s.sgCommitLocked()
}
