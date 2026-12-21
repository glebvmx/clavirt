package store

import (
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"time"

	"github.com/glebvmx/clavirt/internal/domain"
	"github.com/glebvmx/clavirt/internal/policy"
)

// HostShutdownObservation is verified by the exclusive executor with admission
// drained. Cold file owners are normalized only by the native DAC verifier.
type HostShutdownObservation struct {
	Proof   domain.HostShutdownDomainProof
	Running bool
	Version int
}

func (s *Store) HostShutdownStartBoot(cp HostShutdownCheckpoint) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.hostShutdownStartBootLocked(cp)
}

func (s *Store) hostShutdownStartBootLocked(cp HostShutdownCheckpoint) (string, error) {
	var boot string
	for _, v := range cp.VMs {
		if v.State != domain.VmActive {
			continue
		}
		token := domain.HostShutdownOperationToken(cp.Authority, cp.OperationScope(), v.VmID, "start")
		var id string
		err := s.db.QueryRow("SELECT value FROM schema_meta WHERE key=?", "host_shutdown_start_boot:"+token).Scan(&id)
		if err == sql.ErrNoRows {
			continue
		}
		if err != nil {
			return "", err
		}
		if id == "" || id == cp.BootID || boot != "" && boot != id {
			return "", fmt.Errorf("inconsistent host shutdown start boots")
		}
		boot = id
	}
	return boot, nil
}

// AdvanceHostShutdown preserves the initial running set across an interrupted
// recovery. Never rebind a start token. Archive the old attempt and commit all
// cold observations, operation resolutions and the successor together.
func (s *Store) AdvanceHostShutdown(cp HostShutdownCheckpoint, boot string, stopping bool, observations map[string]HostShutdownObservation) (HostShutdownCheckpoint, error) {
	var empty HostShutdownCheckpoint
	if s.project == nil || !cp.valid() || cp.AttemptID == "" || cp.Finished() || boot == "" || boot == cp.BootID || cp.Authority != s.project.Authority() || cp.HostUUID != s.project.HostUUID {
		return empty, fmt.Errorf("invalid interrupted shutdown authority")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.db.Exec("BEGIN IMMEDIATE"); err != nil {
		return empty, err
	}
	defer s.db.Exec("ROLLBACK")
	raw, err := json.Marshal(cp)
	if err != nil {
		return empty, err
	}
	var n int
	if err = s.db.QueryRow("SELECT count(*) FROM schema_meta WHERE (key=? AND value=?) OR (key='schema_version' AND value=?)", hostShutdownCheckpointKey, string(raw), fmt.Sprint(cp.schemaVersion())).Scan(&n); err != nil || n != 2 {
		return empty, fmt.Errorf("interrupted checkpoint or schema changed")
	}
	if _, err = s.schemaUnderProjectTLSLocked(cp.schemaVersion()); err != nil {
		return empty, err
	}
	if err = s.db.QueryRow("SELECT count(*) FROM vms").Scan(&n); err != nil || n != len(cp.VMs) {
		return empty, fmt.Errorf("interrupted VM set changed")
	}
	prior, err := s.hostShutdownStartBootLocked(cp)
	if err != nil || !stopping && (prior == "" || prior == boot) {
		return empty, fmt.Errorf("previous start boot required")
	}
	next := cp
	var nonce [16]byte
	if _, err = rand.Read(nonce[:]); err != nil {
		return empty, err
	}
	next.AttemptID = hex.EncodeToString(nonce[:])
	next.VMs = append([]domain.VmRecord(nil), cp.VMs...)
	next.Proofs = append([]domain.HostShutdownDomainProof(nil), cp.Proofs...)
	if stopping {
		next.BootID = boot
	}
	proofIndex := 0
	for i, v := range cp.VMs {
		current, err := s.getVMLocked(v.VmID)
		if err != nil {
			return empty, err
		}
		if v.State != domain.VmActive {
			if !reflect.DeepEqual(current, v) {
				return empty, fmt.Errorf("inactive VM changed")
			}
			if v.State != domain.VmDestroyed {
				next.Proofs[proofIndex].BootID = next.BootID
				proofIndex++
			}
			continue
		}
		obs, ok := observations[v.VmID]
		if !ok || obs.Proof.BootID != boot || obs.Version != current.Version || obs.Running && (!stopping || prior != boot || current.State != domain.VmActive) {
			return empty, fmt.Errorf("VM %s invalid interrupted power observation", v.VmID)
		}
		expected := cp.Proofs[proofIndex].ForBoot(obs.Proof)
		expected.BootID = boot
		if obs.Running {
			expected.Tap = obs.Proof.Tap
		}
		if !reflect.DeepEqual(expected, obs.Proof) {
			return empty, fmt.Errorf("VM %s interrupted proof differs", v.VmID)
		}
		if stopping {
			next.Proofs[proofIndex] = expected
		}
		proofIndex++
		start, fence, err := s.interruptedStartLocked(cp, v, current, prior, boot)
		if err != nil {
			return empty, fmt.Errorf("VM %s: %w", v.VmID, err)
		}
		if current.State == domain.VmActive {
			next.VMs[i].Version = current.Version
		}
		if obs.Running {
			continue
		}
		before := next.VMs[i]
		token := domain.HostShutdownOperationToken(next.Authority, next.OperationScope(), v.VmID, "stop")
		payload := fmt.Sprintf("{\"expected_version\":%d}", before.Version)
		if _, err = s.recordColdStopLocked(next, before, current, obs.Proof, boot, token, payload, domain.Operation{}, start, fence); err != nil {
			return empty, err
		}
	}
	if !next.valid() {
		return empty, fmt.Errorf("invalid successor checkpoint")
	}
	if err = s.db.QueryRow("SELECT count(*) FROM operations WHERE status IN ('pending','running','blocked')").Scan(&n); err != nil || n != 0 {
		return empty, fmt.Errorf("unfinished operations prevent recovery")
	}
	if err = s.db.QueryRow("SELECT count(*) FROM vms WHERE coalesce(fencing_op_id,'')<>''").Scan(&n); err != nil || n != 0 {
		return empty, fmt.Errorf("foreign fence prevents recovery")
	}
	archive := fmt.Sprintf("host_shutdown_archive:%x", sha256.Sum256([]byte(cp.OperationScope())))
	if _, err = s.db.Exec("INSERT INTO schema_meta(key,value) VALUES(?,?)", archive, string(raw)); err != nil {
		return empty, err
	}
	data, err := json.Marshal(next)
	if err != nil {
		return empty, err
	}
	if _, err = s.db.Exec("UPDATE schema_meta SET value=? WHERE key=?", string(data), hostShutdownCheckpointKey); err != nil {
		return empty, err
	}
	if err = s.sgCommitLocked(); err != nil {
		return empty, err
	}
	return next, nil
}

// Only a different host boot with positive shutoff evidence can retire an
// interrupted start. A running guest on this boot must have a completed start.
func (s *Store) interruptedStartLocked(cp HostShutdownCheckpoint, v, cur domain.VmRecord, prior, boot string) (domain.Operation, string, error) {
	var empty domain.Operation
	want := v
	want.State = domain.VmStopped
	want.Version++
	if cur.State == domain.VmActive {
		want.State = domain.VmActive
		want.Version++
	}
	if !reflect.DeepEqual(cur, want) {
		return empty, "", fmt.Errorf("VM changed during interrupted recovery")
	}
	var fence string
	if err := s.db.QueryRow("SELECT coalesce(fencing_op_id,'') FROM vms WHERE vm_id=?", v.VmID).Scan(&fence); err != nil {
		return empty, "", err
	}
	token := domain.HostShutdownOperationToken(cp.Authority, cp.OperationScope(), v.VmID, "start")
	op, err := s.getOperationByClientTokenLocked(token)
	var missing *policy.Error
	if errors.As(err, &missing) && missing.Code == domain.CodeNotFound && cur.State == domain.VmStopped && fence == "" {
		return empty, "", nil
	}
	if err != nil {
		return empty, "", err
	}
	var recorded string
	if err = s.db.QueryRow("SELECT value FROM schema_meta WHERE key=?", "host_shutdown_start_boot:"+token).Scan(&recorded); err != nil || recorded != prior {
		return empty, "", fmt.Errorf("missing original start boot")
	}
	if op.ExpectedVmVersion == nil || *op.ExpectedVmVersion != v.Version+1 || matchExistingOp(op, domain.OpStart, v.VmID, fmt.Sprintf("{\"expected_version\":%d}", v.Version+1)) != nil {
		return empty, "", fmt.Errorf("original start differs")
	}
	b, bound, err := s.powerBindingLocked(op.OperationID)
	if err != nil {
		return empty, "", err
	}
	expected := PowerNodeBinding{NodeID: v.NodeID, Name: v.Name, LibvirtUUID: v.LibvirtUUID, HostUUID: cp.HostUUID}
	if v.NodeID == "" && v.SubnetID == "" {
		expected.HostUUID = ""
	}
	if bound && b != expected {
		return empty, "", fmt.Errorf("original start power binding differs")
	}
	if cur.State == domain.VmActive && op.Status == domain.OpSucceeded && bound && fence == "" {
		return op, "", nil
	}
	blocked := op.Status == domain.OpBlocked && (op.Stage == "reconcile_unknown" || op.Stage == "ambiguous_host_outcome") && op.ErrorCode == string(domain.CodeUnknownState) && bound && fence == op.OperationID
	pending := op.Status == domain.OpPending && op.Stage == "start" && !bound && fence == ""
	if prior == boot || cur.State != domain.VmStopped || (!blocked && !pending) {
		return empty, "", fmt.Errorf("original start requires reconciliation")
	}
	_, err = s.db.Exec("UPDATE operations SET status=?,stage=?,updated_at=? WHERE operation_id=?", domain.OpResolved, "host_shutdown_prior_boot_stopped", float64(time.Now().UnixNano())/1e9, op.OperationID)
	if err != nil {
		return empty, "", err
	}
	err = s.appendLiveAuditLocked(op.OperationID, "host_shutdown_prior_boot_stopped", map[string]any{"previous_status": op.Status, "previous_stage": op.Stage, "start_boot": prior, "shutoff_boot": boot, "attempt_id": cp.AttemptID})
	return op, fence, err
}
