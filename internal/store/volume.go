package store

import (
	"database/sql"
	"encoding/json"
	"time"

	"github.com/glebvmx/clavirt/internal/domain"
	"github.com/glebvmx/clavirt/internal/policy"
)

func (s *Store) SaveVolumePlan(id, raw string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	op, err := s.getOperationLocked(id)
	if err != nil {
		return err
	}
	var p struct {
		Request json.RawMessage `json:"request"`
		VM      domain.VmRecord `json:"vm"`
	}
	if json.Unmarshal([]byte(raw), &p) != nil || op.OpType != domain.OpVolume || op.Status != domain.OpPending || op.Stage != "volume_admit" || p.VM.VmID != op.VmID || op.ExpectedVmVersion == nil || p.VM.Version != *op.ExpectedVmVersion {
		return &policy.Error{Code: domain.CodeConflict, Message: "invalid volume plan binding"}
	}
	var request, original any
	if json.Unmarshal(p.Request, &request) != nil || json.Unmarshal([]byte(op.Payload), &original) != nil {
		return &policy.Error{Code: domain.CodeConflict, Message: "invalid volume request"}
	}
	a, _ := json.Marshal(request)
	b, _ := json.Marshal(original)
	if string(a) != string(b) {
		return &policy.Error{Code: domain.CodeConflict, Message: "volume request differs from durable intent"}
	}
	var count int
	if err := s.db.QueryRow(`SELECT count(*) FROM operation_audit WHERE operation_id=? AND event='volume_plan'`, id).Scan(&count); err != nil {
		return err
	}
	if count != 0 {
		return &policy.Error{Code: domain.CodeConflict, Message: "volume plan already recorded"}
	}
	_, err = s.db.Exec(`INSERT INTO operation_audit(operation_id,event,payload,created_at) VALUES(?,?,?,?)`, id, "volume_plan", raw, float64(time.Now().UnixNano())/1e9)
	return err
}

func (s *Store) VolumePlan(id string) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var raw string
	err := s.db.QueryRow(`SELECT payload FROM operation_audit WHERE operation_id=? AND event='volume_plan'`, id).Scan(&raw)
	if err == sql.ErrNoRows {
		err = &policy.Error{Code: domain.CodeNotFound, Message: "volume plan absent; no host effect authorized"}
	}
	return raw, err
}
