package store

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"slices"
)

// SSH keys are independent of the immutable create intent. Only public keys
// are stored here. A generation change invalidates every prior observation.
type ProjectSSH struct {
	Version int      `json:"version"`
	Keys    []string `json:"keys"`
	Retired []string `json:"retired,omitempty"`
}

func (s *Store) ProjectSSH() (ProjectSSH, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.projectSSHLocked()
}

func (s *Store) projectSSHLocked() (ProjectSSH, error) {
	var p ProjectSSH
	if s.project == nil {
		return p, fmt.Errorf("project journal required")
	}
	var data string
	err := s.db.QueryRow("SELECT value FROM schema_meta WHERE key='project_ssh_access'").Scan(&data)
	if err == sql.ErrNoRows {
		return ProjectSSH{Keys: []string{}}, nil
	}
	if err != nil || json.Unmarshal([]byte(data), &p) != nil || p.Version < 1 {
		return p, fmt.Errorf("invalid project SSH journal")
	}
	return p, nil
}

func (s *Store) SetProjectSSH(expected int, keys []string) (ProjectSSH, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.db.Exec("BEGIN IMMEDIATE"); err != nil {
		return ProjectSSH{}, err
	}
	defer s.db.Exec("ROLLBACK")
	p, err := s.projectSSHLocked()
	if err != nil {
		return p, err
	}
	if slices.Equal(p.Keys, keys) && (expected == p.Version || expected == p.Version-1 && expected >= 0) {
		return p, nil
	}
	if expected != p.Version {
		return p, fmt.Errorf("project SSH version conflict")
	}
	for _, k := range p.Keys {
		if !slices.Contains(keys, k) && !slices.Contains(p.Retired, k) {
			p.Retired = append(p.Retired, k)
		}
	}
	p.Retired = slices.DeleteFunc(p.Retired, func(k string) bool { return slices.Contains(keys, k) })
	p.Keys = slices.Clone(keys)
	p.Version++
	data, err := json.Marshal(p)
	if err != nil {
		return p, err
	}
	_, err = s.db.Exec("INSERT INTO schema_meta(key,value) VALUES('project_ssh_access',?) ON CONFLICT(key) DO UPDATE SET value=excluded.value", string(data))
	if err == nil {
		_, err = s.db.Exec("COMMIT")
	}
	return p, err
}
