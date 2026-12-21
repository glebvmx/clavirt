//go:build clavirt_break_glass

package store

import (
	"github.com/glebvmx/clavirt/internal/domain"

	"encoding/hex"
	"errors"
	"net/netip"
	"reflect"
	"slices"
)

// ChildRetirementReceipt is an operator attestation after native removal on
// the primary and verification on both members. It cannot execute guest SQL.
// Retain the signed-off inventory, member proofs and grant together.
type ChildRetirementReceipt struct {
	VPC            string            `json:"vpc_id"`
	Version        int               `json:"vpc_version"`
	Cluster        string            `json:"cluster_id"`
	ClusterVersion int               `json:"cluster_version"`
	Databases      map[string]string `json:"databases"`
	PrimaryProof   string            `json:"primary_sha256"`
	StandbyProof   string            `json:"standby_sha256"`
}

func (r ChildRetirementReceipt) project(before ProjectNetwork) (ProjectNetwork, error) {
	fail := errors.New("retired PostgreSQL children or proofs differ")
	if r.VPC == "" || r.VPC != before.ID || r.Version != before.Version || r.Version < 1 ||
		r.Cluster == "" || r.ClusterVersion < 1 || len(r.Databases) == 0 || r.PrimaryProof == r.StandbyProof {
		return before, fail
	}
	for _, sum := range []string{r.PrimaryProof, r.StandbyProof} {
		if b, err := hex.DecodeString(sum); err != nil || len(b) != 32 {
			return before, fail
		}
	}
	i := slices.IndexFunc(before.PostgreSQL, func(c ProjectPostgreSQL) bool { return c.ID == r.Cluster })
	if i < 0 {
		return before, fail
	}
	c := before.PostgreSQL[i]
	if c.Version != r.ClusterVersion || c.ManagedOperationID == "" || c.StandbyRetired {
		return before, fail
	}
	original := c.AppGroupSubnets()
	roles := map[string]bool{}
	for db, role := range r.Databases {
		if db == "" || role == "" || roles[role] || (c.AdditionalDatabase != nil && c.AdditionalDatabase.Role == role) {
			return before, fail
		}
		roles[role] = true
	}
	dbs := slices.DeleteFunc(slices.Clone(c.Databases), func(d ManagedPostgreSQLDatabase) bool {
		owner, ok := r.Databases[d.Name]
		return ok && d.Owner == owner
	})
	users := slices.DeleteFunc(slices.Clone(c.Users), func(u ManagedPostgreSQLUser) bool { return roles[u.Name] })
	if len(c.Databases)-len(dbs) != len(r.Databases) || len(c.Users)-len(users) != len(roles) ||
		slices.ContainsFunc(dbs, func(d ManagedPostgreSQLDatabase) bool { return roles[d.Owner] }) {
		return before, fail
	}
	c.Databases, c.Users = dbs, users
	if len(dbs) == 0 {
		c.Databases = nil
	}
	if len(users) == 0 {
		c.Users = nil
	}
	if !reflect.DeepEqual(original, c.AppGroupSubnets()) {
		return before, fail
	}
	c.Version++
	after := before
	after.Version++
	after.PostgreSQL = slices.Clone(before.PostgreSQL)
	after.PostgreSQL[i] = c
	return after, nil
}

// PrepareRetiredChildren runs under the startup owner lock and node network
// lease. No public request can select this builder. Keep normal plan replay.
func (s *Store) PrepareRetiredChildren(r ChildRetirementReceipt, token string) (domain.Operation, ProjectNetworkPlan, bool, error) {
	req := ProjectNetworkRequest{ID: r.VPC, ExpectedVersion: r.Version,
		PostgreSQL: &ProjectPostgreSQLChange{ID: r.Cluster, ExpectedVersion: r.ClusterVersion}}
	build := func(request ProjectNetworkRequest, key string, state map[string]ProjectNetwork, _ []netip.Prefix) (ProjectNetworkPlan, error) {
		if err := s.checkManagedPostgreSQLNetworkLocked(request, key, state); err != nil {
			return ProjectNetworkPlan{}, err
		}
		before := state[r.VPC]
		after, err := r.project(before)
		if err != nil {
			return ProjectNetworkPlan{}, err
		}
		if err := s.checkPostgreSQLGroupsLocked(after); err != nil {
			return ProjectNetworkPlan{}, err
		}
		return ProjectNetworkPlan{Before: &before, After: &after, PostgreSQLWAL: true}, nil
	}
	return s.prepareNetworkWith(req, token, nil, build)
}
