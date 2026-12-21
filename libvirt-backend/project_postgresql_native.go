//go:build linux && cgo && libvirt

package libvirtbackend

import (
	"context"
	_ "embed"
	"encoding/json"
	"fmt"
	"net/netip"
	"reflect"
	"slices"
	"time"

	"github.com/glebvmx/clavirt/internal/domain"
	"github.com/glebvmx/clavirt/internal/store"
	"libvirt.org/go/libvirt"
)

//go:embed project_postgresql_guest.py
var projectPostgreSQLGuestScript string

func (n *ProjectNetworkRuntime) EnableProjectPostgreSQL(backup netip.Addr) {
	n.postgresql = true
	n.postgresqlBackup = backup
}

func (n *ProjectNetworkRuntime) ProjectPostgreSQLConfigured() bool { return n.postgresql }

func changedProjectPostgreSQL(plan store.ProjectNetworkPlan) (before, after *store.ProjectPostgreSQL, err error) {
	known := make(map[string]*store.ProjectPostgreSQL)
	if plan.Before != nil {
		for i := range plan.Before.PostgreSQL {
			record := &plan.Before.PostgreSQL[i]
			known[record.ID] = record
		}
	}
	if plan.After != nil {
		for i := range plan.After.PostgreSQL {
			record := &plan.After.PostgreSQL[i]
			old := known[record.ID]
			delete(known, record.ID)
			if old != nil && reflect.DeepEqual(old, record) {
				continue
			}
			if before != nil || after != nil {
				return nil, nil, fmt.Errorf("network intent changes more than one PostgreSQL cluster")
			}
			before, after = old, record
		}
	}
	for _, old := range known {
		if before != nil || after != nil {
			return nil, nil, fmt.Errorf("network intent changes more than one PostgreSQL cluster")
		}
		before = old
	}
	return before, after, nil
}

type projectPostgreSQLProof struct {
	Role                   string                               `json:"role"`
	LSN                    string                               `json:"lsn"`
	Upstream               string                               `json:"upstream"`
	Timeline               uint32                               `json:"timeline"`
	HBAFile                string                               `json:"hba_file"`
	Backup                 *store.ManagedPostgreSQLBackupStatus `json:"backup,omitempty"`
	WritableWithoutStandby bool                                 `json:"writable_without_standby,omitempty"`
}

func (n *ProjectNetworkRuntime) projectPostgreSQLGuest(ctx context.Context, spec store.ProjectPostgreSQLSpec, vmID string, ip netip.Addr, mode string, operationID ...string) (projectPostgreSQLProof, error) {
	var proof projectPostgreSQLProof
	if n.lease == nil || !n.postgresql {
		return proof, fmt.Errorf("PostgreSQL requires an authorized project network writer")
	}
	vm, err := n.journal.GetVM(vmID)
	if err != nil || vm.State != domain.VmActive || vm.LibvirtUUID == "" ||
		vm.SubnetID != spec.DBSubnetID || vm.IP != ip.String() {
		return proof, fmt.Errorf("PostgreSQL VM does not match its original active DB lease")
	}
	networks, err := n.journal.ProjectNetworks()
	if err != nil {
		return proof, err
	}
	subnet := projectSubnetByID(networks, vm.SubnetID)
	if subnet.VPCID != spec.VPCID {
		return proof, fmt.Errorf("PostgreSQL DB subnet authority differs")
	}
	port, err := n.projectPort(ctx, vm, subnet)
	if err != nil || port.link.Binding.LinkDown {
		return proof, fmt.Errorf("PostgreSQL VM native port is unconfirmed")
	}
	request := map[string]string{"mode": mode, "system_identifier": spec.SystemIdentifier, "credential_ref": spec.CredentialRef}
	switch mode {
	case "quiesce":
		if len(operationID) != 1 || operationID[0] == "" {
			return proof, fmt.Errorf("PostgreSQL quiesce requires the original operation ID")
		}
		request["operation_id"] = operationID[0]
	case "observe-console":
		if len(operationID) != 1 {
			return proof, fmt.Errorf("PostgreSQL console observation requires the original cluster ID")
		}
		request["cluster_id"] = operationID[0]
	}
	payload, err := json.Marshal(request)
	if err != nil {
		return proof, err
	}
	result, err := n.runProjectPostgreSQLProgram(ctx, vm.LibvirtUUID, projectPostgreSQLGuestScript, payload)
	if err != nil || json.Unmarshal(result, &proof) != nil {
		return proof, fmt.Errorf("PostgreSQL guest did not confirm state: %v", err)
	}
	switch proof.Role {
	case "primary", "standby", "fenced", "stopped":
		return proof, nil
	default:
		return proof, fmt.Errorf("unrecognized PostgreSQL guest role")
	}
}

func (n *ProjectNetworkRuntime) runProjectPostgreSQLProgram(ctx context.Context, uuid, script string, payload []byte) ([]byte, error) {
	return n.runProjectPostgreSQLGuestProgram(ctx, uuid, script, payload, 40*time.Second, false)
}

func (n *ProjectNetworkRuntime) runProjectPostgreSQLGuestProgram(ctx context.Context, uuid, script string, payload []byte, budget time.Duration, waitForBoot bool) ([]byte, error) {
	guard := func() error {
		if n.lease == nil {
			return fmt.Errorf("PostgreSQL node writer unavailable")
		}
		return n.reader.source.GuardHost()
	}
	rpc := func(command string, args any) (json.RawMessage, error) {
		guest, err := n.backend.Conn.LookupDomainByUUIDString(uuid)
		if err != nil {
			return nil, err
		}
		defer guest.Free()
		request, err := json.Marshal(map[string]any{"execute": command, "arguments": args})
		if err != nil {
			return nil, err
		}
		raw, err := guest.QemuAgentCommand(string(request), libvirt.DomainQemuAgentCommandTimeout(5), 0)
		var result struct {
			Return json.RawMessage `json:"return"`
			Error  json.RawMessage `json:"error"`
		}
		if err != nil || len(raw) > 32<<10 || json.Unmarshal([]byte(raw), &result) != nil ||
			len(result.Return) == 0 || len(result.Error) != 0 {
			return nil, fmt.Errorf("PostgreSQL guest RPC outcome unavailable")
		}
		return result.Return, nil
	}
	if waitForBoot {
		ready, cancel := context.WithTimeout(ctx, time.Minute)
		defer cancel()
		for {
			if err := ready.Err(); err != nil {
				return nil, fmt.Errorf("managed PostgreSQL guest agent readiness unconfirmed: %w", err)
			}
			if err := guard(); err != nil {
				return nil, err
			}
			if _, err := rpc("guest-ping", struct{}{}); err == nil {
				break
			}
			select {
			case <-ready.Done():
			case <-time.After(time.Second):
			}
		}
	}
	return runFixedGuestAgentWithBudget(ctx, budget, payload, script, guard, rpc)
}

func (n *ProjectNetworkRuntime) observePostgreSQLPair(ctx context.Context, record *store.ProjectPostgreSQL, streaming bool) error {
	if record.StandbyRetired {
		return n.observePostgreSQLSinglePrimary(ctx, record)
	}
	spec := record.Spec
	primary, err := n.projectPostgreSQLGuest(ctx, spec, spec.PrimaryVMID, record.PrimaryIP, "observe")
	if err != nil || primary.Role != "primary" || primary.LSN == "" {
		return fmt.Errorf("PostgreSQL primary not confirmed: %v", err)
	}
	limit, cancel := context.WithTimeout(ctx, 14*time.Second)
	defer cancel()
	for {
		standby, err := n.projectPostgreSQLGuest(limit, spec, spec.StandbyVMID, record.StandbyIP, "observe")
		if err != nil || standby.Role != "standby" || standby.LSN == "" {
			return fmt.Errorf("PostgreSQL standby not confirmed: %v", err)
		}
		if !streaming || standby.Upstream == record.PrimaryIP.String() {
			return nil
		}
		select {
		case <-limit.Done():
			return fmt.Errorf("PostgreSQL standby is not streaming from the pinned primary")
		case <-time.After(500 * time.Millisecond):
		}
	}
}

func (n *ProjectNetworkRuntime) ObserveProjectPostgreSQLHealth(ctx context.Context, record store.ProjectPostgreSQL) (store.ManagedPostgreSQLHealth, error) {
	var health store.ManagedPostgreSQLHealth
	unlock, err := n.LockProjectNetwork(ctx)
	if err != nil {
		return health, err
	}
	defer unlock()
	if record.ManagedOperationID == "" {
		return health, fmt.Errorf("managed PostgreSQL publication required")
	}
	networks, err := n.journal.ProjectNetworks()
	if err != nil {
		return health, err
	}
	current := projectSubnetByID(networks, record.Spec.VPCID)
	confirmed := false
	for _, cluster := range current.PostgreSQL {
		if reflect.DeepEqual(cluster, record) {
			confirmed = true
			break
		}
	}
	if !confirmed {
		return health, fmt.Errorf("managed PostgreSQL publication changed before observation")
	}
	primary, err := n.projectPostgreSQLGuest(ctx, record.Spec, record.Spec.PrimaryVMID, record.PrimaryIP, "observe-console", record.ID)
	if err != nil {
		return health, err
	}
	health.PrimaryRole, health.Backup = primary.Role, primary.Backup
	if record.StandbyRetired {
		if primary.Role != "primary" || !primary.WritableWithoutStandby {
			return health, fmt.Errorf("retained PostgreSQL primary is not writable")
		}
		health.StandbyRole = "retired"
		return health, nil
	}
	member, err := n.journal.GetVM(record.Spec.StandbyVMID)
	if err != nil {
		return health, err
	}
	if member.State == domain.VmStopped {
		// A committed owner Stop is the durable power intent. Check the
		// native definition and closed port before accepting one active node.
		if primary.Role != "primary" || !primary.WritableWithoutStandby || !member.DataProtected ||
			member.SubnetID != record.Spec.DBSubnetID || member.IP != record.StandbyIP.String() {
			return health, fmt.Errorf("managed PostgreSQL cannot serve writes without its standby")
		}
		if err := n.ObserveProjectPower(ctx, member, false); err != nil {
			return health, err
		}
		health.StandbyRole = "stopped"
		return health, nil
	}
	standby, err := n.projectPostgreSQLGuest(ctx, record.Spec, record.Spec.StandbyVMID, record.StandbyIP, "observe")
	if err != nil {
		return health, err
	}
	health.StandbyRole = standby.Role
	if primary.Role == "primary" && standby.Role == "standby" && standby.Upstream == record.PrimaryIP.String() &&
		primary.Timeline != 0 && primary.Timeline == standby.Timeline {
		flush, flushErr := store.PostgreSQLLSN(primary.LSN)
		replay, replayErr := store.PostgreSQLLSN(standby.LSN)
		if flushErr == nil && replayErr == nil {
			lag := uint64(0)
			if replay < flush {
				lag = flush - replay
			}
			health.ReplayLagBytes = &lag
		}
	}
	return health, nil
}

func (n *ProjectNetworkRuntime) observePostgreSQLSinglePrimary(ctx context.Context, record *store.ProjectPostgreSQL) error {
	primary, err := n.projectPostgreSQLGuest(ctx, record.Spec, record.Spec.PrimaryVMID, record.PrimaryIP, "observe-console", record.ID)
	if err != nil || primary.Role != "primary" || !primary.WritableWithoutStandby {
		return fmt.Errorf("retained PostgreSQL primary is not writable: %v", err)
	}
	return nil
}

func (n *ProjectNetworkRuntime) confirmStoppedPostgreSQLMember(spec store.ProjectPostgreSQLSpec, id string) error {
	vm, err := n.journal.GetVM(id)
	if err != nil || vm.State != domain.VmStopped || !vm.DataProtected || vm.SubnetID != spec.DBSubnetID {
		return fmt.Errorf("managed PostgreSQL membership change requires a stopped protected member")
	}
	lease, err := n.journal.ProjectVMSubnetLease(vm)
	if err != nil {
		return err
	}
	return n.confirmClosedProjectPort(lease, vm.LibvirtUUID)
}

// One writer lease serializes promotion and publication. The old route remains
// pointed at the fenced service until the target has proved primary. This gives
// the original network intent a recoverable before or after firewall image.
func (n *ProjectNetworkRuntime) projectPostgreSQLTransition(ctx context.Context, plan store.ProjectNetworkPlan, before, after *store.ProjectPostgreSQL, apply, published bool) error {
	if len(plan.PostgreSQLRetireVMs) != 0 {
		if before == nil || before.ManagedOperationID == "" || before.StandbyRetired || n.lease == nil {
			return fmt.Errorf("managed PostgreSQL retirement preimage unavailable")
		}
		expected := []string{before.Spec.StandbyVMID}
		if after == nil {
			expected = []string{before.Spec.PrimaryVMID, before.Spec.StandbyVMID}
		} else if after.ID != before.ID || after.Spec != before.Spec || !after.StandbyRetired {
			return fmt.Errorf("managed PostgreSQL retirement publication differs")
		}
		if !slices.Equal(plan.PostgreSQLRetireVMs, expected) {
			return fmt.Errorf("managed PostgreSQL retirement members differ")
		}
		for _, id := range expected {
			if err := n.confirmStoppedPostgreSQLMember(before.Spec, id); err != nil {
				return err
			}
		}
		if after != nil {
			return n.observePostgreSQLSinglePrimary(ctx, after)
		}
		return nil
	}
	if before != nil && after != nil && before.StandbyRetired && !after.StandbyRetired {
		if n.lease == nil || before.ManagedOperationID == "" || before.ID != after.ID || before.Spec != after.Spec {
			return fmt.Errorf("managed PostgreSQL standby restoration differs from the original pair")
		}
		if err := n.confirmStoppedPostgreSQLMember(before.Spec, before.Spec.StandbyVMID); err != nil {
			return err
		}
		return n.observePostgreSQLSinglePrimary(ctx, after)
	}
	if after == nil {
		if before.ManagedOperationID == "" {
			// Prepared pairs retain their existing network-only withdrawal.
			return nil
		}
		mode := "observe"
		if apply {
			mode = "retire"
		}
		for _, member := range []struct {
			id string
			ip netip.Addr
		}{{before.Spec.PrimaryVMID, before.PrimaryIP}, {before.Spec.StandbyVMID, before.StandbyIP}} {
			proof, err := n.projectPostgreSQLGuest(ctx, before.Spec, member.id, member.ip, mode)
			if err != nil || ((apply || published) && proof.Role != "fenced") {
				return fmt.Errorf("managed PostgreSQL member retirement unconfirmed: %v", err)
			}
		}
		return nil
	}
	if before == nil {
		if !published {
			occupied, err := n.OccupiedIPv4(ctx)
			if err != nil {
				return err
			}
			for _, prefix := range occupied {
				if prefix.Contains(after.Spec.WriteIP) {
					return fmt.Errorf("PostgreSQL write IP overlaps a native route or address")
				}
			}
		}
		return n.observePostgreSQLPair(ctx, after, published)
	}
	if before.Spec.PrimaryVMID == after.Spec.PrimaryVMID {
		return nil
	}
	if before.Spec.PrimaryVMID != after.Spec.StandbyVMID || before.Spec.StandbyVMID != after.Spec.PrimaryVMID {
		return fmt.Errorf("PostgreSQL role transition must use the original pair")
	}
	if !plan.PostgreSQLWAL {
		return fmt.Errorf("legacy PostgreSQL promotion requires reconciliation before further effects")
	}
	old, err := n.projectPostgreSQLGuest(ctx, before.Spec, before.Spec.PrimaryVMID, before.PrimaryIP, "observe")
	if err != nil {
		return err
	}
	next, err := n.projectPostgreSQLGuest(ctx, after.Spec, after.Spec.PrimaryVMID, after.PrimaryIP, "observe")
	if err != nil {
		return err
	}
	if plan.OperationID == "" {
		if old.Role != "primary" || next.Role != "standby" {
			return fmt.Errorf("new PostgreSQL cutover needs an active primary and standby")
		}
		return nil
	}
	identity := before.Spec.SystemIdentifier
	target, replay, err := n.journal.ProjectPostgreSQLWAL(plan.OperationID, identity, nil, false)
	if err != nil {
		return err
	}
	atTarget := func(proof projectPostgreSQLProof) bool {
		required, err := store.PostgreSQLLSN(target.LSN)
		actual, proofErr := store.PostgreSQLLSN(proof.LSN)
		return err == nil && proofErr == nil && actual >= required
	}
	if published {
		if !replay || old.Role != "fenced" || next.Role != "primary" || !atTarget(next) {
			return fmt.Errorf("published PostgreSQL primary or prior writer fence is unconfirmed")
		}
		return nil
	}
	if (old.Role != "primary" && old.Role != "stopped" && old.Role != "fenced") ||
		(next.Role != "standby" && (next.Role != "primary" || old.Role != "fenced")) || next.LSN == "" {
		return fmt.Errorf("PostgreSQL role transition preimage is unconfirmed")
	}
	if (old.Role == "fenced" || next.Role == "primary") && (!replay || !atTarget(next)) {
		return fmt.Errorf("PostgreSQL replay before fencing is unconfirmed")
	}
	if target.LSN != "" && old.Role == "primary" &&
		(old.HBAFile != "/etc/clavirt/postgresql/"+plan.OperationID+"-pg_hba.conf" || old.Timeline != target.Timeline || !atTarget(old)) {
		return fmt.Errorf("original PostgreSQL write barrier is unconfirmed")
	}
	if !apply {
		return nil
	}
	if target.LSN == "" {
		old, err = n.projectPostgreSQLGuest(ctx, before.Spec, before.Spec.PrimaryVMID, before.PrimaryIP, "quiesce", plan.OperationID)
		if err != nil || old.Role != "primary" || old.Timeline == 0 {
			return fmt.Errorf("PostgreSQL write barrier or source WAL is unconfirmed: %v", err)
		}
		checkpoint := store.PostgreSQLWAL{SystemIdentifier: identity, Timeline: old.Timeline, LSN: old.LSN}
		target, _, err = n.journal.ProjectPostgreSQLWAL(plan.OperationID, identity, &checkpoint, false)
		if err != nil {
			return err
		}
	}
	if !replay {
		waitCtx, cancel := context.WithTimeout(ctx, 12*time.Second)
		defer cancel()
		for {
			next, err = n.projectPostgreSQLGuest(waitCtx, after.Spec, after.Spec.PrimaryVMID, after.PrimaryIP, "observe")
			if err != nil || next.Role != "standby" {
				return fmt.Errorf("PostgreSQL standby replay is unconfirmed: %v", err)
			}
			if next.Upstream == before.PrimaryIP.String() && next.Timeline == target.Timeline && atTarget(next) {
				break
			}
			select {
			case <-waitCtx.Done():
				return fmt.Errorf("PostgreSQL standby did not reach original WAL target")
			case <-time.After(300 * time.Millisecond):
			}
		}
		evidence := target
		evidence.ReplayLSN = next.LSN
		if _, _, err := n.journal.ProjectPostgreSQLWAL(plan.OperationID, identity, &evidence, true); err != nil {
			return err
		}
	} else if !atTarget(next) || (next.Role == "standby" && next.Timeline != 0 && next.Timeline != target.Timeline) {
		return fmt.Errorf("PostgreSQL standby no longer matches verified WAL")
	}
	old, err = n.projectPostgreSQLGuest(ctx, before.Spec, before.Spec.PrimaryVMID, before.PrimaryIP, "fence")
	if err != nil || old.Role != "fenced" {
		return fmt.Errorf("old PostgreSQL writer fence is unconfirmed: %v", err)
	}
	next, err = n.projectPostgreSQLGuest(ctx, after.Spec, after.Spec.PrimaryVMID, after.PrimaryIP, "promote")
	if err != nil || next.Role != "primary" || !atTarget(next) {
		return fmt.Errorf("PostgreSQL promotion unconfirmed: %v", err)
	}
	old, err = n.projectPostgreSQLGuest(ctx, before.Spec, before.Spec.PrimaryVMID, before.PrimaryIP, "observe")
	if err != nil || old.Role != "fenced" {
		return fmt.Errorf("old PostgreSQL writer fence changed: %v", err)
	}
	return nil
}
