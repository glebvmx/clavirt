package executor

import (
	"fmt"
	"time"

	"github.com/glebvmx/clavirt/internal/domain"
)

// LiveMigrationObservation is normalized metadata, not a native migration receipt.
// Known absent requires an authoritative UUID lookup, never a transport/ACL error.
// JobKnown must distinguish no active job from a failed/unsupported job query.
type LiveMigrationObservation struct {
	Node                ColdMigrateNodeIdentity
	UUID, Name          string
	ObservedAt          time.Time
	Known, Present      bool
	State               string
	JobKnown, JobActive bool
}

type LiveMigrationRecoveryInput struct {
	Nodes ColdMigrateNodeConfig
	VM    domain.VmRecord
	Mode  string
	// NotBefore is the durable attempt/cancel observation boundary. Now is the
	// collector clock; observations before the boundary or in the future refuse.
	NotBefore, Now      time.Time
	MaxObservationAge   time.Duration
	Source, Destination LiveMigrationObservation
}

type LiveMigrationRecoveryReport struct {
	Location string
	// Even one observed running location is not an ownership/fence release proof.
	// A later native/journal protocol must validate data, boot and ownership state.
	KeepFence bool
}

// ClassifyLiveMigrationRecovery is an offline diagnostic oracle for a future
// pre-copy recovery protocol. It never starts, stops, resumes, changes an owner,
// clears a fence, or treats RPC success/timeout/AbortJob acknowledgement as proof.
// It is deliberately not wired to HTTP, Store or a native mutator yet.
func ClassifyLiveMigrationRecovery(in LiveMigrationRecoveryInput) (LiveMigrationRecoveryReport, error) {
	unknown := LiveMigrationRecoveryReport{Location: "unknown", KeepFence: true}
	if err := in.Nodes.Validate(); err != nil {
		return unknown, err
	}
	if err := in.Nodes.ValidateRoute(in.VM, in.Nodes.Source.ID, in.Nodes.Destination.ID); err != nil {
		return unknown, err
	}
	uuid, uuidErr := ParseAllowHostMutateUUID(in.VM.LibvirtUUID)
	if uuidErr != nil || uuid != in.VM.LibvirtUUID || uuid == "00000000-0000-0000-0000-000000000000" || in.VM.VmID == "" || in.VM.Version < 1 {
		return unknown, fmt.Errorf("live migration VM binding unavailable")
	}
	if in.Mode != "precopy" || in.MaxObservationAge <= 0 || in.MaxObservationAge > 30*time.Second || in.NotBefore.IsZero() || in.Now.IsZero() || in.Now.Before(in.NotBefore) || in.VM.LibvirtUUID == "" || !in.VM.DataProtected || in.VM.State != domain.VmActive {
		return unknown, fmt.Errorf("live migration recovery profile unavailable")
	}
	name := in.VM.LibvirtName
	if name == "" {
		name = in.VM.Name
	}
	if name == "" {
		return unknown, fmt.Errorf("live migration VM identity unavailable")
	}
	valid := func(o LiveMigrationObservation, node ColdMigrateNodeIdentity) bool {
		if o.Node != node || o.UUID != in.VM.LibvirtUUID || o.Name != name || !o.Known || !o.JobKnown || o.JobActive || o.ObservedAt.Before(in.NotBefore) || o.ObservedAt.After(in.Now) || in.Now.Sub(o.ObservedAt) > in.MaxObservationAge {
			return false
		}
		if !o.Present {
			return o.State == ""
		}
		return o.State == "running" || o.State == "shutoff"
	}
	if !valid(in.Source, in.Nodes.Source) || !valid(in.Destination, in.Nodes.Destination.ColdMigrateNodeIdentity) {
		return unknown, fmt.Errorf("live migration observations unavailable or misbound")
	}
	sourceRunning := in.Source.Present && in.Source.State == "running"
	destRunning := in.Destination.Present && in.Destination.State == "running"
	if sourceRunning == destRunning {
		return unknown, fmt.Errorf("live migration requires one observed running location")
	}
	if sourceRunning {
		return LiveMigrationRecoveryReport{Location: "source_only_observed", KeepFence: true}, nil
	}
	return LiveMigrationRecoveryReport{Location: "destination_only_observed", KeepFence: true}, nil
}
