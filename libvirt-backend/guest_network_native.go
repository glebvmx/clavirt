//go:build cgo && libvirt

package libvirtbackend

import (
	"context"
	"encoding/json"
	"fmt"
	"path/filepath"
	"time"

	"github.com/glebvmx/clavirt/internal/executor"
	"github.com/glebvmx/clavirt/internal/importvm"
	"libvirt.org/go/libvirt"
)

func (b *Backend) NewGuestNetwork(p GuestNetworkProfile) (executor.ConfiguredGuestNetwork, error) {
	if p.StaticAssignment != nil {
		owned := *p.StaticAssignment
		p.StaticAssignment = &owned
	}
	physical := func() error {
		id, e := b.HostUUID()
		if e != nil || id != p.Source.HostUUID {
			return fmt.Errorf("guest host identity differs")
		}
		d, e := b.Conn.LookupDomainByUUIDString(p.UUID)
		if e != nil {
			return e
		}
		defer d.Free()
		snap, e := domainSnapshot(d)
		if e != nil || snap.UUID != p.UUID || snap.Name != p.Name || snap.State != "running" {
			return fmt.Errorf("guest must be the active pinned copy")
		}
		persistent, e := d.IsPersistent()
		if e != nil || !persistent {
			return fmt.Errorf("guest persistence unknown")
		}
		auto, once, e := readMigrationBootFlags(b.Conn.GetLibVersion, d.GetAutostart, d.GetAutostartOnce)
		if e != nil || auto || once {
			return fmt.Errorf("guest auto-boot enabled or unknown")
		}
		inactive, e := b.GetImportXML(p.UUID)
		if e != nil {
			return e
		}
		live, e := d.GetXMLDesc(0)
		if e != nil {
			return e
		}
		if e = p.checkXML(inactive, live); e != nil {
			return e
		}
		networkXML, e := b.ColdMigrateNetworkXML("network", p.Network)
		if e != nil {
			return e
		}
		if e = p.checkNetwork(networkXML); e != nil {
			return e
		}
		disk := filepath.Join(p.Source.Root, "copy-"+p.UUID+"-disk.qcow2")
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		peers, _, e := importvm.PeerResources(ctx, importvm.Source{PeerXML: b.ImportPeerXML, PeerChain: importvm.ProbePeerChain}, p.UUID)
		if e != nil {
			return e
		}
		return importvm.Conflicts([]importvm.ResourceRef{{Path: disk, Writable: true}, {Path: filepath.Join(p.Source.Root, "copy-"+p.UUID+"-cidata.iso"), Writable: true}}, peers)
	}
	transport := func(ctx context.Context, payload []byte, guard func() error) ([]byte, error) {
		ctx, cancel := context.WithTimeout(ctx, 40*time.Second)
		defer cancel()
		call := func(command string, args any) (json.RawMessage, error) {
			if e := guard(); e != nil {
				return nil, e
			}
			if e := ctx.Err(); e != nil {
				return nil, e
			}
			d, e := b.Conn.LookupDomainByUUIDString(p.UUID)
			if e != nil {
				return nil, e
			}
			defer d.Free()
			raw, _ := json.Marshal(map[string]any{"execute": command, "arguments": args})
			reply, e := d.QemuAgentCommand(string(raw), libvirt.DomainQemuAgentCommandTimeout(5), 0)
			if e != nil {
				return nil, fmt.Errorf("guest RPC outcome unknown")
			}
			if len(reply) > 32<<10 {
				return nil, fmt.Errorf("guest RPC exceeds bound")
			}
			var envelope struct {
				Return json.RawMessage `json:"return"`
				Error  json.RawMessage `json:"error"`
			}
			if json.Unmarshal([]byte(reply), &envelope) != nil || len(envelope.Return) == 0 || len(envelope.Error) != 0 {
				return nil, fmt.Errorf("guest RPC refused or malformed")
			}
			return envelope.Return, nil
		}
		return runGuestNetworkAgent(ctx, payload, guard, call)
	}
	return NewConfiguredGuestNetwork(p, physical, transport)
}
