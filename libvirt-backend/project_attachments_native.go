//go:build linux && cgo && libvirt

package libvirtbackend

import (
	"fmt"

	"github.com/glebvmx/clavirt/internal/provisioner"
	"libvirt.org/go/libvirt"
)

func (b *Backend) ProjectNetworkXML(kind, name string) (string, error) {
	if kind != "network-inactive" {
		return b.ColdMigrateNetworkXML(kind, name)
	}
	network, err := b.Conn.LookupNetworkByName(name)
	if err != nil {
		return "", fmt.Errorf("persistent project network lookup unavailable: %w", err)
	}
	defer network.Free()
	return network.GetXMLDesc(libvirt.NETWORK_XML_INACTIVE)
}

// ConfigureAttachments opts this project's SG runtime into verifying the
// attached VM topology before its ordinary primary-VPC-port checks.
func (n *ProjectNetworkRuntime) ConfigureAttachments(attachments *provisioner.ProjectAttachments) {
	if attachments == nil {
		return
	}
	n.attachments = attachments
	n.reader.source = attachedProjectSource{sgPortSource: n.reader.source, runtime: n}
}

func (n *ProjectNetworkRuntime) ConfigureVMAttachments(attachments map[string]*provisioner.ProjectAttachments) {
	if len(attachments) == 0 {
		return
	}
	n.vmAttachments = attachments
	n.reader.source = attachedProjectSource{sgPortSource: n.reader.source, runtime: n}
}

func (n *ProjectNetworkRuntime) attachmentsForVM(name string) *provisioner.ProjectAttachments {
	if n.vmAttachments != nil {
		return n.vmAttachments[name]
	}
	return n.attachments
}

// ConfigureAttachmentView makes VPC/SG checks include the journalled cold
// bridge port while retaining the original immutable creation pin.
func (n *ProjectNetworkRuntime) ConfigureAttachmentView(view func() (*provisioner.ProjectAttachments, error)) {
	n.attachmentView = view
}

// ConfigureVMAttachmentView resolves reversible additions for VPC and SG
// observation only. Generation checks continue using the immutable base pin.
func (n *ProjectNetworkRuntime) ConfigureVMAttachmentView(view func(string) (*provisioner.ProjectAttachments, error)) {
	n.vmAttachmentView = view
}

func (n *ProjectNetworkRuntime) effectiveAttachments(name string) (*provisioner.ProjectAttachments, error) {
	attachments := n.attachmentsForVM(name)
	if attachments != nil && n.vmAttachmentView != nil {
		return n.vmAttachmentView(name)
	}
	if n.attachmentView != nil {
		view, err := n.attachmentView()
		if err != nil {
			return nil, err
		}
		if view != nil && view.VMName == name {
			attachments = view
		}
	}
	return attachments, nil
}
func (n *ProjectNetworkRuntime) primaryProjectXML(name, raw string, live bool) (string, error) {
	attachments, err := n.effectiveAttachments(name)
	if err != nil {
		return "", err
	}
	if attachments != nil && name == attachments.VMName {
		if err := attachments.CheckNetworks(n.backend.ProjectNetworkXML); err != nil {
			return "", err
		}
	}
	return attachments.PrimaryXML(name, raw, live)
}

type attachedProjectSource struct {
	sgPortSource
	runtime *ProjectNetworkRuntime
}

func (s attachedProjectSource) Domain(uuid string) (sgDomainObservation, error) {
	observation, err := s.sgPortSource.Domain(uuid)
	if err != nil {
		return observation, err
	}
	observation.LiveXML, err = s.runtime.primaryProjectXML(observation.Name, observation.LiveXML, !observation.Shutoff)
	if err == nil && observation.Persistent {
		observation.InactiveXML, err = s.runtime.primaryProjectXML(observation.Name, observation.InactiveXML, false)
	}
	return observation, err
}
