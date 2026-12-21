//go:build linux

package libvirtbackend

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"os"
	"os/exec"
	"strconv"
	"syscall"
	"time"
)

//go:embed live_precopy_host.py
var livePrecopyHostScript string

type livePrecopyHostProcess struct {
	PID       int    `json:"pid"`
	Starttime string `json:"starttime"`
	ELFSHA256 string `json:"elf_sha256"`
}
type livePrecopyHostFacts struct {
	Schema         int                      `json:"schema"`
	Nonce          string                   `json:"nonce"`
	HostUUID       string                   `json:"host_uuid"`
	EmulatorSHA256 string                   `json:"emulator_sha256"`
	Processes      []livePrecopyHostProcess `json:"processes"`
	CASHA256       string                   `json:"ca_sha256"`
	MetadataOnly   bool                     `json:"metadata_only"`
}

func livePrecopyHostProbe(ctx context.Context, profile LivePrecopyProfile, peer, running, freePorts bool) (livePrecopyHostFacts, error) {
	var facts livePrecopyHostFacts
	if err := profile.Validate(); err != nil {
		return facts, err
	}
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return facts, err
	}
	host, manifest, config := profile.Nodes.Source.HostUUID, profile.SourceManifestSHA256, profile.SourceQEMUConfigSHA256
	ip := ""
	var ports []int
	if peer {
		host, manifest, config = profile.Nodes.Destination.HostUUID, profile.DestinationManifestSHA256, profile.DestinationQEMUConfigSHA256
		u, _ := url.Parse(profile.Nodes.Destination.Endpoint)
		ip = u.Hostname()
		if freePorts {
			ports = []int{profile.MigrationPort, profile.DisksPort}
		}
	}
	parameters := map[string]any{"nonce": hex.EncodeToString(nonce[:]), "host_uuid": host, "vm_uuid": profile.UUID, "manifest": profile.ManifestPath, "manifest_sha256": manifest, "qemu_config_sha256": config, "server_ip": ip, "running": running, "free_ports": ports, "peer_only_guest": peer}
	raw, _ := json.Marshal(parameters)
	script := "import json\nparameters=json.loads(" + strconv.Quote(string(raw)) + ")\n" + livePrecopyHostScript
	var cmd *exec.Cmd
	if peer {
		f, err := livePrecopySSHConfig(profile)
		if err != nil {
			return facts, err
		}
		defer f.Close()
		cmd = exec.CommandContext(ctx, "/usr/bin/ssh", "-F", fmt.Sprintf("/proc/%d/fd/%d", os.Getpid(), f.Fd()), "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=yes", profile.PeerAlias, "sudo -n /usr/bin/python3 -")
	} else {
		cmd = exec.CommandContext(ctx, "/usr/bin/python3", "-")
	}
	cmd.WaitDelay = 2 * time.Second
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL=C", "LANG=C"}
	cmd.Stdin = bytes.NewBufferString(script)
	cmd.Stderr = io.Discard
	var out migrationWorkerOutput
	cmd.Stdout = &out
	if err := cmd.Run(); err != nil {
		return facts, fmt.Errorf("live host metadata/credential/process readiness refused")
	}
	if len(out.Bytes()) > 8192 {
		return facts, fmt.Errorf("live host metadata report oversized")
	}
	dec := json.NewDecoder(bytes.NewReader(out.Bytes()))
	dec.DisallowUnknownFields()
	if dec.Decode(&facts) != nil || dec.Decode(new(any)) != io.EOF {
		return facts, fmt.Errorf("live host metadata report invalid")
	}
	expected := 0
	if running {
		expected = 1
	}
	if facts.Schema != 1 || facts.Nonce != parameters["nonce"] || facts.HostUUID != host || !facts.MetadataOnly || !livePrecopyDigest(facts.EmulatorSHA256) || !livePrecopyDigest(facts.CASHA256) || len(facts.Processes) != expected {
		return facts, fmt.Errorf("live host metadata binding differs")
	}
	if running {
		p := facts.Processes[0]
		if p.PID <= 1 || p.Starttime == "" || p.ELFSHA256 != facts.EmulatorSHA256 {
			return facts, fmt.Errorf("live QEMU process identity differs")
		}
	}
	return facts, nil
}

// Retain the checked descriptor while SSH and its jump process read it. Parent
// directories and any referenced keys/known_hosts remain root-managed inputs.
func livePrecopySSHConfig(p LivePrecopyProfile) (*os.File, error) {
	f, err := os.OpenFile(p.PeerSSHConfig, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, fmt.Errorf("private SSH configuration unavailable")
	}
	st, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, err
	}
	owner, ok := st.Sys().(*syscall.Stat_t)
	if !ok || owner.Uid != uint32(os.Geteuid()) || !st.Mode().IsRegular() || st.Mode().Perm()&0077 != 0 || st.Size() > 64<<10 {
		f.Close()
		return nil, fmt.Errorf("private bounded SSH configuration required")
	}
	h := sha256.New()
	if _, err = io.Copy(h, io.NewSectionReader(f, 0, st.Size())); err != nil || hex.EncodeToString(h.Sum(nil)) != p.PeerSSHConfigSHA256 {
		f.Close()
		return nil, fmt.Errorf("SSH configuration pin changed")
	}
	return f, nil
}
