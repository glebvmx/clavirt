//go:build linux

package libvirtbackend

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"
)

// Stage acceptance reads a pre-created test-owned marker; no guest file content,
// key or password is returned. The existing guest host-key pin and UUID/MAC
// checks authenticate which guest supplied the DATA hash, across the NAT hop.
func livePrecopyGuestProbe(ctx context.Context, p LivePrecopyProfile, mac string, destination bool) error {
	if err := p.Validate(); err != nil {
		return err
	}
	config, err := livePrecopySSHConfig(p)
	if err != nil {
		return err
	}
	defer config.Close()
	// The jump subprocess also reads the same still-open, validated descriptor.
	configPath := fmt.Sprintf("/proc/%d/fd/%d", os.Getpid(), config.Fd())
	// -J delegates only the transport through the existing pinned peer config;
	// guest host-key verification and private-key use remain end-to-end at source.
	var nonce [16]byte
	if _, err = rand.Read(nonce[:]); err != nil {
		return err
	}
	text := hex.EncodeToString(nonce[:])
	parameters, _ := json.Marshal(map[string]string{"nonce": text, "uuid": p.UUID, "mac": mac, "marker": p.GuestMarkerPath, "digest": p.GuestMarkerSHA256})
	script := "import json\nparameters=json.loads(" + strconv.Quote(string(parameters)) + ")\n" + `from pathlib import Path
import json,hashlib,stat,os,mmap
uuid=Path('/sys/class/dmi/id/product_uuid').read_text().strip().lower()
assert uuid==parameters['uuid']
macs=[p.read_text().strip().lower() for p in Path('/sys/class/net').glob('*/address')]
assert macs.count(parameters['mac'].lower())==1
p=Path(parameters['marker']);st=p.lstat();assert stat.S_ISREG(st.st_mode) and 4096<=st.st_size<=16<<20 and st.st_size%4096==0
# Migration preserves guest page cache. Direct reads prove receiving disk DATA,
# rather than merely hashing bytes copied in guest RAM. Never drop global caches.
fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW|os.O_DIRECT);opened=os.fstat(fd)
assert (opened.st_dev,opened.st_ino,opened.st_size)==(st.st_dev,st.st_ino,st.st_size)
h=hashlib.sha256();total=0;buffer=mmap.mmap(-1,65536)
try:
 while True:
  n=os.readv(fd,[buffer])
  if n==0:break
  assert n%4096==0
  h.update(memoryview(buffer)[:n]);total+=n
finally:buffer.close();os.close(fd)
assert total==st.st_size
assert h.hexdigest()==parameters['digest']
print(json.dumps({'nonce':parameters['nonce'],'uuid':uuid,'mac':parameters['mac'],'digest':h.hexdigest()}))
`
	base := []string{"-F", configPath, "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=yes", "-o", "ConnectTimeout=3", "-o", "ConnectionAttempts=1"}
	// Check the reviewed alias still targets the observed address before connecting.
	cfg := exec.CommandContext(ctx, "/usr/bin/ssh", append(append([]string{}, base...), "-G", p.GuestAlias)...)
	cfg.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL=C"}
	cfg.Stderr = io.Discard
	output, err := cfg.Output()
	if err != nil {
		return fmt.Errorf("guest SSH alias unavailable")
	}
	found := false
	for _, line := range strings.Split(string(output), "\n") {
		if line == "hostname "+p.GuestAddress {
			found = true
		}
	}
	if !found {
		return fmt.Errorf("guest SSH address differs from bounded oracle")
	}
	args := append([]string{}, base...)
	if destination {
		args = append(args, "-J", p.PeerAlias)
	}
	args = append(args, p.GuestAlias, "sudo -n /usr/bin/python3 -")
	c := exec.CommandContext(ctx, "/usr/bin/ssh", args...)
	c.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL=C"}
	c.Stdin = strings.NewReader(script)
	c.Stderr = io.Discard
	c.WaitDelay = 2 * time.Second
	var out migrationWorkerOutput
	c.Stdout = &out
	if err = c.Run(); err != nil {
		return fmt.Errorf("bounded guest identity/DATA oracle not reachable")
	}
	if len(out.Bytes()) > 2048 {
		return fmt.Errorf("guest oracle report oversized")
	}
	var report struct{ Nonce, UUID, MAC, Digest string }
	d := json.NewDecoder(bytes.NewReader(out.Bytes()))
	d.DisallowUnknownFields()
	if d.Decode(&report) != nil || d.Decode(new(any)) != io.EOF || report.Nonce != text || report.UUID != p.UUID || report.MAC != mac || report.Digest != p.GuestMarkerSHA256 {
		return fmt.Errorf("guest identity/DATA oracle differs")
	}
	return nil
}
