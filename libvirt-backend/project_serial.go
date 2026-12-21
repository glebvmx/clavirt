//go:build libvirt && cgo

package libvirtbackend

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/glebvmx/clavirt/internal/domain"
	"github.com/glebvmx/clavirt/internal/httpserver"
	"golang.org/x/sys/unix"
	"libvirt.org/go/libvirt"
)

type ProjectSerial struct {
	Root string
}

const serialTailBytes = 32 << 10

var (
	errSerialGuestState = errors.New("ttyS0 guest session state unavailable")
	errSerialGuestBusy  = errors.New("ttyS0 occupied")
	errSerialAgent      = errors.New("guest agent command unavailable")
)

func (b ProjectSerial) SerialOutput(vm domain.VmRecord) ([]byte, error) {
	const directoryFlags = unix.O_RDONLY | unix.O_CLOEXEC | unix.O_NOFOLLOW | unix.O_DIRECTORY
	if vm.Name == "" || vm.Name == "." || vm.Name == ".." || strings.ContainsRune(vm.Name, '/') {
		return nil, fmt.Errorf("invalid managed VM name")
	}
	root, err := unix.Open(b.Root, directoryFlags, 0)
	if err != nil {
		return nil, err
	}
	defer unix.Close(root)
	dir, err := unix.Openat(root, vm.Name, directoryFlags, 0)
	if err != nil {
		return nil, err
	}
	defer unix.Close(dir)
	fd, err := unix.Openat(dir, "serial.log", unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if errors.Is(err, unix.ENOENT) {
		return []byte{}, nil
	}
	if err != nil {
		return nil, err
	}
	file := os.NewFile(uintptr(fd), "serial.log")
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return nil, fmt.Errorf("serial output is not a regular file")
	}
	start := max(int64(0), info.Size()-serialTailBytes)
	return io.ReadAll(io.NewSectionReader(file, start, info.Size()-start))
}

var serialEventsStopped = make(chan struct{})

var startSerialEvents = sync.OnceValue(func() error {
	if err := libvirt.EventRegisterDefaultImpl(); err != nil {
		return err
	}
	go func() {
		defer close(serialEventsStopped)
		for libvirt.EventRunDefaultImpl() == nil {
		}
	}()
	return nil
})

func (b ProjectSerial) OpenSerial(vm domain.VmRecord) (httpserver.ConsoleStream, error) {
	// A nonblocking remote stream only consumes queued data. Register the
	// event implementation before connecting so libvirt watches its socket.
	if err := startSerialEvents(); err != nil {
		return nil, err
	}
	select {
	case <-serialEventsStopped:
		return nil, fmt.Errorf("console event loop unavailable")
	default:
	}
	conn, err := libvirt.NewConnect("qemu:///system")
	if err != nil {
		return nil, err
	}
	attached := false
	defer func() {
		if !attached {
			_, _ = conn.Close()
		}
	}()
	dom, err := conn.LookupDomainByUUIDString(vm.LibvirtUUID)
	if err != nil {
		return nil, err
	}
	defer dom.Free()
	name, err := dom.GetName()
	if err != nil || name != vm.Name {
		return nil, fmt.Errorf("console domain identity differs")
	}
	persistent, err := dom.IsPersistent()
	if err != nil || !persistent {
		return nil, fmt.Errorf("console domain is not persistent")
	}
	state, _, err := dom.GetState()
	if err != nil || state != libvirt.DOMAIN_RUNNING {
		return nil, fmt.Errorf("console domain is not running")
	}
	stream, err := conn.NewStream(libvirt.STREAM_NONBLOCK)
	if err != nil {
		return nil, err
	}
	// The project defines one ISA serial port. SAFE asks libvirt to
	// guarantee exclusive attachment; never evict another connection.
	if err := dom.OpenConsole("", stream, libvirt.DOMAIN_CONSOLE_SAFE); err != nil {
		_ = stream.Free()
		return nil, err
	}
	// Check after acquiring the exclusive stream so a second portal cannot send
	// input between the guest proof and attachment. Serial output is not proof.
	if err := confirmSerialIdle(dom); err != nil {
		_ = stream.Abort()
		_ = stream.Free()
		return nil, err
	}
	attached = true
	return &projectSerialStream{stream: stream, conn: conn}, nil
}

func confirmSerialIdle(dom *libvirt.Domain) error {
	id, err := dom.GetID()
	if err != nil {
		return errSerialGuestState
	}
	guard := func() error {
		current, err := dom.GetID()
		if err != nil || current != id {
			return errSerialGuestState
		}
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	call := func(command string, args any) (json.RawMessage, error) {
		request, _ := json.Marshal(map[string]any{"execute": command, "arguments": args})
		response, err := dom.QemuAgentCommand(string(request), libvirt.DomainQemuAgentCommandTimeout(3), 0)
		if err != nil {
			return nil, errSerialAgent
		}
		if len(response) > 4096 {
			return nil, errSerialGuestState
		}
		var reply struct {
			Return json.RawMessage `json:"return"`
			Error  json.RawMessage `json:"error"`
		}
		if json.Unmarshal([]byte(response), &reply) != nil || len(reply.Return) == 0 || len(reply.Error) != 0 {
			return nil, errSerialGuestState
		}
		return reply.Return, nil
	}
	proof, err := runFixedGuestAgent(ctx, nil, serialIdleScript, guard, call)
	if errors.Is(err, errSerialAgent) {
		return errSerialAgent
	}
	if err != nil || guard() != nil {
		return errSerialGuestState
	}
	switch string(proof) {
	case "idle\n":
		return nil
	case "busy-controlling\n", "busy-fd\n", "busy-main\n":
		return fmt.Errorf("%w: %s", errSerialGuestBusy, strings.TrimSpace(string(proof)))
	default:
		return errSerialGuestState
	}
}

type projectSerialStream struct {
	stream *libvirt.Stream
	conn   *libvirt.Connect
}

func (s *projectSerialStream) Read(p []byte) (int, error) {
	n, err := s.stream.Recv(p)
	if n == -2 {
		return 0, nil
	}
	return n, err
}

func (s *projectSerialStream) Write(p []byte) (int, error) {
	return s.stream.Send(p)
}

func (s *projectSerialStream) Close() error {
	streamErr := errors.Join(s.stream.Abort(), s.stream.Free())
	_, connErr := s.conn.Close()
	return errors.Join(streamErr, connErr)
}
