package httpserver

import (
	"io"
	"log"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/glebvmx/clavirt/internal/domain"
)

// ConsoleBackend is available only on the native project portal's host.
type ConsoleBackend interface {
	SerialOutput(domain.VmRecord) ([]byte, error)
	OpenSerial(domain.VmRecord) (ConsoleStream, error)
}

type ConsoleStream interface {
	Read([]byte) (int, error)
	Write([]byte) (int, error)
	Close() error
}

type consoleLease struct {
	stream  ConsoleStream
	id      string
	vm      domain.VmRecord
	userID  int64
	actor   string
	session string
	expiry  time.Time
	idle    time.Time
}

type serialConsole struct {
	mu     sync.Mutex
	leases map[string]*consoleLease
	timer  *time.Timer
}

const consoleIdle = 30 * time.Second
const consoleDuration = 15 * time.Minute
const consoleChunk = 16 << 10
const consoleInput = 2048

func (c *serialConsole) close(id, reason string) {
	if lease := c.leases[id]; lease != nil {
		_ = lease.stream.Close()
		delete(c.leases, id)
		log.Printf("project_console event=close %s vm_id=%q reason=%s", lease.actor, id, reason)
	}
}

func (c *serialConsole) reap(now time.Time) {
	for id, lease := range c.leases {
		if !now.Before(lease.expiry) || !now.Before(lease.idle) {
			c.close(id, "expired")
		}
	}
}

func (c *serialConsole) expire() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.reap(time.Now())
	if len(c.leases) > 0 {
		c.timer.Reset(time.Second)
	}
}

func (s *Server) closeConsoleSession(session string) {
	c := &s.serial
	c.mu.Lock()
	defer c.mu.Unlock()
	for id, lease := range c.leases {
		if lease.session == session {
			c.close(id, "logout")
		}
	}
}

func (s *Server) serialEnabled() bool {
	return s.ConsoleBackend != nil && s.Project != nil && s.Operator != nil && s.Operator.project != nil && s.Operator.Config.ProjectOnly && s.Operator.project.config.portalRole() != "viewer"
}

// Called after the normal GitLab session and POST Origin/CSRF checks.
func (s *Server) serveUISerial(w http.ResponseWriter, r *http.Request, session uiSession) bool {
	parts := splitPath(r.URL.Path)
	if len(parts) != 6 || strings.Join(parts[:4], "/") != "ui/api/project/vms" || parts[5] != "console" {
		return false
	}
	if !s.serialEnabled() || !projectResourceID(parts[4]) || r.URL.RawQuery != "" || r.URL.EscapedPath() != r.URL.Path {
		http.NotFound(w, r)
		return true
	}
	vm, err := s.API.Ex.Store.GetVM(parts[4])
	if err != nil || !strings.HasPrefix(vm.Name, "p-"+s.Project.Policy.ID+"--") ||
		(vm.LibvirtName != "" && vm.LibvirtName != vm.Name) || vm.LibvirtUUID == "" ||
		(vm.State != domain.VmActive && vm.State != domain.VmStopped) {
		http.NotFound(w, r)
		return true
	}
	if s.Project.HostCheck == nil || s.Project.HostCheck() != nil {
		writeJSON(w, 503, errProject("unavailable", "console host unavailable"))
		return true
	}
	if r.Method == "GET" {
		out, err := s.ConsoleBackend.SerialOutput(vm)
		if err != nil {
			writeJSON(w, 503, errProject("unavailable", "serial output unavailable"))
		} else {
			writeJSON(w, 200, map[string]any{"output": out, "running": vm.State == domain.VmActive})
		}
		return true
	}
	if r.Method != "POST" {
		http.NotFound(w, r)
		return true
	}
	r.Body = http.MaxBytesReader(w, r.Body, 4*consoleInput)
	body, err := readJSONBody(r)
	action, _ := body["action"].(string)
	id, _ := body["id"].(string)
	input, _ := body["input"].(string)
	if err != nil || !consoleRequestValid(action, id, body) {
		writeJSON(w, 400, errProject("usage", "invalid console request"))
		return true
	}
	cookie, _ := r.Cookie(operatorCookie)
	status, result := s.serialExchange(r, vm, session, cookie.Value, action, id, input)
	writeJSON(w, status, result)
	return true
}

func consoleRequestValid(action, id string, body map[string]any) bool {
	switch action {
	case "open":
		return len(body) == 1
	case "close":
		return len(body) == 2 && projectResourceID(id)
	case "exchange":
		value, ok := body["input"].(string)
		return len(body) == 3 && projectResourceID(id) && ok && len(value) <= consoleInput
	default:
		return false
	}
}

func (s *Server) serialExchange(r *http.Request, vm domain.VmRecord, session uiSession, sessionKey, action, id, input string) (int, map[string]any) {
	c := &s.serial
	c.mu.Lock()
	defer c.mu.Unlock()
	now := s.now()
	if current, ok := s.Operator.session(r, now); !ok || current != session {
		return 401, errProject("unauthorized", "console session expired")
	}
	c.reap(now)
	lease := c.leases[vm.VmID]
	if action == "open" {
		if lease != nil {
			return 409, errProject("conflict", "console already attached")
		}
		if vm.State != domain.VmActive {
			return 409, errProject("conflict", "VM is not running")
		}
		stream, err := s.ConsoleBackend.OpenSerial(vm)
		if err != nil {
			return 503, errProject("unavailable", "serial port unavailable")
		}
		if c.leases == nil {
			c.leases = make(map[string]*consoleLease)
		}
		lease = &consoleLease{stream: stream, id: "serial-" + uiRandom(), vm: vm, userID: session.userID, actor: session.auditIdentity(), session: sessionKey,
			expiry: minTime(now.Add(consoleDuration), session.expires), idle: now.Add(consoleIdle)}
		c.leases[vm.VmID] = lease
		if c.timer == nil {
			c.timer = time.AfterFunc(time.Second, c.expire)
		} else if len(c.leases) == 1 {
			c.timer.Reset(time.Second)
		}
		log.Printf("project_console event=open %s vm_id=%q", lease.actor, vm.VmID)
		return 200, map[string]any{"id": lease.id}
	}
	if lease == nil || lease.id != id || lease.session != sessionKey || lease.userID != session.userID {
		return 404, errProject("not_found", "console session unavailable")
	}
	if action == "close" {
		c.close(vm.VmID, "operator")
		return 200, map[string]any{"closed": true}
	}
	if vm.State != domain.VmActive || vm.LibvirtUUID != lease.vm.LibvirtUUID || vm.Version != lease.vm.Version {
		c.close(vm.VmID, "vm_changed")
		return 409, errProject("conflict", "VM state changed")
	}
	if input != "" {
		n, err := lease.stream.Write([]byte(input))
		if err != nil || n != len(input) {
			c.close(vm.VmID, "stream")
			return 503, errProject("unavailable", "console input interrupted")
		}
	}
	buffer := make([]byte, consoleChunk)
	n, err := lease.stream.Read(buffer)
	if err != nil {
		c.close(vm.VmID, "stream")
		if err == io.EOF {
			return 200, map[string]any{"closed": true}
		}
		return 503, errProject("unavailable", "console stream interrupted")
	}
	if n < 0 || n > len(buffer) {
		c.close(vm.VmID, "stream")
		return 503, errProject("unavailable", "console stream interrupted")
	}
	lease.idle = now.Add(consoleIdle)
	return 200, map[string]any{"output": buffer[:n]}
}

func minTime(a, b time.Time) time.Time {
	if a.Before(b) {
		return a
	}
	return b
}
