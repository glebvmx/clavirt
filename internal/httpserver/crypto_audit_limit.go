package httpserver

import (
	"fmt"
	"sync"
	"time"
)

// ProjectTLSAuditLimiter bounds unauthenticated audit writes to the store.
type ProjectTLSAuditLimiter struct {
	audit            func(uint64, uint16) error
	certificateAudit func(uint64, string) error
	now              func() time.Time
	mu               sync.Mutex
	start            time.Time
	count            int
	active           bool
}

func NewProjectTLSAuditLimiter(audit func(uint64, uint16) error, certificateAudit ...func(uint64, string) error) *ProjectTLSAuditLimiter {
	l := &ProjectTLSAuditLimiter{audit: audit, now: time.Now}
	if len(certificateAudit) == 1 {
		l.certificateAudit = certificateAudit[0]
	}
	return l
}

// Record fails immediately if another audit is running or the window is full.
// The TLS caller must reject a violation when an audit cannot be recorded.
func (l *ProjectTLSAuditLimiter) Record(version uint64, suite uint16) error {
	if l == nil || l.audit == nil {
		return fmt.Errorf("project TLS audit unavailable")
	}
	return l.record(func() error { return l.audit(version, suite) })
}

// RecordCertificate shares the same write and concurrency limits as Record.
func (l *ProjectTLSAuditLimiter) RecordCertificate(version uint64, algorithm string) error {
	if l == nil || l.certificateAudit == nil {
		return fmt.Errorf("project TLS certificate audit unavailable")
	}
	return l.record(func() error { return l.certificateAudit(version, algorithm) })
}

func (l *ProjectTLSAuditLimiter) record(write func() error) error {
	l.mu.Lock()
	now := l.now()
	if l.start.IsZero() || now.Sub(l.start) >= time.Minute || now.Before(l.start) {
		l.start = now
		l.count = 0
	}
	if l.active || l.count >= 10 {
		l.mu.Unlock()
		return fmt.Errorf("project TLS audit limit reached")
	}
	l.active = true
	l.count++
	l.mu.Unlock()
	defer func() {
		l.mu.Lock()
		l.active = false
		l.mu.Unlock()
	}()
	return write()
}
