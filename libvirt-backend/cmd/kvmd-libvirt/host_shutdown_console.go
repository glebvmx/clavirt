//go:build linux && libvirt

package main

import (
	"fmt"
	"log"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/unix"
)

// /dev/console remains available after SSH and the gettys stop. Never block
// shutdown for a missing or congested console, or print an arbitrary RPC error.
func writeHostConsole(line string) {
	fd, err := unix.Open("/dev/console", unix.O_WRONLY|unix.O_NONBLOCK|unix.O_NOCTTY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return
	}
	defer unix.Close(fd)
	_, _ = unix.Write(fd, []byte("\r\n"+line+"\r\n"))
}

type hostShutdownConsole struct {
	mu      sync.Mutex
	write   func(string)
	started time.Time
	message string
	ticker  *time.Ticker
	done    chan struct{}
}

func (c *hostShutdownConsole) begin(message string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.started = time.Now()
	c.message = message
	c.report()
	c.ticker = time.NewTicker(10 * time.Second)
	c.done = make(chan struct{})
	go func(t *time.Ticker, done chan struct{}) {
		for {
			select {
			case <-t.C:
				c.mu.Lock()
				if c.done == done {
					c.report()
				}
				c.mu.Unlock()
			case <-done:
				return
			}
		}
	}(c.ticker, c.done)
}

func (c *hostShutdownConsole) end() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.ticker.Stop()
	close(c.done)
	c.done = nil
}

func (c *hostShutdownConsole) report() {
	line := fmt.Sprintf("Clavirt +%ds: %s", int(time.Since(c.started).Seconds()), c.message)
	log.Print(line)
	c.write(line)
}

func (c *hostShutdownConsole) show(message string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.message = message
	c.report()
}

func (c *hostShutdownConsole) vm(phase string, index, total int, name string) {
	safe := strings.Map(func(r rune) rune {
		if r < '!' || r > '~' {
			return '_'
		}
		return r
	}, name)
	c.show(fmt.Sprintf("%s VM %d/%d %.64s", phase, index, total, safe))
}

func (c *hostShutdownConsole) wait(err error) {
	reason := "VM state verification"
	switch msg := err.Error(); {
	case strings.Contains(msg, "readiness"):
		reason = "service readiness"
	case strings.Contains(msg, "logind"):
		reason = "logind shutdown signal"
	case strings.Contains(msg, "proof") || strings.Contains(msg, "identity"):
		reason = "VM identity or DATA check"
	case strings.Contains(msg, "checkpoint") || strings.Contains(msg, "another host boot"):
		reason = "previous boot checkpoint"
	case strings.Contains(msg, "subnet recovery"):
		reason = "network recovery"
	case strings.Contains(msg, "shutdown stop"):
		reason = "VM shutdown confirmation"
	case strings.Contains(msg, "shutdown start"):
		reason = "VM startup confirmation"
	}
	c.show("Waiting: " + reason + ". Retrying in 5s. Keep power on")
}
