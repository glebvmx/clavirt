//go:build linux && libvirt

package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/netip"
	"regexp"
	"syscall"
	"time"
)

var projectAPIBridge = regexp.MustCompile(`^cv[0-9a-f]{13}$`)

var projectTLSPreflightComplete = errors.New("project TLS preflight complete")
var projectAPIBridgeUnavailable = errors.New("project API VPC bridge unavailable")
var projectAPIGatewayUnavailable = errors.New("project API VPC bridge gateway unavailable")

func projectAPIUnavailable(err error) bool {
	return errors.Is(err, projectAPIBridgeUnavailable) || errors.Is(err, projectAPIGatewayUnavailable)
}

// projectTLSPreflightListener lets net/http configure TLS and HTTP/2 without
// opening a socket or serving a request.
type projectTLSPreflightListener struct{}

func (projectTLSPreflightListener) Accept() (net.Conn, error) {
	return nil, projectTLSPreflightComplete
}

func (projectTLSPreflightListener) Close() error   { return nil }
func (projectTLSPreflightListener) Addr() net.Addr { return &net.TCPAddr{} }

func checkProjectHTTPSServer(server *http.Server) error {
	if server == nil || server.TLSConfig == nil {
		return fmt.Errorf("project HTTPS server TLS configuration unavailable")
	}
	config := server.TLSConfig.Clone()
	config.NextProtos = append([]string(nil), config.NextProtos...)
	probe := &http.Server{TLSConfig: config, TLSNextProto: server.TLSNextProto}
	if err := probe.ServeTLS(projectTLSPreflightListener{}, "", ""); !errors.Is(err, projectTLSPreflightComplete) {
		return fmt.Errorf("project HTTPS server preflight: %w", err)
	}
	return nil
}

func projectAPIAddressMatches(device string, flags net.Flags, local netip.Prefix, dest netip.Addr) bool {
	if !dest.Is4() || !dest.IsPrivate() || local.Addr() != dest {
		return false
	}
	if device == "lo" {
		return flags&net.FlagLoopback != 0 && local.Bits() == 32
	}
	return projectAPIBridge.MatchString(device) && local.Masked().Addr().Next() == dest
}

func listenProjectAPI(address, device string) (net.Listener, error) {
	if device == "" {
		return net.Listen("tcp", address)
	}
	if device != "lo" && !projectAPIBridge.MatchString(device) {
		return nil, fmt.Errorf("project API interface must be an owned VPC bridge or lo")
	}
	destination, err := netip.ParseAddrPort(address)
	if err != nil || !destination.Addr().Is4() || !destination.Addr().IsPrivate() || destination.Port() == 0 {
		return nil, fmt.Errorf("project API needs an exact private IPv4 address and port")
	}
	iface, err := net.InterfaceByName(device)
	if err != nil || iface.Flags&net.FlagUp == 0 {
		return nil, projectAPIBridgeUnavailable
	}
	addresses, err := iface.Addrs()
	if err != nil {
		return nil, err
	}
	for _, prefix := range addresses {
		local, err := netip.ParsePrefix(prefix.String())
		if err != nil || !projectAPIAddressMatches(device, iface.Flags, local, destination.Addr()) {
			continue
		}
		listener := net.ListenConfig{Control: func(_, _ string, raw syscall.RawConn) error {
			var bindErr error
			if err := raw.Control(func(fd uintptr) {
				bindErr = syscall.SetsockoptString(int(fd), syscall.SOL_SOCKET, syscall.SO_BINDTODEVICE, device)
			}); err != nil {
				return err
			}
			return bindErr
		}}
		return listener.Listen(context.Background(), "tcp4", address)
	}
	return nil, projectAPIGatewayUnavailable
}

func serveProjectListeners(local, api *http.Server, device string, beforeServe func() error) error {
	return serveProjectListenersWithListen(local, api, device, beforeServe, false, listenProjectAPI)
}

func serveProjectListenersWithListen(local, api *http.Server, device string, beforeServe func() error, activeProfile bool, listen func(string, string) (net.Listener, error)) error {
	localListener, err := net.Listen("tcp", local.Addr)
	if err != nil {
		return err
	}
	defer localListener.Close()
	apiListener, err := listen(api.Addr, device)
	if err != nil && (!projectAPIUnavailable(err) || beforeServe != nil && !activeProfile) {
		return err
	}
	if apiListener != nil {
		defer apiListener.Close()
	}
	defer local.Close()
	defer api.Close()
	if beforeServe != nil {
		if err := checkProjectHTTPSServer(local); err != nil {
			return err
		}
		if err := checkProjectHTTPSServer(api); err != nil {
			return err
		}
		if err := beforeServe(); err != nil {
			return err
		}
	}
	results := make(chan error, 2)
	go func() { results <- local.ServeTLS(localListener, "", "") }()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		if apiListener == nil {
			log.Printf("project API %s on %s unavailable: %v; local listener remains available", api.Addr, device, err)
			ticker := time.NewTicker(time.Second)
			defer ticker.Stop()
			attempts := 0
			for apiListener == nil {
				select {
				case <-ctx.Done():
					return
				case <-ticker.C:
					var listenErr error
					apiListener, listenErr = listen(api.Addr, device)
					if listenErr != nil && !projectAPIUnavailable(listenErr) {
						results <- listenErr
						return
					}
					attempts++
					if listenErr != nil && attempts%30 == 0 {
						log.Printf("project API %s on %s still unavailable: %v", api.Addr, device, listenErr)
					}
				}
			}
			defer apiListener.Close()
		}
		log.Printf("project API listening on %s", api.Addr)
		results <- api.ServeTLS(apiListener, "", "")
	}()
	return <-results
}
