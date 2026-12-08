package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun/netstack"
)

type outcome struct {
	Handshake  bool   `json:"handshake"`
	TunnelDNS  string `json:"tunnel_dns"`
	HTTPStatus int    `json:"https_status,omitempty"`
	Error      string `json:"error,omitempty"`
}

// A short probe doesn't subscribe to host routing changes. The embedded bind
// still supplies WireGuard's UDP sockets and packet handling.
type probeBind struct{ conn.Bind }

func main() {
	profilePath := flag.String("profile", "", "path to a dedicated WireGuard client profile")
	target := flag.String("url", "", "HTTPS health URL reachable through the tunnel")
	timeout := flag.Duration("timeout", 15*time.Second, "total probe timeout (1s to 2m)")
	flag.Parse()
	result := run(*profilePath, *target, *timeout)
	_ = json.NewEncoder(os.Stdout).Encode(result)
	if result.Error != "" {
		os.Exit(1)
	}
}

func run(path, address string, timeout time.Duration) outcome {
	result := outcome{TunnelDNS: "not_checked"}
	target, err := url.Parse(address)
	if err != nil || target.Scheme != "https" || target.Hostname() == "" ||
		target.User != nil || target.Fragment != "" || timeout < time.Second || timeout > 2*time.Minute {
		result.Error = "provide an HTTPS URL and a timeout between 1s and 2m"
		return result
	}
	file, err := os.Open(path)
	if err != nil {
		result.Error = "cannot open WireGuard profile"
		return result
	}
	p, err := readProfile(file)
	_ = file.Close()
	if err != nil {
		result.Error = err.Error()
		return result
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	return probe(ctx, p, target, nil)
}

func probe(ctx context.Context, p profile, target *url.URL, tlsConfig *tls.Config) (result outcome) {
	result.TunnelDNS = "not_checked"
	endpoint, err := resolveEndpoint(ctx, p)
	if err != nil {
		result.Error = "cannot resolve WireGuard endpoint"
		return
	}
	tun, stack, err := netstack.CreateNetTUN(p.addresses, p.dns, p.mtu)
	if err != nil {
		result.Error = "cannot initialize the isolated network stack"
		return
	}
	node := device.NewDevice(tun, probeBind{conn.NewDefaultBind()}, device.NewLogger(device.LogLevelSilent, ""))
	defer node.Close()
	defer func() {
		result.Handshake = hasHandshake(node)
		if !result.Handshake && result.Error == "" {
			result.Error = "no WireGuard handshake was recorded"
		}
	}()
	config := []string{
		"private_key=" + p.privateKey,
		"public_key=" + p.publicKey,
		"endpoint=" + endpoint,
	}
	if p.presharedKey != "" {
		config = append(config, "preshared_key="+p.presharedKey)
	}
	for _, route := range p.allowed {
		config = append(config, "allowed_ip="+route.String())
	}
	if node.IpcSet(strings.Join(config, "\n")+"\n") != nil || node.Up() != nil {
		result.Error = "cannot start WireGuard with this profile"
		return
	}

	addresses := []string{target.Hostname()}
	if _, err := netip.ParseAddr(addresses[0]); err != nil {
		if len(p.dns) == 0 {
			result.Error = "the profile needs a DNS server for this HTTPS hostname"
			return
		}
		addresses, err = stack.LookupContextHost(ctx, addresses[0])
		if err != nil || len(addresses) == 0 {
			result.TunnelDNS = "failed"
			result.Error = "cannot resolve the HTTPS hostname through the tunnel"
			return
		}
		result.TunnelDNS = "passed"
	}

	transport := &http.Transport{
		TLSClientConfig:   tlsConfig,
		DisableKeepAlives: true,
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			_, port, err := net.SplitHostPort(address)
			if err != nil {
				return nil, err
			}
			for _, host := range addresses {
				connection, err := stack.DialContext(ctx, network, net.JoinHostPort(host, port))
				if err == nil {
					return connection, nil
				}
				if ctx.Err() != nil {
					return nil, ctx.Err()
				}
			}
			return nil, errors.New("all addresses failed")
		},
	}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, target.String(), nil)
	if err != nil {
		result.Error = "cannot create the HTTPS request"
		return
	}
	response, err := client.Do(request)
	if err != nil {
		result.Error = "HTTPS connection through the tunnel failed"
		return
	}
	defer response.Body.Close()
	result.HTTPStatus = response.StatusCode
	if response.StatusCode != http.StatusOK {
		result.Error = fmt.Sprintf("HTTPS returned status %d", response.StatusCode)
	}
	return
}

func resolveEndpoint(ctx context.Context, p profile) (string, error) {
	if addr, err := netip.ParseAddr(p.endpointHost); err == nil {
		return net.JoinHostPort(addr.String(), p.endpointPort), nil
	}
	addrs, err := net.DefaultResolver.LookupNetIP(ctx, "ip", p.endpointHost)
	if err != nil || len(addrs) == 0 {
		return "", errors.New("endpoint lookup failed")
	}
	if index := slices.IndexFunc(addrs, netip.Addr.Is4); index >= 0 {
		return net.JoinHostPort(addrs[index].String(), p.endpointPort), nil
	}
	return net.JoinHostPort(addrs[0].String(), p.endpointPort), nil
}

func hasHandshake(node *device.Device) bool {
	state, err := node.IpcGet()
	if err != nil {
		return false
	}
	for _, line := range strings.Split(state, "\n") {
		key, value, _ := strings.Cut(line, "=")
		if key == "last_handshake_time_sec" {
			stamp, err := strconv.ParseUint(value, 10, 64)
			if err == nil && stamp != 0 {
				return true
			}
		}
	}
	return false
}
