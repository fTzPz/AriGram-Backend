package main

import (
	"context"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"math/big"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun/netstack"
)

const checkHost = "arivpn.test"

func TestTunnel(t *testing.T) {
	nodeIP := netip.MustParseAddr("10.77.0.1")
	nodeKey := key(t)
	clientIPs := [4]netip.Addr{}
	clientKeys := [4]*ecdh.PrivateKey{}
	conf := fmt.Sprintf("private_key=%x\n", nodeKey.Bytes())
	for i := range clientIPs {
		clientIPs[i] = netip.AddrFrom4([4]byte{10, 77, 0, byte(i + 2)})
		clientKeys[i] = key(t)
		conf += fmt.Sprintf("public_key=%x\nallowed_ip=%s/32\n",
			clientKeys[i].PublicKey().Bytes(), clientIPs[i])
	}
	dev, stack, err := netstack.CreateNetTUN([]netip.Addr{nodeIP}, nil, 1420)
	if err != nil {
		t.Fatal(err)
	}
	node := device.NewDevice(dev, probeBind{conn.NewDefaultBind()}, device.NewLogger(device.LogLevelSilent, ""))
	t.Cleanup(node.Close)
	if err := node.IpcSet(conf); err != nil {
		t.Fatal("cannot configure the test WireGuard peer")
	}
	if err := node.Up(); err != nil {
		t.Fatalf("cannot open the WireGuard UDP socket: %v", err)
	}
	state, err := node.IpcGet()
	if err != nil {
		t.Fatal("cannot read the test node status")
	}
	var port string
	for _, line := range strings.Split(state, "\n") {
		if value, ok := strings.CutPrefix(line, "listen_port="); ok {
			port = value
			break
		}
	}
	if port == "" || port == "0" {
		t.Fatal("WireGuard did not open an ephemeral UDP port")
	}

	dns, err := stack.ListenUDPAddrPort(netip.AddrPortFrom(nodeIP, 53))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = dns.Close() })
	go func() {
		for {
			var buf [512]byte
			n, peer, err := dns.ReadFrom(buf[:])
			if err != nil {
				return
			}
			var query dnsmessage.Message
			if query.Unpack(buf[:n]) != nil || len(query.Questions) != 1 {
				continue
			}
			q := query.Questions[0]
			response := dnsmessage.Message{
				Header:    dnsmessage.Header{ID: query.ID, Response: true, RecursionAvailable: true},
				Questions: query.Questions,
			}
			if q.Name.String() == checkHost+"." && q.Type == dnsmessage.TypeA {
				response.Answers = []dnsmessage.Resource{{
					Header: dnsmessage.ResourceHeader{Name: q.Name, Class: dnsmessage.ClassINET, TTL: 60},
					Body:   &dnsmessage.AResource{A: nodeIP.As4()},
				}}
			}
			if packet, err := response.Pack(); err == nil {
				_, _ = dns.WriteTo(packet, peer)
			}
		}
	}()

	listener, err := stack.ListenTCPAddrPort(netip.AddrPortFrom(nodeIP, 8443))
	if err != nil {
		t.Fatal(err)
	}
	cert, roots := testCertificate(t)
	mux := http.NewServeMux()
	mux.HandleFunc("/health", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	mux.HandleFunc("/down", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	})
	server := &http.Server{Handler: mux, ReadHeaderTimeout: 2 * time.Second}
	t.Cleanup(func() { _ = server.Close() })
	go func() {
		_ = server.Serve(tls.NewListener(listener, &tls.Config{
			Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12,
		}))
	}()

	profiles := [4]profile{}
	for i := range profiles {
		text := fmt.Sprintf("[Interface]\nPrivateKey = %s\nAddress = %s/32\nDNS = %s\n"+
			"[Peer]\nPublicKey = %s\nAllowedIPs = %s/32\nEndpoint = 127.0.0.1:%s\n",
			base64.StdEncoding.EncodeToString(clientKeys[i].Bytes()), clientIPs[i], nodeIP,
			base64.StdEncoding.EncodeToString(nodeKey.PublicKey().Bytes()), nodeIP, port)
		profiles[i], err = readProfile(strings.NewReader(text))
		if err != nil {
			t.Fatal(err)
		}
	}
	t.Run("encrypted DNS and HTTPS", func(t *testing.T) {
		check := localCheck(t, profiles[0], "/health", roots, 8*time.Second)
		if !check.Handshake || check.TunnelDNS != "passed" || check.HTTPStatus != 200 || check.Error != "" {
			t.Fatalf("unexpected status: %+v", check)
		}
	})
	t.Run("node reachable but HTTPS endpoint unavailable", func(t *testing.T) {
		check := localCheck(t, profiles[1], "/down", roots, 8*time.Second)
		if !check.Handshake || check.TunnelDNS != "passed" || check.HTTPStatus != 503 || check.Error == "" {
			t.Fatalf("unexpected status: %+v", check)
		}
	})
	t.Run("unexpected TLS certificate", func(t *testing.T) {
		check := localCheck(t, profiles[2], "/health", x509.NewCertPool(), 8*time.Second)
		if !check.Handshake || check.TunnelDNS != "passed" || check.HTTPStatus != 0 || check.Error == "" {
			t.Fatalf("unexpected status: %+v", check)
		}
	})
	t.Run("wrong WireGuard key", func(t *testing.T) {
		wrong := profiles[3]
		wrong.publicKey = hex.EncodeToString(key(t).PublicKey().Bytes())
		check := localCheck(t, wrong, "/health", roots, time.Second)
		if check.Handshake || check.TunnelDNS != "failed" || check.HTTPStatus != 0 || check.Error == "" {
			t.Fatalf("unexpected status: %+v", check)
		}
	})
}

func localCheck(t *testing.T, p profile, path string, roots *x509.CertPool, timeout time.Duration) outcome {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	target := &url.URL{Scheme: "https", Host: checkHost + ":8443", Path: path}
	return probe(ctx, p, target, &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12})
}

func key(t *testing.T) *ecdh.PrivateKey {
	t.Helper()
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func testCertificate(t *testing.T) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), DNSNames: []string{checkHost},
		NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true, IsCA: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, pub, key)
	if err != nil {
		t.Fatal(err)
	}
	trusted, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(trusted)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, pool
}
