package main

import (
	"bufio"
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"
)

const profileLimit = 64 * 1024

type profile struct {
	privateKey, publicKey, presharedKey string
	addresses, dns                      []netip.Addr
	allowed                             []netip.Prefix
	endpointHost                        string
	endpointPort                        string
	mtu                                 int
}

func readProfile(input io.Reader) (profile, error) {
	p := profile{mtu: 1420}
	data, err := io.ReadAll(io.LimitReader(input, profileLimit+1))
	if err != nil || len(data) > profileLimit {
		return p, errors.New("cannot read a profile of at most 64 KiB")
	}
	scanner := bufio.NewScanner(bytes.NewReader(data))
	scanner.Buffer(make([]byte, 1024), profileLimit+1)
	section := ""
	seen := make(map[string]bool)
	for line := 1; scanner.Scan(); line++ {
		raw, _, _ := strings.Cut(scanner.Text(), "#")
		field := strings.TrimSpace(raw)
		switch {
		case field == "":
			continue
		case field == "[Interface]" && section == "":
			section = "interface"
		case field == "[Peer]" && section == "interface":
			section = "peer"
		default:
			name, value, found := strings.Cut(field, "=")
			key := section + "." + strings.ToLower(strings.TrimSpace(name))
			if !found || seen[key] || !p.setField(key, strings.TrimSpace(value)) {
				return p, fmt.Errorf("unsupported, duplicate or invalid profile field at line %d", line)
			}
			seen[key] = true
		}
	}
	if scanner.Err() != nil || p.privateKey == "" || p.publicKey == "" ||
		len(p.addresses) == 0 || len(p.allowed) == 0 || p.endpointHost == "" {
		return p, errors.New("profile needs one interface, one peer, addresses, keys, AllowedIPs and Endpoint")
	}
	return p, nil
}

func (p *profile) setField(key, value string) bool {
	switch key {
	case "interface.privatekey":
		p.privateKey = parseKey(value)
		return p.privateKey != ""
	case "peer.publickey":
		p.publicKey = parseKey(value)
		return p.publicKey != ""
	case "peer.presharedkey":
		p.presharedKey = parseKey(value)
		return p.presharedKey != ""
	case "interface.address", "peer.allowedips":
		for _, item := range strings.Split(value, ",") {
			prefix, err := netip.ParsePrefix(strings.TrimSpace(item))
			if err != nil {
				return false
			}
			if key == "interface.address" {
				p.addresses = append(p.addresses, prefix.Addr())
			} else {
				p.allowed = append(p.allowed, prefix.Masked())
			}
		}
		return true
	case "interface.dns":
		for _, item := range strings.Split(value, ",") {
			addr, err := netip.ParseAddr(strings.TrimSpace(item))
			if err != nil || addr.Zone() != "" {
				return false
			}
			p.dns = append(p.dns, addr)
		}
		return true
	case "interface.mtu":
		mtu, err := strconv.Atoi(value)
		p.mtu = mtu
		return err == nil && mtu >= 1280 && mtu <= 1500
	case "peer.endpoint":
		host, port, err := net.SplitHostPort(value)
		n, portErr := strconv.ParseUint(port, 10, 16)
		p.endpointHost, p.endpointPort = host, port
		return err == nil && host != "" && portErr == nil && n != 0
	case "peer.persistentkeepalive", "interface.listenport":
		// The probe uses an ephemeral socket and only sends traffic during a check.
		_, err := strconv.ParseUint(value, 10, 16)
		return err == nil
	default:
		return false
	}
}

func parseKey(value string) string {
	raw, err := base64.StdEncoding.Strict().DecodeString(value)
	if err != nil || len(raw) != 32 {
		return ""
	}
	return hex.EncodeToString(raw)
}
