package main

import (
	"encoding/base64"
	"strings"
	"testing"
)

func TestProfileRejectsUnsupportedFieldsWithoutExposingValues(t *testing.T) {
	privateKey := base64.StdEncoding.EncodeToString(key(t).Bytes())
	publicKey := base64.StdEncoding.EncodeToString(key(t).PublicKey().Bytes())
	valid := "[Interface]\nPrivateKey = " + privateKey + "\nAddress = 10.77.0.2/32\n" +
		"[Peer]\nPublicKey = " + publicKey + "\nAllowedIPs = 0.0.0.0/0\nEndpoint = 127.0.0.1:51820\n"
	for _, tt := range []struct {
		name string
		text string
	}{
		{"shell hook", strings.Replace(valid, "[Peer]", "PostUp = "+privateKey+"\n[Peer]", 1)},
		{"duplicate private key", strings.Replace(valid, "[Peer]", "PrivateKey = "+privateKey+"\n[Peer]", 1)},
		{"second peer", valid + "[Peer]\nPublicKey = " + publicKey},
		{"multiline endpoint", strings.Replace(valid, "127.0.0.1:51820", "127.0.0.1:51820\nlisten_port=1", 1)},
		{"oversize", valid + "#" + strings.Repeat("a", profileLimit)},
	} {
		t.Run(tt.name, func(t *testing.T) {
			_, err := readProfile(strings.NewReader(tt.text))
			if err == nil {
				t.Fatal("unsupported profile was accepted")
			}
			if strings.Contains(err.Error(), privateKey) || strings.Contains(err.Error(), publicKey) {
				t.Fatal("profile error exposed a key")
			}
		})
	}
}
