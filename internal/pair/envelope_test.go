package pair

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

func TestSealAndOpenEnvelopeRoundTrip(t *testing.T) {
	key := bytes.Repeat([]byte{0x42}, 32)
	sessionHash := bytes.Repeat([]byte{0x11}, 32)
	plaintext := []byte("vless://uuid@example.com:443?security=tls#node\n")

	raw, err := SealEnvelope(key, sessionHash, plaintext)
	if err != nil {
		t.Fatalf("SealEnvelope: %v", err)
	}

	var wire map[string]any
	if err := json.Unmarshal(raw, &wire); err != nil {
		t.Fatalf("Unmarshal envelope: %v", err)
	}
	if wire["v"] != float64(1) || wire["aead"] != "aes-256-gcm" {
		t.Fatalf("unexpected envelope header: %v", wire)
	}

	got, err := OpenEnvelope(key, sessionHash, raw)
	if err != nil {
		t.Fatalf("OpenEnvelope: %v", err)
	}
	want := []byte("vless://uuid@example.com:443?security=tls#node")
	if !bytes.Equal(got, want) {
		t.Fatalf("got %q, want %q", got, want)
	}
}

func TestOpenEnvelopeRejectsWrongKeyOrSessionHash(t *testing.T) {
	key := bytes.Repeat([]byte{0x42}, 32)
	sessionHash := bytes.Repeat([]byte{0x11}, 32)
	raw, err := SealEnvelope(key, sessionHash, []byte("hy2://pass@1.2.3.4:443"))
	if err != nil {
		t.Fatalf("SealEnvelope: %v", err)
	}

	wrongKey := bytes.Repeat([]byte{0x43}, 32)
	if _, err := OpenEnvelope(wrongKey, sessionHash, raw); codeOfError(err) != "unauthorized" {
		t.Fatalf("expected unauthorized for wrong key, got %v", err)
	}

	wrongHash := bytes.Repeat([]byte{0x22}, 32)
	if _, err := OpenEnvelope(key, wrongHash, raw); codeOfError(err) != "unauthorized" {
		t.Fatalf("expected unauthorized for wrong session hash, got %v", err)
	}
}

func TestOpenEnvelopeRejectsMalformedWire(t *testing.T) {
	key := bytes.Repeat([]byte{0x42}, 32)
	sessionHash := bytes.Repeat([]byte{0x11}, 32)

	cases := map[string]string{
		"non_object":   `"not-an-object"`,
		"bad_version":  `{"v":2,"aead":"aes-256-gcm","nonce":"AAAAAAAAAAAAAAAA","ct":"AAAAAAAAAAAAAAAAAAAAAAAA"}`,
		"extra_field":  `{"v":1,"aead":"aes-256-gcm","nonce":"AAAAAAAAAAAAAAAA","ct":"AAAAAAAAAAAAAAAAAAAAAAAA","x":1}`,
		"bad_aead":     `{"v":1,"aead":"chacha20","nonce":"AAAAAAAAAAAAAAAA","ct":"AAAAAAAAAAAAAAAAAAAAAAAA"}`,
		"short_nonce":  `{"v":1,"aead":"aes-256-gcm","nonce":"AA","ct":"AAAAAAAAAAAAAAAAAAAAAAAA"}`,
		"oversize_raw": `{"v":1,"aead":"aes-256-gcm","nonce":"` + strings.Repeat("A", 70000) + `","ct":"AA"}`,
	}

	for name, raw := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := OpenEnvelope(key, sessionHash, []byte(raw)); err == nil {
				t.Fatalf("expected error for %s", name)
			}
		})
	}
}

func TestVocabularyConstantsMatchSpec(t *testing.T) {
	if vocabularyErr != nil {
		t.Fatalf("vocabularyErr: %v", vocabularyErr)
	}
	if err := loadWire(); err != nil {
		t.Fatalf("loadWire: %v", err)
	}
	if vocabulary.Version != protocolVersion {
		t.Fatalf("version %d != %d", vocabulary.Version, protocolVersion)
	}
	if len(vocabulary.Envelope.Fields) != 4 {
		t.Fatalf("unexpected envelope fields: %v", vocabulary.Envelope.Fields)
	}
}
