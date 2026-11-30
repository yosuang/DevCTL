// Package pair seals and acquires temporary configuration payloads via the coordinator.
// The wire vocabulary is the embedded protocol/v1.json file.
package pair

import (
	"bytes"
	_ "embed"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strconv"
	"strings"
)

// protocolVersion is the pairing vocabulary version compiled into this package.
// v1.json is the source of the value. Tests fail when the constant and v1.json disagree.
const protocolVersion = 1

// vocabularyJSON is the pairing vocabulary embedded in the binary.
//
//go:embed protocol/v1.json
var vocabularyJSON []byte

type vocabularyFile struct {
	Version        int      `json:"version"`
	SessionStates  []string `json:"session_states"`
	TerminalStates []string `json:"terminal_states"`
	Errors         struct {
		Server []string `json:"server"`
		Local  []string `json:"local"`
	} `json:"errors"`
	Limits struct {
		SessionTTLMs     int `json:"session_ttl_ms"`
		EnvelopeMaxBytes int `json:"envelope_max_bytes"`
		RequestMaxBytes  int `json:"request_max_bytes"`
		WaitTimeoutMs    int `json:"wait_timeout_ms"`
	} `json:"limits"`
	Envelope envelopeParams `json:"envelope"`
}

type envelopeParams struct {
	Name       string   `json:"name"`
	AEAD       string   `json:"aead"`
	Encoding   string   `json:"encoding"`
	KeyBytes   int      `json:"key_bytes"`
	NonceBytes int      `json:"nonce_bytes"`
	TagBytes   int      `json:"tag_bytes"`
	Fields     []string `json:"fields"`
	AAD        []string `json:"aad"`
	MaxBytes   int      `json:"max_bytes"`
}

type aadKind int

const (
	aadASCII aadKind = iota
	aadZero
	aadSessionHash
)

type aadPart struct {
	kind  aadKind
	ascii []byte
	n     int
}

type aadLayout struct {
	parts          []aadPart
	sessionHashLen int
}

type codeError struct {
	code string
	text string
}

func (e *codeError) Error() string {
	return e.code + ": " + e.text
}

var (
	vocabulary    vocabularyFile
	vocabularyErr error
	b64url        *base64.Encoding
	aad           aadLayout
)

func init() {
	loaded, enc, layout, err := loadVocabulary(vocabularyJSON)
	vocabulary = loaded
	b64url = enc
	aad = layout
	if err != nil {
		vocabularyErr = err
		return
	}
	if err := checkCipherSizes(); err != nil {
		vocabularyErr = err
		return
	}
	if err := checkMarshalShape(); err != nil {
		vocabularyErr = err
	}
}

func loadVocabulary(raw []byte) (vocabularyFile, *base64.Encoding, aadLayout, error) {
	var file vocabularyFile
	if err := json.Unmarshal(raw, &file); err != nil {
		return vocabularyFile{}, nil, aadLayout{}, err
	}
	params, err := strictEnvelope(raw)
	if err != nil {
		return vocabularyFile{}, nil, aadLayout{}, err
	}
	file.Envelope = params
	if file.Version != protocolVersion {
		return vocabularyFile{}, nil, aadLayout{}, fmt.Errorf("protocol version %d does not match v1.json version %d", protocolVersion, file.Version)
	}
	for _, code := range []string{"bad_request", "unauthorized", "forbidden", "unsupported_version", "too_large", "consumed", "expired", "conflict"} {
		if err := requireCode(file.Errors.Server, code); err != nil {
			return vocabularyFile{}, nil, aadLayout{}, err
		}
	}
	for _, code := range []string{"uri_invalid", "uri_unsupported", "not_a_tty", "copy_incomplete", "core_missing"} {
		if err := requireCode(file.Errors.Local, code); err != nil {
			return vocabularyFile{}, nil, aadLayout{}, err
		}
	}
	e := file.Envelope
	if e.Name == "" || e.AEAD == "" || e.Encoding == "" {
		return vocabularyFile{}, nil, aadLayout{}, errors.New("v1.json envelope name is empty")
	}
	if e.AEAD != "aes-256-gcm" {
		return vocabularyFile{}, nil, aadLayout{}, errors.New("v1.json aead is not implemented")
	}
	if e.KeyBytes != 32 || e.NonceBytes != 12 || e.TagBytes != 16 {
		return vocabularyFile{}, nil, aadLayout{}, errors.New("v1.json aes-256-gcm sizes are inconsistent")
	}
	if e.MaxBytes < 1 || e.MaxBytes != file.Limits.EnvelopeMaxBytes {
		return vocabularyFile{}, nil, aadLayout{}, errors.New("v1.json envelope size limits disagree")
	}
	if !sameStrings(e.Fields, wireFieldNames()) {
		return vocabularyFile{}, nil, aadLayout{}, errors.New("v1.json envelope fields do not match the Go envelope")
	}
	enc, err := encodingFor(e.Encoding)
	if err != nil {
		return vocabularyFile{}, nil, aadLayout{}, err
	}
	layout, err := compileAAD(e)
	if err != nil {
		return vocabularyFile{}, nil, aadLayout{}, err
	}
	for _, state := range []string{"active", "submitted", "consumed", "expired"} {
		if err := requireCode(file.SessionStates, state); err != nil {
			return vocabularyFile{}, nil, aadLayout{}, err
		}
	}
	for _, state := range []string{"consumed", "expired"} {
		if err := requireCode(file.TerminalStates, state); err != nil {
			return vocabularyFile{}, nil, aadLayout{}, err
		}
	}
	return file, enc, layout, nil
}

func strictEnvelope(raw []byte) (envelopeParams, error) {
	var probe struct {
		Envelope json.RawMessage `json:"envelope"`
	}
	if err := json.Unmarshal(raw, &probe); err != nil {
		return envelopeParams{}, err
	}
	dec := json.NewDecoder(bytes.NewReader(probe.Envelope))
	dec.DisallowUnknownFields()
	var params envelopeParams
	if err := dec.Decode(&params); err != nil {
		return envelopeParams{}, err
	}
	return params, nil
}

func requireCode(list []string, code string) error {
	for _, item := range list {
		if item == code {
			return nil
		}
	}
	return fmt.Errorf("v1.json is missing code %s", code)
}

func encodingFor(name string) (*base64.Encoding, error) {
	if name != "base64url" {
		return nil, errors.New("v1.json envelope encoding is not implemented")
	}
	return base64.RawURLEncoding.Strict(), nil
}

func compileAAD(e envelopeParams) (aadLayout, error) {
	var layout aadLayout
	var asciiN, zeroN, sessionN int
	for _, spec := range e.AAD {
		switch {
		case strings.HasPrefix(spec, "ascii:"):
			text := spec[len("ascii:"):]
			if text != e.Name || text == "" {
				return aadLayout{}, errors.New("v1.json aad name does not match the envelope name")
			}
			layout.parts = append(layout.parts, aadPart{kind: aadASCII, ascii: []byte(text)})
			asciiN++
		case spec == "0x00":
			layout.parts = append(layout.parts, aadPart{kind: aadZero})
			zeroN++
		case strings.HasPrefix(spec, "session_hash:"):
			n, err := strconv.Atoi(spec[len("session_hash:"):])
			if err != nil || n <= 0 {
				return aadLayout{}, errors.New("v1.json aad session hash length is invalid")
			}
			layout.sessionHashLen = n
			layout.parts = append(layout.parts, aadPart{kind: aadSessionHash, n: n})
			sessionN++
		default:
			return aadLayout{}, errors.New("v1.json aad part is not recognized")
		}
	}
	if asciiN != 1 || zeroN != 1 || sessionN != 1 {
		return aadLayout{}, errors.New("v1.json aad is incomplete")
	}
	return layout, nil
}

func wireFieldNames() []string {
	t := reflect.TypeOf(wireEnvelope{})
	names := make([]string, 0, t.NumField())
	for i := 0; i < t.NumField(); i++ {
		tag := t.Field(i).Tag.Get("json")
		name, _, _ := strings.Cut(tag, ",")
		if name == "" || name == "-" {
			continue
		}
		names = append(names, name)
	}
	return names
}

func sameStrings(left, right []string) bool {
	if len(left) != len(right) {
		return false
	}
	for i := range left {
		if left[i] != right[i] {
			return false
		}
	}
	return true
}

func sameFieldSet(got, want []string) bool {
	if len(got) != len(want) {
		return false
	}
	seen := make(map[string]int, len(want))
	for _, key := range want {
		seen[key]++
	}
	for _, key := range got {
		seen[key]--
	}
	for _, n := range seen {
		if n != 0 {
			return false
		}
	}
	return true
}

func serverCode(code, text string) error {
	return vocabCode(vocabulary.Errors.Server, code, text)
}

func vocabCode(list []string, code, text string) error {
	for _, item := range list {
		if item == code {
			return &codeError{code: item, text: text}
		}
	}
	return &codeError{code: "bad_request", text: "envelope is malformed"}
}
