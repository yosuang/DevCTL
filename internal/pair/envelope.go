package pair

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"runtime"
	"strings"
)

type wireEnvelope struct {
	V     uint32 `json:"v"`
	AEAD  string `json:"aead"`
	Nonce string `json:"nonce"`
	CT    string `json:"ct"`
}

type parsedEnvelope struct {
	wire  wireEnvelope
	nonce []byte
	ct    []byte
}

func zeroBytes(b []byte) {
	clear(b)
	runtime.KeepAlive(b)
}

func checkCipherSizes() error {
	e := vocabulary.Envelope
	block, err := aes.NewCipher(make([]byte, e.KeyBytes))
	if err != nil {
		return err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return err
	}
	if gcm.NonceSize() != e.NonceBytes || gcm.Overhead() != e.TagBytes {
		return serverCode("unsupported_version", "envelope parameters are not the fixed set")
	}
	return nil
}

func checkMarshalShape() error {
	raw, err := marshalWire(wireEnvelope{
		V:     uint32(vocabulary.Version),
		AEAD:  vocabulary.Envelope.AEAD,
		Nonce: "AA",
		CT:    "AA",
	})
	if err != nil {
		return err
	}
	keys, err := objectKeys(raw)
	if err != nil {
		return err
	}
	if !sameStrings(keys, vocabulary.Envelope.Fields) {
		return serverCode("unsupported_version", "envelope parameters are not the fixed set")
	}
	return nil
}

// SealEnvelope encrypts plaintext with key (32 bytes) and binds it to sessionHash via AES-256-GCM AAD.
// One trailing newline is removed first.
func SealEnvelope(key, sessionHash, plaintext []byte) ([]byte, error) {
	if vocabularyErr != nil {
		return nil, vocabularyErr
	}
	if len(key) != vocabulary.Envelope.KeyBytes {
		return nil, serverCode("bad_request", "envelope key length is invalid")
	}
	if len(sessionHash) != aad.sessionHashLen {
		return nil, serverCode("bad_request", "session hash length is not the fixed size")
	}
	plain := stripOneTrailingNewline(plaintext)
	if len(plain) == 0 {
		return nil, serverCode("bad_request", "plaintext is empty")
	}
	if len(plain) > vocabulary.Envelope.MaxBytes {
		return nil, serverCode("too_large", "envelope exceeds the maximum size")
	}
	fits, err := envelopeFits(len(plain))
	if err != nil {
		return nil, err
	}
	if !fits {
		return nil, serverCode("too_large", "envelope exceeds the maximum size")
	}
	nonce, err := randomBytes(vocabulary.Envelope.NonceBytes)
	if err != nil {
		return nil, err
	}
	aead, err := openAEAD(key)
	if err != nil {
		return nil, err
	}
	ad, err := additionalData(sessionHash)
	if err != nil {
		return nil, err
	}
	ct := aead.Seal(nil, nonce, plain, ad)
	raw, err := marshalWire(wireEnvelope{
		V:     uint32(vocabulary.Version),
		AEAD:  vocabulary.Envelope.AEAD,
		Nonce: b64url.EncodeToString(nonce),
		CT:    b64url.EncodeToString(ct),
	})
	if err != nil {
		return nil, err
	}
	if len(raw) > vocabulary.Envelope.MaxBytes {
		return nil, serverCode("too_large", "envelope exceeds the maximum size")
	}
	return raw, nil
}

// OpenEnvelope decrypts an AES-256-GCM envelope bound to sessionHash using the ephemeral key k.
func OpenEnvelope(key, sessionHash, raw []byte) ([]byte, error) {
	if vocabularyErr != nil {
		return nil, vocabularyErr
	}
	if len(key) != vocabulary.Envelope.KeyBytes {
		return nil, serverCode("bad_request", "envelope key length is invalid")
	}
	if len(sessionHash) != aad.sessionHashLen {
		return nil, serverCode("bad_request", "session hash length is not the fixed size")
	}
	parsed, err := parseEnvelope(raw)
	if err != nil {
		return nil, err
	}
	aead, err := openAEAD(key)
	if err != nil {
		return nil, err
	}
	ad, err := additionalData(sessionHash)
	if err != nil {
		return nil, err
	}
	plain, err := aead.Open(nil, parsed.nonce, parsed.ct, ad)
	if err != nil {
		return nil, serverCode("unauthorized", "envelope authentication failed")
	}
	return plain, nil
}

func stripOneTrailingNewline(in []byte) []byte {
	if len(in) == 0 || in[len(in)-1] != '\n' {
		return in
	}
	in = in[:len(in)-1]
	if len(in) > 0 && in[len(in)-1] == '\r' {
		in = in[:len(in)-1]
	}
	return in
}

func envelopeFits(plainLen int) (bool, error) {
	e := vocabulary.Envelope
	raw, err := marshalWire(wireEnvelope{
		V:     uint32(vocabulary.Version),
		AEAD:  e.AEAD,
		Nonce: strings.Repeat("A", b64url.EncodedLen(e.NonceBytes)),
		CT:    strings.Repeat("A", b64url.EncodedLen(plainLen+e.TagBytes)),
	})
	if err != nil {
		return false, err
	}
	return len(raw) <= e.MaxBytes, nil
}

func openAEAD(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, serverCode("bad_request", "envelope is malformed")
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, serverCode("bad_request", "envelope is malformed")
	}
	if aead.NonceSize() != vocabulary.Envelope.NonceBytes || aead.Overhead() != vocabulary.Envelope.TagBytes {
		return nil, serverCode("unsupported_version", "envelope parameters are not the fixed set")
	}
	return aead, nil
}

func additionalData(sessionHash []byte) ([]byte, error) {
	var out []byte
	for _, part := range aad.parts {
		switch part.kind {
		case aadASCII:
			out = append(out, part.ascii...)
		case aadZero:
			out = append(out, 0)
		case aadSessionHash:
			if len(sessionHash) != part.n {
				return nil, serverCode("bad_request", "session hash length is not the fixed size")
			}
			out = append(out, sessionHash...)
		default:
			return nil, serverCode("unsupported_version", "envelope parameters are not the fixed set")
		}
	}
	return out, nil
}

func randomBytes(n int) ([]byte, error) {
	buf := make([]byte, n)
	if _, err := rand.Read(buf); err != nil {
		return nil, serverCode("bad_request", "entropy source failed")
	}
	return buf, nil
}

func parseEnvelope(raw []byte) (parsedEnvelope, error) {
	if vocabularyErr != nil {
		return parsedEnvelope{}, vocabularyErr
	}
	if len(raw) > vocabulary.Envelope.MaxBytes {
		return parsedEnvelope{}, serverCode("too_large", "envelope exceeds the maximum size")
	}
	trimmed := bytes.TrimLeft(raw, " \t\r\n")
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return parsedEnvelope{}, serverCode("unsupported_version", "envelope parameters are not the fixed set")
	}
	keys, err := objectKeys(raw)
	if err != nil {
		return parsedEnvelope{}, serverCode("bad_request", "envelope is malformed")
	}
	if !sameFieldSet(keys, vocabulary.Envelope.Fields) {
		return parsedEnvelope{}, serverCode("unsupported_version", "envelope parameters are not the fixed set")
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var wire wireEnvelope
	if err := dec.Decode(&wire); err != nil {
		if strings.Contains(err.Error(), "unknown field") {
			return parsedEnvelope{}, serverCode("unsupported_version", "envelope parameters are not the fixed set")
		}
		return parsedEnvelope{}, serverCode("bad_request", "envelope is malformed")
	}
	e := vocabulary.Envelope
	if wire.V != uint32(vocabulary.Version) || wire.AEAD != e.AEAD {
		return parsedEnvelope{}, serverCode("unsupported_version", "envelope parameters are not the fixed set")
	}
	nonce, err := b64url.DecodeString(wire.Nonce)
	if err != nil || len(nonce) != e.NonceBytes {
		return parsedEnvelope{}, serverCode("bad_request", "envelope is malformed")
	}
	ct, err := b64url.DecodeString(wire.CT)
	if err != nil || len(ct) <= e.TagBytes {
		return parsedEnvelope{}, serverCode("bad_request", "envelope is malformed")
	}
	return parsedEnvelope{wire: wire, nonce: nonce, ct: ct}, nil
}

func marshalWire(env wireEnvelope) ([]byte, error) {
	if vocabularyErr != nil {
		return nil, vocabularyErr
	}
	values := map[string]any{
		"v":     env.V,
		"aead":  env.AEAD,
		"nonce": env.Nonce,
		"ct":    env.CT,
	}
	if len(values) != len(vocabulary.Envelope.Fields) {
		return nil, serverCode("unsupported_version", "envelope parameters are not the fixed set")
	}
	var buf bytes.Buffer
	buf.WriteByte('{')
	for i, field := range vocabulary.Envelope.Fields {
		value, ok := values[field]
		if !ok {
			return nil, serverCode("unsupported_version", "envelope parameters are not the fixed set")
		}
		name, err := json.Marshal(field)
		if err != nil {
			return nil, serverCode("bad_request", "envelope is malformed")
		}
		encoded, err := json.Marshal(value)
		if err != nil {
			return nil, serverCode("bad_request", "envelope is malformed")
		}
		if i > 0 {
			buf.WriteByte(',')
		}
		buf.Write(name)
		buf.WriteByte(':')
		buf.Write(encoded)
		delete(values, field)
	}
	if len(values) != 0 {
		return nil, serverCode("unsupported_version", "envelope parameters are not the fixed set")
	}
	buf.WriteByte('}')
	return buf.Bytes(), nil
}

func objectKeys(raw []byte) ([]string, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	tok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	delim, ok := tok.(json.Delim)
	if !ok || delim != '{' {
		return nil, errors.New("not an object")
	}
	var keys []string
	for dec.More() {
		tok, err = dec.Token()
		if err != nil {
			return nil, err
		}
		key, ok := tok.(string)
		if !ok {
			return nil, errors.New("key")
		}
		keys = append(keys, key)
		var skip json.RawMessage
		if err := dec.Decode(&skip); err != nil {
			return nil, err
		}
	}
	tok, err = dec.Token()
	if err != nil {
		return nil, err
	}
	delim, ok = tok.(json.Delim)
	if !ok || delim != '}' {
		return nil, errors.New("end")
	}
	var extra struct{}
	if err := dec.Decode(&extra); err != io.EOF {
		return nil, errors.New("trailing")
	}
	return keys, nil
}
