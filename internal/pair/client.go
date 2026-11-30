package pair

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/coder/websocket"
	"github.com/coder/websocket/wsjson"
)

type wireFile struct {
	Version       int    `json:"version"`
	SessionHeader string `json:"session_header"`
	Routes        struct {
		Page          string `json:"page"`
		SessionSocket string `json:"session_socket"`
		SessionHello  string `json:"session_hello"`
		SessionWait   string `json:"session_wait"`
		SessionAck    string `json:"session_ack"`
	} `json:"routes"`
	Signatures map[string]sigSpec `json:"signatures"`
	WSMessages []string           `json:"ws_messages"`
	QR         struct {
		SessionFragmentParameter string `json:"session_fragment_parameter"`
		KeyFragmentParameter     string `json:"key_fragment_parameter"`
	} `json:"qr"`
	Fingerprint struct {
		Bytes     int    `json:"bytes"`
		GroupHex  int    `json:"group_hex"`
		Separator string `json:"separator"`
	} `json:"fingerprint"`
	Limits struct {
		RequestMaxBytes int `json:"request_max_bytes"`
	} `json:"limits"`
	CapabilityBytes int `json:"capability_bytes"`
	NonceBytes      int `json:"nonce_bytes"`
	PubkeyBytes     int `json:"pubkey_bytes"`
}

type sigSpec struct {
	Scope        string   `json:"scope"`
	Method       string   `json:"method"`
	Path         string   `json:"path"`
	SignFields   []string `json:"sign_fields"`
	DigestFields []string `json:"digest_fields"`
}

type signParts struct {
	origin       string
	serverNonce  []byte
	receiverPub  []byte
	pub          []byte
	sessionHash  []byte
	counter      uint64
	envelopeHash []byte
}

type resultBody struct {
	V              int    `json:"v"`
	Error          string `json:"error"`
	State          string `json:"state"`
	Fingerprint    string `json:"fingerprint"`
	ExpiresAt      int64  `json:"expires_at"`
	Envelope       string `json:"envelope"`
	EnvelopeSHA256 string `json:"envelope_sha256"`
}

type wsFrame struct {
	V              int    `json:"v"`
	Type           string `json:"type"`
	Error          string `json:"error"`
	Nonce          string `json:"nonce"`
	Fingerprint    string `json:"fingerprint"`
	Envelope       string `json:"envelope"`
	EnvelopeSHA256 string `json:"envelope_sha256"`
}

type coordinator struct {
	base       *url.URL
	origin     string
	pageOrigin string
	http       *http.Client
	transport  *http.Transport
}

var (
	wireOnce sync.Once
	wireSpec wireFile
	wireErr  error
)

func loadWire() error {
	wireOnce.Do(func() {
		if err := json.Unmarshal(vocabularyJSON, &wireSpec); err != nil {
			wireErr = err
			return
		}
		if wireSpec.Version != protocolVersion ||
			wireSpec.Routes.SessionHello == "" ||
			wireSpec.Routes.SessionWait == "" ||
			wireSpec.Routes.SessionAck == "" ||
			wireSpec.Routes.SessionSocket == "" ||
			wireSpec.SessionHeader == "" ||
			len(wireSpec.WSMessages) < 4 {
			wireErr = errors.New("wire vocabulary is incomplete")
		}
	})
	if vocabularyErr != nil {
		return vocabularyErr
	}
	if wireErr != nil {
		return serverCode("unsupported_version", "envelope parameters are not the fixed set")
	}
	if wireSpec.Version != protocolVersion {
		return serverCode("unsupported_version", "envelope parameters are not the fixed set")
	}
	return nil
}

func dialCoordinator(raw string, httpClient *http.Client) (*coordinator, error) {
	if err := loadWire(); err != nil {
		return nil, err
	}
	base, signedOrigin, pageOrigin, err := parseCoordinator(raw)
	if err != nil {
		return nil, err
	}
	var transport *http.Transport
	if httpClient == nil {
		transport = &http.Transport{
			Proxy: func(*http.Request) (*url.URL, error) { return nil, nil },
			DialContext: (&net.Dialer{
				Timeout: 5 * time.Second,
			}).DialContext,
			ForceAttemptHTTP2:   false,
			MaxIdleConns:        2,
			IdleConnTimeout:     30 * time.Second,
			TLSHandshakeTimeout: 5 * time.Second,
		}
		httpClient = &http.Client{
			Timeout:   25 * time.Second,
			Transport: transport,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
	}
	return &coordinator{
		base:       base,
		origin:     signedOrigin,
		pageOrigin: pageOrigin,
		http:       httpClient,
		transport:  transport,
	}, nil
}

func (c *coordinator) close() {
	if c == nil || c.transport == nil {
		return
	}
	c.transport.CloseIdleConnections()
}

func (c *coordinator) post(ctx context.Context, route string, payload any) (resultBody, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(payload); err != nil {
		return resultBody{}, serverCode("bad_request", "coordinator request failed")
	}
	body := buf.Bytes()
	defer zeroBytes(body)
	endpoint := *c.base
	endpoint.Path = route
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint.String(), bytes.NewReader(body))
	if err != nil {
		return resultBody{}, serverCode("bad_request", "coordinator request failed")
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	resp, err := c.http.Do(req)
	status := 0
	if resp != nil {
		status = resp.StatusCode
	}
	slog.Debug("pair", "route", route, "status", status)
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return resultBody{}, ctxErr
		}
		return resultBody{}, serverCode("bad_request", "coordinator request failed")
	}
	defer resp.Body.Close()
	limited := io.LimitReader(resp.Body, int64(wireSpec.Limits.RequestMaxBytes)+1)
	raw, err := io.ReadAll(limited)
	if err != nil || len(raw) > wireSpec.Limits.RequestMaxBytes {
		return resultBody{}, serverCode("too_large", "envelope exceeds the maximum size")
	}
	defer zeroBytes(raw)
	var decoded resultBody
	if err := json.Unmarshal(raw, &decoded); err != nil {
		return resultBody{}, serverCode("bad_request", "coordinator request failed")
	}
	if decoded.V != protocolVersion {
		return resultBody{}, serverCode("unsupported_version", "envelope parameters are not the fixed set")
	}
	if decoded.Error != "" {
		return decoded, serverCode(decoded.Error, "coordinator request failed")
	}
	if resp.StatusCode != http.StatusOK {
		return resultBody{}, serverCode("bad_request", "coordinator request failed")
	}
	return decoded, nil
}

type receiverSession struct {
	sc          []byte
	k           []byte
	sessionHash []byte
	pub         ed25519.PublicKey
	priv        ed25519.PrivateKey
	counter     uint64
}

func (r *receiverSession) zero() {
	if r == nil {
		return
	}
	zeroBytes(r.sc)
	zeroBytes(r.k)
	zeroBytes(r.sessionHash)
	zeroBytes(r.priv)
}

func (c *coordinator) hello(ctx context.Context, rec *receiverSession) (string, int64, error) {
	sig, err := signValue("hello", signParts{
		origin:      c.origin,
		receiverPub: rec.pub,
		pub:         rec.pub,
		sessionHash: rec.sessionHash,
	}, rec.priv)
	if err != nil {
		return "", 0, err
	}
	body, err := c.post(ctx, wireSpec.Routes.SessionHello, struct {
		V         int    `json:"v"`
		Session   string `json:"session_capability"`
		Pubkey    string `json:"pubkey"`
		Signature string `json:"signature"`
	}{
		V:         protocolVersion,
		Session:   b64url.EncodeToString(rec.sc),
		Pubkey:    b64url.EncodeToString(rec.pub),
		Signature: b64url.EncodeToString(sig),
	})
	if err != nil {
		return "", 0, err
	}
	if body.Fingerprint == "" {
		return "", 0, serverCode("bad_request", "coordinator request failed")
	}
	return body.Fingerprint, body.ExpiresAt, nil
}

type submittedPayload struct {
	envelope       []byte
	envelopeSHA256 string
	envelopeHash   []byte
}

func (c *coordinator) waitOnce(ctx context.Context, rec *receiverSession) (resultBody, error) {
	for {
		if ctx.Err() != nil {
			return resultBody{}, ctx.Err()
		}
		sig, err := signValue("wait", signParts{
			origin:      c.origin,
			receiverPub: rec.pub,
			sessionHash: rec.sessionHash,
			counter:     rec.counter,
		}, rec.priv)
		if err != nil {
			return resultBody{}, err
		}
		body, err := c.post(ctx, wireSpec.Routes.SessionWait, struct {
			V         int    `json:"v"`
			Session   string `json:"session_capability"`
			Pubkey    string `json:"pubkey"`
			Counter   uint64 `json:"counter"`
			Signature string `json:"signature"`
		}{
			V:         protocolVersion,
			Session:   b64url.EncodeToString(rec.sc),
			Pubkey:    b64url.EncodeToString(rec.pub),
			Counter:   rec.counter,
			Signature: b64url.EncodeToString(sig),
		})
		if codeOfError(err) == "conflict" {
			if rec.counter > 2048 {
				return resultBody{}, err
			}
			rec.counter++
			continue
		}
		if err != nil {
			return resultBody{}, err
		}
		rec.counter++
		return body, nil
	}
}

func (c *coordinator) ack(ctx context.Context, rec *receiverSession, envelopeHash []byte) error {
	sig, err := signValue("ack", signParts{
		origin:       c.origin,
		receiverPub:  rec.pub,
		sessionHash:  rec.sessionHash,
		counter:      rec.counter,
		envelopeHash: envelopeHash,
	}, rec.priv)
	if err != nil {
		return err
	}
	body, err := c.post(ctx, wireSpec.Routes.SessionAck, struct {
		V              int    `json:"v"`
		Session        string `json:"session_capability"`
		Pubkey         string `json:"pubkey"`
		Counter        uint64 `json:"counter"`
		EnvelopeSHA256 string `json:"envelope_sha256"`
		Signature      string `json:"signature"`
	}{
		V:              protocolVersion,
		Session:        b64url.EncodeToString(rec.sc),
		Pubkey:         b64url.EncodeToString(rec.pub),
		Counter:        rec.counter,
		EnvelopeSHA256: hexEncode(envelopeHash),
		Signature:      b64url.EncodeToString(sig),
	})
	if err != nil {
		if body.State == "consumed" {
			rec.counter++
			return nil
		}
		return err
	}
	rec.counter++
	if body.State != "consumed" {
		return serverCode("bad_request", "coordinator request failed")
	}
	return nil
}

func (c *coordinator) awaitSubmittedWS(ctx context.Context, rec *receiverSession) (*submittedPayload, error) {
	wsURL := *c.base
	if wsURL.Scheme == "https" {
		wsURL.Scheme = "wss"
	} else {
		wsURL.Scheme = "ws"
	}
	wsURL.Path = wireSpec.Routes.SessionSocket

	wsHTTPClient := *c.http
	wsHTTPClient.Timeout = 0

	hdr := make(http.Header)
	hdr.Set(wireSpec.SessionHeader, hexEncode(rec.sessionHash))
	conn, resp, err := websocket.Dial(ctx, wsURL.String(), &websocket.DialOptions{
		HTTPClient: &wsHTTPClient,
		HTTPHeader: hdr,
	})
	if resp != nil && resp.Body != nil {
		_ = resp.Body.Close()
	}
	if err != nil {
		return nil, err
	}
	defer conn.CloseNow()
	conn.SetReadLimit(int64(wireSpec.Limits.RequestMaxBytes))

	var authed bool
	for {
		var frame wsFrame
		if err := wsjson.Read(ctx, conn, &frame); err != nil {
			return nil, err
		}
		if frame.Error != "" {
			return nil, serverCode(frame.Error, "coordinator websocket error")
		}
		if frame.V != protocolVersion {
			return nil, serverCode("unsupported_version", "envelope parameters are not the fixed set")
		}
		switch frame.Type {
		case wireSpec.WSMessages[1]: // challenge
			nonceRaw, err := decodeFixed(frame.Nonce, wireSpec.NonceBytes)
			if err != nil {
				return nil, err
			}
			sig, err := signValue("ws_hello", signParts{
				origin:      c.origin,
				serverNonce: nonceRaw,
				receiverPub: rec.pub,
				pub:         rec.pub,
				sessionHash: rec.sessionHash,
			}, rec.priv)
			if err != nil {
				return nil, err
			}
			err = wsjson.Write(ctx, conn, struct {
				V         int    `json:"v"`
				Type      string `json:"type"`
				Pubkey    string `json:"pubkey"`
				Signature string `json:"signature"`
			}{
				V:         protocolVersion,
				Type:      wireSpec.WSMessages[2], // hello_proof
				Pubkey:    b64url.EncodeToString(rec.pub),
				Signature: b64url.EncodeToString(sig),
			})
			if err != nil {
				return nil, err
			}
		case wireSpec.WSMessages[0]: // hello
			authed = true
		case wireSpec.WSMessages[3]: // submitted
			if !authed || frame.Envelope == "" {
				continue
			}
			_ = conn.CloseNow()
			return buildSubmittedPayload(frame.Envelope, frame.EnvelopeSHA256)
		}
	}
}

func buildSubmittedPayload(envelopeStr, expectedHex string) (*submittedPayload, error) {
	raw := []byte(envelopeStr)
	sum := sha256.Sum256(raw)
	gotHex := hexEncode(sum[:])
	if expectedHex != "" && !strings.EqualFold(expectedHex, gotHex) {
		zeroBytes(raw)
		return nil, serverCode("bad_request", "envelope checksum mismatch")
	}
	return &submittedPayload{
		envelope:       raw,
		envelopeSHA256: gotHex,
		envelopeHash:   sum[:],
	}, nil
}

func signValue(name string, parts signParts, key ed25519.PrivateKey) ([]byte, error) {
	spec, ok := wireSpec.Signatures[name]
	if !ok {
		return nil, serverCode("unsupported_version", "envelope parameters are not the fixed set")
	}
	digest, err := digestBytes(name, parts)
	if err != nil {
		return nil, err
	}
	msg, err := concatFields(spec.SignFields, spec, parts, digest)
	if err != nil {
		return nil, err
	}
	return ed25519.Sign(key, msg), nil
}

func digestBytes(name string, parts signParts) ([]byte, error) {
	spec, ok := wireSpec.Signatures[name]
	if !ok || len(spec.DigestFields) == 0 {
		return nil, serverCode("unsupported_version", "envelope parameters are not the fixed set")
	}
	msg, err := concatFields(spec.DigestFields, spec, parts, nil)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(msg)
	return sum[:], nil
}

func concatFields(fields []string, spec sigSpec, parts signParts, digest []byte) ([]byte, error) {
	var out []byte
	for _, field := range fields {
		part, err := fieldBytes(field, spec, parts, digest)
		if err != nil {
			return nil, err
		}
		out = append(out, part...)
	}
	return out, nil
}

func fieldBytes(field string, spec sigSpec, parts signParts, digest []byte) ([]byte, error) {
	switch field {
	case "0x00":
		return []byte{0}, nil
	case "scope":
		return []byte(spec.Scope), nil
	case "method":
		return []byte(spec.Method), nil
	case "path":
		return []byte(spec.Path), nil
	case "origin":
		return []byte(parts.origin), nil
	case "counter":
		var buf [8]byte
		binary.BigEndian.PutUint64(buf[:], parts.counter)
		return buf[:], nil
	case "server_nonce":
		return exact(parts.serverNonce, wireSpec.NonceBytes)
	case "receiver_pubkey", "pubkey":
		raw := parts.receiverPub
		if field == "pubkey" {
			raw = parts.pub
		}
		return exact(raw, wireSpec.PubkeyBytes)
	case "session_hash", "envelope_sha256", "request_digest":
		return hashField(field, parts, digest)
	default:
		return nil, serverCode("unsupported_version", "envelope parameters are not the fixed set")
	}
}

func hashField(field string, parts signParts, digest []byte) ([]byte, error) {
	switch field {
	case "session_hash":
		return exact(parts.sessionHash, sha256.Size)
	case "envelope_sha256":
		return exact(parts.envelopeHash, sha256.Size)
	case "request_digest":
		return exact(digest, sha256.Size)
	default:
		return nil, serverCode("unsupported_version", "envelope parameters are not the fixed set")
	}
}

func exact(raw []byte, n int) ([]byte, error) {
	if len(raw) != n {
		return nil, serverCode("bad_request", "coordinator request failed")
	}
	return raw, nil
}

func decodeFixed(encoded string, n int) ([]byte, error) {
	raw, err := b64url.DecodeString(encoded)
	if err != nil || len(raw) != n {
		return nil, serverCode("bad_request", "coordinator request failed")
	}
	return raw, nil
}

func hexEncode(raw []byte) string {
	const digits = "0123456789abcdef"
	out := make([]byte, len(raw)*2)
	for i, b := range raw {
		out[i*2] = digits[b>>4]
		out[i*2+1] = digits[b&0x0f]
	}
	return string(out)
}

func codeOfError(err error) string {
	if err == nil {
		return ""
	}
	code, _, ok := strings.Cut(err.Error(), ":")
	if !ok {
		return ""
	}
	return code
}

func pageURL(pageOrigin string, capability, key []byte) (string, error) {
	if err := loadWire(); err != nil {
		return "", err
	}
	if wireSpec.Routes.Page == "" || wireSpec.QR.SessionFragmentParameter == "" || wireSpec.QR.KeyFragmentParameter == "" {
		return "", serverCode("unsupported_version", "envelope parameters are not the fixed set")
	}
	return pageOrigin + wireSpec.Routes.Page +
		"#" + wireSpec.QR.SessionFragmentParameter + "=" + b64url.EncodeToString(capability) +
		"&" + wireSpec.QR.KeyFragmentParameter + "=" + b64url.EncodeToString(key), nil
}
