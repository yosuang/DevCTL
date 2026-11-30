package pair

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/coder/websocket/wsjson"
)

type fakeCoordServer struct {
	t           *testing.T
	origin      string
	sessionHash string
	pubkey      string
	op          uint64
	state       string
	envelope    string
	envSHA      string
	acked       bool
	wsEnabled   bool

	mu       sync.Mutex
	wsConns  []*websocket.Conn
	serverCh chan struct{}
}

func newFakeCoord(t *testing.T, wsEnabled bool) *fakeCoordServer {
	t.Helper()
	return &fakeCoordServer{
		t:         t,
		state:     "active",
		wsEnabled: wsEnabled,
		serverCh:  make(chan struct{}),
	}
}

func (f *fakeCoordServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch r.URL.Path {
	case wireSpec.Routes.SessionHello:
		var req struct {
			V         int    `json:"v"`
			Session   string `json:"session_capability"`
			Pubkey    string `json:"pubkey"`
			Signature string `json:"signature"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, "bad", http.StatusBadRequest)
			return
		}
		sc, err := decodeFixed(req.Session, 32)
		if err != nil {
			http.Error(w, "bad sc", http.StatusBadRequest)
			return
		}
		pub, err := decodeFixed(req.Pubkey, 32)
		if err != nil {
			http.Error(w, "bad pub", http.StatusBadRequest)
			return
		}
		sig, err := decodeFixed(req.Signature, 64)
		if err != nil {
			http.Error(w, "bad sig", http.StatusBadRequest)
			return
		}
		sum := sha256.Sum256(sc)
		msg := mustVerifyMsg(f.t, "hello", signParts{
			origin:      f.origin,
			receiverPub: pub,
			pub:         pub,
			sessionHash: sum[:],
		})
		if !ed25519.Verify(pub, msg, sig) {
			writeJSON(w, http.StatusUnauthorized, map[string]any{"v": 1, "error": "unauthorized"})
			return
		}
		f.mu.Lock()
		f.sessionHash = hexEncode(sum[:])
		f.pubkey = req.Pubkey
		f.mu.Unlock()

		pubSum := sha256.Sum256(pub)
		fp := hexEncode(pubSum[:4]) + "-" + hexEncode(pubSum[4:8])
		writeJSON(w, http.StatusOK, map[string]any{
			"v":           1,
			"fingerprint": fp,
			"expires_at":  time.Now().Add(5 * time.Minute).UnixMilli(),
		})

	case wireSpec.Routes.SessionSocket:
		if !f.wsEnabled {
			http.Error(w, "ws disabled", http.StatusServiceUnavailable)
			return
		}
		if r.Header.Get(wireSpec.SessionHeader) != f.sessionHash {
			http.Error(w, "not found", http.StatusNotFound)
			return
		}
		conn, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		defer conn.CloseNow()
		ctx := r.Context()
		var nonce [32]byte
		_, _ = rand.Read(nonce[:])
		if err := wsjson.Write(ctx, conn, map[string]any{
			"v":     1,
			"type":  "challenge",
			"nonce": b64url.EncodeToString(nonce[:]),
		}); err != nil {
			return
		}
		var proof struct {
			V         int    `json:"v"`
			Type      string `json:"type"`
			Pubkey    string `json:"pubkey"`
			Signature string `json:"signature"`
		}
		if err := wsjson.Read(ctx, conn, &proof); err != nil {
			return
		}
		pub, _ := decodeFixed(proof.Pubkey, 32)
		sig, _ := decodeFixed(proof.Signature, 64)
		sh, _ := hexDecodeString(f.sessionHash)
		msg := mustVerifyMsg(f.t, "ws_hello", signParts{
			origin:      f.origin,
			serverNonce: nonce[:],
			receiverPub: pub,
			pub:         pub,
			sessionHash: sh,
		})
		if !ed25519.Verify(pub, msg, sig) {
			_ = wsjson.Write(ctx, conn, map[string]any{"v": 1, "error": "unauthorized"})
			return
		}
		_ = wsjson.Write(ctx, conn, map[string]any{"v": 1, "type": "hello", "fingerprint": "ok"})
		f.mu.Lock()
		f.wsConns = append(f.wsConns, conn)
		state := f.state
		env := f.envelope
		envSHA := f.envSHA
		f.mu.Unlock()
		if state == "submitted" {
			_ = wsjson.Write(ctx, conn, map[string]any{
				"v":               1,
				"type":            "submitted",
				"envelope":        env,
				"envelope_sha256": envSHA,
			})
		}
		<-ctx.Done()

	case wireSpec.Routes.SessionWait:
		var req struct {
			V         int    `json:"v"`
			Session   string `json:"session_capability"`
			Pubkey    string `json:"pubkey"`
			Counter   uint64 `json:"counter"`
			Signature string `json:"signature"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, "bad", http.StatusBadRequest)
			return
		}
		f.mu.Lock()
		defer f.mu.Unlock()
		if req.Counter != f.op {
			writeJSON(w, http.StatusConflict, map[string]any{"v": 1, "error": "conflict"})
			return
		}
		f.op++
		resp := map[string]any{"v": 1, "state": f.state}
		if f.state == "submitted" {
			resp["envelope"] = f.envelope
			resp["envelope_sha256"] = f.envSHA
		}
		writeJSON(w, http.StatusOK, resp)

	case wireSpec.Routes.SessionAck:
		var req struct {
			V              int    `json:"v"`
			Session        string `json:"session_capability"`
			Pubkey         string `json:"pubkey"`
			Counter        uint64 `json:"counter"`
			EnvelopeSHA256 string `json:"envelope_sha256"`
			Signature      string `json:"signature"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, "bad", http.StatusBadRequest)
			return
		}
		pub, _ := decodeFixed(req.Pubkey, 32)
		sig, _ := decodeFixed(req.Signature, 64)
		sh, _ := hexDecodeString(f.sessionHash)
		eh, _ := hexDecodeString(req.EnvelopeSHA256)
		msg := mustVerifyMsg(f.t, "ack", signParts{
			origin:       f.origin,
			receiverPub:  pub,
			sessionHash:  sh,
			counter:      req.Counter,
			envelopeHash: eh,
		})
		if !ed25519.Verify(pub, msg, sig) {
			writeJSON(w, http.StatusUnauthorized, map[string]any{"v": 1, "error": "unauthorized"})
			return
		}
		f.mu.Lock()
		defer f.mu.Unlock()
		if req.Counter != f.op || f.state != "submitted" || req.EnvelopeSHA256 != f.envSHA {
			writeJSON(w, http.StatusConflict, map[string]any{"v": 1, "error": "conflict"})
			return
		}
		f.state = "consumed"
		f.op++
		f.acked = true
		writeJSON(w, http.StatusOK, map[string]any{"v": 1, "state": "consumed"})
	}
}

func mustVerifyMsg(t *testing.T, name string, parts signParts) []byte {
	t.Helper()
	spec := wireSpec.Signatures[name]
	digest, err := digestBytes(name, parts)
	if err != nil {
		t.Fatal(err)
	}
	msg, err := concatFields(spec.SignFields, spec, parts, digest)
	if err != nil {
		t.Fatal(err)
	}
	return msg
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func hexDecodeString(s string) ([]byte, error) {
	out := make([]byte, len(s)/2)
	for i := 0; i < len(out); i++ {
		hi := fromHex(s[i*2])
		lo := fromHex(s[i*2+1])
		out[i] = (hi << 4) | lo
	}
	return out, nil
}

func fromHex(c byte) byte {
	switch {
	case c >= '0' && c <= '9':
		return c - '0'
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10
	default:
		return c - 'A' + 10
	}
}

type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.buf.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.buf.String()
}

func extractFragmentParam(urlLine, key string) string {
	_, frag, ok := strings.Cut(urlLine, "#")
	if !ok {
		return ""
	}
	for _, part := range strings.Split(frag, "&") {
		k, v, ok := strings.Cut(part, "=")
		if ok && k == key {
			return v
		}
	}
	return ""
}

func runSenderSimulation(ctx context.Context, srv *fakeCoordServer, out *syncBuffer, secret string) error {
	deadline := time.Now().Add(3 * time.Second)
	var backupURL string
	for time.Now().Before(deadline) {
		for _, line := range strings.Split(out.String(), "\n") {
			if strings.Contains(line, "/p#") {
				_, u, _ := strings.Cut(line, "http")
				backupURL = "http" + strings.TrimSpace(u)
				break
			}
		}
		if backupURL != "" {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if backupURL == "" {
		return errors.New("timed out waiting for QR backup URL")
	}

	scRaw, err := b64url.DecodeString(extractFragmentParam(backupURL, "sc"))
	if err != nil {
		return fmt.Errorf("decode sc: %w", err)
	}
	kRaw, err := b64url.DecodeString(extractFragmentParam(backupURL, "k"))
	if err != nil {
		return fmt.Errorf("decode k: %w", err)
	}
	sh := sha256.Sum256(scRaw)
	env, err := SealEnvelope(kRaw, sh[:], []byte(secret))
	if err != nil {
		return fmt.Errorf("SealEnvelope: %w", err)
	}
	envSum := sha256.Sum256(env)
	envSHA := hexEncode(envSum[:])

	srv.mu.Lock()
	srv.state = "submitted"
	srv.envelope = string(env)
	srv.envSHA = envSHA
	conns := append([]*websocket.Conn(nil), srv.wsConns...)
	srv.mu.Unlock()

	for _, c := range conns {
		_ = wsjson.Write(ctx, c, map[string]any{
			"v":               1,
			"type":            "submitted",
			"envelope":        string(env),
			"envelope_sha256": envSHA,
		})
	}
	return nil
}

func TestAcquireOverWebSocketAndRedactsLogs(t *testing.T) {
	var logBuf syncBuffer
	prevLogger := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelDebug})))
	t.Cleanup(func() { slog.SetDefault(prevLogger) })

	srv := newFakeCoord(t, true)
	httpSrv := httptest.NewServer(srv)
	defer httpSrv.Close()
	srv.origin = httpSrv.URL

	out := &syncBuffer{}
	const secret = "hy2://super-secret-pass@203.0.113.10:443?sni=example.com#Node1"

	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	simErr := make(chan error, 1)
	go func() {
		simErr <- runSenderSimulation(ctx, srv, out, secret)
	}()

	got, err := Acquire(ctx, AcquireOptions{
		Coordinator: httpSrv.URL,
		Out:         out,
	})
	if err != nil {
		t.Fatalf("Acquire WS: %v", err)
	}
	if err := <-simErr; err != nil {
		t.Fatal(err)
	}
	if string(got) != secret {
		t.Fatalf("got %q, want %q", string(got), secret)
	}
	srv.mu.Lock()
	acked := srv.acked
	srv.mu.Unlock()
	if !acked {
		t.Fatal("expected ack after decrypt")
	}
	if strings.Contains(logBuf.String(), "super-secret-pass") || strings.Contains(logBuf.String(), "hy2://") {
		t.Fatalf("secret leaked into slog output: %s", logBuf.String())
	}
}

func TestAcquireFallsBackToWaitPolling(t *testing.T) {
	srv := newFakeCoord(t, false)
	httpSrv := httptest.NewServer(srv)
	defer httpSrv.Close()
	srv.origin = httpSrv.URL

	out := &syncBuffer{}
	const secret = "vless://11111111-1111-1111-1111-111111111111@203.0.113.20:443#Node2"

	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	simErr := make(chan error, 1)
	go func() {
		simErr <- runSenderSimulation(ctx, srv, out, secret)
	}()

	got, err := Acquire(ctx, AcquireOptions{
		Coordinator:  httpSrv.URL,
		Out:          out,
		PollInterval: 20 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("Acquire fallback wait: %v", err)
	}
	if err := <-simErr; err != nil {
		t.Fatal(err)
	}
	if string(got) != secret {
		t.Fatalf("got %q, want %q", string(got), secret)
	}
	srv.mu.Lock()
	acked := srv.acked
	srv.mu.Unlock()
	if !acked {
		t.Fatal("expected ack on fallback path")
	}
}
