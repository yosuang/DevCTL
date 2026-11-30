package pair

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"fmt"
	"io"
	"net/http"
	"os"
	"time"

	"golang.org/x/term"
)

// AcquireOptions configures an interactive QR pairing session that receives a
// single end-to-end encrypted configuration payload via the coordinator.
type AcquireOptions struct {
	Coordinator  string
	Out          io.Writer
	HTTPClient   *http.Client
	PollInterval time.Duration
}

// Acquire opens an ephemeral session on the coordinator, prints a terminal QR
// code and backup URL for the sender's phone/browser, waits for the encrypted
// submission over WebSocket (falling back to HTTP long/short polling), decrypts
// it locally with the ephemeral key, sends the one-time ack, and returns the
// plaintext bytes.
func Acquire(ctx context.Context, opts AcquireOptions) ([]byte, error) {
	if err := loadWire(); err != nil {
		return nil, err
	}
	out := opts.Out
	if out == nil {
		out = io.Discard
	}
	pollInterval := opts.PollInterval
	if pollInterval <= 0 {
		pollInterval = 1500 * time.Millisecond
	}

	if _, hasDeadline := ctx.Deadline(); !hasDeadline {
		ttl := time.Duration(vocabulary.Limits.SessionTTLMs) * time.Millisecond
		if ttl <= 0 {
			ttl = 5 * time.Minute
		}
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, ttl)
		defer cancel()
	}

	rec, err := newReceiverSession()
	if err != nil {
		return nil, err
	}
	defer rec.zero()

	coord, err := dialCoordinator(opts.Coordinator, opts.HTTPClient)
	if err != nil {
		return nil, err
	}
	defer coord.close()

	fingerprint, expiresAt, err := coord.hello(ctx, rec)
	if err != nil {
		return nil, err
	}

	qrURL, err := pageURL(coord.pageOrigin, rec.sc, rec.k)
	if err != nil {
		return nil, err
	}
	qrText, err := RenderTerminalQR(qrURL, isTerminalWriter(out))
	if err != nil {
		return nil, err
	}

	writeSessionPrompt(out, qrText, qrURL, fingerprint, expiresAt)

	payload, err := receivePayload(ctx, coord, rec, pollInterval)
	if err != nil {
		return nil, err
	}
	defer zeroBytes(payload.envelope)

	plain, err := OpenEnvelope(rec.k, rec.sessionHash, payload.envelope)
	if err != nil {
		return nil, err
	}
	if err := coord.ack(ctx, rec, payload.envelopeHash); err != nil {
		zeroBytes(plain)
		return nil, err
	}
	return plain, nil
}

func newReceiverSession() (*receiverSession, error) {
	sc, err := randomBytes(wireSpec.CapabilityBytes)
	if err != nil {
		return nil, err
	}
	k, err := randomBytes(vocabulary.Envelope.KeyBytes)
	if err != nil {
		zeroBytes(sc)
		return nil, err
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		zeroBytes(sc)
		zeroBytes(k)
		return nil, serverCode("bad_request", "entropy source failed")
	}
	sum := sha256.Sum256(sc)
	return &receiverSession{
		sc:          sc,
		k:           k,
		sessionHash: append([]byte(nil), sum[:]...),
		pub:         pub,
		priv:        priv,
	}, nil
}

func receivePayload(ctx context.Context, coord *coordinator, rec *receiverSession, pollInterval time.Duration) (*submittedPayload, error) {
	payload, wsErr := coord.awaitSubmittedWS(ctx, rec)
	if wsErr == nil {
		return payload, nil
	}
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	switch codeOfError(wsErr) {
	case "expired", "consumed", "session_not_found", "forbidden", "unauthorized":
		return nil, wsErr
	}

	// WebSocket failed or closed before delivery: fall back to /v1/sessions/wait polling.
	for {
		body, err := coord.waitOnce(ctx, rec)
		if err != nil {
			return nil, err
		}
		if body.State == "submitted" && body.Envelope != "" {
			return buildSubmittedPayload(body.Envelope, body.EnvelopeSHA256)
		}
		timer := time.NewTimer(pollInterval)
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil, ctx.Err()
		case <-timer.C:
		}
	}
}

func isTerminalWriter(w io.Writer) bool {
	f, ok := w.(*os.File)
	if !ok {
		return false
	}
	return term.IsTerminal(int(f.Fd()))
}

func writeSessionPrompt(out io.Writer, qrText, qrURL, fingerprint string, expiresAt int64) {
	_, _ = io.WriteString(out, "\nScan the QR code below with your phone to send a proxy node/YAML:\n\n")
	_, _ = io.WriteString(out, qrText)
	_, _ = fmt.Fprintf(out, "\nSession fingerprint: %s\n", fingerprint)
	if expiresAt > 0 {
		exp := time.UnixMilli(expiresAt).Local().Format("15:04:05")
		_, _ = fmt.Fprintf(out, "Expires at:          %s (one-time use)\n", exp)
	}
	_, _ = fmt.Fprintf(out, "Backup link:         %s\n\nWaiting for submission...\n", qrURL)
}
