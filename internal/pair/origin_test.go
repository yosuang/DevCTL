package pair

import (
	"strings"
	"testing"
)

func TestSignedOriginUsesURLHost(t *testing.T) {
	cases := []struct {
		raw        string
		origin     string
		pageOrigin string
	}{
		{raw: "https://Pair.Example.com", origin: "https://pair.example.com:443", pageOrigin: "https://pair.example.com"},
		{raw: "https://Pair.Example.com:8443", origin: "https://pair.example.com:8443", pageOrigin: "https://pair.example.com:8443"},
		{raw: "https://münchen.example", origin: "https://xn--mnchen-3ya.example:443", pageOrigin: "https://xn--mnchen-3ya.example"},
		{raw: "https://XN--MNCHEN-3YA.example", origin: "https://xn--mnchen-3ya.example:443", pageOrigin: "https://xn--mnchen-3ya.example"},
		{raw: "http://LocalHost:8787", origin: "http://localhost:8787", pageOrigin: "http://localhost:8787"},
		{raw: "http://127.0.0.1:80", origin: "http://127.0.0.1:80", pageOrigin: "http://127.0.0.1"},
	}
	for _, tc := range cases {
		t.Run(tc.raw, func(t *testing.T) {
			base, origin, pageOrigin, err := parseCoordinator(tc.raw)
			if err != nil || origin != tc.origin || pageOrigin != tc.pageOrigin || base.String() != origin {
				t.Fatalf("origin %q page %q base %v err %v", origin, pageOrigin, base, err)
			}
		})
	}
}

func TestSignedIPv6OriginUsesCompressedHost(t *testing.T) {
	cases := []struct {
		raw        string
		origin     string
		pageOrigin string
	}{
		{raw: "https://[2001:0db8::1]", origin: "https://[2001:db8::1]:443", pageOrigin: "https://[2001:db8::1]"},
		{raw: "https://[0:0:0:0:0:0:0:1]", origin: "https://[::1]:443", pageOrigin: "https://[::1]"},
		{raw: "http://[::1]:8787", origin: "http://[::1]:8787", pageOrigin: "http://[::1]:8787"},
	}
	for _, tc := range cases {
		t.Run(tc.raw, func(t *testing.T) {
			base, origin, pageOrigin, err := parseCoordinator(tc.raw)
			if err != nil || origin != tc.origin || pageOrigin != tc.pageOrigin || base.String() != origin {
				t.Fatalf("origin %q page %q base %v err %v", origin, pageOrigin, base, err)
			}
		})
	}
}

func TestParseCoordinator(t *testing.T) {
	cases := []struct {
		raw    string
		origin string
		ok     bool
	}{
		{raw: "http://127.0.0.1:8787", origin: "http://127.0.0.1:8787", ok: true},
		{raw: "http://localhost:8787/", origin: "http://localhost:8787", ok: true},
		{raw: "http://[::1]:8787", origin: "http://[::1]:8787", ok: true},
		{raw: "https://pair.example.invalid", origin: "https://pair.example.invalid:443", ok: true},
		{raw: "http://127.0.0.1:8787/v1", ok: false},
		{raw: "http://192.0.2.1:8787", ok: false},
		{raw: "http://localhost.example:8787", ok: false},
		{raw: "http://user:pass@127.0.0.1:8787", ok: false},
		{raw: "http://127.0.0.1:8787?ticket=1", ok: false},
		{raw: "http://127.0.0.1:8787#sc=1", ok: false},
		{raw: "", ok: false},
		{raw: "https://", ok: false},
	}
	for _, tc := range cases {
		t.Run(tc.raw, func(t *testing.T) {
			_, origin, _, err := parseCoordinator(tc.raw)
			if tc.ok {
				if err != nil || origin != tc.origin {
					t.Fatalf("origin %q err %v", origin, err)
				}
				return
			}
			if err == nil || codeOfError(err) != "bad_request" {
				t.Fatalf("err %v", err)
			}
			if !strings.Contains(err.Error(), "coordinator url is not allowed") {
				t.Fatalf("text %q", err.Error())
			}
		})
	}
}
