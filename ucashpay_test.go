package ucashpay

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"strconv"
	"strings"
	"testing"
	"time"
)

// signedHeader builds an "X-Webhook-Signature" header (t=..,v1=..) identical to
// how the platform signs settlement webhooks, so VerifyWebhook is tested against
// a real, correctly-computed HMAC.
func signedHeader(t int64, secret, rawBody string) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(strconv.FormatInt(t, 10) + "." + rawBody))
	return "t=" + strconv.FormatInt(t, 10) + ",v1=" + hex.EncodeToString(mac.Sum(nil))
}

func TestNewNormalizesBaseURL(t *testing.T) {
	cases := []struct {
		name string
		in   string
		want string
	}{
		{"empty falls back to default", "", defaultBaseURL},
		{"trailing slash trimmed", "https://pay.u.cash/", "https://pay.u.cash"},
		{"multiple trailing slashes trimmed", "https://pay.u.cash///", "https://pay.u.cash"},
		{"admin entry point stripped", "https://pay.u.cash/admin.php", "https://pay.u.cash"},
		{"ajax entry point stripped", "https://pay.u.cash/ajax.php", "https://pay.u.cash"},
		{"api entry point stripped", "https://pay.u.cash/api.php", "https://pay.u.cash"},
		{"suffix strip is case-insensitive", "https://pay.u.cash/ADMIN.PHP", "https://pay.u.cash"},
		{"custom host preserved", "https://shop.example.com", "https://shop.example.com"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := New("st_abc", c.in).BaseURL; got != c.want {
				t.Fatalf("New(%q).BaseURL = %q, want %q", c.in, got, c.want)
			}
		})
	}
}

func TestNewPreservesTokenAndClient(t *testing.T) {
	c := New("st_tok_123", "")
	if c.CloudToken != "st_tok_123" {
		t.Fatalf("CloudToken = %q, want st_tok_123", c.CloudToken)
	}
	if c.HTTPClient == nil {
		t.Fatal("HTTPClient should be non-nil")
	}
}

func TestAbsInt64(t *testing.T) {
	cases := []struct{ in, want int64 }{
		{0, 0}, {5, 5}, {-5, 5}, {1 << 62, 1 << 62}, {-(1 << 62), 1 << 62},
	}
	for _, c := range cases {
		if got := absInt64(c.in); got != c.want {
			t.Fatalf("absInt64(%d) = %d, want %d", c.in, got, c.want)
		}
	}
}

func TestVerifyWebhook(t *testing.T) {
	const secret = "whsec_test_0123456789"
	now := time.Now().Unix()

	cases := []struct {
		name     string
		body     string
		header   string
		verified bool
		errSub   string // expected substring of Error (empty when verified)
	}{
		{
			name:     "valid signature",
			body:     `{"amount":10,"currency":"USD"}`,
			header:   signedHeader(now, secret, `{"amount":10,"currency":"USD"}`),
			verified: true,
		},
		{
			name:   "tampered body",
			body:   `{"amount":999}`,
			header: signedHeader(now, secret, `{"amount":10}`),
			errSub: "invalid HMAC signature",
		},
		{
			name:   "wrong signature value",
			body:   "x",
			header: "t=" + strconv.FormatInt(now, 10) + ",v1=deadbeef",
			errSub: "invalid HMAC signature",
		},
		{
			name:   "missing t",
			body:   "x",
			header: "v1=abc",
			errSub: "missing t or v1",
		},
		{
			name:   "missing v1",
			body:   "x",
			header: "t=123",
			errSub: "missing t or v1",
		},
		{
			name:   "bad timestamp",
			body:   "x",
			header: "t=notanumber,v1=abc",
			errSub: "bad timestamp",
		},
		{
			name:   "expired timestamp (outside 300s window)",
			body:   "x",
			header: signedHeader(now-600, secret, "x"),
			errSub: "timestamp expired",
		},
	}

	c := New("st_abc", "")
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res := c.VerifyWebhook(tc.body, tc.header, secret)
			if res.Verified != tc.verified {
				t.Fatalf("Verified = %v, want %v (error=%q)", res.Verified, tc.verified, res.Error)
			}
			if !tc.verified && !strings.Contains(res.Error, tc.errSub) {
				t.Fatalf("Error = %q, want it to contain %q", res.Error, tc.errSub)
			}
		})
	}
}
