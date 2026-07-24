// Package ucashpay is a zero-dependency Go client for U.CASH Pay.
// Create crypto + card checkouts and verify settlement webhooks. Non-custodial.
package ucashpay

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const defaultBaseURL = "https://pay.u.cash"

var baseURLSuffix = regexp.MustCompile(`(?i)/(admin|ajax|api)\.php$`)

// Client makes calls to a U.CASH Pay store.
type Client struct {
	CloudToken string
	BaseURL    string
	HTTPClient *http.Client
}

// New returns a client bound to a store's publishable Cloud Token.
func New(cloudToken, baseURL string) *Client {
	if baseURL == "" {
		baseURL = defaultBaseURL
	}
	baseURL = strings.TrimRight(baseURL, "/")
	baseURL = baseURLSuffix.ReplaceAllString(baseURL, "")
	if baseURL == "" {
		baseURL = defaultBaseURL
	}
	return &Client{
		CloudToken: cloudToken,
		BaseURL:    baseURL,
		HTTPClient: &http.Client{Timeout: 25 * time.Second},
	}
}

// CheckoutResult is returned by CreateCheckout.
type CheckoutResult struct {
	OK            bool
	PaymentURL    string
	TransactionID int64
	Message       string
}

// CreateCheckout creates a hosted U.CASH Pay checkout (idempotent per externalReference).
func (c *Client) CreateCheckout(amount, currency, externalRef, title, redirectURL string) (*CheckoutResult, error) {
	form := url.Values{}
	form.Set("function", "create-transaction")
	form.Set("amount", amount)
	form.Set("currency_code", currency)
	form.Set("cryptocurrency_code", "")
	form.Set("external_reference", externalRef)
	form.Set("title", title)
	form.Set("redirect", redirectURL)
	form.Set("cloud", c.CloudToken)
	form.Set("idempotent", "1")

	body, err := c.post("/payment/ajax.php", form)
	if err != nil {
		return nil, err
	}
	var resp struct {
		Success  bool            `json:"success"`
		Response json.RawMessage `json:"response"`
		Message  string          `json:"message"`
	}
	if err := json.Unmarshal(body, &resp); err != nil {
		return nil, err
	}
	res := &CheckoutResult{OK: resp.Success, Message: resp.Message}
	var arr []json.RawMessage
	if json.Unmarshal(resp.Response, &arr) == nil {
		for _, raw := range arr {
			if res.PaymentURL == "" {
				var s string
				if json.Unmarshal(raw, &s) == nil {
					low := strings.ToLower(s)
					if strings.HasPrefix(low, "http://") || strings.HasPrefix(low, "https://") {
						res.PaymentURL = s
					}
				}
			}
			if res.TransactionID == 0 {
				var n int64
				if json.Unmarshal(raw, &n) == nil && n > 0 {
					res.TransactionID = n
				} else {
					var sn string
					if json.Unmarshal(raw, &sn) == nil {
						if v, e := strconv.ParseInt(sn, 10, 64); e == nil && v > 0 {
							res.TransactionID = v
						}
					}
				}
			}
		}
	}
	return res, nil
}

// VerifyResult is returned by VerifyWebhook.
type VerifyResult struct {
	Verified bool
	Error    string
}

// VerifyWebhook verifies an X-Webhook-Signature (t=..,v1=..): HMAC-SHA256 over t.rawBody, 300s window.
func (c *Client) VerifyWebhook(rawBody, sigHeader, secret string) *VerifyResult {
	parts := map[string]string{}
	for _, chunk := range strings.Split(sigHeader, ",") {
		kv := strings.SplitN(chunk, "=", 2)
		if len(kv) == 2 {
			parts[strings.TrimSpace(kv[0])] = strings.TrimSpace(kv[1])
		}
	}
	if parts["t"] == "" || parts["v1"] == "" {
		return &VerifyResult{false, "missing t or v1"}
	}
	ts, err := strconv.ParseInt(parts["t"], 10, 64)
	if err != nil {
		return &VerifyResult{false, "bad timestamp"}
	}
	if absInt64(time.Now().Unix()-ts) > 300 {
		return &VerifyResult{false, "timestamp expired (>300s)"}
	}
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(parts["t"] + "." + rawBody))
	expected := hex.EncodeToString(mac.Sum(nil))
	if subtle.ConstantTimeCompare([]byte(expected), []byte(parts["v1"])) == 1 {
		return &VerifyResult{true, ""}
	}
	return &VerifyResult{false, "invalid HMAC signature"}
}

func (c *Client) post(path string, form url.Values) ([]byte, error) {
	req, err := http.NewRequest(http.MethodPost, c.BaseURL+path, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := c.HTTPClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	return io.ReadAll(resp.Body)
}

func absInt64(n int64) int64 {
	if n < 0 {
		return -n
	}
	return n
}
