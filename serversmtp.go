// Package serversmtp provides the official Go client for the ServerSMTP HTTP API (https://api.serversmtp.ro).
package serversmtp

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const (
	DefaultBaseURL = "https://api.serversmtp.ro"
	Version        = "0.2.0"
)

type Option func(*Client)

type Client struct {
	apiKey     string
	baseURL    string
	httpClient *http.Client
}

func NewClient(apiKey string, opts ...Option) *Client {
	c := &Client{
		apiKey:  strings.TrimSpace(apiKey),
		baseURL: DefaultBaseURL,
		httpClient: &http.Client{
			Timeout: 15 * time.Second,
		},
	}
	for _, opt := range opts {
		opt(c)
	}
	return c
}

func WithBaseURL(baseURL string) Option {
	return func(c *Client) {
		c.baseURL = strings.TrimRight(baseURL, "/")
	}
}

func WithHTTPClient(hc *http.Client) Option {
	return func(c *Client) {
		if hc != nil {
			c.httpClient = hc
		}
	}
}

type APIError struct {
	StatusCode int      `json:"-"`
	Message    string   `json:"message"`
	RequestID  string   `json:"requestId,omitempty"`
	Fields     []string `json:"fields,omitempty"`
}

func (e *APIError) Error() string {
	if e.RequestID != "" {
		return fmt.Sprintf("serversmtp (%d, requestId=%s): %s", e.StatusCode, e.RequestID, e.Message)
	}
	return fmt.Sprintf("serversmtp (%d): %s", e.StatusCode, e.Message)
}

type Attachment struct {
	Filename    string `json:"filename"`
	Content     string `json:"content"`
	ContentType string `json:"contentType,omitempty"`
}

type Tag struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

type EmailRequest struct {
	From        string            `json:"from"`
	To          []string          `json:"to"`
	Cc          []string          `json:"cc,omitempty"`
	Bcc         []string          `json:"bcc,omitempty"`
	ReplyTo     string            `json:"replyTo,omitempty"`
	Subject     string            `json:"subject,omitempty"`
	HTML        string            `json:"html,omitempty"`
	Text        string            `json:"text,omitempty"`
	TemplateID  string            `json:"template_id,omitempty"`
	Variables   map[string]any    `json:"variables,omitempty"`
	Headers     map[string]string `json:"headers,omitempty"`
	Tags        []Tag             `json:"tags,omitempty"`
	Attachments []Attachment      `json:"attachments,omitempty"`
}

type SendResponse struct {
	ID             string   `json:"id"`
	RequestID      string   `json:"requestId"`
	Status         string   `json:"status"`
	Accepted       []string `json:"accepted"`
	Suppressed     []string `json:"suppressed"`
	Reused         bool     `json:"reused"`
	IdempotencyKey string   `json:"-"`
}

type BatchResponse struct {
	Results        []map[string]any `json:"results"`
	IdempotencyKey string           `json:"-"`
}

type ScheduledEmailRequest struct {
	EmailRequest
	SendAt string `json:"sendAt"`
}

type ScheduledJob struct {
	ID             string `json:"id"`
	Status         string `json:"status"`
	SendAt         string `json:"sendAt"`
	IdempotencyKey string `json:"-"`
}

type SMSRequest struct {
	To             string `json:"to"`
	Text           string `json:"text"`
	SenderID       string `json:"sender_id,omitempty"`
	KeepDiacritics bool   `json:"keep_diacritics,omitempty"`
}

type SMSResponse struct {
	ID             string `json:"id"`
	Status         string `json:"status"`
	Credits        int    `json:"credits,omitempty"`
	IdempotencyKey string `json:"-"`
}

type EventRequest struct {
	Event string         `json:"event"`
	Email string         `json:"email"`
	Phone string         `json:"phone,omitempty"`
	Data  map[string]any `json:"data,omitempty"`
}

type EventResponse struct {
	Started int `json:"started"`
}

func newIdempotencyKey() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

func (c *Client) doJSON(ctx context.Context, method, path, idemKey string, reqBody, out any) (string, error) {
	var bodyReader io.Reader
	if reqBody != nil {
		raw, err := json.Marshal(reqBody)
		if err != nil {
			return "", err
		}
		bodyReader = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.baseURL+path, bodyReader)
	if err != nil {
		return "", err
	}
	req.Header.Set("Authorization", "Bearer "+c.apiKey)
	req.Header.Set("User-Agent", "serversmtp-go/"+Version)
	if reqBody != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	usedKey := idemKey
	if method == http.MethodPost && (path == "/v1/send" || path == "/v1/send/batch" || path == "/v1/send/scheduled" || path == "/v1/sms/send") {
		if usedKey == "" {
			usedKey = newIdempotencyKey()
		}
		req.Header.Set("Idempotency-Key", usedKey)
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return usedKey, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	if err != nil {
		return usedKey, err
	}
	if resp.StatusCode >= 400 {
		apiErr := &APIError{StatusCode: resp.StatusCode, Message: http.StatusText(resp.StatusCode)}
		_ = json.Unmarshal(data, apiErr)
		return usedKey, apiErr
	}
	if out != nil && len(data) > 0 {
		if err := json.Unmarshal(data, out); err != nil {
			return usedKey, err
		}
	}
	return usedKey, nil
}

func (c *Client) Send(ctx context.Context, req EmailRequest, idempotencyKey string) (*SendResponse, error) {
	var out SendResponse
	key, err := c.doJSON(ctx, http.MethodPost, "/v1/send", idempotencyKey, req, &out)
	if err != nil {
		return nil, err
	}
	out.IdempotencyKey = key
	return &out, nil
}

func (c *Client) SendBatch(ctx context.Context, messages []EmailRequest, idempotencyKey string) (*BatchResponse, error) {
	var out BatchResponse
	key, err := c.doJSON(ctx, http.MethodPost, "/v1/send/batch", idempotencyKey, map[string]any{"messages": messages}, &out)
	if err != nil {
		return nil, err
	}
	out.IdempotencyKey = key
	return &out, nil
}

func (c *Client) Schedule(ctx context.Context, req ScheduledEmailRequest, idempotencyKey string) (*ScheduledJob, error) {
	var out ScheduledJob
	key, err := c.doJSON(ctx, http.MethodPost, "/v1/send/scheduled", idempotencyKey, req, &out)
	if err != nil {
		return nil, err
	}
	out.IdempotencyKey = key
	return &out, nil
}

func (c *Client) SendSMS(ctx context.Context, req SMSRequest, idempotencyKey string) (*SMSResponse, error) {
	var out SMSResponse
	key, err := c.doJSON(ctx, http.MethodPost, "/v1/sms/send", idempotencyKey, req, &out)
	if err != nil {
		return nil, err
	}
	out.IdempotencyKey = key
	return &out, nil
}

func (c *Client) TriggerEvent(ctx context.Context, req EventRequest) (*EventResponse, error) {
	var out EventResponse
	_, err := c.doJSON(ctx, http.MethodPost, "/v1/events", "", req, &out)
	if err != nil {
		return nil, err
	}
	return &out, nil
}

func (c *Client) ValidateEmail(ctx context.Context, email string) (map[string]any, error) {
	var out map[string]any
	_, err := c.doJSON(ctx, http.MethodPost, "/v1/validate", "", map[string]any{"email": email}, &out)
	return out, err
}

func (c *Client) ListTemplates(ctx context.Context) (map[string]any, error) {
	var out map[string]any
	_, err := c.doJSON(ctx, http.MethodGet, "/v1/templates", "", nil, &out)
	return out, err
}

func (c *Client) GetTemplate(ctx context.Context, id string) (map[string]any, error) {
	var out map[string]any
	_, err := c.doJSON(ctx, http.MethodGet, "/v1/templates/"+url.PathEscape(id), "", nil, &out)
	return out, err
}

func (c *Client) CreateTemplate(ctx context.Context, payload map[string]any) (map[string]any, error) {
	var out map[string]any
	_, err := c.doJSON(ctx, http.MethodPost, "/v1/templates", "", payload, &out)
	return out, err
}

func (c *Client) UpdateTemplate(ctx context.Context, id string, payload map[string]any) (map[string]any, error) {
	var out map[string]any
	_, err := c.doJSON(ctx, http.MethodPatch, "/v1/templates/"+url.PathEscape(id), "", payload, &out)
	return out, err
}

func (c *Client) DeleteTemplate(ctx context.Context, id string) (map[string]any, error) {
	var out map[string]any
	_, err := c.doJSON(ctx, http.MethodDelete, "/v1/templates/"+url.PathEscape(id), "", nil, &out)
	return out, err
}

func (c *Client) ListTopics(ctx context.Context) (map[string]any, error) {
	var out map[string]any
	_, err := c.doJSON(ctx, http.MethodGet, "/v1/topics", "", nil, &out)
	return out, err
}

func (c *Client) CreateTopic(ctx context.Context, payload map[string]any) (map[string]any, error) {
	var out map[string]any
	_, err := c.doJSON(ctx, http.MethodPost, "/v1/topics", "", payload, &out)
	return out, err
}

func (c *Client) UpdateTopic(ctx context.Context, id string, payload map[string]any) (map[string]any, error) {
	var out map[string]any
	_, err := c.doJSON(ctx, http.MethodPatch, "/v1/topics/"+url.PathEscape(id), "", payload, &out)
	return out, err
}

func (c *Client) DeleteTopic(ctx context.Context, id string) (map[string]any, error) {
	var out map[string]any
	_, err := c.doJSON(ctx, http.MethodDelete, "/v1/topics/"+url.PathEscape(id), "", nil, &out)
	return out, err
}

func (c *Client) ListSuppressions(ctx context.Context) (map[string]any, error) {
	var out map[string]any
	_, err := c.doJSON(ctx, http.MethodGet, "/v1/suppressions", "", nil, &out)
	return out, err
}

func (c *Client) AddSuppression(ctx context.Context, email, reason string) (map[string]any, error) {
	var out map[string]any
	payload := map[string]any{"email": email}
	if reason != "" {
		payload["reason"] = reason
	}
	_, err := c.doJSON(ctx, http.MethodPost, "/v1/suppressions", "", payload, &out)
	return out, err
}

func (c *Client) DeleteSuppression(ctx context.Context, email string) (map[string]any, error) {
	var out map[string]any
	_, err := c.doJSON(ctx, http.MethodDelete, "/v1/suppressions/"+url.PathEscape(email), "", nil, &out)
	return out, err
}

func (c *Client) ListCampaigns(ctx context.Context) (map[string]any, error) {
	var out map[string]any
	_, err := c.doJSON(ctx, http.MethodGet, "/v1/campaigns", "", nil, &out)
	return out, err
}

func (c *Client) CreateCampaign(ctx context.Context, payload map[string]any) (map[string]any, error) {
	var out map[string]any
	_, err := c.doJSON(ctx, http.MethodPost, "/v1/campaigns", "", payload, &out)
	return out, err
}

func (c *Client) SendCampaign(ctx context.Context, id string) (map[string]any, error) {
	var out map[string]any
	_, err := c.doJSON(ctx, http.MethodPost, "/v1/campaigns/"+url.PathEscape(id)+"/send", "", map[string]any{}, &out)
	return out, err
}

func (c *Client) ListWebhooks(ctx context.Context) (map[string]any, error) {
	var out map[string]any
	_, err := c.doJSON(ctx, http.MethodGet, "/v1/webhooks", "", nil, &out)
	return out, err
}

func (c *Client) CreateWebhook(ctx context.Context, payload map[string]any) (map[string]any, error) {
	var out map[string]any
	_, err := c.doJSON(ctx, http.MethodPost, "/v1/webhooks", "", payload, &out)
	return out, err
}

func (c *Client) DeleteWebhook(ctx context.Context, id string) (map[string]any, error) {
	var out map[string]any
	_, err := c.doJSON(ctx, http.MethodDelete, "/v1/webhooks/"+url.PathEscape(id), "", nil, &out)
	return out, err
}

func (c *Client) ListWebhookEvents(ctx context.Context) (map[string]any, error) {
	var out map[string]any
	_, err := c.doJSON(ctx, http.MethodGet, "/v1/webhooks/events", "", nil, &out)
	return out, err
}

func (c *Client) ReplayWebhookEvent(ctx context.Context, eventID string) (map[string]any, error) {
	var out map[string]any
	_, err := c.doJSON(ctx, http.MethodPost, "/v1/webhooks/events/"+url.PathEscape(eventID)+"/replay", "", map[string]any{}, &out)
	return out, err
}

func (c *Client) ListDomains(ctx context.Context) (map[string]any, error) {
	var out map[string]any
	_, err := c.doJSON(ctx, http.MethodGet, "/v1/domains", "", nil, &out)
	return out, err
}

func (c *Client) GetDomain(ctx context.Context, id string) (map[string]any, error) {
	var out map[string]any
	_, err := c.doJSON(ctx, http.MethodGet, "/v1/domains/"+url.PathEscape(id), "", nil, &out)
	return out, err
}

// VerifyWebhookSignature validates X-ServerSMTP-Timestamp and X-ServerSMTP-Signature ("v1=<hex>") in constant time.
func VerifyWebhookSignature(payload []byte, timestampHeader, signatureHeader, secret string) bool {
	if timestampHeader == "" || !strings.HasPrefix(signatureHeader, "v1=") || secret == "" {
		return false
	}
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(timestampHeader))
	mac.Write([]byte("."))
	mac.Write(payload)
	expected := mac.Sum(nil)
	got, err := hex.DecodeString(strings.TrimPrefix(signatureHeader, "v1="))
	if err != nil {
		return false
	}
	return hmac.Equal(expected, got)
}
