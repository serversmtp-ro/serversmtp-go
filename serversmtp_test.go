package serversmtp

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestSendAndWebhookVerification(t *testing.T) {
	var gotKey, gotAuth string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		gotKey = r.Header.Get("Idempotency-Key")
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/v1/send":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id": "ses-1", "requestId": "req-1", "status": "sent", "accepted": []string{"delivered@serversmtp.ro"},
			})
		case "/v1/sms/send":
			_ = json.NewEncoder(w).Encode(map[string]any{"id": "sms-1", "status": "sent", "credits": 1})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	client := NewClient("em_live_testkey", WithBaseURL(srv.URL))
	resp, err := client.Send(context.Background(), EmailRequest{
		From:    "onboarding@serversmtp.ro",
		To:      []string{"delivered@serversmtp.ro"},
		Subject: "Test Go SDK",
		Text:    "Salut din Go!",
	}, "")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if resp.Status != "sent" || resp.IdempotencyKey == "" || gotKey != resp.IdempotencyKey {
		t.Fatalf("unexpected send response: %+v", resp)
	}
	if gotAuth != "Bearer em_live_testkey" {
		t.Fatalf("unexpected auth header: %s", gotAuth)
	}

	smsResp, err := client.SendSMS(context.Background(), SMSRequest{To: "+40722123456", Text: "Cod: 1234"}, "sms-idem-1")
	if err != nil || smsResp.Status != "sent" {
		t.Fatalf("unexpected sms response: %v %+v", err, smsResp)
	}

	secret := "whsec_unit_test_secret"
	body := []byte(`{"type":"email.delivered"}`)
	ts := "1732680000"
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(ts + "." + string(body)))
	sig := "v1=" + hex.EncodeToString(mac.Sum(nil))
	if !VerifyWebhookSignature(body, ts, sig, secret) {
		t.Fatal("expected valid webhook signature")
	}
	if VerifyWebhookSignature(body, ts, "v1=deadbeef", secret) {
		t.Fatal("expected tampered signature to fail")
	}
}
