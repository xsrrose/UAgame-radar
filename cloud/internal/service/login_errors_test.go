package service

import (
	"bytes"
	"context"
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

const loginErrorSentinel = "SENTINEL-PRIVATE-CARD-AND-TOKEN-DO-NOT-RETURN"

func assertPublicLoginError(t *testing.T, err error, wantStatus int, wantCode string) {
	t.Helper()
	status, result := PublicLoginError(err)
	if status != wantStatus || result.Code != wantCode || result.Message == "" {
		t.Fatalf("unexpected public classification: status=%d code=%s", status, result.Code)
	}
	body, marshalErr := json.Marshal(result)
	if marshalErr != nil {
		t.Fatal("public error JSON failed")
	}
	if bytes.Contains(body, []byte(loginErrorSentinel)) {
		t.Fatal("public error leaked provider text")
	}
	var fields map[string]string
	if json.Unmarshal(body, &fields) != nil || len(fields) != 2 || fields["code"] != wantCode || fields["message"] == "" {
		t.Fatal("public error must contain exactly code and message")
	}
}

func TestPublicLoginErrorClassifications(t *testing.T) {
	for _, item := range []struct{ vendor, public string }{
		{"DEVICE_MISMATCH", "device_mismatch"},
		{"ORIGINAL_DEVICE_UNBIND_REQUIRED", "original_device_unbind_required"},
		{"CREDENTIAL_NOT_FOUND", "card_invalid"},
		{"CREDENTIAL_EXPIRED", "card_expired"},
		{"CREDENTIAL_DISABLED", "card_disabled"},
		{"CREDENTIAL_NOT_ACTIVATED", "card_not_activated"},
		{"SESSION_LIMIT_EXCEEDED", "session_limit"},
		{"CONCURRENT_LOGIN_DENIED", "session_limit"},
		{"VERSION_REJECTED", "version_rejected"},
	} {
		t.Run(item.vendor, func(t *testing.T) {
			business := &netVerBusinessError{Code: item.vendor, Message: loginErrorSentinel}
			for _, err := range []error{business, fmt.Errorf("%w: %w", ErrRejected, business),
				fmt.Errorf("internal %s: %w", loginErrorSentinel, business)} {
				assertPublicLoginError(t, err, http.StatusUnauthorized, item.public)
			}
			if strings.Contains(business.Error(), loginErrorSentinel) {
				t.Fatal("typed business error leaks vendor message into diagnostics")
			}
		})
	}
}

func TestPublicLoginErrorUnavailableAndGenericRejection(t *testing.T) {
	for _, err := range []error{
		nil, context.DeadlineExceeded, context.Canceled, errors.New(loginErrorSentinel),
		&netVerBusinessError{Code: loginErrorSentinel, Message: loginErrorSentinel},
		&netVerBusinessError{Code: "SESSION_ADMISSION_BUSY", Message: loginErrorSentinel},
		&netVerBusinessError{Code: "SOFTWARE_DISABLED", Message: loginErrorSentinel},
		errors.Join(ErrRejected, &netVerBusinessError{Code: loginErrorSentinel, Message: loginErrorSentinel}),
	} {
		assertPublicLoginError(t, err, http.StatusServiceUnavailable, "validation_unavailable")
	}
	assertPublicLoginError(t, ErrRejected, http.StatusUnauthorized, "card_invalid")
	assertPublicLoginError(t, fmt.Errorf("%s: %w", loginErrorSentinel, ErrRejected), http.StatusUnauthorized, "card_invalid")
	unknown := &netVerBusinessError{Code: loginErrorSentinel, Message: loginErrorSentinel}
	if strings.Contains(fmt.Sprint(unknown), loginErrorSentinel) {
		t.Fatal("unknown vendor code leaks into diagnostics")
	}
}

type loginErrorRoundTrip func(*http.Request) (*http.Response, error)

func (f loginErrorRoundTrip) RoundTrip(request *http.Request) (*http.Response, error) {
	return f(request)
}

// Exercise Verify through its real authenticated response parser. The fixture
// signs and encrypts synthetic replies in memory; it never uses a real service.
func loginErrorProvider(t *testing.T, reply netVerReply) (*NetVerProvider, *[]string) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal("failed to create local signing fixture")
	}
	paths := []string{}
	provider := &NetVerProvider{host: "https://netver.invalid", keyID: "fixture-key", appKey: "fixture-app", clientVersion: "fixture-version",
		publicKey: &key.PublicKey, sessions: map[string]*netVerSession{},
		protocol: netVerProtocol{ProtocolVersion: "2", Algorithm: netVerAlgorithm, SignatureAlgorithm: netVerSignatureAlgorithm}}
	provider.client = &http.Client{Transport: loginErrorRoundTrip(func(request *http.Request) (*http.Response, error) {
		paths = append(paths, request.URL.Path)
		var sent netVerEnvelope
		if err := json.NewDecoder(request.Body).Decode(&sent); err != nil {
			return nil, err
		}
		wrappedKey, err := base64.StdEncoding.DecodeString(sent.EncryptedKey)
		if err != nil {
			return nil, err
		}
		aesKey, err := rsa.DecryptOAEP(sha256.New(), rand.Reader, key, wrappedKey, nil)
		if err != nil {
			return nil, err
		}
		block, err := aes.NewCipher(aesKey)
		if err != nil {
			return nil, err
		}
		gcm, err := cipher.NewGCM(block)
		if err != nil {
			return nil, err
		}
		digestText := strings.Join([]string{"netver:v2:request", sent.ProtocolVersion, sent.Algorithm, sent.KeyID, sent.AppKey,
			fmt.Sprint(sent.Timestamp), sent.Nonce, sent.EncryptedKey, sent.IV, sent.Ciphertext, sent.Tag}, "\n")
		digest := sha256.Sum256([]byte(digestText))
		response := netVerEnvelope{ProtocolVersion: sent.ProtocolVersion, Algorithm: sent.Algorithm,
			SignatureAlgorithm: netVerSignatureAlgorithm, KeyID: sent.KeyID, Nonce: sent.Nonce,
			RequestDigest: base64.RawURLEncoding.EncodeToString(digest[:]), ServerTimestamp: time.Now().Unix(), ServerTime: time.Now().UTC().Format(time.RFC3339)}
		iv := make([]byte, gcm.NonceSize())
		if _, err = rand.Read(iv); err != nil {
			return nil, err
		}
		aad := []byte(fmt.Sprintf("response-v2|%s|%s|%s|%s|%d|%s|%s|%d|%s", response.ProtocolVersion, response.Algorithm,
			response.KeyID, sent.AppKey, sent.Timestamp, response.Nonce, response.RequestDigest, response.ServerTimestamp, response.SignatureAlgorithm))
		plain, err := json.Marshal(reply)
		if err != nil {
			return nil, err
		}
		sealed := gcm.Seal(nil, iv, plain, aad)
		response.IV = base64.StdEncoding.EncodeToString(iv)
		response.Ciphertext = base64.StdEncoding.EncodeToString(sealed[:len(sealed)-gcm.Overhead()])
		response.Tag = base64.StdEncoding.EncodeToString(sealed[len(sealed)-gcm.Overhead():])
		signatureText := strings.Join([]string{"netver:v2:response-signature", response.ProtocolVersion, response.Algorithm,
			response.SignatureAlgorithm, response.KeyID, sent.AppKey, fmt.Sprint(sent.Timestamp), response.Nonce,
			response.RequestDigest, response.ServerTime, fmt.Sprint(response.ServerTimestamp), response.IV, response.Ciphertext, response.Tag}, "\n")
		signatureHash := sha256.Sum256([]byte(signatureText))
		signature, err := rsa.SignPSS(rand.Reader, key, crypto.SHA256, signatureHash[:], nil)
		if err != nil {
			return nil, err
		}
		response.Signature = base64.StdEncoding.EncodeToString(signature)
		body, err := json.Marshal(response)
		if err != nil {
			return nil, err
		}
		return &http.Response{StatusCode: http.StatusOK, Header: make(http.Header), Body: io.NopCloser(bytes.NewReader(body))}, nil
	})}
	return provider, &paths
}

func TestNetVerVerifyPreservesRejectionType(t *testing.T) {
	for _, heartbeat := range []bool{false, true} {
		name := "login"
		if heartbeat {
			name = "heartbeat"
		}
		t.Run(name, func(t *testing.T) {
			provider, paths := loginErrorProvider(t, netVerReply{Code: "DEVICE_MISMATCH", Message: loginErrorSentinel})
			cardID := hash("synthetic-card")
			if heartbeat {
				provider.sessions[cardID] = &netVerSession{token: "synthetic-session", license: License{ID: "fixture", Expires: time.Now().Add(time.Hour)}}
			}
			_, err := provider.Verify(context.Background(), "synthetic-card")
			var business *netVerBusinessError
			if !errors.Is(err, ErrRejected) || !errors.As(err, &business) || business.Code != "DEVICE_MISMATCH" {
				t.Fatal("Verify lost either the rejection sentinel or the typed provider error")
			}
			if strings.Contains(err.Error(), loginErrorSentinel) {
				t.Fatal("Verify error leaks the provider message")
			}
			assertPublicLoginError(t, err, http.StatusUnauthorized, "device_mismatch")
			if len(*paths) != 1 || (*paths)[0] != "/api/v2/verification/card/"+name {
				t.Fatal("unexpected login/heartbeat request path")
			}
			if provider.sessions[cardID].token != "" {
				t.Fatal("rejected session token was retained")
			}
		})
	}
}

func TestNetVerVerifyPreservesExpiredLicenseType(t *testing.T) {
	for _, heartbeat := range []bool{false, true} {
		name := "login"
		if heartbeat {
			name = "heartbeat"
		}
		t.Run(name, func(t *testing.T) {
			expired := time.Now().Add(-time.Hour).UnixMilli()
			provider, _ := loginErrorProvider(t, netVerReply{Code: "SUCCESS", SessionToken: "synthetic-new-session", CredentialExpiresAtTimestamp: &expired})
			cardID := hash("synthetic-card")
			if heartbeat {
				provider.sessions[cardID] = &netVerSession{token: "synthetic-session", license: License{ID: "fixture", Expires: time.Now().Add(time.Hour)}}
			}
			_, err := provider.Verify(context.Background(), "synthetic-card")
			if !errors.Is(err, ErrRejected) {
				t.Fatal("expired verified response lost its rejection classification")
			}
			assertPublicLoginError(t, err, http.StatusUnauthorized, "card_expired")
			if provider.sessions[cardID].token != "" {
				t.Fatal("expired session token was retained")
			}
		})
	}
}

func TestNetVerUnknownBusinessErrorIsUnavailable(t *testing.T) {
	provider, _ := loginErrorProvider(t, netVerReply{Code: loginErrorSentinel, Message: loginErrorSentinel})
	_, err := provider.Verify(context.Background(), "synthetic-card")
	if err == nil || errors.Is(err, ErrRejected) || strings.Contains(err.Error(), loginErrorSentinel) {
		t.Fatal("unknown vendor response was rejected or leaked provider text")
	}
	assertPublicLoginError(t, err, http.StatusServiceUnavailable, "validation_unavailable")
}
