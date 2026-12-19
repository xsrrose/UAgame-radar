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
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

const (
	netVerAlgorithm          = "RSA-OAEP-256+A256GCM"
	netVerSignatureAlgorithm = "RSA-PSS-SHA256"
)

type netVerProtocol struct {
	ProtocolVersion       string `json:"protocolVersion"`
	Algorithm             string `json:"algorithm"`
	SignatureAlgorithm    string `json:"signatureAlgorithm"`
	TimestampWindowSecond int    `json:"timestampWindowSeconds"`
}

type netVerEnvelope struct {
	ProtocolVersion    string `json:"protocolVersion"`
	Algorithm          string `json:"algorithm"`
	SignatureAlgorithm string `json:"signatureAlgorithm,omitempty"`
	KeyID              string `json:"keyId"`
	AppKey             string `json:"appKey,omitempty"`
	Timestamp          int64  `json:"timestamp,omitempty"`
	Nonce              string `json:"nonce"`
	EncryptedKey       string `json:"encryptedKey,omitempty"`
	RequestDigest      string `json:"requestDigest,omitempty"`
	ServerTime         string `json:"serverTime,omitempty"`
	ServerTimestamp    int64  `json:"serverTimestamp,omitempty"`
	IV                 string `json:"iv"`
	Ciphertext         string `json:"ciphertext"`
	Tag                string `json:"tag"`
	Signature          string `json:"signature,omitempty"`
}

type netVerReply struct {
	Code                         string `json:"code"`
	Message                      string `json:"message"`
	TraceID                      string `json:"traceId"`
	SessionToken                 string `json:"sessionToken"`
	ExpiresAtTimestamp           *int64 `json:"expiresAtTimestamp"`
	CredentialExpiresAtTimestamp *int64 `json:"credentialExpiresAtTimestamp"`
}

type netVerBusinessError struct {
	Code    string
	Message string
}

func (e *netVerBusinessError) Error() string {
	// Vendor text and unknown codes are untrusted and may include credentials.
	// Keep the typed error for classification without putting that text in logs.
	if netVerCredentialRejected(e) || netVerSessionRetryable(e.Code) {
		return "netver business error: " + e.Code
	}
	return "netver business error: unrecognized"
}

type netVerSession struct {
	mu          sync.Mutex
	token       string
	license     License
	lastChecked time.Time
}

// NetVerProvider implements the signed NetVer V2 time-card protocol. A card's
// vendor session is shared by all local viewer/capture sessions to avoid
// consuming concurrent-login capacity on every status poll.
type NetVerProvider struct {
	host          string
	keyID         string
	appKey        string
	clientVersion string
	publicKey     *rsa.PublicKey
	client        *http.Client

	protocolMu sync.Mutex
	protocol   netVerProtocol
	sessionsMu sync.Mutex
	sessions   map[string]*netVerSession
}

func NewNetVerProvider(host, keyID, appKey, clientVersion string, publicPEM []byte, client *http.Client) (*NetVerProvider, error) {
	host = strings.TrimRight(strings.TrimSpace(host), "/")
	u, err := url.Parse(host)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil {
		return nil, errors.New("netver host must be HTTPS")
	}
	if keyID == "" || appKey == "" || clientVersion == "" {
		return nil, errors.New("netver keyId, appKey and client version are required")
	}
	block, _ := pem.Decode(publicPEM)
	if block == nil {
		return nil, errors.New("invalid NetVer public key PEM")
	}
	var pub *rsa.PublicKey
	if block.Type == "RSA PUBLIC KEY" {
		pub, err = x509.ParsePKCS1PublicKey(block.Bytes)
	} else {
		var parsed any
		parsed, err = x509.ParsePKIXPublicKey(block.Bytes)
		if err == nil {
			var ok bool
			pub, ok = parsed.(*rsa.PublicKey)
			if !ok {
				err = errors.New("NetVer key is not RSA")
			}
		}
	}
	if err != nil || pub == nil || pub.N.BitLen() < 2048 {
		return nil, errors.New("invalid NetVer RSA public key")
	}
	if client == nil {
		client = &http.Client{Timeout: 10 * time.Second}
	}
	return &NetVerProvider{host: host, keyID: keyID, appKey: appKey, clientVersion: clientVersion, publicKey: pub, client: client, sessions: map[string]*netVerSession{}}, nil
}

func (p *NetVerProvider) Verify(ctx context.Context, card string) (License, error) {
	cardID := hash(card)
	p.sessionsMu.Lock()
	s := p.sessions[cardID]
	if s == nil {
		s = &netVerSession{}
		p.sessions[cardID] = s
	}
	p.sessionsMu.Unlock()

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.token != "" && time.Since(s.lastChecked) < 10*time.Second && s.license.Expires.After(time.Now()) {
		return s.license, nil
	}
	deviceCode := "arena-radar-" + cardID[:32]
	if s.token != "" {
		reply, err := p.call(ctx, "/api/v2/verification/card/heartbeat", map[string]any{"sessionToken": s.token, "deviceCode": deviceCode})
		if err == nil {
			license, e := netVerLicense(cardID, reply)
			if e != nil {
				if errors.Is(e, ErrRejected) {
					s.token = ""
				}
				return License{}, e
			}
			if reply.SessionToken == "" {
				return License{}, errors.New("invalid NetVer heartbeat response")
			}
			s.token, s.license, s.lastChecked = reply.SessionToken, license, time.Now()
			return license, nil
		}
		var business *netVerBusinessError
		if !errors.As(err, &business) || !netVerSessionRetryable(business.Code) {
			if netVerCredentialRejected(err) {
				s.token = ""
				return License{}, fmt.Errorf("%w: %w", ErrRejected, err)
			}
			return License{}, err
		}
		s.token = ""
	}

	reply, err := p.call(ctx, "/api/v2/verification/card/login", map[string]any{"cardSecret": card, "clientVersion": p.clientVersion, "deviceCode": deviceCode})
	if err != nil {
		if netVerCredentialRejected(err) {
			return License{}, fmt.Errorf("%w: %w", ErrRejected, err)
		}
		return License{}, err
	}
	license, err := netVerLicense(cardID, reply)
	if err != nil {
		return License{}, err
	}
	if reply.SessionToken == "" {
		return License{}, errors.New("invalid NetVer login response")
	}
	s.token, s.license, s.lastChecked = reply.SessionToken, license, time.Now()
	return license, nil
}

func netVerLicense(cardID string, reply netVerReply) (License, error) {
	expiresMS := reply.CredentialExpiresAtTimestamp
	if expiresMS == nil {
		expiresMS = reply.ExpiresAtTimestamp
	}
	if expiresMS == nil {
		return License{}, errors.New("NetVer response omitted expiry")
	}
	expires := time.UnixMilli(*expiresMS)
	if !expires.After(time.Now()) {
		return License{}, fmt.Errorf("%w: %w", ErrRejected, &netVerBusinessError{Code: "CREDENTIAL_EXPIRED"})
	}
	return License{ID: cardID[:24], Expires: expires}, nil
}

func netVerSessionRetryable(code string) bool {
	switch code {
	case "SESSION_EXPIRED", "SESSION_REVOKED", "SESSION_NOT_FOUND", "INVALID_SESSION_TOKEN":
		return true
	default:
		return false
	}
}

func netVerCredentialRejected(err error) bool {
	var business *netVerBusinessError
	if !errors.As(err, &business) {
		return errors.Is(err, ErrRejected)
	}
	switch business.Code {
	case "CREDENTIAL_NOT_FOUND", "CREDENTIAL_DISABLED", "CREDENTIAL_NOT_ACTIVATED", "CREDENTIAL_EXPIRED", "DEVICE_MISMATCH", "ORIGINAL_DEVICE_UNBIND_REQUIRED", "SESSION_LIMIT_EXCEEDED", "CONCURRENT_LOGIN_DENIED", "VERSION_REJECTED":
		return true
	default:
		return false
	}
}

func (p *NetVerProvider) discover(ctx context.Context) (netVerProtocol, error) {
	p.protocolMu.Lock()
	defer p.protocolMu.Unlock()
	if p.protocol.ProtocolVersion != "" {
		return p.protocol, nil
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, p.host+"/api/v2/verification/protocol", nil)
	if err != nil {
		return netVerProtocol{}, err
	}
	req.Header.Set("Accept", "application/json")
	res, err := p.client.Do(req)
	if err != nil {
		return netVerProtocol{}, err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return netVerProtocol{}, fmt.Errorf("NetVer protocol discovery returned HTTP %d", res.StatusCode)
	}
	var protocol netVerProtocol
	if err = json.NewDecoder(io.LimitReader(res.Body, 32<<10)).Decode(&protocol); err != nil {
		return netVerProtocol{}, err
	}
	if protocol.ProtocolVersion == "" || protocol.Algorithm != netVerAlgorithm || protocol.SignatureAlgorithm != netVerSignatureAlgorithm {
		return netVerProtocol{}, errors.New("unsupported NetVer protocol")
	}
	p.protocol = protocol
	return protocol, nil
}

func (p *NetVerProvider) call(ctx context.Context, path string, payload map[string]any) (netVerReply, error) {
	protocol, err := p.discover(ctx)
	if err != nil {
		return netVerReply{}, err
	}
	nonceBytes := make([]byte, 16)
	aesKey := make([]byte, 32)
	requestIV := make([]byte, 12)
	if _, err = rand.Read(nonceBytes); err != nil {
		return netVerReply{}, err
	}
	if _, err = rand.Read(aesKey); err != nil {
		return netVerReply{}, err
	}
	if _, err = rand.Read(requestIV); err != nil {
		return netVerReply{}, err
	}
	nonce := fmt.Sprintf("%x", nonceBytes)
	payload["requestId"] = nonce
	plain, err := json.Marshal(payload)
	if err != nil {
		return netVerReply{}, err
	}
	timestamp := time.Now().Unix()
	aad := []byte(fmt.Sprintf("%s|%s|%s|%s|%d|%s", protocol.ProtocolVersion, protocol.Algorithm, p.keyID, p.appKey, timestamp, nonce))
	block, err := aes.NewCipher(aesKey)
	if err != nil {
		return netVerReply{}, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return netVerReply{}, err
	}
	sealed := gcm.Seal(nil, requestIV, plain, aad)
	ciphertext, tag := sealed[:len(sealed)-gcm.Overhead()], sealed[len(sealed)-gcm.Overhead():]
	encryptedKey, err := rsa.EncryptOAEP(sha256.New(), rand.Reader, p.publicKey, aesKey, nil)
	if err != nil {
		return netVerReply{}, err
	}
	envelope := netVerEnvelope{
		ProtocolVersion: protocol.ProtocolVersion,
		Algorithm:       protocol.Algorithm,
		KeyID:           p.keyID,
		AppKey:          p.appKey,
		Timestamp:       timestamp,
		Nonce:           nonce,
		EncryptedKey:    base64.StdEncoding.EncodeToString(encryptedKey),
		IV:              base64.StdEncoding.EncodeToString(requestIV),
		Ciphertext:      base64.StdEncoding.EncodeToString(ciphertext),
		Tag:             base64.StdEncoding.EncodeToString(tag),
	}
	requestDigestText := strings.Join([]string{"netver:v2:request", envelope.ProtocolVersion, envelope.Algorithm, envelope.KeyID, envelope.AppKey, fmt.Sprint(envelope.Timestamp), envelope.Nonce, envelope.EncryptedKey, envelope.IV, envelope.Ciphertext, envelope.Tag}, "\n")
	requestDigestBytes := sha256.Sum256([]byte(requestDigestText))
	requestDigest := base64.RawURLEncoding.EncodeToString(requestDigestBytes[:])
	bodyBytes, _ := json.Marshal(envelope)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, p.host+path, bytes.NewReader(bodyBytes))
	if err != nil {
		return netVerReply{}, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	res, err := p.client.Do(req)
	if err != nil {
		return netVerReply{}, err
	}
	defer res.Body.Close()
	responseBytes, err := io.ReadAll(io.LimitReader(res.Body, 1<<20))
	if err != nil {
		return netVerReply{}, err
	}
	if res.StatusCode != http.StatusOK {
		return netVerReply{}, fmt.Errorf("NetVer %s returned HTTP %d", path, res.StatusCode)
	}
	var response netVerEnvelope
	if err = json.Unmarshal(responseBytes, &response); err != nil {
		return netVerReply{}, err
	}
	if response.ProtocolVersion != protocol.ProtocolVersion || response.Algorithm != protocol.Algorithm || response.SignatureAlgorithm != netVerSignatureAlgorithm || response.KeyID != p.keyID || response.Nonce != nonce || response.RequestDigest != requestDigest || response.ServerTimestamp <= 0 {
		return netVerReply{}, errors.New("NetVer response identity mismatch")
	}
	signatureText := strings.Join([]string{"netver:v2:response-signature", response.ProtocolVersion, response.Algorithm, response.SignatureAlgorithm, response.KeyID, p.appKey, fmt.Sprint(timestamp), response.Nonce, response.RequestDigest, response.ServerTime, fmt.Sprint(response.ServerTimestamp), response.IV, response.Ciphertext, response.Tag}, "\n")
	signatureDigest := sha256.Sum256([]byte(signatureText))
	signature, err := decodeNetVerBase64(response.Signature)
	if err != nil {
		return netVerReply{}, errors.New("invalid NetVer response signature encoding")
	}
	if err = rsa.VerifyPSS(p.publicKey, crypto.SHA256, signatureDigest[:], signature, &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthAuto, Hash: crypto.SHA256}); err != nil {
		return netVerReply{}, errors.New("invalid NetVer response signature")
	}
	responseIV, err := decodeNetVerBase64(response.IV)
	if err != nil || len(responseIV) != gcm.NonceSize() {
		return netVerReply{}, errors.New("invalid NetVer response IV")
	}
	responseCiphertext, err := decodeNetVerBase64(response.Ciphertext)
	if err != nil {
		return netVerReply{}, errors.New("invalid NetVer response ciphertext")
	}
	responseTag, err := decodeNetVerBase64(response.Tag)
	if err != nil || len(responseTag) != gcm.Overhead() {
		return netVerReply{}, errors.New("invalid NetVer response tag")
	}
	responseAAD := []byte(fmt.Sprintf("response-v2|%s|%s|%s|%s|%d|%s|%s|%d|%s", response.ProtocolVersion, response.Algorithm, response.KeyID, p.appKey, timestamp, nonce, response.RequestDigest, response.ServerTimestamp, response.SignatureAlgorithm))
	decrypted, err := gcm.Open(nil, responseIV, append(responseCiphertext, responseTag...), responseAAD)
	if err != nil {
		return netVerReply{}, errors.New("NetVer response decryption failed")
	}
	var reply netVerReply
	if err = json.Unmarshal(decrypted, &reply); err != nil {
		return netVerReply{}, err
	}
	if reply.Code != "SUCCESS" {
		return netVerReply{}, &netVerBusinessError{Code: reply.Code, Message: reply.Message}
	}
	return reply, nil
}

func decodeNetVerBase64(value string) ([]byte, error) {
	for _, encoding := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
		if decoded, err := encoding.DecodeString(value); err == nil {
			return decoded, nil
		}
	}
	return nil, errors.New("invalid base64 encoding")
}
