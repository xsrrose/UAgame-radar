package service

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"time"
)

type License struct {
	ID       string    `json:"id"`
	Expires  time.Time `json:"expires_at"`
	Disabled bool      `json:"disabled"`
}
type Provider interface {
	Verify(context.Context, string) (License, error)
}

var ErrRejected = errors.New("invalid or expired card")

// FileProvider is for testing. Cards are stored as SHA256 hashes, never logged.
type FileProvider struct{ Path string }

func (p FileProvider) Verify(ctx context.Context, card string) (License, error) {
	var cards map[string]License
	raw, err := os.ReadFile(p.Path)
	if err != nil {
		return License{}, err
	}
	if err = json.Unmarshal(raw, &cards); err != nil {
		return License{}, err
	}
	l, ok := cards[hash(card)]
	if !ok || l.ID == "" || l.Disabled || !l.Expires.After(time.Now()) {
		return License{}, ErrRejected
	}
	return l, nil
}

// HTTPProvider is the replaceable card-service contract, not a built-in vendor dependency.
type HTTPProvider struct {
	URL, Secret string
	Client      *http.Client
}

func (p HTTPProvider) Verify(ctx context.Context, card string) (License, error) {
	b, _ := json.Marshal(map[string]string{"card": card})
	req, e := http.NewRequestWithContext(ctx, "POST", p.URL, bytes.NewReader(b))
	if e != nil {
		return License{}, e
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+p.Secret)
	c := p.Client
	if c == nil {
		c = &http.Client{Timeout: 8 * time.Second}
	}
	res, e := c.Do(req)
	if e != nil {
		return License{}, e
	}
	defer res.Body.Close()
	if res.StatusCode == 401 || res.StatusCode == 403 {
		return License{}, ErrRejected
	}
	if res.StatusCode != 200 {
		return License{}, errors.New("card provider temporarily unavailable")
	}
	var l License
	e = json.NewDecoder(io.LimitReader(res.Body, 8192)).Decode(&l)
	if e != nil {
		return License{}, e
	}
	if l.ID == "" || l.Disabled || !l.Expires.After(time.Now()) {
		return License{}, ErrRejected
	}
	return l, nil
}
func randomToken() string {
	b := make([]byte, 32)
	if _, e := rand.Read(b); e != nil {
		panic(e)
	}
	return hex.EncodeToString(b)
}
func hash(s string) string { v := sha256.Sum256([]byte(s)); return hex.EncodeToString(v[:]) }
func MakeTestCard(path, card string, ttl time.Duration) error {
	cards := map[string]License{}
	if b, e := os.ReadFile(path); e == nil {
		if e = json.Unmarshal(b, &cards); e != nil {
			return e
		}
	}
	cards[hash(card)] = License{ID: hash(card)[:24], Expires: time.Now().UTC().Add(ttl)}
	b, _ := json.MarshalIndent(cards, "", "  ")
	if e := os.WriteFile(path, b, 0600); e != nil {
		return e
	}
	fmt.Println("测试卡已登记（不输出卡密），有效期:", ttl)
	return nil
}
