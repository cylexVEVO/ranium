package devices

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"sync"
	"time"
)

// Verified is the value of a Pin whose device has a certificate that the
// machine trusts.
const Verified = "verified"

// Pin remembers a device's certificate. Routers and controllers usually have a
// self-signed one, so the first certificate seen is accepted and any other is
// refused from then on, as SSH does with host keys.
type Pin struct {
	mu    sync.Mutex
	value string
	save  func(string)
}

func NewPin(value string, save func(string)) *Pin { return &Pin{value: value, save: save} }

func (p *Pin) String() string { p.mu.Lock(); defer p.mu.Unlock(); return p.value }

func (p *Pin) check(host string, certs []*x509.Certificate) error {
	if len(certs) == 0 {
		return errors.New("the device sent no certificate")
	}
	inter := x509.NewCertPool()
	for _, c := range certs[1:] {
		inter.AddCert(c)
	}
	_, err := certs[0].Verify(x509.VerifyOptions{DNSName: host, Intermediates: inter})
	sum := sha256.Sum256(certs[0].Raw)
	now := hex.EncodeToString(sum[:])
	if err == nil {
		now = Verified
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	switch {
	case p.value == now:
		return nil
	case p.value == "" || now == Verified:
		p.value = now
		if p.save != nil {
			p.save(now)
		}
		return nil
	}
	return errors.New("the device's certificate has changed. If you replaced it, enter the credentials again to accept the new one. Otherwise something else may be answering at this address")
}

// apiClient talks JSON to a device over HTTPS.
type apiClient struct {
	base   string
	auth   func(*http.Request)
	http   *http.Client
	reason func(status int, body []byte) string // the device's error message
}

func newAPIClient(addr string, port int, pin *Pin, auth func(*http.Request)) *apiClient {
	host, port := hostPort(addr, port)
	tr := &http.Transport{
		// Devices are on the local network: never use a proxy.
		Proxy:                 nil,
		DialContext:           (&net.Dialer{Timeout: 8 * time.Second}).DialContext,
		TLSHandshakeTimeout:   10 * time.Second,
		MaxIdleConnsPerHost:   2,
		IdleConnTimeout:       90 * time.Second,
		ResponseHeaderTimeout: 70 * time.Second, // RouterOS gives up after 60
		TLSClientConfig: &tls.Config{
			InsecureSkipVerify: true, // Pin decides instead
			VerifyConnection:   func(cs tls.ConnectionState) error { return pin.check(host, cs.PeerCertificates) },
		},
	}
	return &apiClient{
		base: "https://" + net.JoinHostPort(host, strconv.Itoa(port)), auth: auth,
		http: &http.Client{Transport: tr, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }},
	}
}

// apiError is an answer other than success.
type apiError struct {
	status int
	msg    string
}

func (e *apiError) Error() string { return e.msg }

func (c *apiClient) do(ctx context.Context, method, path string, body, out any) error {
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return err
		}
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.base+path, rd)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	c.auth(req)
	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode >= 300 {
		return &apiError{resp.StatusCode, c.reason(resp.StatusCode, b)}
	}
	if out == nil {
		return nil
	}
	if err := json.Unmarshal(b, out); err != nil {
		return fmt.Errorf("unexpected answer to %s: is this the right address?", path)
	}
	return nil
}
