package pathfilter

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const CAName = "AEGIS Mixed-Platform Path Filter CA"

type CA struct {
	cert        *x509.Certificate
	key         *ecdsa.PrivateKey
	certPEM     []byte
	certPath    string
	hostAllowed func(string) bool

	mu    sync.RWMutex
	cache map[string]*tls.Certificate
}

func LoadOrCreateCA(dataDir string, hostAllowed func(string) bool) (*CA, error) {
	if dataDir == "" {
		dataDir = `C:\ProgramData\Aegis`
	}
	certPath := filepath.Join(dataDir, "ca.pem")
	keyPath := filepath.Join(dataDir, "ca.key")

	if certPEM, err := os.ReadFile(certPath); err == nil {
		if keyPEM, err := os.ReadFile(keyPath); err == nil {
			if c, err := parseCA(certPEM, keyPEM, certPath, hostAllowed); err == nil {
				return c, nil
			}
		}
	}

	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   CAName,
			Organization: []string{"Project AEGIS"},
		},
		NotBefore:             now.Add(-1 * time.Hour),
		NotAfter:              now.Add(10 * 365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLenZero:        true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		return nil, err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		return nil, err
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})

	_ = os.MkdirAll(dataDir, 0700)
	if err := os.WriteFile(certPath, certPEM, 0644); err != nil {
		return nil, err
	}
	if err := os.WriteFile(keyPath, keyPEM, 0600); err != nil {
		return nil, err
	}

	return &CA{
		cert:        cert,
		key:         priv,
		certPEM:     certPEM,
		certPath:    certPath,
		hostAllowed: hostAllowed,
		cache:       make(map[string]*tls.Certificate),
	}, nil
}

func parseCA(certPEM, keyPEM []byte, certPath string, hostAllowed func(string) bool) (*CA, error) {
	cb, _ := pem.Decode(certPEM)
	kb, _ := pem.Decode(keyPEM)
	if cb == nil || kb == nil {
		return nil, errors.New("invalid pem")
	}
	cert, err := x509.ParseCertificate(cb.Bytes)
	if err != nil {
		return nil, err
	}
	priv, err := x509.ParseECPrivateKey(kb.Bytes)
	if err != nil {
		return nil, err
	}
	return &CA{
		cert:        cert,
		key:         priv,
		certPEM:     certPEM,
		certPath:    certPath,
		hostAllowed: hostAllowed,
		cache:       make(map[string]*tls.Certificate),
	}, nil
}

func (c *CA) CertPath() string {
	return c.certPath
}

func (c *CA) InstallRootCA() error {
	if c.certPath == "" {
		return errors.New("empty ca cert path")
	}
	out, err := exec.Command("certutil.exe", "-addstore", "-f", "Root", c.certPath).CombinedOutput()
	if err != nil {
		return fmt.Errorf("certutil -addstore failed: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	return nil
}

func UninstallRootCA() error {
	out, err := exec.Command("certutil.exe", "-delstore", "Root", CAName).CombinedOutput()
	if err != nil {
		return fmt.Errorf("certutil -delstore failed: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	return nil
}

// GetCertificate mints leaf TLS certificates ONLY for mixed-platform hosts (Reddit & 4chan).
// Rejects every other SNI so YouTube, GitHub, Google, and banking are never intercepted.
func (c *CA) GetCertificate(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
	host := strings.ToLower(strings.TrimSpace(hello.ServerName))
	if host == "" {
		return nil, errors.New("missing SNI")
	}
	if c.hostAllowed == nil || !c.hostAllowed(host) {
		return nil, fmt.Errorf("host %q not permitted for local path filtering", host)
	}

	c.mu.RLock()
	cached, ok := c.cache[host]
	c.mu.RUnlock()
	if ok {
		return cached, nil
	}

	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: host},
		DNSNames:     []string{host},
		NotBefore:    now.Add(-1 * time.Hour),
		NotAfter:     now.Add(90 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, c.cert, &leafKey.PublicKey, c.key)
	if err != nil {
		return nil, err
	}

	tlsCert := &tls.Certificate{
		Certificate: [][]byte{der, c.cert.Raw},
		PrivateKey:  leafKey,
	}

	c.mu.Lock()
	c.cache[host] = tlsCert
	c.mu.Unlock()
	return tlsCert, nil
}
