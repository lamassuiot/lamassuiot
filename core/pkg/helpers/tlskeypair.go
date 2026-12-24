package helpers

import (
	"bytes"
	"crypto/tls"
	"os"
	"sync"
	"time"

	"github.com/sirupsen/logrus"
)

// ReloadingKeyPair is a TLS certificate and key that follow their files, so a
// renewed certificate is used without restarting the process. Plug its methods
// into tls.Config instead of setting Certificates. The files are read on every
// full handshake; established connections are not affected.
type ReloadingKeyPair struct {
	certFile, keyFile string
	logger            *logrus.Entry

	mu              sync.Mutex
	certPEM, keyPEM []byte // last contents read, valid or not
	cert            *tls.Certificate
	lastReadError   string
}

// NewReloadingKeyPair fails when the files do not hold a valid key pair.
func NewReloadingKeyPair(certFile, keyFile string, logger *logrus.Entry) (*ReloadingKeyPair, error) {
	p := &ReloadingKeyPair{certFile: certFile, keyFile: keyFile, logger: logger}
	certPEM, keyPEM, err := p.read()
	if err != nil {
		return nil, err
	}
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return nil, err
	}
	p.certPEM, p.keyPEM, p.cert = certPEM, keyPEM, &cert
	return p, nil
}

// GetCertificate implements tls.Config.GetCertificate.
func (p *ReloadingKeyPair) GetCertificate(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	return p.current(), nil
}

// GetClientCertificate implements tls.Config.GetClientCertificate. Like
// tls.Config.Certificates, it sends no certificate when the server does not
// accept this one.
func (p *ReloadingKeyPair) GetClientCertificate(request *tls.CertificateRequestInfo) (*tls.Certificate, error) {
	cert := p.current()
	if request.SupportsCertificate(cert) != nil {
		return new(tls.Certificate), nil
	}
	return cert, nil
}

// current returns the key pair on disk, or the last valid one when the files
// cannot be read or do not match (for example, halfway through a rotation).
// Remote peers trigger it, so unchanged files are not parsed again and a
// persistent failure is logged only once.
func (p *ReloadingKeyPair) current() *tls.Certificate {
	p.mu.Lock()
	defer p.mu.Unlock()

	certPEM, keyPEM, err := p.read()
	if err != nil {
		if err.Error() != p.lastReadError {
			p.lastReadError = err.Error()
			p.logger.Errorf("could not read TLS key pair, using the last valid one (expires %s): %s", p.expiry(), err)
		}
		return p.cert
	}
	p.lastReadError = ""
	if bytes.Equal(certPEM, p.certPEM) && bytes.Equal(keyPEM, p.keyPEM) {
		return p.cert
	}

	p.certPEM, p.keyPEM = certPEM, keyPEM
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		p.logger.Errorf("could not reload TLS key pair from %s and %s, using the last valid one (expires %s): %s", p.certFile, p.keyFile, p.expiry(), err)
		return p.cert
	}
	p.cert = &cert
	p.logger.Infof("reloaded TLS certificate from %s (expires %s)", p.certFile, p.expiry())
	return p.cert
}

func (p *ReloadingKeyPair) read() (certPEM, keyPEM []byte, err error) {
	if certPEM, err = os.ReadFile(p.certFile); err != nil {
		return nil, nil, err
	}
	if keyPEM, err = os.ReadFile(p.keyFile); err != nil {
		return nil, nil, err
	}
	return certPEM, keyPEM, nil
}

func (p *ReloadingKeyPair) expiry() string {
	return p.cert.Leaf.NotAfter.Format(time.RFC3339)
}
