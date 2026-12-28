package helpers

import (
	"crypto/tls"
	"net/http"
	"time"

	"github.com/lamassuiot/lamassuiot/v4/core/pkg/config"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/helpers"
	"github.com/sirupsen/logrus"
)

// BuildTLSTransport returns a clone of http.DefaultTransport (keeping proxy
// settings and timeouts) whose TLS config trusts the system CAs plus
// cfg.CACertificateFile.
func BuildTLSTransport(cfg config.TLSConfig) (*http.Transport, error) {
	caPool := helpers.LoadSytemCACertPool()
	tlsConfig := &tls.Config{
		RootCAs: caPool,
	}

	if cfg.InsecureSkipVerify {
		tlsConfig.InsecureSkipVerify = true
	}

	if cfg.CACertificateFile != "" {
		cert, err := helpers.ReadCertificateFromFile(cfg.CACertificateFile)
		if err != nil {
			return nil, err
		}

		caPool.AddCert(cert)
	}

	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.TLSClientConfig = tlsConfig

	return transport, nil
}

func BuildHTTPClientWithTLSOptions(cli *http.Client, cfg config.TLSConfig) (*http.Client, error) {
	transport, err := BuildTLSTransport(cfg)
	if err != nil {
		return nil, err
	}

	cli.Transport = transport

	return cli, nil
}

func BuildHTTPClientWithTracerLogger(cli *http.Client, logger *logrus.Entry) (*http.Client, error) {
	transport := http.DefaultTransport
	if cli.Transport != nil {
		transport = cli.Transport
	}

	cli.Transport = loggingRoundTripper{
		transport: transport,
		logger:    logger,
	}

	return cli, nil
}

type loggingRoundTripper struct {
	transport http.RoundTripper
	logger    *logrus.Entry
}

func (lrt loggingRoundTripper) RoundTrip(req *http.Request) (res *http.Response, err error) {
	start := time.Now()
	// The body is already encoded and even the URL can be a signed credential.
	// Transport errors may repeat it. Keep the original error for the caller.
	res, err = lrt.transport.RoundTrip(req)
	if err != nil {
		lrt.logger.Errorf("%s failed after %s (%T)", req.Method, time.Since(start), err)
	} else {
		lrt.logger.Debugf("%s %d in %s", req.Method, res.StatusCode, time.Since(start))
	}
	return res, err
}
