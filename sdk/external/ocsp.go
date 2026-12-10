// SPDX-License-Identifier: AGPL-3.0-only

package external_clients

import (
	"bytes"
	"crypto"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"time"

	chelpers "github.com/lamassuiot/lamassuiot/v4/core/pkg/helpers"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/revocation"
	"github.com/sirupsen/logrus"
	"golang.org/x/crypto/ocsp"
)

func GetOCSPResponseGet(ocspServerURL string, certificate *x509.Certificate, issuer *x509.Certificate, serverCertificate *x509.Certificate, verifyOCSPResponse bool) (*ocsp.Response, error) {
	return getOCSPResponse(http.MethodGet, ocspServerURL, certificate, issuer, serverCertificate, verifyOCSPResponse)
}

func GetOCSPResponsePost(ocspServerURL string, certificate *x509.Certificate, issuer *x509.Certificate, serverCertificate *x509.Certificate, verifyOCSPResponse bool) (*ocsp.Response, error) {
	return getOCSPResponse(http.MethodPost, ocspServerURL, certificate, issuer, serverCertificate, verifyOCSPResponse)
}

func getOCSPResponse(method string, ocspServerURL string, certificate *x509.Certificate, issuer *x509.Certificate, serverCertificate *x509.Certificate, verifyOCSPResponse bool) (*ocsp.Response, error) {
	// ocsp.CreateRequest dereferences both, and the issuer also verifies the response.
	if certificate == nil || issuer == nil {
		return nil, fmt.Errorf("could not generate OCSP request: the certificate and its issuer are required")
	}

	opts := &ocsp.RequestOptions{Hash: crypto.SHA1}

	buffer, err := ocsp.CreateRequest(certificate, issuer, opts)
	if err != nil {
		return nil, fmt.Errorf("could not generate OCSP request: %s", err)
	}

	var httpRequest *http.Request

	switch method {
	case http.MethodPost:
		httpRequest, err = http.NewRequest(http.MethodPost, ocspServerURL, bytes.NewBuffer(buffer))
	case http.MethodGet:
		encOCSPReq := base64.URLEncoding.EncodeToString(buffer)
		httpRequest, err = http.NewRequest(http.MethodGet, fmt.Sprintf("%s/%s", ocspServerURL, encOCSPReq), nil)
	default:
		return nil, fmt.Errorf("unsupported HTTP OCSP request method: %s", method)
	}

	if err != nil {
		return nil, fmt.Errorf("could not generate HTTP OCSP request: %s", err)
	}

	ocspUrl, err := url.Parse(ocspServerURL)
	if err != nil {
		return nil, fmt.Errorf("could not parse OCSP server URL: %s", err)
	}

	httpRequest.Header.Add("Content-Type", "application/ocsp-request")
	httpRequest.Header.Add("Accept", "application/ocsp-response")
	httpRequest.Header.Add("Host", ocspUrl.Host)

	httpClient := &http.Client{Timeout: revocationRequestTimeout}
	if serverCertificate == nil {
		logrus.Warn("using insecure server validation in OCSP request")
		httpClient.Transport = &http.Transport{
			TLSClientConfig: &tls.Config{
				InsecureSkipVerify: true,
			},
		}
	} else {
		pool := chelpers.LoadSytemCACertPool()
		pool.AddCert(serverCertificate)

		httpClient.Transport = &http.Transport{
			TLSClientConfig: &tls.Config{
				RootCAs: pool,
			},
		}
	}

	httpResponse, err := httpClient.Do(httpRequest)
	if err != nil {
		return nil, fmt.Errorf("could not execute OCSP request: %w; Request method: %s, URL: %s",
			err, httpRequest.Method, httpRequest.URL)
	}
	defer httpResponse.Body.Close()

	// Check for a non-2xx status code (failure in request)
	if httpResponse.StatusCode < 200 || httpResponse.StatusCode >= 300 {
		return nil, fmt.Errorf("OCSP request failed with status code %d: %s; Request method: %s, URL: %s",
			httpResponse.StatusCode, httpResponse.Status, httpRequest.Method, httpRequest.URL)
	}

	output, err := io.ReadAll(httpResponse.Body)
	if err != nil {
		return nil, fmt.Errorf("could not decode OCSP response: %s", err)
	}

	// Parsed without the issuer: given one, ocsp.ParseResponse requires an embedded certificate to be signed by the
	// issuer's key, which rejects an intermediate CA that signs its own responses and embeds its own certificate.
	// verifyResponseSigner checks the signer instead.
	response, err := ocsp.ParseResponse(output, nil)
	if err != nil {
		return nil, fmt.Errorf("could not parse OCSP response: %w", err)
	}

	if verifyOCSPResponse {
		if err := verifyResponseSigner(response, issuer); err != nil {
			return nil, err
		}
	}

	return response, nil
}

// verifyResponseSigner checks that response was signed by issuer or by a responder it delegated to (RFC 6960 4.2.2.2).
// A response without an embedded certificate must be signed with the issuer's key; otherwise the rules on the embedded
// responder certificate apply.
func verifyResponseSigner(response *ocsp.Response, issuer *x509.Certificate) error {
	if response.Certificate == nil {
		if err := response.CheckSignatureFrom(issuer); err != nil {
			return fmt.Errorf("bad OCSP signature: %w", err)
		}
		return nil
	}

	return revocation.CheckDelegatedResponder(response, issuer, time.Now())
}
