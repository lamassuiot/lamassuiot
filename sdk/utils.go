package sdk

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/lamassuiot/lamassuiot/v4/core/pkg/config"
	chelpers "github.com/lamassuiot/lamassuiot/v4/core/pkg/helpers"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/models"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/resources"
	hhelpers "github.com/lamassuiot/lamassuiot/v4/shared/http/pkg/helpers"
	"github.com/sirupsen/logrus"
	"go.opentelemetry.io/contrib/instrumentation/net/http/otelhttp"
	"golang.org/x/oauth2"
	"golang.org/x/oauth2/clientcredentials"
)

func BuildURL(cfg config.HTTPClient) string {
	return fmt.Sprintf("%s://%s:%d%s", cfg.Protocol, cfg.Hostname, cfg.Port, cfg.BasePath)
}

func HttpClientWithSourceHeaderInjector(cli *http.Client, sourceID string) *http.Client {
	return HttpClientWithCustomHeaders(cli, models.HttpSourceHeader, sourceID)
}

func HttpClientWithCustomHeaders(cli *http.Client, header string, value string) *http.Client {
	transport := http.DefaultTransport
	if cli.Transport != nil {
		transport = cli.Transport
	}

	cli.Transport = customHeaderRoundTripper{
		transport: transport,
		header:    header,
		value:     value,
	}

	return cli
}

type customHeaderRoundTripper struct {
	transport http.RoundTripper
	header    string
	value     string
}

func (lrt customHeaderRoundTripper) RoundTrip(req *http.Request) (res *http.Response, err error) {
	req.Header.Add(lrt.header, lrt.value)
	return lrt.transport.RoundTrip(req)
}

func BuildHTTPClient(cfg config.HTTPClient, logger *logrus.Entry) (*http.Client, error) {
	return BuildHTTPClientWithContext(chelpers.InitContext(), cfg, logger)
}

// BuildHTTPClientWithContext is like BuildHTTPClient, but ctx bounds the
// requests made while building and authenticating the client (OIDC discovery
// and token retrieval for JWT auth). Use it for short-lived clients.
func BuildHTTPClientWithContext(ctx context.Context, cfg config.HTTPClient, logger *logrus.Entry) (*http.Client, error) {
	var err error
	client := &http.Client{}

	transport, err := hhelpers.BuildTLSTransport(cfg.TLSConfig)
	if err != nil {
		return nil, err
	}

	switch cfg.AuthMode {
	case config.MTLS:
		if err := setClientCertificate(transport.TLSClientConfig, cfg.AuthMTLSOptions, logger); err != nil {
			return nil, err
		}
		client.Transport = transport

	case config.JWT:
		authHttpCli, err := BuildHTTPClient(config.HTTPClient{
			AuthMode:       config.NoAuth,
			HTTPConnection: cfg.HTTPConnection,
		}, logger)
		if err != nil {
			return nil, err
		}

		wellKnown, err := getOIDCDiscovery(ctx, authHttpCli, cfg.AuthJWTOptions.OIDCWellKnownURL)
		if err != nil {
			return nil, err
		}

		clientConfig := clientcredentials.Config{
			ClientID:     cfg.AuthJWTOptions.ClientID,
			ClientSecret: string(cfg.AuthJWTOptions.ClientSecret),
			TokenURL:     wellKnown.TokenURL,
		}

		authHttpCli.Transport = transport

		httpCtx := context.WithValue(ctx, oauth2.HTTPClient, authHttpCli)
		client = clientConfig.Client(httpCtx)
	case config.ApiKey:
		client.Transport = transport

		client = HttpClientWithCustomHeaders(client, cfg.AuthApiKeyOptions.Header, cfg.AuthApiKeyOptions.Key)

	default:
		client.Transport = transport
	}

	client.Transport = otelhttp.NewTransport(client.Transport)

	return hhelpers.BuildHTTPClientWithTracerLogger(client, logger)
}

// BuildClientTLSConfig returns the TLS settings of cfg for clients that build
// their own transport: the system roots plus ca_cert_file, insecure_skip_verify
// and, when auth_mode is mtls, the client certificate from mtls_options.
func BuildClientTLSConfig(cfg config.HTTPClient) (*tls.Config, error) {
	transport, err := hhelpers.BuildTLSTransport(cfg.TLSConfig)
	if err != nil {
		return nil, err
	}
	tlsConfig := transport.TLSClientConfig
	if cfg.AuthMode == config.MTLS {
		if err := setClientCertificate(tlsConfig, cfg.AuthMTLSOptions, logrus.NewEntry(logrus.StandardLogger())); err != nil {
			return nil, err
		}
	}
	return tlsConfig, nil
}

// setClientCertificate makes tlsConfig present the client certificate of mtls.
// A certificate given as file paths follows its files when they are renewed.
func setClientCertificate(tlsConfig *tls.Config, mtls config.AuthMTLSOptions, logger *logrus.Entry) error {
	var certPEM, keyPEM []byte
	var err error
	switch {
	case mtls.CertContent != "" || mtls.KeyContent != "":
		if certPEM, keyPEM, err = mtls.ContentPEM(); err != nil {
			return err
		}
	case strings.Contains(mtls.CertFile, "-----BEGIN CERTIFICATE-----"):
		// Legacy fallback: trusted service configs may carry PEM content
		// in cert_file/key_file.
		certPEM, keyPEM = []byte(mtls.CertFile), []byte(mtls.KeyFile)
	default:
		keyPair, err := chelpers.NewReloadingKeyPair(mtls.CertFile, mtls.KeyFile, logger)
		if err != nil {
			return err
		}
		tlsConfig.GetClientCertificate = keyPair.GetClientCertificate
		return nil
	}

	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return err
	}
	tlsConfig.Certificates = []tls.Certificate{cert}
	return nil
}

// restClient is embedded by every service client. Its methods resolve paths
// against baseUrl and issue the request with httpClient.
type restClient struct {
	httpClient *http.Client
	baseUrl    string
}

func (c restClient) get[T any](ctx context.Context, path string, queryParams *resources.QueryParameters, knownErrors map[int][]error) (T, error) {
	return Get[T](ctx, c.httpClient, c.baseUrl+path, queryParams, knownErrors)
}

func (c restClient) post[T any](ctx context.Context, path string, data any, knownErrors map[int][]error) (T, error) {
	return Post[T](ctx, c.httpClient, c.baseUrl+path, data, knownErrors)
}

func (c restClient) put[T any](ctx context.Context, path string, data any, knownErrors map[int][]error) (T, error) {
	return Put[T](ctx, c.httpClient, c.baseUrl+path, data, knownErrors)
}

func (c restClient) deleteWithBody[T any](ctx context.Context, path string, data any, knownErrors map[int][]error) (T, error) {
	return DeleteWithBody[T](ctx, c.httpClient, c.baseUrl+path, data, knownErrors)
}

func (c restClient) delete(ctx context.Context, path string, knownErrors map[int][]error) error {
	return Delete(ctx, c.httpClient, c.baseUrl+path, knownErrors)
}

func (c restClient) iterGet[E any, T resources.Iterator[E]](ctx context.Context, path string, exhaustiveRun bool, queryParams *resources.QueryParameters, applyFunc func(E), knownErrors map[int][]error) (string, error) {
	return IterGet[E, T](ctx, c.httpClient, c.baseUrl+path, exhaustiveRun, queryParams, applyFunc, knownErrors)
}

// maxOIDCDiscoverySize (1 MB) caps how much of an OIDC discovery document is
// read into memory. The well-known URL may be user supplied (e.g. alert channels).
// Token responses are already capped by golang.org/x/oauth2.
const maxOIDCDiscoverySize = 1 << 20

type oidcDiscovery struct {
	Issuer        string `json:"issuer"`
	AuthURL       string `json:"authorization_endpoint"`
	TokenURL      string `json:"token_endpoint"`
	JWKSURL       string `json:"jwks_uri"`
	UserInfoURL   string `json:"userinfo_endpoint"`
	RevocationURL string `json:"revocation_endpoint"`
}

func getOIDCDiscovery(ctx context.Context, client *http.Client, url string) (oidcDiscovery, error) {
	var m oidcDiscovery
	r, err := http.NewRequestWithContext(ctx, "GET", url, nil)
	if err != nil {
		return m, err
	}

	res, err := client.Do(r)
	if err != nil {
		return m, err
	}
	defer res.Body.Close()

	body, err := io.ReadAll(io.LimitReader(res.Body, maxOIDCDiscoverySize+1))
	if err != nil {
		return m, err
	}
	if len(body) > maxOIDCDiscoverySize {
		return m, fmt.Errorf("OIDC discovery response exceeds %d bytes", maxOIDCDiscoverySize)
	}

	if res.StatusCode != 200 {
		return m, nonOKResponseToError(res.StatusCode, body, map[int][]error{})
	}

	return ParseJSON[oidcDiscovery](body)
}

func Post[T any](ctx context.Context, client *http.Client, url string, data any, knownErrors map[int][]error) (T, error) {
	return requestWithBody[T](ctx, client, "POST", url, data, knownErrors)
}

func Put[T any](ctx context.Context, client *http.Client, url string, data any, knownErrors map[int][]error) (T, error) {
	return requestWithBody[T](ctx, client, "PUT", url, data, knownErrors)
}

func requestWithBody[T any](ctx context.Context, client *http.Client, method string, url string, data any, knownErrors map[int][]error) (T, error) {
	var m T
	b, err := toJSON(data)
	if err != nil {
		return m, err
	}

	byteReader := bytes.NewReader(b)
	r, err := http.NewRequestWithContext(ctx, method, url, byteReader)
	if err != nil {
		return m, err
	}
	// Important to set
	r.Header.Add("Content-Type", "application/json")
	res, err := client.Do(r)
	if err != nil {
		return m, err
	}
	body, err := io.ReadAll(res.Body)
	res.Body.Close()
	if err != nil {
		return m, err
	}

	if res.StatusCode != 200 && res.StatusCode != 201 {
		return m, nonOKResponseToError(res.StatusCode, body, knownErrors)
	}

	return ParseJSON[T](body)
}

func Get[T any](ctx context.Context, client *http.Client, url string, queryParams *resources.QueryParameters, knownErrors map[int][]error) (T, error) {
	var m T
	r, err := http.NewRequestWithContext(ctx, "GET", url, nil)
	if err != nil {
		return m, err
	}

	if queryParams != nil {
		queryParamsValues := encodeQueryParams(r.URL.Query(), queryParams)
		r.URL.RawQuery = queryParamsValues.Encode()
	}

	// Important to set
	r.Header.Add("Content-Type", "application/json")
	res, err := client.Do(r)
	if err != nil {
		return m, err
	}
	body, err := io.ReadAll(res.Body)
	res.Body.Close()
	if err != nil {
		return m, err
	}

	if res.StatusCode != 200 {
		return m, nonOKResponseToError(res.StatusCode, body, knownErrors)
	}

	return ParseJSON[T](body)
}

func DeleteWithBody[T any](ctx context.Context, client *http.Client, url string, data any, knownErrors map[int][]error) (T, error) {
	var m T
	r, err := http.NewRequestWithContext(ctx, "DELETE", url, nil)
	if err != nil {
		return m, err
	}

	// Important to set
	r.Header.Add("Content-Type", "application/json")
	res, err := client.Do(r)
	if err != nil {
		return m, err
	}

	body, err := io.ReadAll(res.Body)
	res.Body.Close()
	if err != nil {
		return m, err
	}

	if res.StatusCode != 200 && res.StatusCode != 204 {
		return m, nonOKResponseToError(res.StatusCode, body, knownErrors)
	}

	return ParseJSON[T](body)
}

func Delete(ctx context.Context, client *http.Client, url string, knownErrors map[int][]error) error {
	r, err := http.NewRequestWithContext(ctx, "DELETE", url, nil)
	if err != nil {
		return err
	}

	// Important to set
	r.Header.Add("Content-Type", "application/json")
	res, err := client.Do(r)
	if err != nil {
		return err
	}

	body, err := io.ReadAll(res.Body)
	res.Body.Close()
	if err != nil {
		return err
	}

	if res.StatusCode != 200 && res.StatusCode != 204 {
		return nonOKResponseToError(res.StatusCode, body, knownErrors)
	}

	return nil
}

func IterGet[E any, T resources.Iterator[E]](ctx context.Context, client *http.Client, urlQuery string, exhaustiveRun bool, queryParams *resources.QueryParameters, applyFunc func(E), knownErrors map[int][]error) (string, error) {
	continueIter := true
	if queryParams == nil {
		queryParams = &resources.QueryParameters{}
	}

	if exhaustiveRun {
		queryParams.NextBookmark = ""
	}

	u, err := url.Parse(urlQuery)
	if err != nil {
		return "", fmt.Errorf("could not parse URL %s: %w", urlQuery, err)
	}

	for continueIter {
		response, err := Get[T](ctx, client, u.String(), queryParams, knownErrors)
		if err != nil {
			return "", err
		}
		queryParams = &resources.QueryParameters{}

		if response.GetNextBookmark() == "" || !exhaustiveRun {
			continueIter = false
		}

		queryParams.NextBookmark = response.GetNextBookmark()

		for _, item := range response.GetList() {
			applyFunc(item)
		}
	}

	return queryParams.NextBookmark, nil
}

func ParseJSON[T any](s []byte) (T, error) {
	var r T
	if err := json.Unmarshal(s, &r); err != nil {
		return r, err
	}
	return r, nil
}

func toJSON(T any) ([]byte, error) {
	return json.Marshal(T)
}

func nonOKResponseToError(resStatusCode int, resBody []byte, knownErrors map[int][]error) error {
	type errJson struct {
		Err string `json:"err"`
	}

	decodedErr, err := ParseJSON[errJson](resBody)
	if err != nil {
		return fmt.Errorf("unexpected status code %d. Body err msg could not be decoded: %s", resStatusCode, string(resBody))
	}

	errsInStatusCode := knownErrors[resStatusCode]
	for _, errInSC := range errsInStatusCode {
		if errInSC.Error() == decodedErr.Err {
			return errInSC
		}
		// A known error with details, as fmt.Errorf("%w: details", errInSC) prints it.
		if details, ok := strings.CutPrefix(decodedErr.Err, errInSC.Error()+": "); ok {
			return fmt.Errorf("%w: %s", errInSC, details)
		}
	}

	return fmt.Errorf("unexpected status code %d. No expected error matching found: %s", resStatusCode, string(resBody))
}

// filterOperationToOperand converts a FilterOperation enum to its operand string representation
func filterOperationToOperand(op resources.FilterOperation) string {
	switch op {
	case resources.StringEqual:
		return "eq"
	case resources.StringEqualIgnoreCase:
		return "eq_ic"
	case resources.StringNotEqual:
		return "ne"
	case resources.StringNotEqualIgnoreCase:
		return "ne_ic"
	case resources.StringContains:
		return "ct"
	case resources.StringContainsIgnoreCase:
		return "ct_ic"
	case resources.StringNotContains:
		return "nc"
	case resources.StringNotContainsIgnoreCase:
		return "nc_ic"
	case resources.StringIn:
		return "in"
	case resources.StringInIgnoreCase:
		return "in_ic"
	case resources.StringNotIn:
		return "nin"
	case resources.StringNotInIgnoreCase:
		return "nin_ic"
	case resources.StringArrayContains:
		return "ct"
	case resources.StringArrayContainsIgnoreCase:
		return "ct_ic"
	case resources.DateBefore:
		return "bf"
	case resources.DateEqual:
		return "eq"
	case resources.DateAfter:
		return "af"
	case resources.NumberEqual:
		return "eq"
	case resources.NumberNotEqual:
		return "ne"
	case resources.NumberLessThan:
		return "lt"
	case resources.NumberLessOrEqualThan:
		return "le"
	case resources.NumberGreaterThan:
		return "gt"
	case resources.NumberGreaterOrEqualThan:
		return "ge"
	case resources.EnumEqual:
		return "eq"
	case resources.EnumNotEqual:
		return "ne"
	case resources.JsonPathExpression:
		return "jsonpath"
	default:
		return "" // unsupported operation
	}
}

func encodeQueryParams(query url.Values, queryParams *resources.QueryParameters) url.Values {
	if queryParams.NextBookmark != "" {
		query.Add("bookmark", queryParams.NextBookmark)
	}

	if queryParams.Sort.SortField != "" {
		sortByValue := queryParams.Sort.SortField
		// If JsonPathExpr is provided, append [jsonpath]expression syntax
		if queryParams.Sort.JsonPathExpr != "" {
			sortByValue += "[jsonpath]" + queryParams.Sort.JsonPathExpr
		}
		query.Add("sort_by", sortByValue)
	}

	if queryParams.Sort.SortMode != resources.SortModeAsc {
		query.Add("sort_mode", "desc")
	} else {
		query.Add("sort_mode", "asc")
	}

	if queryParams.PageSize > 0 {
		query.Add("page_size", strconv.Itoa(queryParams.PageSize))
	}

	for _, filter := range queryParams.Filters {
		op := filterOperationToOperand(filter.FilterOperation)
		if op == "" {
			continue // skip unsupported operations
		}
		query.Add("filter", filter.Field+"["+op+"]"+filter.Value)
	}

	return query
}

// encodeQueryParamsWithPrefix encodes query parameters with a custom filter prefix.
// This is used for endpoints that accept multiple filter sets (e.g., ca_filter and cert_filter).
func encodeQueryParamsWithPrefix(query url.Values, queryParams *resources.QueryParameters, filterPrefix string) url.Values {
	if queryParams == nil {
		return query
	}

	for _, filter := range queryParams.Filters {
		op := filterOperationToOperand(filter.FilterOperation)
		if op == "" {
			continue // skip unsupported operations
		}
		query.Add(filterPrefix, filter.Field+"["+op+"]"+filter.Value)
	}

	return query
}
