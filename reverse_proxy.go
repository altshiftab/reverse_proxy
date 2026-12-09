package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"

	argumentParser "github.com/altshiftab/utils_go/pkg/cli/argument_parser"
	argumentParserErrors "github.com/altshiftab/utils_go/pkg/cli/argument_parser/errors"
	"github.com/altshiftab/utils_go/pkg/cli/argument_parser/option"
	altshiftEnv "github.com/altshiftab/utils_go/pkg/env"
	altshiftErrors "github.com/altshiftab/utils_go/pkg/errors"
	"github.com/altshiftab/utils_go/pkg/errors/types/empty_error"
	"github.com/altshiftab/utils_go/pkg/errors/types/nil_error"
	altshiftMux "github.com/altshiftab/utils_go/pkg/http/mux"
	altshiftForwardedHeaders "github.com/altshiftab/utils_go/pkg/http/mux/types/forwarded_headers"
	"github.com/altshiftab/utils_go/pkg/http/types/http_context_extractor"
	"github.com/altshiftab/utils_go/pkg/http/types/http_context_extractor/http_context_extractor_config"
	altshiftLog "github.com/altshiftab/utils_go/pkg/log"
	altshiftContextLogger "github.com/altshiftab/utils_go/pkg/log/context_logger"
	altshiftEntrySizeGuard "github.com/altshiftab/utils_go/pkg/log/entry_size_guard"
	altshiftErrorLogger "github.com/altshiftab/utils_go/pkg/log/error_logger"
	"github.com/altshiftab/utils_go/pkg/schema"
	schemaLog "github.com/altshiftab/utils_go/pkg/schema/log"
)

const programName = "reverse_proxy"

// defaultKeepResponseBody is the --keep-response-body the deployments run with.
const defaultKeepResponseBody = 64 << 10

// errNoUpstreamConfiguration fails the handshake for a server name that is not
// configured, rather than serving it something it did not ask for.
var errNoUpstreamConfiguration = errors.New("no upstream configuration for the server name")

const (
	readHeaderTimeout = 10 * time.Second
	readTimeout       = 60 * time.Second
	idleTimeout       = 120 * time.Second
	// maxHeaderBytes replaces net/http's 1 MiB default, which let one request
	// put a megabyte of headers into a log line; Kibana and Synapse refuse more
	// than 16 KiB themselves.
	maxHeaderBytes = 64 << 10
)

type UpstreamConfiguration struct {
	Url                     string `json:"url,omitzero"`
	UseClientAuthentication bool   `json:"use_client_authentication,omitzero"`
	// ClientCaFilePath names the PEM bundle a client certificate must chain to.
	// It is required whenever UseClientAuthentication is set: without it Go
	// verifies against the system roots, which would accept any certificate
	// issued by any public authority.
	ClientCaFilePath string `json:"client_ca_file_path,omitzero"`
	Redirect         bool   `json:"redirect,omitzero"`
	// StreamRequestBody marks an upstream whose clients can hold a request body
	// open for longer than readTimeout allows, which a whole-request deadline
	// cannot express. It clears that deadline for the vhost; see
	// streamRequestBody.
	StreamRequestBody bool `json:"stream_request_body,omitzero"`
	// WriteCommonNames restricts state-changing requests to the client
	// certificates bearing these common names, leaving reads to every client
	// UseClientAuthentication admits. Empty means no restriction. It requires
	// UseClientAuthentication, and is meaningless on a Redirect vhost; both are
	// startup failures. See authorizeWrites.
	WriteCommonNames []string `json:"write_common_names,omitzero"`
	// ReadOnly refuses every state-changing request, whoever makes it: the rule
	// an empty WriteCommonNames cannot state, since empty there means no
	// restriction. It contradicts WriteCommonNames and Redirect; both are
	// startup failures.
	ReadOnly bool `json:"read_only,omitzero"`
	// ClientCommonNames restricts *every* request to the client certificates
	// bearing these common names, whatever the method. Empty means no
	// restriction beyond the certificate authority itself.
	//
	// This is the field to reach for when a vhost belongs to one machine.
	// WriteCommonNames cannot express that: it keys off the request method, and
	// an application that reads with POST -- Kibana searches, for one -- would
	// be broken by it and still readable by everyone else. Same requirements as
	// WriteCommonNames. See authorizeClients.
	ClientCommonNames []string `json:"client_common_names,omitzero"`
	// MaskedUrlPaths are regular expressions over the paths of this vhost's
	// requests, as they are written, percent-encoded: what one matches, or its
	// first group where it has one, is masked wherever the log carries the
	// request's URL -- the URL itself, the error an upstream's failure is
	// logged with, the URLs the headers carry. For a path that names what is
	// not for the log: a map tile's z/x/y says where its viewer looked. One
	// that does not compile is a startup failure.
	MaskedUrlPaths []string `json:"masked_url_paths,omitzero"`
}

// maskedUrlPaths compiles the vhosts' path masks for the log's extractor, each
// scoped to its own vhost's domain.
func maskedUrlPaths(
	hostToUpstreamConfiguration map[string]*UpstreamConfiguration,
) ([]*http_context_extractor_config.MaskedUrlPath, error) {
	var masks []*http_context_extractor_config.MaskedUrlPath
	for host, upstreamConfiguration := range hostToUpstreamConfiguration {
		if upstreamConfiguration == nil {
			continue
		}
		for _, expression := range upstreamConfiguration.MaskedUrlPaths {
			pattern, err := regexp.Compile(expression)
			if err != nil {
				return nil, altshiftErrors.NewWithTrace(
					fmt.Errorf("%w: masked_url_paths: regexp compile: %w", altshiftErrors.ErrValidationError, err),
					host,
					expression,
				)
			}
			masks = append(masks, &http_context_extractor_config.MaskedUrlPath{
				Url:     &schema.Url{Domain: host},
				Pattern: pattern,
			})
		}
	}

	return masks, nil
}

// streamRequestBody returns a handler that clears the server's whole-request
// read deadline for the hosts in streamHosts before delegating.
//
// http.Server.ReadTimeout bounds reading the entire request, body included, so a
// client that streams one long-lived body can never satisfy it.
// systemd-journal-upload does exactly that: it holds a single chunked POST open
// for as long as it has entries, so the 60s readTimeout cut every upload at 60s
// on the dot. Because the request never completed, its cursor never advanced and
// each retry replayed the same backlog from the start -- roughly 2GB/hour of
// duplicates into journal-remote, whose vacuuming then evicted the other hosts'
// logs from the retention window.
//
// It wraps the *server's* handler, not a vhost's: it was written when VhostMux
// handed its specifications a writer with no Unwrap method, through which
// http.ResponseController could not reach the connection. The host is resolved
// with the same helper VhostMux routes on so the two cannot disagree about
// which vhost a request belongs to.
//
// Out here the request has not met the mux's server name check either, so the
// wrapper makes it itself: otherwise a client without a certificate could
// handshake as an open vhost, name this one, and hold the connection forever.
//
// Clearing per request keeps ReadTimeout in force for every other vhost.
func streamRequestBody(
	handler http.Handler,
	streamHosts map[string]struct{},
	trustForwardedHost bool,
	logError func(string, error, ...any),
) http.Handler {
	return http.HandlerFunc(func(responseWriter http.ResponseWriter, request *http.Request) {
		host := altshiftForwardedHeaders.Host(request, trustForwardedHost)

		if _, ok := streamHosts[host]; ok && connectionOpenedFor(request, host, trustForwardedHost) {
			if err := http.NewResponseController(responseWriter).SetReadDeadline(time.Time{}); err != nil {
				// Not fatal: the request is still served, only with the deadline
				// the server set for it.
				logError(
					"An error occurred when clearing the request read deadline.",
					altshiftErrors.NewWithTrace(fmt.Errorf("response controller set read deadline: %w", err)),
					host,
				)
			}
		}

		handler.ServeHTTP(responseWriter, request)
	})
}

// connectionOpenedFor reports whether request arrived on a TLS connection whose
// server name is host, as the mux requires before routing to it; trusting the
// forwarded headers waives the check there, and so here.
func connectionOpenedFor(request *http.Request, host string, trustForwardedHost bool) bool {
	if trustForwardedHost {
		return true
	}

	return request.TLS != nil && altshiftForwardedHeaders.HostFromAuthority(request.TLS.ServerName) == host
}

// permittedCommonName reports whether the request carries a verified client
// certificate whose common name is in allowed.
//
// RequireAndVerifyClientCert guarantees the certificate, so the nil checks are
// unreachable in a correct configuration; they keep a misconfiguration a
// refusal rather than a panic.
func permittedCommonName(request *http.Request, allowed map[string]struct{}) bool {
	if request == nil || request.TLS == nil || len(request.TLS.PeerCertificates) == 0 {
		return false
	}

	_, ok := allowed[request.TLS.PeerCertificates[0].Subject.CommonName]
	return ok
}

// commonNameSet indexes common names for lookup.
func commonNameSet(commonNames []string) map[string]struct{} {
	set := make(map[string]struct{}, len(commonNames))
	for _, commonName := range commonNames {
		set[commonName] = struct{}{}
	}

	return set
}

// authorizeClients returns a handler admitting only the client certificates
// named in allowedCommonNames, regardless of method.
//
// Client authentication alone admits every machine the authority ever signed a
// certificate for, which is the whole fleet. A vhost that belongs to one
// machine -- Kibana, which fronts every log and the chat archive with no
// authentication of its own -- needs the narrower rule.
func authorizeClients(handler http.Handler, allowedCommonNames []string) http.Handler {
	allowed := commonNameSet(allowedCommonNames)

	return http.HandlerFunc(func(responseWriter http.ResponseWriter, request *http.Request) {
		if !permittedCommonName(request, allowed) {
			responseWriter.WriteHeader(http.StatusForbidden)
			return
		}

		handler.ServeHTTP(responseWriter, request)
	})
}

// safeMethods are the methods authorizeWrites treats as reads. The split is
// what makes a method rule a usable stand-in for an operation rule: the Docker
// Registry v2 API pulls with GET and HEAD and pushes with POST, PATCH, PUT and
// DELETE, so refusing the unsafe methods refuses exactly a push.
var safeMethods = map[string]struct{}{
	http.MethodGet:     {},
	http.MethodHead:    {},
	http.MethodOptions: {},
}

// isRead reports whether authorizeWrites may pass request without a write
// permission. A request asking to upgrade never is one: after a 101
// ReverseProxy relays raw bytes both ways, in which any method can follow.
func isRead(request *http.Request) bool {
	if len(request.Header.Values("Upgrade")) != 0 {
		return false
	}

	_, ok := safeMethods[request.Method]
	return ok
}

// authorizeWrites returns a handler admitting state-changing requests only from
// the client certificates named in allowedCommonNames, while leaving reads to
// every client the vhost's client authentication already admitted.
//
// Client authentication proves which machine is calling, not what it may do, so
// on a shared upstream every admitted machine gets that upstream's whole API.
// The container registry is the case in point: glory has to pull images, but
// pulling and pushing are the same endpoint set, so a certificate that permits
// one permits the other -- and an unauthorised push into a registry whose
// consumers run AutoUpdate=registry is remote code execution on the fleet.
//
// The caller must set UseClientAuthentication for the vhost. Without it there
// is no verified identity to check, and every write here is refused.
func authorizeWrites(handler http.Handler, allowedCommonNames []string) http.Handler {
	allowed := commonNameSet(allowedCommonNames)

	return http.HandlerFunc(func(responseWriter http.ResponseWriter, request *http.Request) {
		if isRead(request) {
			handler.ServeHTTP(responseWriter, request)
			return
		}

		if !permittedCommonName(request, allowed) {
			responseWriter.WriteHeader(http.StatusForbidden)
			return
		}

		handler.ServeHTTP(responseWriter, request)
	})
}

// authorizeHost wraps a vhost's handler in the authorization rules its
// configuration names. An empty WriteCommonNames means no write rule here, not
// one that admits nobody; ReadOnly is the rule that admits nobody. Without a
// configuration it refuses everything, as permittedCommonName does.
func authorizeHost(handler http.Handler, upstreamConfiguration *UpstreamConfiguration) http.Handler {
	if upstreamConfiguration == nil {
		return http.HandlerFunc(func(responseWriter http.ResponseWriter, _ *http.Request) {
			responseWriter.WriteHeader(http.StatusForbidden)
		})
	}

	switch {
	case upstreamConfiguration.ReadOnly:
		handler = authorizeWrites(handler, nil)
	case len(upstreamConfiguration.WriteCommonNames) != 0:
		handler = authorizeWrites(handler, upstreamConfiguration.WriteCommonNames)
	}

	// Outermost, so a client excluded from the vhost entirely is refused
	// before any narrower rule is consulted.
	if len(upstreamConfiguration.ClientCommonNames) != 0 {
		handler = authorizeClients(handler, upstreamConfiguration.ClientCommonNames)
	}

	return handler
}

// forwardedValue renders an RFC 7239 parameter value: as it is when it is a
// token, otherwise as a quoted-string, so that a host with a port stays one
// value rather than reading as more parameters.
func forwardedValue(value string) string {
	if value != "" && strings.Trim(value, tchars) == "" {
		return value
	}

	var builder strings.Builder
	builder.WriteByte('"')
	for i := range len(value) {
		if value[i] == '"' || value[i] == '\\' {
			builder.WriteByte('\\')
		}
		builder.WriteByte(value[i])
	}
	builder.WriteByte('"')

	return builder.String()
}

// tchars are the characters RFC 9110 allows in a token.
const tchars = "!#$%&'*+-.^_`|~0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"

// authorityIsWellFormed reports whether an authority's port, where it has one,
// is digits only, and its brackets, where it has them, hold an IPv6 address, as
// RFC 3986 has it. net.SplitHostPort accepts any port, and a Host of
// "a.example:1;for=10.0.0.1" or "[a.example]" would otherwise reach a.example.
func authorityIsWellFormed(authority string) bool {
	var port string
	var found bool

	if strings.HasPrefix(authority, "[") {
		end := strings.IndexByte(authority, ']')
		if end < 0 {
			return false
		}

		if address, err := netip.ParseAddr(authority[1:end]); err != nil || !address.Is6() {
			return false
		}

		rest := authority[end+1:]
		if rest == "" {
			return true
		}

		if port, found = strings.CutPrefix(rest, ":"); !found {
			return false
		}
	} else if _, port, found = strings.Cut(authority, ":"); !found {
		return true
	}

	return strings.Trim(port, "0123456789") == ""
}

// maxLoggedHostLength bounds the Host a refusal logs, so that a refusal cannot
// fill a log line.
const maxLoggedHostLength = 256

// rejectMalformedHost refuses a request whose Host authorityIsWellFormed
// refuses, before the Host is routed on or copied into a forwarded header. It
// logs the refusal itself, since the mux that logs the others never sees it.
func rejectMalformedHost(handler http.Handler, logWarning func(string, ...any)) http.Handler {
	return http.HandlerFunc(func(responseWriter http.ResponseWriter, request *http.Request) {
		if !authorityIsWellFormed(request.Host) {
			host := request.Host
			if len(host) > maxLoggedHostLength {
				host = host[:maxLoggedHostLength]
			}

			logWarning(
				"A request with a malformed host was refused.",
				slog.Group("source", slog.String("address", request.RemoteAddr)),
				slog.Group("url", slog.String("domain", host)),
			)

			responseWriter.WriteHeader(http.StatusBadRequest)
			return
		}

		handler.ServeHTTP(responseWriter, request)
	})
}

// newRootHandler wraps the vhost mux in what has to see a request before it:
// the Host check outermost, so nothing acts on a malformed Host, then the
// lifting of the read deadline for the streaming hosts.
func newRootHandler(
	vhostMux *altshiftMux.VhostMux,
	streamRequestBodyHosts map[string]struct{},
	logError func(string, error, ...any),
	logWarning func(string, ...any),
) http.Handler {
	var rootHandler http.Handler = vhostMux
	if len(streamRequestBodyHosts) != 0 {
		rootHandler = streamRequestBody(
			rootHandler,
			streamRequestBodyHosts,
			vhostMux.TrustForwardedHost,
			logError,
		)
	}

	return rejectMalformedHost(rootHandler, logWarning)
}

// clientClaimedHeaders are headers upstreams take a client's address or the
// public URL from that this proxy does not set, so a client's own value would
// pass as the proxy's. The X-Client-*, X-Server-Port and X-Tls-* headers are
// what a load balancer in front says of the client, which utils_go believes in
// a service that trusts client headers; nothing is in front of this proxy, so
// no upstream of it is to believe them.
var clientClaimedHeaders = []string{
	"X-Real-IP",
	"True-Client-IP",
	"CF-Connecting-IP",
	"X-Forwarded-Port",
	"X-Forwarded-Prefix",
	"X-Client-Ip-Address",
	"X-Client-Port",
	"X-Client-Geo-City-Name",
	"X-Client-Geo-Country-Iso-Code",
	"X-Client-Geo-Region-Iso-Code",
	"X-Server-Port",
	"X-Tls-Ja3-Fingerprint",
	"X-Tls-Ja4-Fingerprint",
}

// setForwardedHeaders populates the Forwarded (RFC 7239) and X-Forwarded-*
// headers on outbound from what inbound says about the client, and drops
// clientClaimedHeaders. They are set rather than appended: this is the first
// hop, so whatever the client claimed is not to be trusted or carried forward.
// The caller must ensure that both requests and outbound.Header are non-nil.
func setForwardedHeaders(outbound *http.Request, inbound *http.Request) {
	proto := "http"
	if inbound.TLS != nil {
		proto = "https"
	}

	clientIp, _, err := net.SplitHostPort(inbound.RemoteAddr)
	if err != nil {
		clientIp = inbound.RemoteAddr
	}

	requestHost := inbound.Host

	// Per RFC 7239 an IPv6 address is bracketed, which forwardedValue then
	// quotes (for="[2001:db8::1]").
	forwardedFor := clientIp
	if strings.Contains(clientIp, ":") {
		forwardedFor = "[" + clientIp + "]"
	}

	forwardedString := fmt.Sprintf("for=%s;proto=%s", forwardedValue(forwardedFor), proto)
	if requestHost != "" {
		forwardedString += ";host=" + forwardedValue(requestHost)
	}

	requestHeader := outbound.Header
	requestHeader.Set("Forwarded", forwardedString)
	requestHeader.Set("X-Forwarded-For", clientIp)
	requestHeader.Set("X-Forwarded-Proto", proto)

	if requestHost != "" {
		requestHeader.Set("X-Forwarded-Host", requestHost)
	}

	for _, name := range clientClaimedHeaders {
		requestHeader.Del(name)
	}
}

// newRewrite returns the ReverseProxy Rewrite hook for the upstream at target.
//
// Rewrite rather than Director: ReverseProxy appends the client address to
// X-Forwarded-For itself when a Director is used, which duplicated the address
// this already set. Rewrite leaves the header entirely to this function.
func newRewrite(target *url.URL, logError func(string, error, ...any)) func(*httputil.ProxyRequest) {
	return func(proxyRequest *httputil.ProxyRequest) {
		if proxyRequest == nil {
			logError(
				"Empty proxy request.",
				altshiftErrors.NewWithTrace(nil_error.New("proxy request")),
			)
			return
		}

		inbound := proxyRequest.In
		outbound := proxyRequest.Out
		if inbound == nil || outbound == nil {
			logError(
				"Empty HTTP request.",
				altshiftErrors.NewWithTrace(nil_error.New("http request")),
			)
			return
		}

		proxyRequest.SetURL(target)
		// SetURL points Host at the upstream. The upstream is addressed by name
		// here, so the host the client asked for has to be put back for it to
		// route on.
		outbound.Host = inbound.Host

		if outbound.Header == nil {
			logError(
				"Empty HTTP request header.",
				altshiftErrors.NewWithTrace(nil_error.New("http request header")),
			)
			return
		}

		setForwardedHeaders(outbound, inbound)
	}
}

type CliConfig struct {
	ServerAddress       string
	CertificateFilePath string
	KeyFilePath         string
	ConfigFilePath      string
	Verbose             bool
	// KeepResponseBody is how much of each response's body is kept for its log line; zero keeps all of it.
	KeepResponseBody int
}

func parseArguments(arguments []string) (*CliConfig, error) {
	config := &CliConfig{
		// The environment provides the defaults; an argument overrides one.
		ServerAddress:       altshiftEnv.GetEnvWithDefault("SERVER_ADDRESS", ":443"),
		CertificateFilePath: altshiftEnv.GetEnvWithDefault("CERTIFICATE_FILE_PATH", ""),
		KeyFilePath:         altshiftEnv.GetEnvWithDefault("CERTIFICATE_KEY_PATH", ""),
		ConfigFilePath:      altshiftEnv.GetEnvWithDefault("CONFIG_PATH", "/etc/reverse_proxy/config.json"),
	}

	parser := &argumentParser.Parser{
		ProgramName: programName,
		Description: "Serve configured hosts over TLS, proxying or redirecting each to its upstream.",
		Options: []option.Option{
			option.NewStringOption('a', "addr", "The address to serve on.", false, &config.ServerAddress),
			option.NewStringOption('c', "cert", "Path to the TLS certificate file.", false, &config.CertificateFilePath),
			option.NewStringOption('k', "key", "Path to the TLS key file.", false, &config.KeyFilePath),
			option.NewStringOption(0, "config", "Path to the configuration file.", false, &config.ConfigFilePath),
			option.NewBoolOption('v', "verbose", "Log at debug level.", false, &config.Verbose),
			option.WithDefault(option.WithMetavar(
				option.NewIntOption(
					0,
					"keep-response-body",
					"How much of each response's body to keep in memory for its log line, which shows at most its start. 0 keeps all of it.",
					false,
					&config.KeepResponseBody,
				),
				"BYTES",
			), strconv.Itoa(defaultKeepResponseBody)),
		},
	}

	if err := parser.Validate(); err != nil {
		return nil, altshiftErrors.New(fmt.Errorf("parser validate: %w", err))
	}

	if err := parser.ParseArgs(arguments); err != nil {
		return nil, altshiftErrors.New(fmt.Errorf("parse args: %w", err))
	}

	if config.KeepResponseBody < 0 {
		return nil, altshiftErrors.NewWithTrace(
			fmt.Errorf("%w: --keep-response-body is negative", altshiftErrors.ErrValidationError),
			config.KeepResponseBody,
		)
	}

	return config, nil
}

// decodeUpstreamConfigurations decodes the configuration file, a map from host
// to UpstreamConfiguration. A member UpstreamConfiguration does not declare is
// refused, so that a misspelled or miscased key fails startup rather than
// silently leaving a vhost without the restriction it names.
func decodeUpstreamConfigurations(data []byte) (map[string]*UpstreamConfiguration, error) {
	var hostToUpstreamConfiguration map[string]*UpstreamConfiguration
	if err := json.Unmarshal(data, &hostToUpstreamConfiguration, json.RejectUnknownMembers(true)); err != nil {
		return nil, altshiftErrors.NewWithTrace(fmt.Errorf("json unmarshal: %w", err))
	}

	if _, err := maskedUrlPaths(hostToUpstreamConfiguration); err != nil {
		return nil, altshiftErrors.New(fmt.Errorf("masked url paths: %w", err))
	}

	return hostToUpstreamConfiguration, nil
}

// newHostTlsConfig builds the TLS configuration a host is served with. When the
// host asks for client authentication, the certificates offered are pinned to
// the configured authority: with ClientCAs left unset Go verifies against the
// system roots instead, which accepts any certificate issued by any public
// authority and so authenticates nothing.
func newHostTlsConfig(
	certificate tls.Certificate,
	upstreamConfiguration *UpstreamConfiguration,
) (*tls.Config, error) {
	if upstreamConfiguration == nil {
		return nil, altshiftErrors.NewWithTrace(nil_error.New("upstream configuration"))
	}

	tlsConfig := &tls.Config{Certificates: []tls.Certificate{certificate}}

	if !upstreamConfiguration.UseClientAuthentication {
		return tlsConfig, nil
	}

	clientCaFilePath := upstreamConfiguration.ClientCaFilePath
	if clientCaFilePath == "" {
		return nil, altshiftErrors.NewWithTrace(empty_error.New("client ca file path"))
	}

	clientCaData, err := os.ReadFile(clientCaFilePath)
	if err != nil {
		return nil, altshiftErrors.NewWithTrace(
			fmt.Errorf("os read file (client ca): %w", err),
			clientCaFilePath,
		)
	}

	clientCaPool := x509.NewCertPool()
	if !clientCaPool.AppendCertsFromPEM(clientCaData) {
		return nil, altshiftErrors.NewWithTrace(
			fmt.Errorf("%w: no certificates in the client ca file", altshiftErrors.ErrParseError),
			clientCaFilePath,
		)
	}

	tlsConfig.ClientAuth = tls.RequireAndVerifyClientCert
	tlsConfig.ClientCAs = clientCaPool

	return tlsConfig, nil
}

// newServerTlsConfig returns the configuration the listener hands out, which
// selects a host's own configuration by the server name in the handshake. A
// server name nothing is configured for fails the handshake rather than being
// served another host's certificate.
//
// What a connection is allowed to ask for is settled here and nowhere else, so
// the mux refuses a request whose host is not the server name this matched on;
// without that, handshaking as a host that requires no client certificate and
// then addressing one that does would bypass its client authentication.
func newServerTlsConfig(hostToTlsConfig map[string]*tls.Config) *tls.Config {
	return &tls.Config{
		GetConfigForClient: func(clientHelloInfo *tls.ClientHelloInfo) (*tls.Config, error) {
			if clientHelloInfo == nil {
				return nil, altshiftErrors.NewWithTrace(nil_error.New("client hello info"))
			}

			serverName := clientHelloInfo.ServerName

			hostTlsConfig, ok := hostToTlsConfig[serverName]
			if !ok {
				// Fail the TLS handshake when there is no matching configuration for the server name.
				return nil, altshiftErrors.NewWithTrace(
					fmt.Errorf("%w: %q", errNoUpstreamConfiguration, serverName),
					serverName,
				)
			}

			return hostTlsConfig, nil
		},
	}
}

// newHttpServer returns the server main listens with.
func newHttpServer(serverAddress string, handler http.Handler, tlsConfig *tls.Config) *http.Server {
	return &http.Server{
		Addr:    serverAddress,
		Handler: handler,
		// Without these a client can hold a connection, or a request, open for
		// as long as it likes. WriteTimeout is left unset: a proxied response
		// takes as long as its upstream does, and ReadTimeout is lifted per host
		// by streamRequestBody for an upstream whose clients stream one.
		ReadHeaderTimeout: readHeaderTimeout,
		ReadTimeout:       readTimeout,
		IdleTimeout:       idleTimeout,
		MaxHeaderBytes:    maxHeaderBytes,
		TLSConfig:         tlsConfig,
	}
}

// newLoggerMaker returns what main makes its loggers with: each writes JSON
// entries to output through one entry_size_guard, so that what a client puts in
// a request cannot make an entry of any size, and masks in the URLs it logs
// what masks declares not for the log.
func newLoggerMaker(
	output io.Writer,
	logLevel slog.Level,
	masks []*http_context_extractor_config.MaskedUrlPath,
) func(eventAttrs ...any) *altshiftErrorLogger.Logger {
	guardedOutput := altshiftEntrySizeGuard.New(output)
	httpContextExtractor := &http_context_extractor.Extractor{MaskedUrlPaths: masks}

	return func(eventAttrs ...any) *altshiftErrorLogger.Logger {
		return &altshiftErrorLogger.Logger{
			Logger: altshiftContextLogger.New(
				slog.NewJSONHandler(
					guardedOutput,
					&slog.HandlerOptions{Level: logLevel, ReplaceAttr: schemaLog.ReplaceAttr},
				),
				&altshiftLog.ErrorContextExtractor{
					ContextExtractors: []altshiftLog.ContextExtractor{
						httpContextExtractor,
					},
				},
				httpContextExtractor,
			).With(slog.Group("event", eventAttrs...)),
		}
	}
}

func main() {
	config, err := parseArguments(os.Args[1:])
	if err != nil {
		// Help is an answer to an explicit request, not a failure.
		if errors.Is(err, argumentParserErrors.ErrHelp) {
			return
		}

		fmt.Fprintf(os.Stderr, "%s: %v\n", programName, err)
		os.Exit(1)
	}

	logLevel := slog.LevelInfo
	if config.Verbose {
		logLevel = slog.LevelDebug
	}

	// Without the vhosts' path masks until the configuration that declares them
	// is read; nothing before that logs a request.
	makeLogger := newLoggerMaker(os.Stdout, logLevel, nil)

	logger := makeLogger(slog.String("dataset", "reverse_proxy"))
	slog.SetDefault(logger.Logger)

	logFatal := func(reason string, err error, input ...any) {
		l := makeLogger(slog.String("dataset", "reverse_proxy"), slog.String("reason", reason))
		l.Fatal(err.Error(), err, input...)
	}

	logError := func(reason string, err error, input ...any) {
		l := makeLogger(slog.String("dataset", "reverse_proxy"), slog.String("reason", reason))
		l.Error(err.Error(), err, input...)
	}

	logWarning := func(reason string, attrs ...any) {
		l := makeLogger(slog.String("dataset", "reverse_proxy"), slog.String("reason", reason))
		l.Warn(reason, attrs...)
	}

	serverAddress := config.ServerAddress
	if serverAddress == "" {
		logFatal(
			"Empty server address.",
			altshiftErrors.NewWithTrace(empty_error.New("server address")),
		)
	}

	certificateFilePath := config.CertificateFilePath
	if certificateFilePath == "" {
		logFatal(
			"Empty certificate file path.",
			altshiftErrors.NewWithTrace(empty_error.New("certificate file path")),
		)
	}

	keyFilePath := config.KeyFilePath
	if keyFilePath == "" {
		logFatal(
			"Empty key file path.",
			altshiftErrors.NewWithTrace(empty_error.New("key file path")),
		)
	}

	configFilePath := config.ConfigFilePath
	if configFilePath == "" {
		logFatal(
			"Empty config path.",
			altshiftErrors.NewWithTrace(empty_error.New("config file path")),
		)
	}

	// Read the configuration file.

	configData, err := os.ReadFile(configFilePath)
	if err != nil {
		logFatal(
			"An error occurred when reading the configuration file.",
			altshiftErrors.NewWithTrace(fmt.Errorf("os read file (config): %w", err)),
			configFilePath,
		)
	}

	hostToUpstreamConfiguration, err := decodeUpstreamConfigurations(configData)
	if err != nil {
		logFatal(
			"An error occurred when decoding the configuration file.",
			altshiftErrors.New(fmt.Errorf("decode upstream configurations: %w", err)),
			configData,
		)
	}
	if len(hostToUpstreamConfiguration) == 0 {
		logger.Warn("The host to upstream configuration is empty.")
	}

	// From here on, every logger masks what the vhosts declare. The closures
	// above make theirs with makeLogger as it is when they are called.
	masks, err := maskedUrlPaths(hostToUpstreamConfiguration)
	if err != nil {
		logFatal("An error occurred when compiling the masked url paths.", err)
	}
	makeLogger = newLoggerMaker(os.Stdout, logLevel, masks)
	logger = makeLogger(slog.String("dataset", "reverse_proxy"))
	slog.SetDefault(logger.Logger)

	// Read the certificate material.

	certificateData, err := os.ReadFile(certificateFilePath)
	if err != nil {
		logFatal(
			"An error occurred when reading the certificate file.",
			altshiftErrors.NewWithTrace(fmt.Errorf("os read file (certificate): %w", err), certificateFilePath),
		)
	}
	if len(certificateData) == 0 {
		logFatal(
			"Empty certificate data.",
			altshiftErrors.NewWithTrace(empty_error.New("certificate data")),
		)
	}

	keyData, err := os.ReadFile(keyFilePath)
	if err != nil {
		logFatal(
			"An error occurred when reading the key file.",
			altshiftErrors.NewWithTrace(fmt.Errorf("os read file (key): %w", err), keyFilePath),
		)
	}
	if len(keyData) == 0 {
		logFatal(
			"Empty key data.",
			altshiftErrors.NewWithTrace(empty_error.New("key data")),
		)
	}

	certificate, err := tls.X509KeyPair(certificateData, keyData)
	if err != nil {
		logFatal(
			"An error occurred when parsing the certificate and key.",
			altshiftErrors.NewWithTrace(fmt.Errorf("tls x509 key pair: %w", err)),
		)
	}

	// Make the Vhost mux configuration.

	hostToSpecification := make(map[string]*altshiftMux.VhostMuxSpecification)
	hostToTlsConfig := make(map[string]*tls.Config)
	streamRequestBodyHosts := make(map[string]struct{})

	for host, upstreamConfiguration := range hostToUpstreamConfiguration {
		if upstreamConfiguration == nil {
			logFatal(
				"Empty upstream configuration.",
				altshiftErrors.NewWithTrace(nil_error.New("upstream configuration")),
			)
			// logFatal exits; this makes that plain to the reader and the compiler.
			continue
		}

		if upstreamConfiguration.StreamRequestBody {
			streamRequestBodyHosts[host] = struct{}{}
		}

		if len(upstreamConfiguration.ClientCommonNames) != 0 {
			if !upstreamConfiguration.UseClientAuthentication {
				logFatal(
					"Client common names without client authentication.",
					altshiftErrors.NewWithTrace(
						fmt.Errorf("%w: client_common_names requires use_client_authentication", altshiftErrors.ErrValidationError),
					),
					host,
				)
			}

			if upstreamConfiguration.Redirect {
				logFatal(
					"Client common names on a redirect.",
					altshiftErrors.NewWithTrace(
						fmt.Errorf("%w: client_common_names is meaningless with redirect", altshiftErrors.ErrValidationError),
					),
					host,
				)
			}
		}

		if upstreamConfiguration.ReadOnly {
			if len(upstreamConfiguration.WriteCommonNames) != 0 {
				logFatal(
					"Write common names on a read-only vhost.",
					altshiftErrors.NewWithTrace(
						fmt.Errorf("%w: write_common_names contradicts read_only", altshiftErrors.ErrValidationError),
					),
					host,
				)
			}

			if upstreamConfiguration.Redirect {
				logFatal(
					"Read-only on a redirect.",
					altshiftErrors.NewWithTrace(
						fmt.Errorf("%w: read_only is meaningless with redirect", altshiftErrors.ErrValidationError),
					),
					host,
				)
			}
		}

		if len(upstreamConfiguration.WriteCommonNames) != 0 {
			// Refusing at startup rather than serving a rule that cannot bind:
			// without client authentication there is no verified name to match,
			// and a redirect vhost never reaches an upstream to write to.
			if !upstreamConfiguration.UseClientAuthentication {
				logFatal(
					"Write common names without client authentication.",
					altshiftErrors.NewWithTrace(
						fmt.Errorf("%w: write_common_names requires use_client_authentication", altshiftErrors.ErrValidationError),
					),
					host,
				)
			}

			if upstreamConfiguration.Redirect {
				logFatal(
					"Write common names on a redirect.",
					altshiftErrors.NewWithTrace(
						fmt.Errorf("%w: write_common_names is meaningless with redirect", altshiftErrors.ErrValidationError),
					),
					host,
				)
			}
		}

		upstreamUrl := upstreamConfiguration.Url
		if upstreamUrl == "" {
			logFatal(
				"Empty upstream URL.",
				altshiftErrors.NewWithTrace(empty_error.New("upstream url")),
			)
		}

		target, err := url.Parse(upstreamUrl)
		if err != nil {
			logFatal(
				"An error occurred when parsing an upstream URL.",
				altshiftErrors.NewWithTrace(fmt.Errorf("url parse: %w", err)),
				upstreamUrl,
			)
		}

		// The TLS configuration is settled here rather than per handshake, so a
		// misconfiguration is a startup failure rather than a runtime one.
		hostTlsConfig, err := newHostTlsConfig(certificate, upstreamConfiguration)
		if err != nil {
			logFatal(
				"An error occurred when building a host TLS configuration.",
				altshiftErrors.New(fmt.Errorf("new host tls config: %w", err), host),
			)
			continue
		}

		hostToTlsConfig[host] = hostTlsConfig

		var specification *altshiftMux.VhostMuxSpecification

		if upstreamConfiguration.Redirect {
			specification = &altshiftMux.VhostMuxSpecification{RedirectTo: upstreamUrl}
		} else {
			proxy := &httputil.ReverseProxy{Rewrite: newRewrite(target, logError)}

			proxyLogger := makeLogger(
				slog.String("dataset", "reverse_proxy"),
				slog.String("reason", "A proxy error occurred."),
			)
			proxy.ErrorHandler = func(w http.ResponseWriter, r *http.Request, err error) {
				proxyLogger.Error(
					err.Error(),
					altshiftErrors.NewWithTrace(fmt.Errorf("proxy: %w", err)),
				)
				w.WriteHeader(http.StatusBadGateway)
			}

			specification = &altshiftMux.VhostMuxSpecification{Mux: authorizeHost(proxy, upstreamConfiguration)}
		}

		hostToSpecification[host] = specification
	}

	vhostMux := &altshiftMux.VhostMux{HostToSpecification: hostToSpecification}
	vhostMux.MaxStoredResponseBodySize = config.KeepResponseBody
	if config.Verbose {
		vhostMux.DoneCallback = func(ctx context.Context) {
			slog.DebugContext(ctx, "An HTTP response was served.")
		}
	}

	rootHandler := newRootHandler(vhostMux, streamRequestBodyHosts, logError, logWarning)

	server := newHttpServer(serverAddress, rootHandler, newServerTlsConfig(hostToTlsConfig))

	if err := server.ListenAndServeTLS("", ""); err != nil {
		logFatal(
			"An error occurred when listening and serving.",
			altshiftErrors.NewWithTrace(fmt.Errorf("http listen and serve: %w", err)),
		)
	}
}
