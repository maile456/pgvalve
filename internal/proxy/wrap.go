package proxy

import (
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"os/exec"
	"strings"
)

// RewriteDatabaseURL rewrites a PostgreSQL connection URL (postgres:// or postgresql://)
// to route through the local proxyAddr while preserving credentials, database, and parameters.
// It sets sslmode=disable on the rewritten client-to-local-proxy URL so local drivers connect
// smoothly, while returning upstreamAddr and whether upstream requested SSL.
func RewriteDatabaseURL(rawURL, proxyAddr string) (rewritten string, upstreamAddr string, upstreamSSL bool, err error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return "", "", false, fmt.Errorf("invalid DATABASE_URL: %w", err)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "postgres" && scheme != "postgresql" {
		return "", "", false, fmt.Errorf("unsupported URL scheme %q (expected postgres:// or postgresql://)", u.Scheme)
	}

	host := u.Hostname()
	if host == "" {
		host = "127.0.0.1"
	}
	port := u.Port()
	if port == "" {
		port = "5432"
	}
	upstreamAddr = net.JoinHostPort(host, port)

	q := u.Query()
	sslMode := strings.ToLower(q.Get("sslmode"))
	if sslMode == "require" || sslMode == "verify-ca" || sslMode == "verify-full" {
		upstreamSSL = true
	}

	// Build local proxied URL
	uCopy := *u
	uCopy.Host = proxyAddr
	q.Set("sslmode", "disable")
	uCopy.RawQuery = q.Encode()

	return uCopy.String(), upstreamAddr, upstreamSSL, nil
}

// WrapOptions configures `pgvalve wrap -- <cmd>`.
type WrapOptions struct {
	UpstreamURL  string
	UpstreamAddr string
	UpstreamSSL  bool
	EnvVar       string // Default: DATABASE_URL
	Command      []string
	Stdout       io.Writer
	Stderr       io.Writer
	Stdin        io.Reader
}

// WrapResult holds both the child process exit code and the proxy's audit Snapshot.
type WrapResult struct {
	ChildExitCode int
	Snapshot      Snapshot
}

// RunWrap starts an ephemeral proxy on 127.0.0.1:0, injects the rewritten database URL and
// PGHOST/PGPORT into the child command's environment, runs the command, and returns the audit snapshot.
func RunWrap(p *Proxy, opts WrapOptions) (*WrapResult, error) {
	if len(opts.Command) == 0 {
		return nil, errors.New("wrap requires a command after --")
	}
	if err := p.Start(); err != nil {
		return nil, fmt.Errorf("failed to start ephemeral proxy: %w", err)
	}
	defer p.Close()

	proxyAddr := p.Addr()
	pHost, pPort, _ := net.SplitHostPort(proxyAddr)
	envVar := opts.EnvVar
	if envVar == "" {
		envVar = "DATABASE_URL"
	}

	// Prepare child environment
	env := os.Environ()
	filtered := make([]string, 0, len(env)+4)
	for _, kv := range env {
		k, _, _ := strings.Cut(kv, "=")
		upperK := strings.ToUpper(k)
		if upperK == strings.ToUpper(envVar) || upperK == "PGHOST" || upperK == "PGPORT" || upperK == "PGSSLMODE" {
			continue
		}
		filtered = append(filtered, kv)
	}

	if opts.UpstreamURL != "" {
		rewritten, _, _, err := RewriteDatabaseURL(opts.UpstreamURL, proxyAddr)
		if err != nil {
			return nil, err
		}
		filtered = append(filtered, envVar+"="+rewritten)
	} else {
		filtered = append(filtered, fmt.Sprintf("%s=postgres://postgres@%s/postgres?sslmode=disable", envVar, proxyAddr))
	}
	filtered = append(filtered, "PGHOST="+pHost, "PGPORT="+pPort, "PGSSLMODE=disable")

	cmd := exec.Command(opts.Command[0], opts.Command[1:]...)
	cmd.Env = filtered
	cmd.Stdout = opts.Stdout
	cmd.Stderr = opts.Stderr
	cmd.Stdin = opts.Stdin

	exitCode := 0
	if err := cmd.Run(); err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			exitCode = exitErr.ExitCode()
		} else {
			return nil, fmt.Errorf("failed to run wrapped command: %w", err)
		}
	}

	return &WrapResult{
		ChildExitCode: exitCode,
		Snapshot:      p.Snapshot(),
	}, nil
}
