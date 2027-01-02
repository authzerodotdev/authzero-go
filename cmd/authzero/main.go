package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"flag"
	"fmt"
	"io"
	"maps"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"runtime"
	"runtime/debug"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/authzerodotdev/authzero-go"
)

const usage = `usage:
  authzero run [--project FILE] [--goal TEXT [--for DURATION]] [--no-browser] -- PROGRAM [ARGUMENTS]
  authzero share ROUTE --to ADDRESS [--key-env NAME | --key-file FILE] [--only TOOLS] [--allow-network] [--no-browser]
  authzero share ROUTE [--only TOOLS] [--no-browser] -- PROGRAM [ARGUMENTS]
  authzero version

"authzero run" signs you in, starts the program and gives it addresses on this
computer instead of keys. When the program ends, so does its access.

https://developers.authzero.dev/relay/run

"authzero share" connects an MCP server on this computer, so that the agents
that work for you reach it, and nobody else. Which application and client comes
from --application and --client, or from authzero.json (--project FILE).

https://developers.authzero.dev/relay/share
`

const (
	failed     = 1
	wrongUse   = 2
	notStarted = 127
	endLimit   = 10 * time.Second
)

func main() {
	os.Exit(command(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

func command(args []string, in io.Reader, out, notes io.Writer) int {
	switch {
	case len(args) == 1 && args[0] == "version":
		version := "unknown"
		if info, ok := debug.ReadBuildInfo(); ok {
			version = info.Main.Version
		}
		_, _ = fmt.Fprintln(out, version)
		return 0
	case len(args) > 0 && args[0] == "run":
	case len(args) > 0 && args[0] == "share":
		return shareCommand(args[1:], notes)
	case len(args) == 1 && slices.Contains([]string{"help", "--help", "-h"}, args[0]):
		_, _ = fmt.Fprint(out, usage)
		return 0
	default:
		_, _ = fmt.Fprint(notes, usage)
		return wrongUse
	}
	code, err := run(args[1:], in, out, notes)
	if err != nil {
		_, _ = fmt.Fprintln(notes, "authzero run:", strings.TrimPrefix(err.Error(), "authzero: "))
	}
	return code
}

func run(args []string, in io.Reader, out, notes io.Writer) (int, error) {
	flags := flag.NewFlagSet("run", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	file := flags.String("project", defaultProject, "")
	goal := flags.String("goal", "", "")
	length := flags.Duration("for", 8*time.Hour, "")
	quiet := flags.Bool("no-browser", false, "")
	if err := flags.Parse(args); err != nil || flags.NArg() == 0 {
		_, _ = fmt.Fprint(notes, usage)
		return wrongUse, nil
	}
	program, err := exec.LookPath(flags.Arg(0))
	if err != nil {
		return notStarted, err
	}
	p, err := readProject(*file)
	if err != nil {
		return wrongUse, err
	}
	transport, err := transportFor(os.Getenv("AUTHZERO_CA_FILE"))
	if err != nil {
		return wrongUse, err
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	defer stop()
	person, err := authzero.SignIn(ctx, authzero.PersonConfig{
		Issuer: p.Application, ClientID: p.Client, Resources: p.resources(), Scopes: p.Scopes,
		Goal: *goal, GoalEnds: time.Now().Add(*length), //nolint:forbidigo // the command has no other clock
		HTTPClient: &http.Client{Transport: transport, Timeout: endLimit},
		Open: func(address string) error {
			_, _ = fmt.Fprintf(notes, "Sign in at %s:\n  %s\n", p.Application, address)
			if !*quiet {
				_ = browser(address)
			}
			return nil
		},
	})
	if err != nil {
		return failed, err
	}
	defer func() {
		ending, cancel := context.WithTimeout(context.Background(), endLimit)
		defer cancel()
		if err := person.End(ending); err != nil {
			_, _ = fmt.Fprintln(notes, "authzero run: the access could not be taken back and ends by itself within minutes:", err)
		}
	}()
	door, closeDoor, err := openDoor(ctx, p, person, transport)
	if err != nil {
		return failed, err
	}
	defer closeDoor()
	signals := make(chan os.Signal, 4)
	signal.Notify(signals, os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	defer signal.Stop(signals)
	stop()
	_, _ = fmt.Fprintf(notes, "Signed in. %s gets %s.\n", flags.Arg(0), strings.Join(slices.Sorted(maps.Keys(p.Environment)), ", "))
	return start(program, flags.Args(), append(os.Environ(), door.environment()...), signals, in, out, notes)
}

func start(program string, args, environment []string, signals <-chan os.Signal, in io.Reader, out, notes io.Writer) (int, error) {
	child := exec.Command(program, args[1:]...) //nolint:gosec,noctx // the person names the program, and only signals end it
	child.Args[0] = args[0]
	child.Env, child.Stdin, child.Stdout, child.Stderr = environment, in, out, notes
	if err := child.Start(); err != nil {
		return notStarted, err
	}
	ended := make(chan error, 1)
	go func() { ended <- child.Wait() }()
	for {
		select {
		case s := <-signals:
			if s != os.Interrupt {
				_ = child.Process.Signal(s)
			}
		case err := <-ended:
			var exit *exec.ExitError
			if err == nil {
				return 0, nil
			}
			if !errors.As(err, &exit) {
				return failed, err
			}
			if s, ok := exit.Sys().(syscall.WaitStatus); ok && s.Signaled() {
				return 128 + int(s.Signal()), nil
			}
			return exit.ExitCode(), nil
		}
	}
}

func transportFor(authority string) (*http.Transport, error) {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	if authority == "" {
		return transport, nil
	}
	raw, err := os.ReadFile(authority) //nolint:gosec // the person names the file
	if err != nil {
		return nil, err
	}
	pool, err := x509.SystemCertPool()
	if err != nil {
		return nil, err
	}
	if !pool.AppendCertsFromPEM(raw) {
		return nil, errors.New("AUTHZERO_CA_FILE has no certificate")
	}
	transport.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: pool}
	return transport, nil
}

func browser(address string) error {
	name, args := "xdg-open", []string{address}
	switch runtime.GOOS {
	case "darwin":
		name = "open"
	case "windows":
		name, args = "rundll32", []string{"url.dll,FileProtocolHandler", address}
	}
	return exec.Command(name, args...).Run() //nolint:gosec,noctx // the address is checked by the library
}
