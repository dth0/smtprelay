package main

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/smtp"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/chrj/smtpd/v2"
	"github.com/emersion/go-msgauth/dkim"
	"github.com/kelseyhightower/envconfig"
)

const DKIMPATH = "/etc/smtprelay/dkim"

// shutdownTimeout bounds how long in-flight sessions get to finish on SIGTERM.
// Kubernetes sends SIGKILL after 30s by default.
const shutdownTimeout = 25 * time.Second

type Config struct {
	Listen       string `default:"0.0.0.0:25"`
	DkimKey      string `default:"dkim.key"`
	DkimSelector string `default:"default"`
	DkimDomain   string `default:"example.com"`
	// Hostname is announced in EHLO/HELO to remote MX servers.
	// Defaults to the OS hostname when empty.
	Hostname string
}

func NewConfig() (*Config, error) {
	cfg := &Config{}

	err := envconfig.Process("smtp", cfg)
	if err != nil {
		return nil, err
	}

	if cfg.Hostname == "" {
		cfg.Hostname, err = os.Hostname()
		if err != nil {
			return nil, fmt.Errorf("unable to determine hostname, set SMTP_HOSTNAME: %w", err)
		}
	}

	return cfg, nil
}

func loadPrivateKey(keyfile string) (crypto.Signer, error) {
	data, err := os.ReadFile(fmt.Sprintf("%s/%s", DKIMPATH, keyfile))
	if err != nil {
		return nil, err
	}

	signer, err := parsePrivateKey(data)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", keyfile, err)
	}

	return signer, nil
}

// parsePrivateKey accepts PKCS#1 RSA keys and PKCS#8 keys (RSA, Ed25519).
func parsePrivateKey(data []byte) (crypto.Signer, error) {
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, errors.New("no PEM data found")
	}

	switch block.Type {
	case "RSA PRIVATE KEY":
		return x509.ParsePKCS1PrivateKey(block.Bytes)
	case "PRIVATE KEY":
		key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
		if err != nil {
			return nil, err
		}
		// DKIM only defines rsa-sha256 and ed25519-sha256.
		switch k := key.(type) {
		case *rsa.PrivateKey:
			return k, nil
		case ed25519.PrivateKey:
			return k, nil
		default:
			return nil, fmt.Errorf("unsupported private key type %T (DKIM needs RSA or Ed25519)", key)
		}
	default:
		return nil, fmt.Errorf("unsupported PEM block type %q", block.Type)
	}
}

func main() {
	cfg, err := NewConfig()
	if err != nil {
		log.Fatalf("error parsing config: %s\n", err)
	}
	log.Printf("Load config: listen to %s, dkim (%s - %s - %s)", cfg.Listen, cfg.DkimDomain, cfg.DkimSelector, cfg.DkimKey)

	r := &relay{
		hostname: cfg.Hostname,
		port:     "25",
		lookupMX: net.LookupMX,
	}

	privatekey, err := loadPrivateKey(cfg.DkimKey)
	if err != nil {
		log.Printf("error load the privatekey %s: %s\n", cfg.DkimKey, err)
	} else {
		r.dkim = &dkim.SignOptions{
			Domain:   cfg.DkimDomain,
			Selector: cfg.DkimSelector,
			Signer:   privatekey,
		}
	}

	server := newServer(cfg.Hostname, r)

	go func() {
		log.Printf("Starting server at: (%s)\n", cfg.Listen)
		err := server.ListenAndServe(cfg.Listen)
		if err != nil && err != smtpd.ErrServerClosed {
			log.Fatalf("error server: %s\n", err)
		}
	}()

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGINT, syscall.SIGTERM)
	<-stop

	log.Println("Shutting down server")

	ctx, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
	defer cancel()

	if err := server.Shutdown(ctx); err != nil {
		log.Fatal(err)
	}
}

// newServer returns the inbound SMTP server that hands each message to r.
func newServer(hostname string, r *relay) *smtpd.Server {
	return &smtpd.Server{
		Hostname:      hostname,
		MaxRecipients: 1,
		Handler:       r.handle,
	}
}

func getDomain(email string) (string, error) {
	addr := strings.Split(email, "@")
	if len(addr) != 2 {
		return "", fmt.Errorf("malformed e-mail address: %s", email)
	}

	return addr[1], nil
}

// relay accepts a message and delivers it to the recipient domain's MX hosts.
type relay struct {
	hostname string            // announced in EHLO
	port     string            // remote SMTP port, "25" in production
	dkim     *dkim.SignOptions // nil disables signing
	lookupMX func(string) ([]*net.MX, error)
}

func (r *relay) handle(ctx context.Context, _ smtpd.Peer, env *smtpd.Envelope) (context.Context, error) {
	return ctx, r.relay(env)
}

func (r *relay) relay(env *smtpd.Envelope) error {
	// The body is a stream in smtpd v2. Buffer it once, since it may be sent
	// to several MX hosts. smtpd caps its size at Server.MaxMessageSize.
	data, err := io.ReadAll(env.Data)
	if err != nil {
		log.Println(err)
		return err
	}

	domain, err := getDomain(env.Recipients[0])
	if err != nil {
		log.Println(err)
		return err
	}

	hosts, err := r.lookupMailHosts(domain)
	if err != nil {
		log.Println(err)
		return err
	}

	if r.dkim != nil {
		var msg bytes.Buffer

		if err := dkim.Sign(&msg, bytes.NewReader(data), r.dkim); err != nil {
			log.Println(err)
			return err
		}

		data = msg.Bytes()
	}

	var errs []error
	for _, host := range hosts {
		err := deliver(net.JoinHostPort(host, r.port), r.hostname, env.Sender, env.Recipients, data)
		if err == nil {
			log.Printf("Sending email from %s to %s via %s\n", env.Sender, env.Recipients[0], host)
			return nil
		}
		log.Printf("delivery from %s to %s via %s failed: %s\n", env.Sender, env.Recipients[0], host, err)
		errs = append(errs, fmt.Errorf("%s: %w", host, err))
	}

	return fmt.Errorf("unable to deliver to %s: %w", domain, errors.Join(errs...))
}

// lookupMailHosts returns the hosts to try for domain, in preference order.
// Per RFC 5321 section 5.1, when a domain has no MX records the domain itself
// is used as an implicit MX. A null MX (RFC 7505) means the domain accepts no mail.
func (r *relay) lookupMailHosts(domain string) ([]string, error) {
	mx, err := r.lookupMX(domain)
	if err != nil {
		var dnsErr *net.DNSError
		if errors.As(err, &dnsErr) && dnsErr.IsNotFound {
			return []string{domain}, nil
		}
		return nil, err
	}

	if len(mx) == 0 {
		return []string{domain}, nil
	}

	if len(mx) == 1 && mx[0].Host == "." {
		return nil, fmt.Errorf("domain %s does not accept mail (null MX)", domain)
	}

	hosts := make([]string, 0, len(mx))
	for _, hop := range mx {
		hosts = append(hosts, strings.TrimRight(hop.Host, "."))
	}

	return hosts, nil
}

// deliver sends a message to addr (host:port), announcing helo as our
// hostname and upgrading to TLS when the server offers STARTTLS.
func deliver(addr, helo, from string, to []string, data []byte) error {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return err
	}

	c, err := smtp.Dial(addr)
	if err != nil {
		return err
	}
	defer c.Close()

	if err := c.Hello(helo); err != nil {
		return err
	}

	if ok, _ := c.Extension("STARTTLS"); ok {
		if err := c.StartTLS(&tls.Config{ServerName: host}); err != nil {
			return err
		}
	}

	if err := c.Mail(from); err != nil {
		return err
	}

	for _, rcpt := range to {
		if err := c.Rcpt(rcpt); err != nil {
			return err
		}
	}

	w, err := c.Data()
	if err != nil {
		return err
	}

	if _, err := w.Write(data); err != nil {
		return err
	}

	if err := w.Close(); err != nil {
		return err
	}

	return c.Quit()
}
