package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/chrj/smtpd/v2"
	"github.com/emersion/go-msgauth/dkim"
)

// testMessage uses LF line endings because that is how smtpd hands message
// data to the handler; net/smtp converts them to CRLF on the wire.
const testMessage = "From: sender@example.org\n" +
	"To: rcpt@dest.test\n" +
	"Subject: hello\n" +
	"\n" +
	"body line\n"

// --- config ---------------------------------------------------------------

func TestNewConfigDefaults(t *testing.T) {
	for _, k := range []string{"SMTP_LISTEN", "SMTP_DKIMKEY", "SMTP_DKIMSELECTOR", "SMTP_DKIMDOMAIN", "SMTP_HOSTNAME"} {
		t.Setenv(k, "")
		os.Unsetenv(k)
	}

	cfg, err := NewConfig()
	if err != nil {
		t.Fatal(err)
	}

	want, _ := os.Hostname()
	if cfg.Hostname != want {
		t.Errorf("Hostname = %q, want OS hostname %q", cfg.Hostname, want)
	}
	if cfg.Listen != "0.0.0.0:25" || cfg.DkimKey != "dkim.key" || cfg.DkimSelector != "default" || cfg.DkimDomain != "example.com" {
		t.Errorf("unexpected defaults: %+v", cfg)
	}
}

func TestNewConfigFromEnv(t *testing.T) {
	t.Setenv("SMTP_HOSTNAME", "relay.example.org")
	t.Setenv("SMTP_LISTEN", "127.0.0.1:2525")
	t.Setenv("SMTP_DKIMDOMAIN", "example.org")
	t.Setenv("SMTP_DKIMSELECTOR", "s1")
	t.Setenv("SMTP_DKIMKEY", "k.pem")

	cfg, err := NewConfig()
	if err != nil {
		t.Fatal(err)
	}

	want := Config{Listen: "127.0.0.1:2525", DkimKey: "k.pem", DkimSelector: "s1", DkimDomain: "example.org", Hostname: "relay.example.org"}
	if *cfg != want {
		t.Errorf("cfg = %+v, want %+v", *cfg, want)
	}
}

// --- DKIM key parsing -----------------------------------------------------

func pemBytes(t *testing.T, typ string, der []byte) []byte {
	t.Helper()
	return pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: der})
}

func pkcs8(t *testing.T, key any) []byte {
	t.Helper()
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return pemBytes(t, "PRIVATE KEY", der)
}

func TestParsePrivateKey(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	_, edKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name    string
		data    []byte
		wantErr string // empty means success, "*" means any error
	}{
		{"pkcs1 rsa", pemBytes(t, "RSA PRIVATE KEY", x509.MarshalPKCS1PrivateKey(rsaKey)), ""},
		{"pkcs8 rsa", pkcs8(t, rsaKey), ""},
		{"pkcs8 ed25519", pkcs8(t, edKey), ""},
		{"pkcs8 ecdsa is not usable for DKIM", pkcs8(t, ecKey), "unsupported private key type"},
		{"not PEM", []byte("garbage"), "no PEM data"},
		{"empty", nil, "no PEM data"},
		{"unsupported block type", pemBytes(t, "EC PRIVATE KEY", []byte{1, 2, 3}), "unsupported PEM block type"},
		{"corrupt pkcs1", pemBytes(t, "RSA PRIVATE KEY", []byte{1, 2, 3}), "*"},
		{"corrupt pkcs8", pemBytes(t, "PRIVATE KEY", []byte{1, 2, 3}), "*"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			signer, err := parsePrivateKey(tt.data)
			if tt.wantErr == "" {
				if err != nil || signer == nil {
					t.Fatalf("got (%v, %v), want a signer", signer, err)
				}
				return
			}
			if err == nil || (tt.wantErr != "*" && !strings.Contains(err.Error(), tt.wantErr)) {
				t.Fatalf("err = %v, want it to contain %q", err, tt.wantErr)
			}
		})
	}
}

// --- address and MX handling ----------------------------------------------

func TestGetDomain(t *testing.T) {
	tests := []struct {
		in, want string
		wantErr  bool
	}{
		{"user@example.com", "example.com", false},
		{"no-at-sign", "", true},
		{"a@b@c", "", true},
		{"", "", true},
	}
	for _, tt := range tests {
		got, err := getDomain(tt.in)
		if (err != nil) != tt.wantErr || got != tt.want {
			t.Errorf("getDomain(%q) = (%q, %v), want (%q, err=%v)", tt.in, got, err, tt.want, tt.wantErr)
		}
	}
}

func TestLookupMailHosts(t *testing.T) {
	notFound := &net.DNSError{Err: "no such host", Name: "dest.test", IsNotFound: true}
	timeout := &net.DNSError{Err: "i/o timeout", Name: "dest.test", IsTimeout: true}

	tests := []struct {
		name    string
		mx      []*net.MX
		err     error
		want    []string
		wantErr bool
	}{
		{
			name: "MX hosts keep order and lose trailing dot",
			mx:   []*net.MX{{Host: "mx1.dest.test.", Pref: 10}, {Host: "mx2.dest.test.", Pref: 20}},
			want: []string{"mx1.dest.test", "mx2.dest.test"},
		},
		{name: "no MX records falls back to the domain", mx: nil, want: []string{"dest.test"}},
		{name: "not found falls back to the domain", err: notFound, want: []string{"dest.test"}},
		{name: "other DNS errors are returned", err: timeout, wantErr: true},
		{name: "null MX rejects the domain", mx: []*net.MX{{Host: ".", Pref: 0}}, wantErr: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := &relay{lookupMX: func(string) ([]*net.MX, error) { return tt.mx, tt.err }}
			got, err := r.lookupMailHosts("dest.test")
			if (err != nil) != tt.wantErr {
				t.Fatalf("err = %v, wantErr %v", err, tt.wantErr)
			}
			if strings.Join(got, ",") != strings.Join(tt.want, ",") {
				t.Fatalf("hosts = %v, want %v", got, tt.want)
			}
		})
	}
}

// --- delivery against a fake MX server ------------------------------------

type received struct {
	helo       string
	sender     string
	recipients []string
	data       []byte
}

type fakeMX struct {
	port string
	mu   sync.Mutex
	msgs []received
}

func (f *fakeMX) messages() []received {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]received(nil), f.msgs...)
}

// startFakeMX runs an SMTP server on 127.0.0.1 that records what it receives.
func startFakeMX(t *testing.T, tlsConfig *tls.Config) *fakeMX {
	t.Helper()

	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	_, port, _ := net.SplitHostPort(l.Addr().String())

	f := &fakeMX{port: port}
	srv := &smtpd.Server{
		TLSConfig: tlsConfig,
		Handler: func(ctx context.Context, p smtpd.Peer, env *smtpd.Envelope) (context.Context, error) {
			data, err := io.ReadAll(env.Data)
			if err != nil {
				return ctx, err
			}
			f.mu.Lock()
			defer f.mu.Unlock()
			f.msgs = append(f.msgs, received{helo: p.HeloName, sender: env.Sender, recipients: env.Recipients, data: data})
			return ctx, nil
		},
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		srv.Serve(l)
	}()
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		srv.Shutdown(ctx)
		// Shutdown can run before Serve has registered the listener (tests
		// that never connect), so close it ourselves and wait for Serve.
		l.Close()
		<-done
	})

	return f
}

// closedPort returns a port on 127.0.0.1 with nothing listening.
func closedPort(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	_, port, _ := net.SplitHostPort(l.Addr().String())
	l.Close()
	return port
}

func staticMX(hosts ...string) func(string) ([]*net.MX, error) {
	return func(string) ([]*net.MX, error) {
		mx := make([]*net.MX, len(hosts))
		for i, h := range hosts {
			mx[i] = &net.MX{Host: h + ".", Pref: uint16(i * 10)}
		}
		return mx, nil
	}
}

func envelope(rcpt string) *smtpd.Envelope {
	return &smtpd.Envelope{
		Sender:     "sender@example.org",
		Recipients: []string{rcpt},
		Data:       io.NopCloser(strings.NewReader(testMessage)),
	}
}

// handle calls the smtpd handler the way the server does.
func handle(r *relay, env *smtpd.Envelope) error {
	_, err := r.handle(context.Background(), smtpd.Peer{}, env)
	return err
}

func TestRelayDeliversWithoutDKIM(t *testing.T) {
	mx := startFakeMX(t, nil)
	r := &relay{hostname: "relay.example.org", port: mx.port, lookupMX: staticMX("127.0.0.1")}

	if err := handle(r, envelope("rcpt@dest.test")); err != nil {
		t.Fatal(err)
	}

	msgs := mx.messages()
	if len(msgs) != 1 {
		t.Fatalf("got %d messages, want 1", len(msgs))
	}
	got := msgs[0]
	if got.helo != "relay.example.org" {
		t.Errorf("EHLO name = %q, want the configured hostname", got.helo)
	}
	if got.sender != "sender@example.org" || strings.Join(got.recipients, ",") != "rcpt@dest.test" {
		t.Errorf("envelope = %s -> %v", got.sender, got.recipients)
	}
	if !bytes.Equal(got.data, []byte(testMessage)) {
		t.Errorf("data changed in transit:\n%q\nwant\n%q", got.data, testMessage)
	}
	if bytes.Contains(got.data, []byte("DKIM-Signature")) {
		t.Error("message was signed although DKIM is disabled")
	}
}

func TestRelaySignsWithDKIM(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	mx := startFakeMX(t, nil)
	r := &relay{
		hostname: "relay.example.org",
		port:     mx.port,
		lookupMX: staticMX("127.0.0.1"),
		dkim:     &dkim.SignOptions{Domain: "example.org", Selector: "s1", Signer: priv},
	}

	if err := handle(r, envelope("rcpt@dest.test")); err != nil {
		t.Fatal(err)
	}

	msgs := mx.messages()
	if len(msgs) != 1 {
		t.Fatalf("got %d messages, want 1", len(msgs))
	}

	txt := "v=DKIM1; k=ed25519; p=" + base64.StdEncoding.EncodeToString(pub)
	verifs, err := dkim.VerifyWithOptions(bytes.NewReader(msgs[0].data), &dkim.VerifyOptions{
		LookupTXT: func(name string) ([]string, error) {
			if name != "s1._domainkey.example.org" {
				return nil, errors.New("unexpected lookup " + name)
			}
			return []string{txt}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(verifs) != 1 {
		t.Fatalf("got %d DKIM signatures, want 1", len(verifs))
	}
	if verifs[0].Err != nil {
		t.Fatalf("DKIM signature does not verify: %v", verifs[0].Err)
	}
	if verifs[0].Domain != "example.org" {
		t.Errorf("signed domain = %q, want example.org", verifs[0].Domain)
	}
}

func TestRelayFailsOverToNextMX(t *testing.T) {
	mx := startFakeMX(t, nil)
	// The fake server only listens on 127.0.0.1, so ::1 is refused (or
	// unreachable without IPv6), which forces a move to the second MX.
	r := &relay{hostname: "relay.example.org", port: mx.port, lookupMX: staticMX("::1", "127.0.0.1")}

	if err := handle(r, envelope("rcpt@dest.test")); err != nil {
		t.Fatal(err)
	}
	if n := len(mx.messages()); n != 1 {
		t.Fatalf("got %d messages, want 1", n)
	}
}

func TestRelayReportsEveryFailedMX(t *testing.T) {
	r := &relay{hostname: "relay.example.org", port: closedPort(t), lookupMX: staticMX("::1", "127.0.0.1")}

	err := handle(r, envelope("rcpt@dest.test"))
	if err == nil {
		t.Fatal("expected an error when no MX accepts the message")
	}
	for _, want := range []string{"dest.test", "::1", "127.0.0.1"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q does not mention %q", err, want)
		}
	}
}

func TestRelayRejectsBeforeDelivery(t *testing.T) {
	tests := []struct {
		name     string
		rcpt     string
		lookupMX func(string) ([]*net.MX, error)
	}{
		{"malformed recipient", "not-an-address", staticMX("127.0.0.1")},
		{"null MX", "rcpt@dest.test", func(string) ([]*net.MX, error) { return []*net.MX{{Host: "."}}, nil }},
		{"DNS failure", "rcpt@dest.test", func(string) ([]*net.MX, error) {
			return nil, &net.DNSError{Err: "server misbehaving", IsTemporary: true}
		}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			mx := startFakeMX(t, nil)
			r := &relay{hostname: "relay.example.org", port: mx.port, lookupMX: tt.lookupMX}

			if err := handle(r, envelope(tt.rcpt)); err == nil {
				t.Fatal("expected an error")
			}
			if n := len(mx.messages()); n != 0 {
				t.Fatalf("got %d messages, want none", n)
			}
		})
	}
}

// selfSignedTLS returns a server TLS config with a certificate nobody trusts.
func selfSignedTLS(t *testing.T) *tls.Config {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "127.0.0.1"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}

	return &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}
}

// When the MX offers STARTTLS the relay must use it and verify the
// certificate: an untrusted certificate fails delivery instead of silently
// falling back to plaintext or skipping verification.
func TestDeliverVerifiesSTARTTLSCertificate(t *testing.T) {
	mx := startFakeMX(t, selfSignedTLS(t))

	err := deliver(net.JoinHostPort("127.0.0.1", mx.port), "relay.example.org", "sender@example.org", []string{"rcpt@dest.test"}, []byte(testMessage))
	if err == nil {
		t.Fatal("delivery succeeded against an untrusted STARTTLS certificate")
	}
	var certErr *tls.CertificateVerificationError
	if !errors.As(err, &certErr) {
		t.Errorf("err = %v, want a certificate verification error", err)
	}
	if n := len(mx.messages()); n != 0 {
		t.Fatalf("got %d messages, want none", n)
	}
}

func TestDeliverRejectsBadAddress(t *testing.T) {
	if err := deliver("missing-port", "relay.example.org", "a@b", []string{"c@d"}, nil); err == nil {
		t.Fatal("expected an error for an address without a port")
	}
}

// --- inbound server -------------------------------------------------------

// startRelay runs the production inbound server (newServer) on 127.0.0.1 and
// returns its address.
func startRelay(t *testing.T, r *relay) string {
	t.Helper()

	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}

	srv := newServer("relay.example.org", r)
	done := make(chan struct{})
	go func() {
		defer close(done)
		srv.Serve(l)
	}()
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		srv.Shutdown(ctx)
		l.Close()
		<-done
	})

	return l.Addr().String()
}

// smtpSession writes the client's lines in one go and returns everything the
// server sent until it closed the connection.
func smtpSession(t *testing.T, addr, script string) string {
	t.Helper()

	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()

	c.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.WriteString(c, script); err != nil {
		t.Fatal(err)
	}
	out, _ := io.ReadAll(c)
	return string(out)
}

func TestInboundRelaysEndToEnd(t *testing.T) {
	mx := startFakeMX(t, nil)
	addr := startRelay(t, &relay{hostname: "relay.example.org", port: mx.port, lookupMX: staticMX("127.0.0.1")})

	out := smtpSession(t, addr, "EHLO client.test\r\n"+
		"MAIL FROM:<sender@example.org>\r\n"+
		"RCPT TO:<rcpt@dest.test>\r\n"+
		"DATA\r\n"+
		strings.ReplaceAll(testMessage, "\n", "\r\n")+
		".\r\n"+
		"QUIT\r\n")

	if !strings.HasPrefix(out, "220 relay.example.org") {
		t.Errorf("greeting does not use the configured hostname:\n%s", out)
	}

	msgs := mx.messages()
	if len(msgs) != 1 {
		t.Fatalf("got %d messages at the MX, want 1; session:\n%s", len(msgs), out)
	}
	if !bytes.Equal(msgs[0].data, []byte(testMessage)) {
		t.Errorf("data = %q, want %q", msgs[0].data, testMessage)
	}
}

func TestInboundAcceptsOneRecipient(t *testing.T) {
	mx := startFakeMX(t, nil)
	addr := startRelay(t, &relay{hostname: "relay.example.org", port: mx.port, lookupMX: staticMX("127.0.0.1")})

	out := smtpSession(t, addr, "EHLO client.test\r\n"+
		"MAIL FROM:<sender@example.org>\r\n"+
		"RCPT TO:<one@dest.test>\r\n"+
		"RCPT TO:<two@dest.test>\r\n"+
		"QUIT\r\n")

	// The reply to the second RCPT is the one just before QUIT's 221.
	lines := strings.Split(strings.TrimSpace(out), "\r\n")
	if len(lines) < 2 || !strings.HasPrefix(lines[len(lines)-1], "221") {
		t.Fatalf("unexpected session:\n%s", out)
	}
	if reply := lines[len(lines)-2]; !strings.HasPrefix(reply, "452") && !strings.HasPrefix(reply, "5") {
		t.Fatalf("second recipient got %q, want it refused; session:\n%s", reply, out)
	}
}

// SMTP smuggling: a message must end only at <CRLF>.<CRLF>. A bare <LF>.<LF>
// is body text. If the inbound server took it as the end of the message, the
// text after it would run as a second, attacker-written transaction on the
// relay. smtpd v1 (textproto.DotReader) had this flaw; v2 does not.
func TestInboundIgnoresSmuggledMessage(t *testing.T) {
	mx := startFakeMX(t, nil)
	addr := startRelay(t, &relay{hostname: "relay.example.org", port: mx.port, lookupMX: staticMX("127.0.0.1")})

	for name, terminator := range map[string]string{
		"bare LF":   "\n.\n",
		"bare CR":   "\r.\r",
		"LF and CR": "\r\n.\n",
	} {
		t.Run(name, func(t *testing.T) {
			before := len(mx.messages())

			out := smtpSession(t, addr, "EHLO client.test\r\n"+
				"MAIL FROM:<sender@example.org>\r\n"+
				"RCPT TO:<rcpt@dest.test>\r\n"+
				"DATA\r\n"+
				"Subject: real\r\n\r\nreal body"+terminator+
				"MAIL FROM:<spoofed@victim.test>\r\n"+
				"RCPT TO:<target@dest.test>\r\n"+
				"DATA\r\n"+
				"Subject: smuggled\r\n\r\nsmuggled body\r\n"+
				".\r\n"+
				"QUIT\r\n")

			msgs := mx.messages()[before:]
			if len(msgs) != 1 {
				t.Fatalf("got %d messages at the MX, want 1 (smuggling?); session:\n%s", len(msgs), out)
			}
			if msgs[0].sender != "sender@example.org" {
				t.Errorf("sender = %q, want sender@example.org", msgs[0].sender)
			}
			if !bytes.Contains(msgs[0].data, []byte("smuggled body")) {
				t.Errorf("smuggled text should have stayed inside the first message: %q", msgs[0].data)
			}
		})
	}
}
