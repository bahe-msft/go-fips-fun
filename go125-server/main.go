package main

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/fips140"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"flag"
	"fmt"
	"log"
	"math/big"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"time"
)

func requireFIPS140() {
	if !fips140.Enabled() {
		log.Fatalf("FIPS 140-3 mode is not enabled. Set the environment variable GODEBUG=fips140=on and restart.")
	}
}

func main() {
	requireFIPS140()

	// --- Flags ---
	addr := flag.String("addr", ":8443", "TCP listen address")
	hostnames := flag.String("hosts", "localhost,127.0.0.1", "Comma-separated hostnames/IPs for the cert SAN")
	cn := flag.String("cn", "localhost", "Certificate Common Name")
	keyType := flag.String("key", "ed25519", "Key type: ed25519 or p256")
	saveCert := flag.String("save-cert", "", "Path to write PEM certificate (optional)")
	saveKey := flag.String("save-key", "", "Path to write PEM private key (optional)")
	minTLS := flag.String("min", "1.2", "Min TLS version (1.2 or 1.3)")
	maxTLS := flag.String("max", "1.3", "Max TLS version (1.2 or 1.3)")
	msg := flag.String("msg", "Hello, TLS world 👋", "Response body for /")
	flag.Parse()

	// --- Generate cert & key ---
	certPEM, keyPEM, tlsCert, fp := mustMakeSelfSigned(*cn, strings.Split(*hostnames, ","), *keyType)
	log.Printf("Generated self-signed cert (SHA-256 fingerprint): %s", fp)

	// Optionally save
	if *saveCert != "" {
		if err := os.WriteFile(*saveCert, certPEM, 0600); err != nil {
			log.Fatalf("write cert: %v", err)
		}
		log.Printf("Wrote certificate to %s", *saveCert)
	}
	if *saveKey != "" {
		if err := os.WriteFile(*saveKey, keyPEM, 0600); err != nil {
			log.Fatalf("write key: %v", err)
		}
		log.Printf("Wrote private key to %s", *saveKey)
	}

	// --- TLS config ---
	tc := &tls.Config{
		Certificates: []tls.Certificate{tlsCert},
		MinVersion:   parseTLSVersion(*minTLS, true),
		MaxVersion:   parseTLSVersion(*maxTLS, false),
		// ALPN for HTTP/1.1 (works with curl -k https://localhost:8443/)
		// NextProtos: []string{"http/1.1"},
	}
	fmt.Printf("%x %x\n", tc.MinVersion, tc.MaxVersion)

	// --- HTTP server ---
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		// Log TLS details per request
		if r.TLS != nil {
			log.Printf("conn: version=%s cipher=%s alpn=%s sni=%s",
				tlsVersionName(r.TLS.Version),
				tlsCipherName(r.TLS.CipherSuite),
				r.TLS.NegotiatedProtocol,
				r.TLS.ServerName,
			)
		}
		fmt.Fprintf(w, "%s\n", *msg)
	})
	mux.HandleFunc("/cert", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/x-pem-file")
		w.Write(certPEM)
	})

	srv := &http.Server{
		Addr:      *addr,
		Handler:   mux,
		TLSConfig: tc,
		// Good defaults
		ReadHeaderTimeout: 5 * time.Second,
	}

	// Graceful shutdown
	idleConnsClosed := make(chan struct{})
	go func() {
		c := make(chan os.Signal, 1)
		signal.Notify(c, os.Interrupt)
		<-c
		log.Println("Shutting down...")
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
		close(idleConnsClosed)
	}()

	// Listen with TLS manually so we can log early errors nicely
	ln, err := net.Listen("tcp", *addr)
	if err != nil {
		log.Fatalf("listen: %v", err)
	}
	tlsLn := tls.NewListener(ln, tc)
	log.Printf("Serving on https://%s (hosts: %s) key=%s minTLS=%s maxTLS=%s",
		ln.Addr().String(), *hostnames, strings.ToUpper(*keyType), *minTLS, *maxTLS)

	if err := srv.Serve(tlsLn); err != nil && err != http.ErrServerClosed {
		log.Fatalf("serve: %v", err)
	}
	<-idleConnsClosed
	log.Println("Bye.")
}

// mustMakeSelfSigned generates a self-signed cert+key and returns PEM blobs, tls.Certificate,
// and a SHA-256 fingerprint of the DER cert.
func mustMakeSelfSigned(commonName string, sans []string, keyType string) ([]byte, []byte, tls.Certificate, string) {
	// Key
	var priv any
	var pub crypto.PublicKey
	switch strings.ToLower(keyType) {
	case "ed25519":
		_, edPriv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			log.Fatalf("gen ed25519: %v", err)
		}
		priv = edPriv
		pub = edPriv.Public()
	case "p256":
		ecPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			log.Fatalf("gen p256: %v", err)
		}
		priv = ecPriv
		pub = ecPriv.Public()
	default:
		log.Fatalf("unknown key type %q (use ed25519 or p256)", keyType)
	}

	// Template
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	notBefore := time.Now().Add(-1 * time.Minute)
	notAfter := notBefore.Add(365 * 24 * time.Hour)

	tpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   commonName,
			Organization: []string{"Dev TLS Self-Signed"},
		},
		NotBefore: notBefore,
		NotAfter:  notAfter,

		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  false,
	}

	for _, h := range sans {
		h = strings.TrimSpace(h)
		if ip := net.ParseIP(h); ip != nil {
			tpl.IPAddresses = append(tpl.IPAddresses, ip)
		} else if h != "" {
			tpl.DNSNames = append(tpl.DNSNames, h)
		}
	}

	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, pub, priv)
	if err != nil {
		log.Fatalf("create cert: %v", err)
	}

	// Fingerprint
	fp := sha256.Sum256(der)
	fpHex := strings.ToUpper(hex.EncodeToString(fp[:]))

	// PEM encode cert
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})

	// Marshal private key
	var keyPEM []byte
	switch k := priv.(type) {
	case ed25519.PrivateKey:
		keyBytes, err := x509.MarshalPKCS8PrivateKey(k)
		if err != nil {
			log.Fatalf("marshal ed25519: %v", err)
		}
		keyPEM = pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyBytes})
	case *ecdsa.PrivateKey:
		keyBytes, err := x509.MarshalECPrivateKey(k)
		if err != nil {
			log.Fatalf("marshal ecdsa: %v", err)
		}
		keyPEM = pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyBytes})
	default:
		log.Fatalf("unsupported key type")
	}

	tlsCert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		log.Fatalf("x509 key pair: %v", err)
	}

	return certPEM, keyPEM, tlsCert, fpHex
}

// --- Helpers ---

func parseTLSVersion(s string, isMin bool) uint16 {
	switch s {
	case "1.2", "1_2", "tls1.2", "TLS1.2":
		return tls.VersionTLS12
	case "1.3", "1_3", "tls1.3", "TLS1.3":
		return tls.VersionTLS13
	default:
		if isMin {
			return tls.VersionTLS12
		}
		return tls.VersionTLS13
	}
}

func tlsVersionName(v uint16) string {
	switch v {
	case tls.VersionTLS12:
		return "TLS 1.2"
	case tls.VersionTLS13:
		return "TLS 1.3"
	default:
		return fmt.Sprintf("0x%04x", v)
	}
}

func tlsCipherName(id uint16) string {
	// Common ones; fall back to hex
	switch id {
	case tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256:
		return "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"
	case tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384:
		return "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384"
	case tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256:
		return "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256"
	case tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384:
		return "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384"
	case tls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305:
		return "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305"
	case tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305:
		return "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305"
	case tls.TLS_AES_128_GCM_SHA256:
		return "TLS_AES_128_GCM_SHA256 (TLS 1.3)"
	case tls.TLS_AES_256_GCM_SHA384:
		return "TLS_AES_256_GCM_SHA384 (TLS 1.3)"
	case tls.TLS_CHACHA20_POLY1305_SHA256:
		return "TLS_CHACHA20_POLY1305_SHA256 (TLS 1.3)"
	default:
		return fmt.Sprintf("0x%04x", id)
	}
}
