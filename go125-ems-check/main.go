package main

import (
	"crypto/rand"
	"crypto/tls"
	"flag"
	"fmt"
	"log"
	"net"
	"os"
	"time"

	utls "github.com/refraction-networking/utls"
)

/*
Usage examples:

# TLS 1.2 only, no EMS
go run ./cmd/tls-handshake-client example.com 443 -vers 12

# TLS 1.2 with EMS (RFC 7627)
go run ./cmd/tls-handshake-client example.com 443 -vers 12 -ems

# TLS 1.3 only
go run ./cmd/tls-handshake-client example.com 443 -vers 13

# Offer both TLS 1.3 and 1.2 (default), let server pick
go run ./cmd/tls-handshake-client example.com 443 -vers auto

# With client certificate authentication
go run ./cmd/tls-handshake-client example.com 443 -cert client.crt -key client.key

# TLS 1.2 with EMS and client certificate
go run ./cmd/tls-handshake-client example.com 443 -vers 12 -ems -cert client.crt -key client.key
*/

var tlsVersions = map[uint16]string{
	0x0301: "TLS 1.0",
	0x0302: "TLS 1.1",
	0x0303: "TLS 1.2",
	0x0304: "TLS 1.3",
}

var cipherSuites = map[uint16]string{
	// TLS 1.2 (common)
	0x002f: "TLS_RSA_WITH_AES_128_CBC_SHA",
	0x0035: "TLS_RSA_WITH_AES_256_CBC_SHA",
	0x009c: "TLS_RSA_WITH_AES_128_GCM_SHA256",
	0x009d: "TLS_RSA_WITH_AES_256_GCM_SHA384",
	0xc02b: "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
	0xc02c: "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
	0xc02f: "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
	0xc030: "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
	0xcca8: "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305",
	0xcca9: "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305",
	// TLS 1.3
	0x1301: "TLS_AES_128_GCM_SHA256 (TLS 1.3)",
	0x1302: "TLS_AES_256_GCM_SHA384 (TLS 1.3)",
	0x1303: "TLS_CHACHA20_POLY1305_SHA256 (TLS 1.3)",
}

func main() {
	// Flags
	vers := flag.String("vers", "auto", "TLS version: 12, 13, or auto")
	ems := flag.Bool("ems", false, "Include Extended Master Secret (RFC 7627) [TLS 1.2 only]")
	alpn := flag.String("alpn", "h2,http/1.1", "Comma-separated ALPN protocols")
	certFile := flag.String("cert", "", "Client certificate file path (PEM format)")
	keyFile := flag.String("key", "", "Client private key file path (PEM format)")
	debug := flag.Bool("debug", false, "Print extra info")
	flag.Usage = func() {
		fmt.Fprintf(os.Stderr, "usage: %s [options] <host> <port>\n", os.Args[0])
		flag.PrintDefaults()
	}
	flag.Parse()

	if flag.NArg() < 2 {
		flag.Usage()
		os.Exit(2)
	}
	host, port := flag.Arg(0), flag.Arg(1)

	// TCP dial
	addr := net.JoinHostPort(host, port)
	rawConn, err := (&net.Dialer{Timeout: 10 * time.Second}).Dial("tcp", addr)
	if err != nil {
		log.Fatalf("tcp dial: %v", err)
	}
	defer rawConn.Close()

	// Load client certificate if specified
	clientCert, err := loadClientCertificate(*certFile, *keyFile)
	if err != nil {
		log.Fatalf("client certificate error: %v", err)
	}

	// TLS config baseline
	cfg := &utls.Config{
		ServerName:         host,
		InsecureSkipVerify: true, // we are testing handshake behavior, not cert validity
		Rand:               rand.Reader,
	}
	
	// Add client certificate if loaded
	if *certFile != "" && *keyFile != "" {
		// Convert crypto/tls.Certificate to utls format
		utlsCert := utls.Certificate{
			Certificate: clientCert.Certificate,
			PrivateKey:  clientCert.PrivateKey,
			Leaf:        clientCert.Leaf,
		}
		cfg.Certificates = []utls.Certificate{utlsCert}
		if *debug {
			log.Printf("Loaded client certificate from %s (key: %s)", *certFile, *keyFile)
		}
	}

	// Build ClientHelloSpec according to -vers
	var spec *utls.ClientHelloSpec
	switch *vers {
	case "13":
		// TLS 1.3 only
		cfg.MinVersion, cfg.MaxVersion = utls.VersionTLS13, utls.VersionTLS13
		spec = specTLS13(host, *alpn)
		if *ems {
			log.Println("Note: EMS is a TLS 1.2 extension; ignored for TLS 1.3.")
		}
	case "12":
		// TLS 1.2 only
		cfg.MinVersion, cfg.MaxVersion = utls.VersionTLS12, utls.VersionTLS12
		spec = specTLS12(host, *alpn, *ems)
	case "auto":
		// Offer both TLS 1.3 and 1.2.
		cfg.MinVersion, cfg.MaxVersion = utls.VersionTLS12, utls.VersionTLS13
		spec = specAuto(host, *alpn, *ems)
	default:
		log.Fatalf("unknown -vers %q (use 12, 13, or auto)", *vers)
	}

	uconn := utls.UClient(rawConn, cfg, utls.HelloCustom)
	if err := uconn.ApplyPreset(spec); err != nil {
		log.Fatalf("ApplyPreset: %v", err)
	}

	if *debug {
		log.Printf("Dialing %s with vers=%s ems=%v", addr, *vers, *ems)
	}

	// Handshake
	if err := uconn.Handshake(); err != nil {
		log.Fatalf("Handshake failed: %v", err)
	}

	// ConnectionState & readable output
	cs := uconn.ConnectionState()

	versionName := tlsVersions[cs.Version]
	if versionName == "" {
		versionName = fmt.Sprintf("Unknown (0x%04x)", cs.Version)
	}
	cipherName := cipherSuites[cs.CipherSuite]
	if cipherName == "" {
		cipherName = fmt.Sprintf("Unknown (0x%04x)", cs.CipherSuite)
	}

	fmt.Printf("Handshake succeeded.\n")
	fmt.Printf("TLS Version: %s\n", versionName)
	fmt.Printf("Cipher Suite: %s\n", cipherName)
	if cs.NegotiatedProtocol != "" {
		fmt.Printf("ALPN: %s\n", cs.NegotiatedProtocol)
	}
	if cs.ServerName != "" {
		fmt.Printf("SNI: %s\n", cs.ServerName)
	}
	if cs.OCSPResponse != nil && len(cs.OCSPResponse) > 0 {
		fmt.Printf("OCSP stapling: present (%d bytes)\n", len(cs.OCSPResponse))
	}
	if *certFile != "" && *keyFile != "" {
		fmt.Printf("Client certificate: used (cert: %s, key: %s)\n", *certFile, *keyFile)
	}
	// EMS note (only meaningful when TLS 1.2 actually negotiated)
	if cs.Version == utls.VersionTLS12 {
		if *ems {
			fmt.Println("ClientHello included EMS (TLS 1.2).")
		} else {
			fmt.Println("ClientHello did NOT include EMS (TLS 1.2).")
		}
	} else if *ems {
		fmt.Println("Note: EMS requested, but TLS 1.3 negotiated (EMS not applicable).")
	}
}

// ---------- Preset builders ----------

func specTLS13(host, alpnCSV string) *utls.ClientHelloSpec {
	return &utls.ClientHelloSpec{
		TLSVersMin:         utls.VersionTLS13,
		TLSVersMax:         utls.VersionTLS13,
		CompressionMethods: []uint8{0},
		CipherSuites: []uint16{
			utls.TLS_AES_128_GCM_SHA256,
			utls.TLS_AES_256_GCM_SHA384,
			utls.TLS_CHACHA20_POLY1305_SHA256,
		},
		Extensions: []utls.TLSExtension{
			&utls.SNIExtension{ServerName: host},
			&utls.SupportedCurvesExtension{Curves: []utls.CurveID{
				utls.X25519, utls.CurveP256, utls.CurveP384,
			}},
			&utls.SupportedPointsExtension{SupportedPoints: []byte{0x00}},
			&utls.SignatureAlgorithmsExtension{SupportedSignatureAlgorithms: []utls.SignatureScheme{
				utls.Ed25519,
				utls.ECDSAWithP256AndSHA256, utls.ECDSAWithP384AndSHA384,
				utls.PSSWithSHA256, utls.PSSWithSHA384,
			}},
			&utls.SupportedVersionsExtension{Versions: []uint16{
				utls.VersionTLS13,
			}},
			&utls.PSKKeyExchangeModesExtension{Modes: []uint8{utls.PskModeDHE}},
			&utls.KeyShareExtension{KeyShares: []utls.KeyShare{
				{Group: utls.X25519},
			}},
			&utls.ALPNExtension{AlpnProtocols: splitCSV(alpnCSV)},
			&utls.StatusRequestExtension{},
			&utls.SCTExtension{},
		},
	}
}

func specTLS12(host, alpnCSV string, ems bool) *utls.ClientHelloSpec {
	spec := &utls.ClientHelloSpec{
		TLSVersMin:         utls.VersionTLS12,
		TLSVersMax:         utls.VersionTLS12,
		CompressionMethods: []uint8{0},
		CipherSuites: []uint16{
			// Offer both ECDSA and RSA to match either cert type
			utls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
			utls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
			utls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305,
			utls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
			utls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
			utls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305,
			utls.TLS_RSA_WITH_AES_128_GCM_SHA256, // fallback
		},
		Extensions: []utls.TLSExtension{
			&utls.SNIExtension{ServerName: host},
			&utls.RenegotiationInfoExtension{Renegotiation: utls.RenegotiateOnceAsClient},
			&utls.SupportedCurvesExtension{Curves: []utls.CurveID{
				utls.X25519, utls.CurveP256, utls.CurveP384,
			}},
			&utls.SupportedPointsExtension{SupportedPoints: []byte{0x00}},
			&utls.SignatureAlgorithmsExtension{SupportedSignatureAlgorithms: []utls.SignatureScheme{
				utls.Ed25519,
				utls.ECDSAWithP256AndSHA256, utls.ECDSAWithP384AndSHA384,
				utls.PSSWithSHA256, utls.PSSWithSHA384,
			}},
			&utls.SessionTicketExtension{},
			&utls.ALPNExtension{AlpnProtocols: splitCSV(alpnCSV)},
			&utls.StatusRequestExtension{},
			&utls.SCTExtension{},
		},
	}
	if ems {
		spec.Extensions = append(spec.Extensions, &utls.ExtendedMasterSecretExtension{})
	}
	return spec
}

func specAuto(host, alpnCSV string, ems bool) *utls.ClientHelloSpec {
	spec := &utls.ClientHelloSpec{
		// legacy fields for CH record
		TLSVersMin:         utls.VersionTLS12,
		TLSVersMax:         utls.VersionTLS13,
		CompressionMethods: []uint8{0},
		CipherSuites: []uint16{
			// TLS 1.3 first (typical ordering)
			utls.TLS_AES_128_GCM_SHA256,
			utls.TLS_AES_256_GCM_SHA384,
			utls.TLS_CHACHA20_POLY1305_SHA256,
			// TLS 1.2 options
			utls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
			utls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
			utls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305,
			utls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
			utls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
			utls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305,
			utls.TLS_RSA_WITH_AES_128_GCM_SHA256,
		},
		Extensions: []utls.TLSExtension{
			&utls.SNIExtension{ServerName: host},
			&utls.SupportedCurvesExtension{Curves: []utls.CurveID{
				utls.X25519, utls.CurveP256, utls.CurveP384,
			}},
			&utls.SupportedPointsExtension{SupportedPoints: []byte{0x00}},
			&utls.SignatureAlgorithmsExtension{SupportedSignatureAlgorithms: []utls.SignatureScheme{
				utls.Ed25519,
				utls.ECDSAWithP256AndSHA256, utls.ECDSAWithP384AndSHA384,
				utls.PSSWithSHA256, utls.PSSWithSHA384,
			}},
			&utls.SupportedVersionsExtension{Versions: []uint16{
				utls.VersionTLS13, utls.VersionTLS12,
			}},
			&utls.PSKKeyExchangeModesExtension{Modes: []uint8{utls.PskModeDHE}},
			&utls.KeyShareExtension{KeyShares: []utls.KeyShare{{Group: utls.X25519}}},
			&utls.ALPNExtension{AlpnProtocols: splitCSV(alpnCSV)},
			&utls.StatusRequestExtension{},
			&utls.SCTExtension{},
		},
	}
	if ems {
		// harmless if server chooses TLS 1.3 — server ignores it
		spec.Extensions = append(spec.Extensions, &utls.ExtendedMasterSecretExtension{})
	}
	return spec
}

// ---------- small helpers ----------

// loadClientCertificate loads a client certificate from the given cert and key files
func loadClientCertificate(certFile, keyFile string) (tls.Certificate, error) {
	var empty tls.Certificate
	if certFile == "" || keyFile == "" {
		return empty, nil // No client cert specified
	}
	
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return empty, fmt.Errorf("failed to load client certificate: %w", err)
	}
	
	return cert, nil
}

func splitCSV(s string) []string {
	var out []string
	start := 0
	for i := 0; i <= len(s); i++ {
		if i == len(s) || s[i] == ',' {
			if i > start {
				out = append(out, s[start:i])
			}
			start = i + 1
		}
	}
	if len(out) == 0 {
		return []string{"http/1.1"}
	}
	return out
}
