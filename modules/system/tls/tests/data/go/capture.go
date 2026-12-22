// Go crypto/tls's server flights for the Rust tests that compare ours with them.
// go run capture.go .. (Go 1.26; the argument is the directory of the certificates)
// Writes, for TLS 1.3 and 1.2, the client's ClientHello (hello*.bin); what the server sends in
// answer to it alone in TLS 1.3 (flight13.bin) and in the whole handshake in TLS 1.2
// (flight12.bin); the TLS 1.3 client's key log (keys13.txt); and for several TLS 1.3 handshakes
// how many records the server sends after each of the client's flights (flights13.txt).
package main

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"log"
	"net"
	"os"
	"path/filepath"
	"time"
)

// recorder keeps what the server sends by the client's flight it follows.
type recorder struct {
	net.Conn
	hello, pending []byte
	flights        [][]byte
}

func (r *recorder) Read(b []byte) (int, error) {
	if len(r.pending) == 0 {
		buf := make([]byte, 1<<16)
		n, err := r.Conn.Read(buf)
		if err != nil {
			return 0, err
		}
		r.received(buf[:n])
	}
	n := copy(b, r.pending)
	r.pending = r.pending[n:]
	return n, nil
}

func (r *recorder) received(b []byte) {
	r.pending = append(r.pending, b...)
	last := len(r.flights) - 1
	r.flights[last] = append(r.flights[last], b...)
}

// Write holds the client back until the server has nothing more to send.
func (r *recorder) Write(b []byte) (int, error) {
	if r.hello == nil {
		r.hello = bytes.Clone(b)
	} else {
		r.drain()
	}
	if len(r.flights) == 0 || len(r.flights[len(r.flights)-1]) > 0 {
		r.flights = append(r.flights, nil)
	}
	return r.Conn.Write(b)
}

func (r *recorder) drain() {
	_ = r.Conn.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
	defer r.Conn.SetReadDeadline(time.Time{})
	buf := make([]byte, 1<<16)
	for {
		n, err := r.Conn.Read(buf)
		if err != nil {
			return
		}
		r.received(buf[:n])
	}
}

func check(err error) {
	if err != nil {
		log.Fatal(err)
	}
}

func dial(server, client *tls.Config) *recorder {
	listener, err := tls.Listen("tcp", "127.0.0.1:0", server)
	check(err)
	defer listener.Close()
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		_ = conn.(*tls.Conn).Handshake()
		_, _ = conn.Read(make([]byte, 1))
	}()
	raw, err := net.Dial("tcp", listener.Addr().String())
	check(err)
	defer raw.Close()
	conn := &recorder{Conn: raw}
	tlsConn := tls.Client(conn, client)
	check(tlsConn.Handshake())
	_ = tlsConn.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
	_, _ = tlsConn.Read(make([]byte, 1))
	return conn
}

func main() {
	if len(os.Args) != 2 {
		log.Fatal("usage: capture directory")
	}
	pair := func(name string) []tls.Certificate {
		path := filepath.Join(os.Args[1], name)
		cert, err := tls.LoadX509KeyPair(path+".pem", path+".key")
		check(err)
		return []tls.Certificate{cert}
	}
	ca, err := os.ReadFile(filepath.Join(os.Args[1], "ca.pem"))
	check(err)
	cas := x509.NewCertPool()
	cas.AppendCertsFromPEM(ca)
	server := func() *tls.Config {
		return &tls.Config{Certificates: pair("server"), NextProtos: []string{"h2", "http/1.1"}}
	}
	client := func() *tls.Config {
		return &tls.Config{
			ServerName:         "example.com",
			InsecureSkipVerify: true,
			NextProtos:         []string{"h2", "http/1.1"},
			ClientSessionCache: tls.NewLRUClientSessionCache(1),
		}
	}

	keys, err := os.Create("keys13.txt")
	check(err)
	defer keys.Close()
	config := client()
	config.KeyLogWriter = keys
	conn := dial(server(), config)
	check(os.WriteFile("hello13.bin", conn.hello, 0o644))
	check(os.WriteFile("flight13.bin", conn.flights[0], 0o644))

	config = client()
	config.MaxVersion = tls.VersionTLS12
	conn = dial(server(), config)
	check(os.WriteFile("hello12.bin", conn.hello, 0o644))
	check(os.WriteFile("flight12.bin", bytes.Join(conn.flights, nil), 0o644))

	retrying := server()
	retrying.CurvePreferences = []tls.CurveID{tls.CurveP256}
	asking := server()
	asking.ClientAuth = tls.RequireAndVerifyClientCert
	asking.ClientCAs = cas
	certified := client()
	certified.Certificates = pair("client")
	var counts bytes.Buffer
	for _, handshake := range []struct {
		name           string
		server, client *tls.Config
		kinds          []string
	}{
		{"plain", server(), client(), []string{"full", "resumed"}},
		{"retried", retrying, client(), []string{"full"}},
		{"certified", asking, certified, []string{"full", "resumed"}},
	} {
		for _, kind := range handshake.kinds {
			fmt.Fprintf(&counts, "%s %s", handshake.name, kind)
			for _, flight := range dial(handshake.server, handshake.client).flights {
				records := 0
				for ; len(flight) > 0; records++ {
					flight = flight[5+(int(flight[3])<<8|int(flight[4])):]
				}
				if records > 0 {
					fmt.Fprintf(&counts, " %d", records)
				}
			}
			counts.WriteByte('\n')
		}
	}
	check(os.WriteFile("flights13.txt", counts.Bytes(), 0o644))
}
