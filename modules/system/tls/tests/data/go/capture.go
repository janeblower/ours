// Go crypto/tls's server flight for the Rust test that compares ours with it.
// go run capture.go ../server.pem ../server.key (Go 1.26)
// Writes, for TLS 1.3 and 1.2, the client's ClientHello (hello*.bin) and the server's bytes up to
// the session ticket (flight*.bin); for TLS 1.3 also the client's key log (keys13.txt).
package main

import (
	"crypto/tls"
	"log"
	"net"
	"os"
	"time"
)

type recorder struct {
	net.Conn
	read, written []byte
}

func (r *recorder) Read(b []byte) (int, error) {
	n, err := r.Conn.Read(b)
	r.read = append(r.read, b[:n]...)
	return n, err
}

func (r *recorder) Write(b []byte) (int, error) {
	r.written = append(r.written, b...)
	return r.Conn.Write(b)
}

func main() {
	if len(os.Args) != 3 {
		log.Fatal("usage: capture certificate key")
	}
	cert, err := tls.LoadX509KeyPair(os.Args[1], os.Args[2])
	if err != nil {
		log.Fatal(err)
	}
	listener, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{cert},
		NextProtos:   []string{"h2", "http/1.1"},
	})
	if err != nil {
		log.Fatal(err)
	}
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				_ = conn.(*tls.Conn).Handshake()
				_ = conn.SetReadDeadline(time.Now().Add(time.Second))
				_, _ = conn.Read(make([]byte, 1))
			}()
		}
	}()
	for _, version := range []struct {
		name string
		max  uint16
	}{{"13", tls.VersionTLS13}, {"12", tls.VersionTLS12}} {
		raw, err := net.Dial("tcp", listener.Addr().String())
		if err != nil {
			log.Fatal(err)
		}
		conn := &recorder{Conn: raw}
		config := &tls.Config{
			ServerName:         "example.com",
			InsecureSkipVerify: true,
			NextProtos:         []string{"h2", "http/1.1"},
			MaxVersion:         version.max,
			ClientSessionCache: tls.NewLRUClientSessionCache(1),
		}
		if version.max == tls.VersionTLS13 {
			keys, err := os.Create("keys13.txt")
			if err != nil {
				log.Fatal(err)
			}
			defer keys.Close()
			config.KeyLogWriter = keys
		}
		client := tls.Client(conn, config)
		if err := client.Handshake(); err != nil {
			log.Fatal(err)
		}
		_ = client.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
		_, _ = client.Read(make([]byte, 1))
		hello := conn.written[:5+(int(conn.written[3])<<8|int(conn.written[4]))]
		if err := os.WriteFile("hello"+version.name+".bin", hello, 0o644); err != nil {
			log.Fatal(err)
		}
		if err := os.WriteFile("flight"+version.name+".bin", conn.read, 0o644); err != nil {
			log.Fatal(err)
		}
		raw.Close()
	}
}
