package main

import (
 "net"
 "strings"
 "testing"
)

func TestDiagnosticTail(t *testing.T) {
 d := &diagnosticTail{}
 d.Write([]byte(strings.Repeat("x",40000)))
 d.Write([]byte("connection refused: secret-example"))
 if len(d.b)>32768 || strings.Contains(d.category(),"secret-example") || !strings.Contains(d.category(),"отказал") { t.Fatal("diagnostics not bounded or sanitized") }
}
func TestVerifyTunnelDoesNotFallBack(t *testing.T) {
 l,e := net.Listen("tcp","127.0.0.1:0")
 if e != nil { t.Fatal(e) }
 defer l.Close()
 go func(){ c,e := l.Accept(); if e==nil { c.Close() } }()
 if e := verifyTunnel(l.Addr().(*net.TCPAddr).Port); e==nil { t.Fatal("failed local proxy was accepted") }
}

func TestXHTTPStatus(t *testing.T) {
 for _,tc := range []struct{ log, want string }{
  {"transport/internet/splithttp: unexpected status 400", "HTTP 400"},
  {"failed to send upload > bad status code:404 Not Found", "HTTP 404"},
  {"unexpected status code: 502 Bad Gateway", "HTTP 502"},
  {"unexpected status code: secret-token", "числовой код отсутствует"},
 } {
  d := &diagnosticTail{}
  d.Write([]byte(tc.log))
  got := d.category()
  if !strings.Contains(got,tc.want) || strings.Contains(got,"secret-token") { t.Fatalf("unexpected category: %s",got) }
 }
}
