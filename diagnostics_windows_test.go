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
