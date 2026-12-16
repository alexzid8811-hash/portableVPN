package main

import (
 "strings"
 "testing"
)

func TestConfig(t *testing.T) {
 link := "vless://12345678-1234-1234-1234-123456789abc@example.com:443?security=reality&type=tcp&pbk=" + strings.Repeat("A", 43) + "&sni=example.org&flow=xtls-rprx-vision"
 c, e := buildConfig(link, 10809, 10808, true, "example.ru,192.168.0.0/16")
 if e != nil {
  t.Fatal(e)
 }
 if len(c["routing"].(obj)["rules"].([]obj)) != 2 {
  t.Fatal("routing")
 }
 for _, bad := range []string{"https://example.com", strings.Replace(link, "type=tcp", "type=ws", 1), strings.Replace(link, "security=reality", "security=none", 1)} {
  if _, e := buildConfig(bad, 10809, 10808, false, ""); e == nil {
   t.Fatal("accepted invalid link")
  }
 }
}
