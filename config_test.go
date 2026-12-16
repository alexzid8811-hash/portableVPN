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

func TestXHTTP(t *testing.T) {
 link := "vless://12345678-1234-1234-1234-123456789abc@example.com:80?type=xhttp&security=none&host=example.com&path=%2Ftest%2F&mode=stream-up&extra=%7B%22xPaddingBytes%22%3A%22100-1000%22%7D"
 c,e := buildConfig(link,10809,10808,false,"")
 if e != nil { t.Fatal(e) }
 stream := c["outbounds"].([]obj)[0]["streamSettings"].(obj)
 x := stream["xhttpSettings"].(obj)
 if stream["security"] != "none" || x["mode"] != "stream-up" || x["path"] != "/test/" || x["xPaddingBytes"] != "100-1000" { t.Fatal("wrong XHTTP config") }
}
