package main

import (
 "encoding/base64"
 "encoding/hex"
 "fmt"
 "net"
 "net/url"
 "strconv"
 "strings"
)

type obj = map[string]any

func buildConfig(link string, httpPort, socksPort int, ru bool, exceptions string) (obj, error) {
 u, e := url.Parse(strings.TrimSpace(link))
 if e != nil || u.Scheme != "vless" || u.User == nil || u.Hostname() == "" {
  return nil, fmt.Errorf("нужна корректная ссылка VLESS")
 }
 if _, ok := u.User.Password(); ok {
  return nil, fmt.Errorf("неожиданный пароль в ссылке")
 }
 id := u.User.Username()
 raw := strings.ReplaceAll(id, "-", "")
 if len(id) != 36 || len(raw) != 32 {
  return nil, fmt.Errorf("неверный UUID")
 }
 if _, e = hex.DecodeString(raw); e != nil {
  return nil, fmt.Errorf("неверный UUID")
 }
 port, e := strconv.Atoi(u.Port())
 if e != nil || port < 1 || port > 65535 {
  return nil, fmt.Errorf("неверный порт сервера")
 }
 q := u.Query()
 transport := q.Get("type")
 if transport != "tcp" && transport != "raw" && transport != "" {
  return nil, fmt.Errorf("в этой версии поддерживается только TCP/RAW")
 }
 if q.Get("security") != "reality" {
  return nil, fmt.Errorf("поддерживается только REALITY")
 }
 if q.Get("headerType") != "" && q.Get("headerType") != "none" {
  return nil, fmt.Errorf("неподдерживаемый headerType")
 }
 key, e := base64.RawURLEncoding.DecodeString(q.Get("pbk"))
 if e != nil || len(key) != 32 || q.Get("sni") == "" {
  return nil, fmt.Errorf("неверный ключ REALITY или SNI")
 }
 sid := q.Get("sid")
 if _, e := hex.DecodeString(sid); e != nil || len(sid) > 16 {
  return nil, fmt.Errorf("неверный shortId")
 }
 flow := q.Get("flow")
 if flow != "" && flow != "xtls-rprx-vision" {
  return nil, fmt.Errorf("неподдерживаемый flow")
 }
 enc := q.Get("encryption")
 if enc != "" && enc != "none" {
  return nil, fmt.Errorf("неподдерживаемое шифрование VLESS")
 }
 fp := q.Get("fp")
 if fp == "" {
  fp = "chrome"
 }
 user := obj{"id": id, "encryption": "none"}
 if flow != "" {
  user["flow"] = flow
 }
 reality := obj{"serverName": q.Get("sni"), "fingerprint": fp, "password": q.Get("pbk"), "shortId": sid, "spiderX": q.Get("spx")}
 if q.Get("pqv") != "" {
  reality["mldsa65Verify"] = q.Get("pqv")
 }
 domains := []string{}
 ips := []string{}
 if ru {
  domains = append(domains, "domain:ru", "domain:рф", "domain:xn--p1ai")
 }
 for _, s := range strings.FieldsFunc(exceptions, func(r rune) bool { return r == '\n' || r == '\r' || r == ',' || r == ';' || r == ' ' || r == '\t' }) {
  s = strings.TrimSpace(s)
  if net.ParseIP(s) != nil {
   ips = append(ips, s)
   continue
  }
  if _, _, err := net.ParseCIDR(s); err == nil {
   ips = append(ips, s)
   continue
  }
  s = strings.TrimPrefix(s, "*.")
  if strings.ContainsAny(s, "/:\\@*") || !strings.Contains(s, ".") {
   return nil, fmt.Errorf("неверное исключение: %s", s)
  }
  domains = append(domains, "domain:"+strings.ToLower(s))
 }
 rules := []obj{}
 if len(domains) > 0 {
  rules = append(rules, obj{"type": "field", "domain": domains, "outboundTag": "direct"})
 }
 if len(ips) > 0 {
  rules = append(rules, obj{"type": "field", "ip": ips, "outboundTag": "direct"})
 }
 sniff := obj{"enabled": true, "destOverride": []string{"http", "tls"}, "routeOnly": true}
 return obj{"log": obj{"loglevel": "none"}, "inbounds": []obj{{"tag": "http", "listen": "127.0.0.1", "port": httpPort, "protocol": "http", "settings": obj{}, "sniffing": sniff}, {"tag": "socks", "listen": "127.0.0.1", "port": socksPort, "protocol": "socks", "settings": obj{"auth": "noauth", "udp": false}, "sniffing": sniff}}, "outbounds": []obj{{"tag": "vpn", "protocol": "vless", "settings": obj{"vnext": []obj{{"address": u.Hostname(), "port": port, "users": []obj{user}}}}, "streamSettings": obj{"network": "raw", "security": "reality", "realitySettings": reality}}, {"tag": "direct", "protocol": "freedom"}}, "routing": obj{"domainStrategy": "AsIs", "rules": rules}}, nil
}
