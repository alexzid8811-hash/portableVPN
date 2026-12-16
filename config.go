package main

import (
 "encoding/base64"
 "encoding/hex"
 "encoding/json"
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
 if transport == "" || transport == "tcp" { transport = "raw" }
 if transport != "raw" && transport != "xhttp" { return nil, fmt.Errorf("поддерживаются TCP/RAW и XHTTP") }
 security := q.Get("security")
 if security == "" { security = "none" }
 if security != "reality" && security != "tls" && security != "none" { return nil, fmt.Errorf("неподдерживаемая защита транспорта") }
 if q.Get("headerType") != "" && q.Get("headerType") != "none" { return nil, fmt.Errorf("неподдерживаемый headerType") }
 flow := q.Get("flow")
 if flow != "" && (flow != "xtls-rprx-vision" || transport != "raw" || security == "none") { return nil, fmt.Errorf("несовместимый flow") }
 enc := q.Get("encryption")
 if enc != "" && enc != "none" { return nil, fmt.Errorf("неподдерживаемое шифрование VLESS") }
 user := obj{"id":id,"encryption":"none"}
 if flow != "" { user["flow"] = flow }
 stream := obj{"network":transport,"security":security}
 fp := q.Get("fp")
 if fp == "" { fp = "chrome" }
 if security == "reality" {
  key,e := base64.RawURLEncoding.DecodeString(q.Get("pbk"))
  if e != nil || len(key) != 32 || q.Get("sni") == "" { return nil,fmt.Errorf("неверный ключ REALITY или SNI") }
  sid := q.Get("sid")
  if _,e := hex.DecodeString(sid); e != nil || len(sid)>16 { return nil,fmt.Errorf("неверный shortId") }
  reality := obj{"serverName":q.Get("sni"),"fingerprint":fp,"password":q.Get("pbk"),"shortId":sid,"spiderX":q.Get("spx")}
  if q.Get("pqv") != "" { reality["mldsa65Verify"] = q.Get("pqv") }
  stream["realitySettings"] = reality
 } else if security == "tls" {
  name := q.Get("sni"); if name == "" { name = u.Hostname() }
  if q.Get("allowInsecure") == "1" || q.Get("allowInsecure") == "true" { return nil,fmt.Errorf("отключение проверки TLS не поддерживается") }
  tls := obj{"serverName":name,"fingerprint":fp}
  if q.Get("alpn") != "" { tls["alpn"] = strings.Split(q.Get("alpn"),",") }
  stream["tlsSettings"] = tls
 }
 if transport == "xhttp" {
  x := obj{}
  // 3X-UI puts optional transport fields in URL-encoded JSON extra.
  if extra := q.Get("extra"); extra != "" {
   if len(extra)>65536 || json.Unmarshal([]byte(extra),&x) != nil || x == nil { return nil,fmt.Errorf("некорректный XHTTP extra") }
  }
  for _,k := range []string{"host","path","mode"} {
   if v := q.Get(k); v != "" { x[k] = v }
  }
  mode,ok := x["mode"].(string)
  if _,exists := x["mode"]; exists && (!ok || (mode!="" && mode!="auto" && mode!="packet-up" && mode!="stream-up" && mode!="stream-one")) { return nil,fmt.Errorf("неверный режим XHTTP") }
  if _,ok := x["path"]; !ok { x["path"] = "/" }
  stream["xhttpSettings"] = x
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
 return obj{"log": obj{"loglevel": "none"}, "inbounds": []obj{{"tag": "http", "listen": "127.0.0.1", "port": httpPort, "protocol": "http", "settings": obj{}, "sniffing": sniff}, {"tag": "socks", "listen": "127.0.0.1", "port": socksPort, "protocol": "socks", "settings": obj{"auth": "noauth", "udp": false}, "sniffing": sniff}}, "outbounds": []obj{{"tag": "vpn", "protocol": "vless", "settings": obj{"vnext": []obj{{"address": u.Hostname(), "port": port, "users": []obj{user}}}}, "streamSettings": stream}, {"tag": "direct", "protocol": "freedom"}}, "routing": obj{"domainStrategy": "AsIs", "rules": rules}}, nil
}
