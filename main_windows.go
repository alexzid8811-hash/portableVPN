package main

import (
 "encoding/json"
 "context"
 "strings"
 "errors"
 "fmt"
 "net"
 "net/http"
 "net/url"
 "regexp"
 "sync"
 "os"
 "os/exec"
 "path/filepath"
 "runtime"
 "syscall"
 "time"
 "unsafe"
)

var user32 = syscall.NewLazyDLL("user32.dll")
var kernel = syscall.NewLazyDLL("kernel32.dll")
var adv = syscall.NewLazyDLL("advapi32.dll")
var wininet = syscall.NewLazyDLL("wininet.dll")

func p(s string) uintptr { v, _ := syscall.UTF16PtrFromString(s); return uintptr(unsafe.Pointer(v)) }
func call(d *syscall.LazyDLL, n string, a ...uintptr) uintptr {
 r, _, _ := d.NewProc(n).Call(a...)
 return r
}
func msg(s string) { call(user32, "MessageBoxW", window, p(s), p("MyVPN Portable"), 0x40) }

const keyPath = "Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings"

type regval struct {
 Exists bool
 Kind uint32
 Data []byte
}
type snapshot struct {
 Before map[string]regval
 Applied map[string]regval
}
var names = []string{"ProxyEnable", "ProxyServer", "ProxyOverride"}

func openKey() (syscall.Handle, error) {
 var k syscall.Handle
 e := syscall.RegOpenKeyEx(syscall.HKEY_CURRENT_USER, syscall.StringToUTF16Ptr(keyPath), 0, 0x2001f, &k)
 return k, e
}
func readVal(k syscall.Handle, n string) (regval, error) {
 var kind, size uint32
 name := syscall.StringToUTF16Ptr(n)
 e := syscall.RegQueryValueEx(k, name, nil, &kind, nil, &size)
 if e == syscall.ERROR_FILE_NOT_FOUND { return regval{}, nil }
 if e != nil { return regval{}, e }
 if size > 65536 { return regval{}, errors.New("слишком большое значение реестра") }
 b := make([]byte, size)
 if size > 0 { e = syscall.RegQueryValueEx(k, name, nil, &kind, &b[0], &size) }
 return regval{true, kind, b}, e
}
func writeVal(k syscall.Handle, n string, v regval) error {
 var r uintptr
 if !v.Exists {
  r = call(adv, "RegDeleteValueW", uintptr(k), p(n))
  if r == 2 { return nil }
 } else {
  var ptr uintptr
  if len(v.Data) > 0 { ptr = uintptr(unsafe.Pointer(&v.Data[0])) }
  r = call(adv, "RegSetValueExW", uintptr(k), p(n), 0, uintptr(v.Kind), ptr, uintptr(len(v.Data)))
  runtime.KeepAlive(v.Data)
 }
 if r != 0 { return syscall.Errno(r) }
 return nil
}
func strval(s string) regval {
 u := syscall.StringToUTF16(s)
 b := make([]byte, len(u)*2)
 for i, v := range u { b[i*2] = byte(v); b[i*2+1] = byte(v >> 8) }
 return regval{true, 1, b}
}
func notify() {
 call(wininet, "InternetSetOptionW", 0, 39, 0, 0)
 call(wininet, "InternetSetOptionW", 0, 37, 0, 0)
}
func same(a,b regval) bool { return a.Exists == b.Exists && a.Kind == b.Kind && string(a.Data) == string(b.Data) }
var dir, data, backup string

func saveJSON(path string, v any) error {
 b,e := json.MarshalIndent(v, "", "  ")
 if e != nil { return e }
 tmp := path + ".tmp"
 if e = os.WriteFile(tmp,b,0600); e != nil { return e }
 return os.Rename(tmp,path)
}
func restore() error {
 b,e := os.ReadFile(backup)
 if os.IsNotExist(e) { return nil }
 if e != nil { return e }
 var s snapshot
 if e = json.Unmarshal(b,&s); e != nil { return e }
 k,e := openKey()
 if e != nil { return e }
 defer syscall.RegCloseKey(k)
 defer notify()
 for _,n := range names {
  before,ok := s.Before[n]
  applied,ok2 := s.Applied[n]
  if !ok || !ok2 { return errors.New("неполный резервный файл") }
  current,e := readVal(k,n)
  if e != nil { return e }
  if same(current,applied) {
   if e = writeVal(k,n,before); e != nil { return e }
  }
 }
 return os.Remove(backup)
}
func enableProxy(port int) error {
 k,e := openKey()
 if e != nil { return e }
 defer syscall.RegCloseKey(k)
 pac,e := readVal(k,"AutoConfigURL")
 if e != nil { return e }
 if pac.Exists && len(pac.Data)>2 { return errors.New("обнаружен PAC: не меняем существующие настройки") }
 s := snapshot{map[string]regval{}, map[string]regval{"ProxyEnable": {true,4,[]byte{1,0,0,0}}, "ProxyServer": strval(fmt.Sprintf("127.0.0.1:%d",port)), "ProxyOverride": strval("localhost;127.0.0.1;[::1]")}}
 for _,n := range names {
  v,e := readVal(k,n)
  if e != nil { return e }
  s.Before[n] = v
 }
 if e = saveJSON(backup,s); e != nil { return e }
 for _,n := range []string{"ProxyServer","ProxyOverride","ProxyEnable"} {
  if e = writeVal(k,n,s.Applied[n]); e != nil { _ = restore(); return e }
 }
 notify()
 return nil
}
var window, linkEdit, exceptEdit, ruCheck, status uintptr
var core *exec.Cmd
var done chan error

func readText(h uintptr) string {
 n := call(user32,"GetWindowTextLengthW",h)
 b := make([]uint16,n+1)
 call(user32,"GetWindowTextW",h,uintptr(unsafe.Pointer(&b[0])),n+1)
 return syscall.UTF16ToString(b)
}
func setText(h uintptr,s string) { call(user32,"SetWindowTextW",h,p(s)) }
func freePort() (int,error) {
 l,e := net.Listen("tcp","127.0.0.1:0")
 if e != nil { return 0,e }
 defer l.Close()
 return l.Addr().(*net.TCPAddr).Port,nil
}
func stop() error {
 if e := restore(); e != nil { return e }
 if core != nil { _ = core.Process.Kill(); <-done; core = nil }
 _ = os.Remove(filepath.Join(data,"runtime.json"))
 setText(status,"Отключено")
 return nil
}
// Classify startup errors without writing raw Xray output or credentials to disk.
func startupError(output []byte, config obj, fallback string) error {
 t := strings.ToLower(string(output))
 stream := config["outbounds"].([]obj)[0]["streamSettings"].(obj)
 if stream["security"] == "none" && (strings.Contains(t,"unencrypted") || strings.Contains(t,"without tls") || strings.Contains(t,"encryption is prohibited")) {
  return errors.New("Выбранное ядро отклонило незашифрованное подключение. Используйте TLS или REALITY.")
 }
 switch {
 case strings.Contains(t,"bind") || strings.Contains(t,"address already in use"):
  return errors.New("Xray: ошибка открытия локального порта. Повторите подключение.")
 case strings.Contains(t,"xhttp") || strings.Contains(t,"splithttp"):
  return errors.New("Xray: ошибка параметров XHTTP. Проверьте mode, path, host и extra в настройках 3X-UI.")
 case strings.Contains(t,"reality"):
  return errors.New("Xray: ошибка параметров REALITY. Получите новую ссылку из панели.")
 case strings.Contains(t,"tls") || strings.Contains(t,"certificate"):
  return errors.New("Xray: ошибка конфигурации TLS. Проверьте настройки сертификата и SNI.")
 default:
  return errors.New(fallback+" (детали скрыты для защиты ключей)")
 }
}

// Only a bounded in-memory tail is kept; never expose raw Xray logs or save them.
type diagnosticTail struct { mu sync.Mutex; b []byte }
func (d *diagnosticTail) Write(p []byte) (int,error) {
 d.mu.Lock(); defer d.mu.Unlock()
 const limit = 32768
 n := len(p)
 if n >= limit { d.b = append(d.b[:0],p[n-limit:]...) } else {
  d.b = append(d.b,p...)
  if len(d.b)>limit { d.b = append([]byte(nil),d.b[len(d.b)-limit:]...) }
 }
 return n,nil
}
var xhttpStatusPattern = regexp.MustCompile(`(?i)(?:unexpected status(?: code)?|bad status code|status code)[[:space:]:=]+([1-5][0-9]{2})(?:[^0-9]|$)`)
func (d *diagnosticTail) category() string {
 d.mu.Lock(); defer d.mu.Unlock()
 t := strings.ToLower(string(d.b))
 switch {
 case strings.Contains(t,"no such host") || strings.Contains(t,"dns lookup"): return "ошибка DNS"
 case strings.Contains(t,"connection refused"): return "сервер или промежуточный узел отказал в соединении"
 case strings.Contains(t,"status code") || strings.Contains(t,"unexpected status"):
  matches := xhttpStatusPattern.FindAllStringSubmatch(t,-1)
  if len(matches)>0 {
   code := matches[len(matches)-1][1]
   switch code {
   case "400": return "HTTP 400: запрос отклонён; возможны несовместимые параметры XHTTP или HTTP вместо HTTPS на сервере"
   case "403": return "HTTP 403: сервер запретил запрос"
   case "404": return "HTTP 404: проверьте XHTTP path, Host и маршрутизацию на сервере"
   case "502","503","504": return "HTTP "+code+": возможна недоступность серверного Xray или ошибка обратного прокси"
   default: return "HTTP "+code+": неожиданный ответ XHTTP"
   }
  }
  return "неожиданный HTTP-ответ; числовой код отсутствует в журнале Xray"
 case strings.Contains(t,"protocol_error") || strings.Contains(t,"protocol error"): return "ошибка протокола HTTP/XHTTP"
 case strings.Contains(t,"certificate") || strings.Contains(t,"tls handshake"): return "ошибка TLS"
 case strings.Contains(t,"timeout") || strings.Contains(t,"deadline exceeded"): return "истекло время ожидания"
 case strings.Contains(t,"failed to read response") || strings.Contains(t,"eof") || strings.Contains(t,"connection reset"): return "удалённое соединение закрыто; проверьте XHTTP и сервер"
 default: return "точная причина не определена"
 }
}

// A dedicated loopback inbound is routed to VPN even when domain exceptions are enabled.
func verifyTunnel(port int) error {
 proxy := &url.URL{Scheme:"http", Host:fmt.Sprintf("127.0.0.1:%d",port)}
 tr := &http.Transport{Proxy:http.ProxyURL(proxy), DisableKeepAlives:true, TLSHandshakeTimeout:8*time.Second}
 defer tr.CloseIdleConnections()
 client := &http.Client{Transport:tr,Timeout:12*time.Second,CheckRedirect:func(*http.Request,[]*http.Request) error { return http.ErrUseLastResponse }}
 resp,e := client.Get("https://example.com/")
 if e != nil { return errors.New("HTTPS-запрос через VPN не прошёл") }
 defer resp.Body.Close()
 if resp.StatusCode != 200 { return fmt.Errorf("Проверочный сайт вернул HTTP %d",resp.StatusCode) }
 return nil
}

func start() error {
 if core != nil { return errors.New("сначала отключите соединение") }
 if e := restore(); e != nil { return e }
 path,e := ensureCore()
 if e != nil { return e }
 h,e := freePort()
 if e != nil { return e }
 s,e := freePort()
 if e != nil { return e }
 probe,e := freePort()
 if e != nil { return e }
 if s == h || probe == h || probe == s { return errors.New("повторите подключение: совпали порты") }
 link := readText(linkEdit)
 exceptions := readText(exceptEdit)
 ru := call(user32,"SendMessageW",ruCheck,0x00F0,0,0)==1
 config,e := buildConfig(link,h,s,ru,exceptions)
 if e != nil { return e }
 stream := config["outbounds"].([]obj)[0]["streamSettings"].(obj)
 config["inbounds"] = append(config["inbounds"].([]obj),obj{"tag":"health","listen":"127.0.0.1","port":probe,"protocol":"http","settings":obj{}})
 routing := config["routing"].(obj)
 routing["rules"] = append([]obj{{"type":"field","inboundTag":[]string{"health"},"outboundTag":"vpn"}},routing["rules"].([]obj)...)
 config["log"] = obj{"loglevel":"info","access":"none"}
 version := bundledVersion
 if stream["security"] == "none" {
  if stream["network"] != "xhttp" { return errors.New("Режим совместимости без шифрования доступен только для XHTTP") }
  if call(user32,"MessageBoxW",window,p("Подключение без шифрования. Будет использовано старое ядро Xray "+legacyVersion+". Данные могут быть прочитаны или изменены в сети; ядро не содержит новых исправлений безопасности. Продолжить?"),p("Режим совместимости"),0x134) != 6 { return nil }
  path,e = ensureLegacyCore()
  if e != nil { return e }
  version = legacyVersion
 }
 if e = saveJSON(filepath.Join(data,"settings.json"),struct { Link, Exceptions string; RU bool }{link,exceptions,ru}); e != nil { return e }
 conf := filepath.Join(data,"runtime.json")
 if e = saveJSON(conf,config); e != nil { return e }
 // Validate using the actual bundled core before touching Windows proxy settings.
 ctx,cancel := context.WithTimeout(context.Background(),15*time.Second)
 check := exec.CommandContext(ctx,path,"run","-test","-c",conf)
 check.Dir = filepath.Dir(path)
 check.SysProcAttr = &syscall.SysProcAttr{HideWindow:true, CreationFlags:0x08000000}
 output,checkErr := check.CombinedOutput()
 timedOut := ctx.Err() != nil
 cancel()
 if checkErr != nil {
  _ = os.Remove(conf)
  if timedOut { return errors.New("Проверка конфигурации Xray превысила 15 секунд") }
  return startupError(output,config,"Xray отклонил конфигурацию")
 }
 c := exec.Command(path,"run","-c",conf)
 c.Dir = filepath.Dir(path)
 c.SysProcAttr = &syscall.SysProcAttr{HideWindow:true, CreationFlags:0x08000000}
 diag := &diagnosticTail{}
 c.Stdout = diag
 c.Stderr = diag
 if e = c.Start(); e != nil { _ = os.Remove(conf); return e }
 core = c
 done = make(chan error,1)
 go func(){ done <- c.Wait() }()
 ready := false
 for i:=0; i<50; i++ {
  select {
  case <-done:
   core = nil
   _ = os.Remove(conf)
   return errors.New("Xray завершился после успешной проверки конфигурации, до открытия локального порта. Проверьте ограничения запуска приложений в Windows.")
  default:
  }
  conn,e := net.DialTimeout("tcp",fmt.Sprintf("127.0.0.1:%d",h),100*time.Millisecond)
  if e == nil { conn.Close(); ready = true; break }
  time.Sleep(100*time.Millisecond)
 }
 if !ready { _ = stop(); return errors.New("Xray не запустился или локальный порт недоступен") }
 setText(status,"Проверка HTTPS через VPN (example.com)...")
 call(user32,"UpdateWindow",window)
 if e = verifyTunnel(probe); e != nil {
  category := diag.category()
  _ = stop()
  return fmt.Errorf("%s. Xray: %s. Системный прокси не включён.",e.Error(),category)
 }
 if e = enableProxy(h); e != nil { _ = stop(); return e }
 setText(status,fmt.Sprintf("Xray %s | HTTP %d / SOCKS5 %d | HTTPS проверен",version,h,s))
 return nil
}
func control(class,txt string,style uintptr,x,y,w,h,id uintptr) uintptr {
 v := call(user32,"CreateWindowExW",0,p(class),p(txt),style|0x50000000,x,y,w,h,window,id,0,0)
 call(user32,"SendMessageW",v,0x0030,call(syscall.NewLazyDLL("gdi32.dll"),"GetStockObject",17),1)
 return v
}
type wndclass struct {
 Style uint32
 WndProc uintptr
 ClsExtra,WndExtra int32
 Instance,Icon,Cursor,Background uintptr
 MenuName,ClassName *uint16
}
type message struct {
 Hwnd uintptr
 Message uint32
 WParam,LParam uintptr
 Time uint32
 X,Y int32
 Private uint32
}
func wnd(h,m,w,l uintptr) uintptr {
 switch m {
 case 0x0111:
  switch w&65535 {
  case 101:
   if e:=start(); e!=nil { msg(e.Error()) }
  case 102:
   if e:=stop(); e!=nil { msg("Ошибка восстановления: "+e.Error()) }
  case 103:
   msg("Добавьте ссылку VLESS TCP/RAW или XHTTP. Ядро Xray встроено. Для защищённого соединения выбирайте REALITY или TLS. Исключения: домены и IP/CIDR через запятую. Режим .ru/.рф исключает только доменные зоны, не все российские IP. Программы, игнорирующие системный прокси, работают напрямую. При сбое запустите программу повторно для восстановления. Не переносите data на чужой компьютер: там ключ доступа.")
  }
  return 0
 case 0x0010:
  if e:=stop(); e!=nil { msg("Не удалось восстановить прокси: "+e.Error()); return 0 }
  call(user32,"DestroyWindow",h)
  return 0
 case 0x0002:
  call(user32,"PostQuitMessage",0)
  return 0
 }
 return call(user32,"DefWindowProcW",h,m,w,l)
}
func main() {
 runtime.LockOSThread()
 exe,e := os.Executable()
 if e != nil { return }
 dir = filepath.Dir(exe)
 data = filepath.Join(dir,"data")
 backup = filepath.Join(data,"proxy-backup.json")
 mutex,_,err := kernel.NewProc("CreateMutexW").Call(0,0,p("Local\\MyVPNPortableProxyV01"))
 if mutex == 0 || err == syscall.Errno(183) { msg("MyVPN уже запущен или недоступен"); return }
 defer call(kernel,"CloseHandle",mutex)
 if e = os.MkdirAll(data,0700); e!=nil { msg(e.Error()); return }
 if e = os.MkdirAll(filepath.Join(dir,"core"),0700); e!=nil { msg(e.Error()); return }
 if e = restore(); e!=nil { msg("Ошибка восстановления прокси: "+e.Error()); return }
 if _,e = ensureCore(); e!=nil { msg("Ошибка встроенного Xray: "+e.Error()); return }
 instance := call(kernel,"GetModuleHandleW",0)
 cls := syscall.StringToUTF16Ptr("MyVPNPortableWindow")
 wc := wndclass{WndProc:syscall.NewCallback(wnd),Instance:instance,Cursor:call(user32,"LoadCursorW",0,32512),Background:6,ClassName:cls}
 if call(user32,"RegisterClassW",uintptr(unsafe.Pointer(&wc)))==0 { return }
 window = call(user32,"CreateWindowExW",0,uintptr(unsafe.Pointer(cls)),p("MyVPN Portable 0.2.4 — тестовая версия"),0x00CA0000,100,100,720,360,0,0,instance,0)
 if window==0 { return }
 control("STATIC","Ссылка VLESS (TCP/RAW или XHTTP):",0,16,15,670,22,0)
 linkEdit = control("EDIT","",0x00800080,16,40,670,25,0)
 control("STATIC","Исключения: домены, IP/CIDR через запятую",0,16,78,670,22,0)
 exceptEdit = control("EDIT","",0x00800080,16,103,670,25,0)
 ruCheck = control("BUTTON","Домены .ru и .рф напрямую (не все российские IP)",3,16,138,670,25,0)
 control("BUTTON","Подключить",0,16,178,150,32,101)
 control("BUTTON","Отключить",0,180,178,150,32,102)
 control("BUTTON","Справка",0,344,178,150,32,103)
 status = control("STATIC","Отключено",0,16,230,670,40,0)
 control("STATIC","Без установки и UAC. Только приложения, использующие прокси.",0,16,275,670,25,0)
 var saved struct { Link,Exceptions string; RU bool }
 if b,e := os.ReadFile(filepath.Join(data,"settings.json")); e==nil && json.Unmarshal(b,&saved)==nil {
  setText(linkEdit,saved.Link); setText(exceptEdit,saved.Exceptions)
  if saved.RU { call(user32,"SendMessageW",ruCheck,0x00F1,1,0) }
 }
 call(user32,"ShowWindow",window,5)
 call(user32,"UpdateWindow",window)
 var m message
 for {
  r := call(user32,"GetMessageW",uintptr(unsafe.Pointer(&m)),0,0,0)
  if int32(r)<=0 { break }
  call(user32,"TranslateMessage",uintptr(unsafe.Pointer(&m)))
  call(user32,"DispatchMessageW",uintptr(unsafe.Pointer(&m)))
 }
}
