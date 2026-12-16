package main

import (
 "os"
 "encoding/json"
 "strings"
 "os/exec"
 "path/filepath"
 "testing"
)

func TestBundledCore(t *testing.T) {
 dir = t.TempDir()
 path,e := ensureCore()
 if e != nil { t.Fatal(e) }
 if out,e := exec.Command(path,"version").CombinedOutput(); e != nil { t.Fatalf("xray version failed: %v: %s",e,out) }
 for _,n := range []string{"geoip.dat","geosite.dat","LICENSE"} {
  if st,e := os.Stat(filepath.Join(filepath.Dir(path),n)); e != nil || st.Size()==0 { t.Fatalf("missing component %s",n) }
 }
 if _,e := ensureCore(); e != nil { t.Fatal(e) }
}

func TestCoreConfigValidation(t *testing.T) {
 dir = t.TempDir()
 path,e := ensureCore()
 if e != nil { t.Fatal(e) }
 base := "vless://12345678-1234-1234-1234-123456789abc@example.com:443?type=xhttp&mode=stream-up&path=%2Ftest%2F"
 for _,tc := range []struct{ name, link string; wantOK bool }{
  {"protected XHTTP",base+"&security=tls",true},
  {"unprotected public XHTTP",base+"&security=none",false},
  {"REALITY RAW",strings.Replace(base,"type=xhttp","type=tcp",1)+"&security=reality&sni=example.org&pbk="+strings.Repeat("A",43)+"&flow=xtls-rprx-vision",true},
 } {
  t.Run(tc.name,func(t *testing.T){
   c,e := buildConfig(tc.link,10809,10808,false,"")
   if e != nil { t.Fatal(e) }
   b,e := json.Marshal(c); if e != nil { t.Fatal(e) }
   file := filepath.Join(t.TempDir(),"config.json")
   if e = os.WriteFile(file,b,0600); e != nil { t.Fatal(e) }
   cmd := exec.Command(path,"run","-test","-c",file)
   cmd.Dir = filepath.Dir(path)
   out,e := cmd.CombinedOutput()
   if (e==nil)!=tc.wantOK { t.Fatalf("unexpected validation result: %v: %s",e,out) }
  })
 }
}

func TestLegacyXHTTP(t *testing.T) {
 dir = t.TempDir()
 path,e := ensureLegacyCore()
 if e != nil { t.Fatal(e) }
 if out,e := exec.Command(path,"version").CombinedOutput(); e != nil || !strings.Contains(string(out),"26.4.25") { t.Fatalf("unexpected legacy version: %v: %s",e,out) }
 link := "vless://12345678-1234-1234-1234-123456789abc@example.com:443?encryption=none&extra=%7B%22mode%22%3A%22stream-up%22%7D&host=example.com&mode=stream-up&path=%2Ftest%2F&security=none&type=xhttp"
 c,e := buildConfig(link,10809,10808,false,"")
 if e != nil { t.Fatal(e) }
 b,e := json.Marshal(c); if e != nil { t.Fatal(e) }
 file := filepath.Join(t.TempDir(),"config.json")
 if e = os.WriteFile(file,b,0600); e != nil { t.Fatal(e) }
 cmd := exec.Command(path,"run","-test","-c",file)
 cmd.Dir = filepath.Dir(path)
 if out,e := cmd.CombinedOutput(); e != nil { t.Fatalf("legacy XHTTP validation failed: %v: %s",e,out) }
}
