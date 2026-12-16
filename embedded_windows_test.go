package main

import (
 "os"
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
