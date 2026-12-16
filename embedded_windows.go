package main

import (
 "archive/zip"
 "bytes"
 "crypto/sha256"
 _ "embed"
 "fmt"
 "io"
 "os"
 "path/filepath"
 "strings"
)

//go:embed payload/xray.zip
var bundledXray []byte

//go:embed payload/legacy.zip
var legacyXray []byte

//go:embed payload/legacy.sha256
var legacyDigest string

const legacyVersion = "v26.4.25"
const bundledVersion = "v26.10.31"
const bundledSHA256 = "2e04a9995a6f2ad1b28c0bb25c708ecb2695e43a1c9c7889c4b6ac2b48cf7a6a"

// Extract only the fixed, required files from the verified official archive.
func ensureCore() (string, error) { return extractCore(bundledXray,bundledVersion,bundledSHA256) }

func ensureLegacyCore() (string,error) {
 return extractCore(legacyXray,legacyVersion,strings.TrimSpace(legacyDigest))
}

func extractCore(payload []byte, version, digest string) (string,error) {
 if fmt.Sprintf("%x", sha256.Sum256(payload)) != digest {
  return "", fmt.Errorf("встроенное ядро повреждено; скачайте новую сборку")
 }
 z, err := zip.NewReader(bytes.NewReader(payload), int64(len(payload)))
 if err != nil { return "", err }
 target := filepath.Join(dir, "core", version)
 if err = os.MkdirAll(target, 0700); err != nil { return "", err }
 required := []string{"xray.exe", "geoip.dat", "geosite.dat", "LICENSE"}
 for _, name := range required {
  var entry *zip.File
  for _, f := range z.File { if f.Name == name { entry = f; break } }
  if entry == nil || !entry.Mode().IsRegular() || entry.UncompressedSize64 > 200*1024*1024 {
   return "", fmt.Errorf("в архиве нет корректного компонента %s", name)
  }
  rd, e := entry.Open()
  if e != nil { return "", e }
  b, e := io.ReadAll(io.LimitReader(rd, 200*1024*1024+1))
  rd.Close()
  if e != nil { return "", e }
  if uint64(len(b)) != entry.UncompressedSize64 { return "", fmt.Errorf("неверный размер %s",name) }
  dest := filepath.Join(target, name)
  if st,e := os.Lstat(dest); e == nil {
   if !st.Mode().IsRegular() { return "", fmt.Errorf("недопустимый файл %s", name) }
   old,e := os.ReadFile(dest)
   if e == nil && sha256.Sum256(old) == sha256.Sum256(b) { continue }
  } else if !os.IsNotExist(e) { return "", e }
  tmp,e := os.CreateTemp(target,".extract-*")
  if e != nil { return "", e }
  _,e = tmp.Write(b)
  if e == nil { e = tmp.Sync() }
  closeErr := tmp.Close()
  if e == nil { e = closeErr }
  if e == nil { e = os.Rename(tmp.Name(),dest) }
  if e != nil { os.Remove(tmp.Name()); return "", e }
 }
 return filepath.Join(target,"xray.exe"),nil
}
