#!/usr/bin/env python3
"""Encrypt a standalone HTML report into a password-protected page.

Usage:
  python3 protect.py input.html output.html "password" "Page title"
  python3 protect.py --gen          # print a new long random password

The output page holds only ciphertext (AES-256-GCM, key from PBKDF2-SHA256,
600,000 iterations). The browser decrypts it with Web Crypto after the
visitor enters the password. The repo is public, so every report needs its
own long random password (use --gen; never reuse or shorten).
"""
import base64, os, sys, html, secrets
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes

ITER = 600_000
ALPHABET = "abcdefghjkmnpqrstuvwxyzABCDEFGHJKMNPQRSTUVWXYZ23456789"  # no look-alikes

def gen_password(groups=5, size=5):
    """~140 bits: 25 random chars from a 54-char alphabet, in dash groups."""
    return "-".join("".join(secrets.choice(ALPHABET) for _ in range(size))
                    for _ in range(groups))

TEMPLATE = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex, nofollow">
<title>__TITLE__ | Scalomedia</title>
<style>
  *{box-sizing:border-box}
  body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;
       font-family:system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;background:#0f1115;color:#e9ebef}
  .card{width:min(380px,92vw);background:#181b22;border:1px solid #262a33;border-radius:14px;padding:32px}
  .brand{font-weight:700;letter-spacing:.04em;font-size:13px;color:#9aa3b2;text-transform:uppercase}
  h1{font-size:20px;margin:10px 0 22px;font-weight:600}
  label{font-size:13px;color:#9aa3b2}
  input{width:100%;margin:8px 0 14px;padding:12px 14px;border-radius:9px;border:1px solid #323844;
        background:#0f1115;color:#fff;font-size:15px}
  input:focus{outline:2px solid #4c7dff;border-color:transparent}
  button{width:100%;padding:12px;border:0;border-radius:9px;background:#4c7dff;color:#fff;font-size:15px;
         font-weight:600;cursor:pointer}
  button:disabled{opacity:.6;cursor:wait}
  .err{color:#ff6b6b;font-size:13px;min-height:18px;margin-top:12px}
</style>
</head>
<body>
<form class="card" id="f">
  <div class="brand">Scalomedia</div>
  <h1>__TITLE__</h1>
  <label for="p">Password</label>
  <input id="p" type="password" autocomplete="current-password" autofocus required>
  <button id="b" type="submit">Open report</button>
  <div class="err" id="e"></div>
</form>
<script>
const DATA="__DATA__", ITER=__ITER__;
function b64(s){return Uint8Array.from(atob(s),c=>c.charCodeAt(0))}
async function unlock(pw){
  const raw=b64(DATA), salt=raw.slice(0,16), iv=raw.slice(16,28), ct=raw.slice(28);
  const base=await crypto.subtle.importKey("raw",new TextEncoder().encode(pw),"PBKDF2",false,["deriveKey"]);
  const key=await crypto.subtle.deriveKey({name:"PBKDF2",salt,iterations:ITER,hash:"SHA-256"},
             base,{name:"AES-GCM",length:256},false,["decrypt"]);
  const pt=await crypto.subtle.decrypt({name:"AES-GCM",iv},key,ct);
  return new TextDecoder().decode(pt);
}
document.getElementById("f").addEventListener("submit",async ev=>{
  ev.preventDefault();
  const b=document.getElementById("b"), e=document.getElementById("e");
  b.disabled=true; e.textContent="";
  try{
    const page=await unlock(document.getElementById("p").value);
    document.open(); document.write(page); document.close();
  }catch(_){ e.textContent="Wrong password. Please try again."; b.disabled=false; }
});
</script>
</body>
</html>
"""

def protect(src, dst, password, title):
    plain = open(src, "rb").read()
    salt, iv = os.urandom(16), os.urandom(12)
    key = PBKDF2HMAC(hashes.SHA256(), 32, salt, ITER).derive(password.encode())
    ct = AESGCM(key).encrypt(iv, plain, None)
    data = base64.b64encode(salt + iv + ct).decode()
    out = (TEMPLATE.replace("__TITLE__", html.escape(title))
                   .replace("__ITER__", str(ITER))
                   .replace("__DATA__", data))
    open(dst, "w").write(out)

if __name__ == "__main__":
    if sys.argv[1:] == ["--gen"]:
        print(gen_password())
    else:
        if len(sys.argv[3]) < 20:
            sys.exit("Refusing: password under 20 characters. Use --gen.")
        protect(*sys.argv[1:5])
