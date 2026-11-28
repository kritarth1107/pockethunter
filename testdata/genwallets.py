#!/usr/bin/env python3
"""Turn the verified research list (data/wallets.json) into
targets/wallets_gen.go. Only entries with an id/guid and a name are used."""
import json, re, sys

src, dst = sys.argv[1], sys.argv[2]
d = json.load(open(src))

def q(s):
    return json.dumps(s, ensure_ascii=False)

out = ["// Code generated from data/wallets.json by testdata/genwallets.py. DO NOT EDIT.",
       "// Every entry was checked against the official store or the wallet's own documentation.",
       "", "package targets", ""]

def ext_map(var, items, key):
    out.append(f"var {var} = map[string]string{{")
    seen = set()
    for it in items:
        k, n = (it.get(key) or "").strip(), (it.get("name") or "").strip()
        if not k or not n or k in seen:
            continue
        if key == "id" and not re.fullmatch(r"[a-p]{32}", k):
            continue
        seen.add(k)
        out.append(f"\t{q(k)}: {q(n)},")
    out.append("}")
    out.append("")
    return len(seen)

# IDs delisted from the store (named in notes) are still worth finding on old installs.
notes = d.get("notes", "")
i = notes.find("NOW UNAVAILABLE")
delisted = []
if i >= 0:
    para = notes[i:notes.find("\n", i)]
    for m in re.finditer(r"([A-Z][A-Za-z0-9 .\-]+?) ([a-p]{32})", para):
        name = m.group(1).strip()
        if "Edge ID" in name:
            continue
        delisted.append({"id": m.group(2), "name": name + " (removed from store)"})
n1 = ext_map("ResearchChrome", d.get("chrome_extensions", []) + delisted, "id")
n2 = ext_map("ResearchEdge", d.get("edge_extensions", []), "id")
n3 = ext_map("ResearchFirefox", d.get("firefox_addons", []), "guid")

win, lin, keys = [], [], set()
def win_path(p):
    p = p.replace("/", "\\")
    for tok, base in (("%APPDATA%\\", "Roaming"), ("%LOCALAPPDATA%\\", "Local"), ("%USERPROFILE%\\", "Home"), ("~\\", "Home")):
        if p.upper().startswith(tok.upper()):
            return base, p[len(tok):].rstrip("\\")
    return None, None

for w in d.get("desktop_wallets", []):
    name = (w.get("name") or "").strip()
    if not name:
        continue
    for p in w.get("windows", []) or []:
        b, rest = win_path(p)
        if b and rest and "*" not in rest:
            win.append((name, b, rest))
    for p in w.get("linux", []) or []:
        p = p.strip()
        if p.startswith("~/") and "*" not in p:
            lin.append((name, "Home", p[2:].rstrip("/")))
    for k in w.get("key_files", []) or []:
        k = re.sub(r"<[^>]*>", "*", k.strip())
        k = k.split(" (")[0].split(" ")[0].lower().replace("\\", "/").rstrip("/")
        k = k.rsplit("/", 1)[-1]
        generic = {"config", "config.json", "settings.json", "client.yaml", "global_config.yaml", "lnd.conf", "bitcoin.conf",
                   "tls.cert", "tls.key", "logs", "nodes", "id.json", "phoenix.conf", "bisq.properties", "mbhd.yaml",
                   "mbhd.checkpoints", "mbhd.spvchain", "wallets", "chain", "database", "gdk", "devices", "wallets2",
                   "app.json", "config.yaml", "config.yml", "jade.ini", "settings.ini", "*", "wallet-1.0", "secrets-1.0", "walletbackups", "db", "keys", "wallet", "tor", "hiddenservice"}
        if not k or k in generic or len(k) < 4:
            continue
        if k.startswith("*.") and k[2:] in {"json", "txt", "yaml", "yml", "db", "conf", "mv.db"}:
            continue
        keys.add(k)

def wallets(var, items):
    out.append(f"var {var} = []Wallet{{")
    seen = set()
    for n, b, p in items:
        if (b, p.lower()) in seen:
            continue
        seen.add((b, p.lower()))
        out.append(f"\t{{{q(n)}, {q(b)}, {q(p)}}},")
    out.append("}")
    out.append("")
    return len(seen)

n4 = wallets("ResearchWinWallets", win)
n5 = wallets("ResearchLinuxWallets", lin)
out.append("// ResearchKeyFiles are wallet/key file names or patterns (lower case, * allowed).")
out.append("var ResearchKeyFiles = []string{")
for k in sorted(keys):
    out.append(f"\t{q(k)},")
out.append("}")
open(dst, "w").write("\n".join(out) + "\n")
print(f"chrome {n1}, edge {n2}, firefox {n3}, windows wallet paths {n4}, linux wallet paths {n5}, key file patterns {len(keys)}")
