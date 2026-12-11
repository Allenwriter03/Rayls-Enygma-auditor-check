"""
How can a company let auditors see its on-chain payments but hide them from competitors?
Second check: who can read, and who can change, Enygma Public on the Rayls testnet.

The first run showed that my shielded payment exposed no address and no amount, and found the
contracts behind it. This run reads, pinned to one block:
  1. the UserRegistry (behind UserRegistryProxy): how many accounts are registered, whether the
     auditor's key is set, who the auditor accounts are, and whether MY registration carries my
     view key encrypted to the auditor (sizes only; the data itself is in the snapshot);
  2. who holds the admin, owner and DvP roles on EnygmaDvp, the Verifier and both vaults
     (RoleGranted/RoleRevoked history from the explorer, then hasRole at the pinned block);
  3. whether the relay is an authorised relayer, and how many auditors EnygmaDvp has registered;
  4. every proposal of the OwnerMultisig (2 of 5) that owns the relay, forwarder, fee table and
     registry, with the function each one called;
  5. how many events each vault and the registry have emitted, counted from the explorer's log
     pages up to the pinned block (the first run's RPC log query undercounted, so it is redone here).

Read-only: nothing is signed or sent. RPC reads are pinned to ONE block, chosen at the start.
Explorer API reads (event history, decoded logs) are current values, filtered to the pinned block.
Every raw response is saved to ./snapshot_enygma2/ and its SHA-256 printed at the end.

Run in an EMPTY folder, once:   python verify_enygma_followup.py
Optional: python verify_enygma_followup.py <rpc-url>
It writes output_enygma2.txt itself, line by line. Python 3, standard library only.
"""

import json, os, re, sys, time, hashlib, urllib.request, datetime as dt

API = "https://testnet-explorer.rayls.com/api/v2"
RPC = sys.argv[1] if len(sys.argv) > 1 else "https://testnet-rpc.rayls.com"
CHAIN_ID = 7295799

ME        = "0x7d1cc529d4ea681b987d80c38fce5a1736afad69"   # my wallet (@wallet_101)
RECEIVER  = "0xb1a551a0ff6058961c40e86e89d5e8a9a8338d79"   # my second wallet
RELAY     = "0x57029f958917c80db8cce0ab02d380fe9778b6c3"   # EnygmaRelay
VAULT_1   = "0x1edb224cf8637f92efadaf47ef9e70c044d75584"   # Erc20CoinVault, asset USDr (vault 0)
VAULT_2   = "0x97b5d78dbe06d8c8c843f87b5aa2d8587b890795"   # Erc20CoinVault, asset RLS (vault 1)
DVP       = "0x7ec57a8f97b636a4b54633df826b2a4311018996"   # EnygmaDvp (zkDvpAddress of both vaults)
VERIFIER  = "0xfa3a53ec650bfd4ca3e8461abce243382a1037af"
REGISTRY  = "0xa473291ffb33e2276f364fae169f03c4406719e9"   # UserRegistryProxy (REGISTRY() of the relay)
MULTISIG  = "0xbf099175a241194c38e977735d59ccb22596d775"   # OwnerMultisig, owner() of relay, forwarder, fee table
FORWARDER = "0xeb3aa5e1e20e29c73148909d8582a41a32d68046"
FEETABLE  = "0x9ac3ea1601b3e1fa587c34f5d5c2442ad3142f2f"
RELAYER   = "0xa5f0c684eb49866a9f62f901cd85f98a19da0ac8"   # sends relayed transactions; deployed the contracts
REG_DEPLOYER = "0x08fbf5b9c2faeb669b9cbdcfe685ff9afc444dae"  # created UserRegistryProxy

os.makedirs("snapshot_enygma2", exist_ok=True)
SAVED = []
_OUT = open("output_enygma2.txt", "w", encoding="utf-8")
_print = print
def print(*a, **k):
    _print(*a, **k, flush=True)
    _print(*a, **k, file=_OUT, flush=True)

# ---------- keccak-256 (pure Python) ----------
RC = [0x1,0x8082,0x800000000000808a,0x8000000080008000,0x808b,0x80000001,0x8000000080008081,0x8000000000008009,
      0x8a,0x88,0x80008009,0x8000000a,0x8000808b,0x800000000000008b,0x8000000000008089,0x8000000000008003,
      0x8000000000008002,0x8000000000000080,0x800a,0x800000008000000a,0x8000000080008081,0x8000000000008080,
      0x80000001,0x8000000080008008]
ROT = [[0,36,3,41,18],[1,44,10,45,2],[62,6,43,15,61],[28,55,25,21,56],[27,20,39,8,14]]
M64 = (1 << 64) - 1
rol = lambda x, n: ((x << n) | (x >> (64 - n))) & M64 if n else x
def _f(A):
    for rc in RC:
        C = [A[x][0] ^ A[x][1] ^ A[x][2] ^ A[x][3] ^ A[x][4] for x in range(5)]
        D = [C[(x - 1) % 5] ^ rol(C[(x + 1) % 5], 1) for x in range(5)]
        A = [[A[x][y] ^ D[x] for y in range(5)] for x in range(5)]
        B = [[0] * 5 for _ in range(5)]
        for x in range(5):
            for y in range(5):
                B[y][(2 * x + 3 * y) % 5] = rol(A[x][y], ROT[x][y])
        A = [[B[x][y] ^ ((~B[(x + 1) % 5][y]) & B[(x + 2) % 5][y]) for y in range(5)] for x in range(5)]
        A[0][0] ^= rc
    return A
def keccak(data: bytes) -> bytes:
    r = 136; p = bytearray(data) + b"\x01"
    while len(p) % r: p += b"\x00"
    p[-1] |= 0x80
    A = [[0] * 5 for _ in range(5)]
    for i in range(0, len(p), r):
        for j in range(r // 8):
            A[j % 5][j // 5] ^= int.from_bytes(p[i + 8 * j:i + 8 * j + 8], "little")
        A = _f(A)
    return b"".join(A[j % 5][j // 5].to_bytes(8, "little") for j in range(4))
assert keccak(b"").hex().startswith("c5d2460186f7233c"), "keccak self-test failed"
sel = lambda sig: keccak(sig.encode()).hex()[:8]
role_id = lambda name: "0x" + keccak(name.encode()).hex()


def fetch(url, body=None, tries=4):
    last = None
    for i in range(tries):
        try:
            req = urllib.request.Request(url, body, {"Content-Type": "application/json", "User-Agent": "enygma-followup-check"})
            return json.load(urllib.request.urlopen(req, timeout=60))
        except Exception as e:
            last = e
            time.sleep(1.5 * (i + 1))
    raise RuntimeError(f"{url}: {last}")

def save(name, obj):
    p = f"snapshot_enygma2/{re.sub(r'[^A-Za-z0-9_.-]', '_', name)}.json"
    json.dump(obj, open(p, "w"), indent=1)
    if p not in SAVED: SAVED.append(p)
    return obj

RAW = {"calls": []}
def rpc(method, params, quiet=False):
    body = {"jsonrpc": "2.0", "id": 1, "method": method, "params": params}
    out = fetch(RPC, json.dumps(body).encode())
    RAW["calls"].append({"method": method, "params": params, "response": out})
    if "error" in out:
        if quiet: return None
        raise RuntimeError(out["error"])
    return out["result"]

def api(path):
    try: return fetch(f"{API}{path}")
    except Exception as e: return {"_error": str(e)}

pad = lambda a: a.lower().replace("0x", "").rjust(64, "0")
short = lambda a: a[:6] + "…" + a[-4:] if a and len(a) == 42 else a

def call(to, sig, args=""):
    r = rpc("eth_call", [{"to": to, "data": "0x" + sel(sig) + args}, PIN_HEX], quiet=True)
    return r

def word(h, i): return h[2 + 64 * i: 2 + 64 * (i + 1)]
def as_int(h, i=0): return int(word(h, i), 16)
def as_addr(h, i=0): return "0x" + word(h, i)[24:]
def as_bool(h, i=0): return as_int(h, i) == 1
def dyn_len(h, i=0):
    off = as_int(h, i) * 2
    return int(h[2 + off: 2 + off + 64], 16)
def as_addr_list(h):
    off = as_int(h, 0) * 2; n = int(h[2 + off: 2 + off + 64], 16)
    return ["0x" + h[2 + off + 64 + 64 * k + 24: 2 + off + 128 + 64 * k] for k in range(n)]

# ---------- pinned block ----------
cid = int(rpc("eth_chainId", []), 16)
blk = rpc("eth_getBlockByNumber", ["latest", False])
PIN = int(blk["number"], 16); PIN_HEX = hex(PIN)
PIN_TIME = dt.datetime.fromtimestamp(int(blk["timestamp"], 16), dt.timezone.utc)
save("pinned_block", blk)
print("Enygma Public on the Rayls testnet: who can read, and who can change it (second check)")
print(f"run at {dt.datetime.now(dt.timezone.utc):%Y-%m-%d %H:%M} UTC, RPC {RPC}")
print(f"chain ID {cid} ({'matches' if cid == CHAIN_ID else 'DOES NOT MATCH'} Rayls Testnet {CHAIN_ID})")
print(f"all RPC reads pinned to block {PIN:,} ({PIN_TIME:%Y-%m-%d %H:%M:%S} UTC)")
print("explorer history (logs) is read at run time and filtered to blocks up to the pinned block")
print()

def logs_of(addr, name):
    """All logs of an address from the explorer, up to the pinned block."""
    items, params, pages = [], None, 0
    while pages < 300:
        q = f"/addresses/{addr}/logs" + ("" if not params else "?" + "&".join(f"{k}={v}" for k, v in params.items() if v is not None))
        out = api(q)
        if not isinstance(out, dict) or "items" not in out:
            print(f"   (explorer log page failed for {short(addr)}: {str(out)[:100]})"); break
        items += out["items"]; params = out.get("next_page_params"); pages += 1
        if not params: break
    items = [x for x in items if int(x.get("block_number") or 0) <= PIN]
    save(f"logs-{name}", items)
    return items, pages

def ev_name(x):
    d = x.get("decoded") or {}
    m = d.get("method_call") or ""
    return m.split("(")[0] if m else ((x.get("topics") or ["?"])[0] or "?")[:10]

def ev_params(x):
    return {p.get("name"): p.get("value") for p in (x.get("decoded") or {}).get("parameters", [])}

def section1():
    global ms_owners, auditors
    # ---------- 1. registry ----------
    print("== 1. UserRegistry (behind UserRegistryProxy " + REGISTRY + ")")
    SLOT = "0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc"
    impl = "0x" + rpc("eth_getStorageAt", [REGISTRY, SLOT, PIN_HEX])[-40:]
    sc = api(f"/smart-contracts/{impl}"); save("source-registry-implementation", sc)
    print(f"   implementation (EIP-1967 slot): {impl}  {sc.get('name') if isinstance(sc, dict) else '?'}")
    r = call(REGISTRY, "owner()");            print(f"   owner(): {as_addr(r) if r else '(reverted)'}  {'= OwnerMultisig' if r and as_addr(r) == MULTISIG else ''}")
    r = call(REGISTRY, "getUserCount()");     print(f"   getUserCount(): {as_int(r) if r else '(reverted)'} registered accounts")
    r = call(REGISTRY, "auditorPublicKey()"); print(f"   auditorPublicKey(): {dyn_len(r) if r else '(reverted)'} bytes  (an ML-KEM-768 public key is 1,184 bytes)")
    r = call(REGISTRY, "registrationFee()");  print(f"   registrationFee(): {as_int(r) if r else '(reverted)'}")
    r = call(REGISTRY, "importOpen()");       print(f"   importOpen(): {as_bool(r) if r else '(reverted)'}")
    r = call(REGISTRY, "getAuditorAccounts()")
    auditors = as_addr_list(r) if r else []
    print(f"   getAuditorAccounts(): {len(auditors)} account(s)")
    for a in auditors:
        ia = call(REGISTRY, "isAuditor(address)", pad(a))
        print(f"      {a}  isAuditor = {as_bool(ia) if ia else '(reverted)'}")
    for who, a in [("my wallet", ME), ("my second wallet", RECEIVER)]:
        ir = call(REGISTRY, "isRegistered(address)", pad(a))
        reg = as_bool(ir) if ir else False
        print(f"   {who} {a}: isRegistered = {reg}")
        if reg:
            k = call(REGISTRY, "getKeys(address)", pad(a))
            c = call(REGISTRY, "getAuditCiphertexts(address)", pad(a))
            save(f"registry-entry-{who.replace(' ', '_')}", {"getKeys": k, "getAuditCiphertexts": c})
            if k: print(f"      getKeys: spend public key set = {as_int(k, 0) != 0}; view public key {dyn_len(k, 1)} bytes")
            if c: print(f"      getAuditCiphertexts: mlKemAuditCt {dyn_len(c, 0)} bytes, aesAuditCt {dyn_len(c, 1)} bytes"
                        "  (my view key, encrypted to the auditor's key)")
    print()


def section2():
    global ms_owners, auditors
    # ---------- 2. roles ----------
    print("== 2. Who holds the roles (history from RoleGranted/RoleRevoked, then hasRole at the pinned block)")
    ROLES = {"DEFAULT_ADMIN_ROLE": "0x" + "0" * 64,
             "DEFAULT_OWNER_ROLE": "0x" + keccak(b"ownerRole").hex(),
             "DEFAULT_DVP_ROLE":   "0x" + keccak(b"DvpRole").hex()}
    RNAME = {v: k for k, v in ROLES.items()}
    ow = call(MULTISIG, "getOwners()") or call(MULTISIG, "owners()")
    ms_owners = as_addr_list(ow) if ow else []
    cands = {MULTISIG: "OwnerMultisig", RELAYER: "relayer/deployer", DVP: "EnygmaDvp", REG_DEPLOYER: "registry deployer"}
    for o in ms_owners: cands.setdefault(o, "multisig owner")
    for nm, a in [("EnygmaDvp", DVP), ("Verifier", VERIFIER), ("USDr vault", VAULT_1), ("RLS vault", VAULT_2)]:
        items, pages = logs_of(a, f"{nm.replace(' ', '_')}")
        hist = [x for x in items if ev_name(x) in ("RoleGranted", "RoleRevoked")]
        print(f"   {nm} {a}: {len(hist)} role events")
        holders = set()
        for x in sorted(hist, key=lambda x: (int(x["block_number"]), int(x.get("index", 0)))):
            p = ev_params(x); role = (p.get("role") or "").lower(); acct = (p.get("account") or "").lower()
            print(f"      block {int(x['block_number']):,}: {ev_name(x)} {RNAME.get(role, role[:10])} -> {acct} {cands.get(acct, '')}")
            holders.add(acct)
        for role, rid in ROLES.items():
            have = []
            for acct in sorted(holders | set(cands)):
                h = call(a, "hasRole(bytes32,address)", rid[2:] + pad(acct))
                if h and as_bool(h): have.append(f"{acct} ({cands.get(acct, 'other')})")
            print(f"      hasRole {role}: {', '.join(have) if have else 'none of the checked addresses'}")
    print()


def section3():
    # ---------- 3. EnygmaDvp: relayers and auditors ----------
    print("== 3. EnygmaDvp: authorised relayers and registered auditors")
    for nm, a in [("EnygmaRelay", RELAY), ("relayer wallet", RELAYER)]:
        r = call(DVP, "authorizedRelayers(address)", pad(a))
        print(f"   authorizedRelayers({nm} {short(a)}) = {as_bool(r) if r else '(reverted)'}")
    items = json.load(open("snapshot_enygma2/logs-EnygmaDvp.json"))
    aud = [x for x in items if ev_name(x) in ("AuditorRegistered", "AuditorUnregistered")]
    print(f"   auditor events on EnygmaDvp: {len(aud)}")
    for x in aud: print(f"      block {int(x['block_number']):,}: {ev_name(x)}")
    print()


def section4():
    # ---------- 4. the multisig's proposals ----------
    print("== 4. OwnerMultisig " + MULTISIG)
    r = call(MULTISIG, "threshold()"); print(f"   threshold(): {as_int(r) if r else '?'} of {len(ms_owners)} owners: {', '.join(ms_owners)}")
    r = call(MULTISIG, "proposalCount()"); n_prop = as_int(r) if r else 0
    print(f"   proposalCount(): {n_prop}")
    items, _ = logs_of(MULTISIG, "OwnerMultisig")
    SELS = {}
    def learn(addr):
        s = api(f"/smart-contracts/{addr}")
        nm = s.get("name") if isinstance(s, dict) else None
        for f in (s.get("abi") or []) if isinstance(s, dict) else []:
            if f.get("type") == "function":
                def canon(i):
                    t = i["type"]
                    return "(" + ",".join(canon(c) for c in i.get("components", [])) + ")" + t[5:] if t.startswith("tuple") else t
                sig = f"{f['name']}({','.join(canon(i) for i in f.get('inputs', []))})"
                SELS[sel(sig)] = sig
        return nm or "?"
    tnames = {}
    executed = {int(ev_params(x).get("id") or -1) for x in items if ev_name(x) == "Executed"}
    props = [x for x in items if ev_name(x) == "Proposed"]
    for x in sorted(props, key=lambda x: int(ev_params(x).get("id") or 0)):
        p = ev_params(x); tgt = (p.get("target") or "").lower(); data = (p.get("data") or "0x")
        if tgt not in tnames: tnames[tgt] = learn(tgt)
        fn = SELS.get(data[2:10], data[:10])
        print(f"   #{p.get('id')} block {int(x['block_number']):,}: {tnames[tgt]} {short(tgt)}.{fn}"
              f"  {'executed' if int(p.get('id') or -1) in executed else 'not executed'}")
    print(f"   proposals found in the logs: {len(props)}; executed: {len(executed)}")
    print()


def section5():
    # ---------- 5. activity ----------
    print("== 5. Events emitted up to the pinned block (explorer log pages)")
    for nm, a in [("USDr vault", VAULT_1), ("RLS vault", VAULT_2), ("UserRegistry", REGISTRY)]:
        if nm == "USDr vault" or nm == "RLS vault":
            items = json.load(open(f"snapshot_enygma2/logs-{nm.replace(' ', '_')}.json"))
        else:
            items, _ = logs_of(a, "UserRegistry")
        counts = {}
        for x in items: counts[ev_name(x)] = counts.get(ev_name(x), 0) + 1
        first = min((int(x["block_number"]) for x in items), default=None)
        print(f"   {nm} {a}: {len(items):,} events" + (f", first at block {first:,}" if first else ""))
        for k, v in sorted(counts.items(), key=lambda kv: -kv[1]): print(f"      {k}: {v:,}")
    print()


ms_owners, auditors = [], []
try:
    section1()
except Exception as e:
    print(f'   section 1 failed: {str(e)[:200]}'); print()
try:
    section2()
except Exception as e:
    print(f'   section 2 failed: {str(e)[:200]}'); print()
try:
    section3()
except Exception as e:
    print(f'   section 3 failed: {str(e)[:200]}'); print()
try:
    section4()
except Exception as e:
    print(f'   section 4 failed: {str(e)[:200]}'); print()
try:
    section5()
except Exception as e:
    print(f'   section 5 failed: {str(e)[:200]}'); print()
save("raw_rpc_calls", RAW)
print("SHA-256 of every saved file")
for p in SAVED:
    print(f"   {hashlib.sha256(open(p, 'rb').read()).hexdigest()}  {p}")
_OUT.close()
