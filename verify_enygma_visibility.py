"""
How can a company let auditors see its on-chain payments but hide them from competitors?
Check: what a competitor can read from two Enygma Public payments on the Rayls testnet.

My two payments, made on 9 December 2026 from my own wallet to another wallet of mine:
  A. shielded payment of 0.5 USDr, gas paid from shielded RLS   (22:13:37 UTC)
  B. public payment of 0.5 USDr, gas paid from public RLS        (22:20:32 UTC)

For each payment the script:
  1. reads the transaction, its receipt and every log over RPC, plus the explorer's decoded
     view, token transfers and internal transactions;
  2. searches ALL of that data for my address, the receiving address and the amount (0.5 USDr),
     and reports where each one appears, or that it appears nowhere;
  3. names every field of the relay call and every event, using the verified ABIs.
It then reads the Enygma contracts involved (every no-argument view function, pinned to one block),
follows any address they point to one level down (registry, verifier, owner, multisig...),
reads Safe-style multisigs (threshold, owners), and counts every event the vaults and any
registry have emitted up to the pinned block.

Read-only: nothing is signed or sent. Every RPC read is pinned to ONE block, chosen at the start.
Explorer API reads (decoded views, verified source, counters) are current values, labelled as such.
Every raw response is saved to ./snapshot_enygma/ and its SHA-256 printed at the end.

Run in an EMPTY folder, once:   python verify_enygma_visibility.py
Optional: python verify_enygma_visibility.py <rpc-url>
It writes output_enygma.txt itself, line by line. Python 3, standard library only.
"""

import json, os, re, sys, time, hashlib, urllib.request, datetime as dt

API = "https://testnet-explorer.rayls.com/api/v2"
RPC = sys.argv[1] if len(sys.argv) > 1 else "https://testnet-rpc.rayls.com"
CHAIN_ID = 7295799                     # Rayls Testnet, as set in my wallet

ME        = "0x7d1cc529d4ea681b987d80c38fce5a1736afad69"   # my wallet (@wallet_101)
RECEIVER  = "0xb1a551a0ff6058961c40e86e89d5e8a9a8338d79"   # my second wallet
TX = {"A shielded payment (shielded RLS gas)": "0x5ad56fcfac973c512e6e0fff7a7699cb6487b6be28fc6739dd9685b8cf2af87f",
      "B public payment (public RLS gas)":     "0xf86af57108939dce56a002f891fc5af1aa71d9710153d0d3fa1e287af45e70da"}
AMOUNT_WEI = 5 * 10**17                # 0.5 USDr, 18 decimals

RELAY     = "0x57029f958917c80db8cce0ab02d380fe9778b6c3"   # EnygmaRelay (both payments were sent to it)
VAULT_1   = "0x1edb224cf8637f92efadaf47ef9e70c044d75584"   # Erc20CoinVault, called in payment A
VAULT_2   = "0x97b5d78dbe06d8c8c843f87b5aa2d8587b890795"   # Erc20CoinVault, called in payment A
FORWARDER = "0xeb3aa5e1e20e29c73148909d8582a41a32d68046"   # RlsGasForwarder, used in payment B
RELAYER   = "0xa5f0c684eb49866a9f62f901cd85f98a19da0ac8"   # sent both transactions; created both vaults
SHARE15   = "0x71af09966cbed4434cca97c40fa38b8083548b95"   # received the 15% gas share in both payments
USDR      = "0x0000000000000000000000000000000000000400"
RLS       = "0x07e17e17e17e17e17e17e17e17e17e17e17e17ea"

os.makedirs("snapshot_enygma", exist_ok=True)
SAVED = []
_OUT = open("output_enygma.txt", "w", encoding="utf-8")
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


# ---------- network ----------
def fetch(url, body=None, tries=4):
    last = None
    for i in range(tries):
        try:
            req = urllib.request.Request(url, body, {"Content-Type": "application/json", "User-Agent": "enygma-visibility-check"})
            return json.load(urllib.request.urlopen(req, timeout=60))
        except Exception as e:
            last = e
            time.sleep(1.5 * (i + 1))
    raise RuntimeError(f"{url}: {last}")

def save(name, obj):
    p = f"snapshot_enygma/{re.sub(r'[^A-Za-z0-9_.-]', '_', name)}.json"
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

def api(path, name=None):
    try:
        out = fetch(f"{API}{path}")
    except Exception as e:
        out = {"_error": str(e)}
    if name: save(name, out)
    return out

def api_all(path, name, cap=20):
    """Follow Blockscout next_page_params; return all items."""
    items, params, pages = [], None, 0
    while pages < cap:
        q = path + ("" if params is None else ("&" if "?" in path else "?") +
                    "&".join(f"{k}={v}" for k, v in params.items() if v is not None))
        out = api(q)
        items += out.get("items", []) if isinstance(out, dict) else []
        params = out.get("next_page_params") if isinstance(out, dict) else None
        pages += 1
        if not params: break
    save(name, items)
    return items

u = lambda n: hex(n)[2:].rjust(64, "0")
short = lambda a: a[:6] + "…" + a[-4:] if a and len(a) == 42 else a

def decode_out(t, h):
    b = (h or "0x")[2:]
    if not b: return None
    try:
        if t == "address": return "0x" + b[24:64]
        if t == "bool": return int(b[:64], 16) == 1
        if t.startswith("uint"): return int(b[:64], 16)
        if t.startswith("int"):
            v = int(b[:64], 16); return v - (1 << 256) if v >> 255 else v
        if t == "bytes32" or (t.startswith("bytes") and t[5:].isdigit()): return "0x" + b[:64]
        if t == "string":
            off = int(b[:64], 16) * 2; n = int(b[off:off + 64], 16)
            return bytes.fromhex(b[off + 64:off + 64 + 2 * n]).decode("utf-8", "replace")
        if t == "address[]":
            off = int(b[:64], 16) * 2; n = int(b[off:off + 64], 16)
            return ["0x" + b[off + 64 + 64 * i + 24: off + 128 + 64 * i] for i in range(n)]
    except Exception:
        pass
    return "0x" + b[:130] + ("…" if len(b) > 130 else "")

# ---------- start: chain and pinned block ----------
cid = int(rpc("eth_chainId", []), 16)
blk = rpc("eth_getBlockByNumber", ["latest", False])
PIN = int(blk["number"], 16); PIN_HEX = hex(PIN)
PIN_TIME = dt.datetime.fromtimestamp(int(blk["timestamp"], 16), dt.timezone.utc)
save("pinned_block", blk)
print("Enygma Public on the Rayls testnet: what a competitor can read from two payments")
print(f"run at {dt.datetime.now(dt.timezone.utc):%Y-%m-%d %H:%M} UTC, RPC {RPC}")
print(f"chain ID {cid} ({'matches' if cid == CHAIN_ID else 'DOES NOT MATCH'} Rayls Testnet {CHAIN_ID})")
print(f"all RPC reads pinned to block {PIN:,} ({PIN_TIME:%Y-%m-%d %H:%M:%S} UTC)")
print("explorer API reads (decoded views, verified source, counters) are current values at run time")
print()

ABIS, NAMES = {}, {}
def contract_info(a):
    a = a.lower()
    if a in NAMES: return NAMES[a]
    sc = api(f"/smart-contracts/{a}", f"source-{a}")
    ad = api(f"/addresses/{a}", f"address-{a}")
    name = (sc.get("name") if isinstance(sc, dict) else None) or (ad.get("name") if isinstance(ad, dict) else None)
    ABIS[a] = sc.get("abi") if isinstance(sc, dict) and sc.get("abi") else None
    NAMES[a] = name or ("contract" if isinstance(ad, dict) and ad.get("is_contract") else "ordinary wallet")
    return NAMES[a]

# ---------- 1-2. the two payments ----------
NEEDLES = {
    "my address":        ME[2:],
    "receiving address": RECEIVER[2:],
    "amount 0.5 USDr":   u(AMOUNT_WEI).lstrip("0"),   # 6f05b59d3b20000 inside any 32-byte word
}
DEC_AMOUNT = str(AMOUNT_WEI)

summary = {}
for label, h in TX.items():
    print(f"== Payment {label}")
    print(f"   tx {h}")
    tx = rpc("eth_getTransactionByHash", [h]); save(f"tx-{label[0]}", tx)
    rc = rpc("eth_getTransactionReceipt", [h]); save(f"receipt-{label[0]}", rc)
    bn = int(tx["blockNumber"], 16)
    bt = rpc("eth_getBlockByNumber", [hex(bn), False])
    t = dt.datetime.fromtimestamp(int(bt["timestamp"], 16), dt.timezone.utc)
    print(f"   block {bn:,} at {t:%Y-%m-%d %H:%M:%S} UTC, status {'success' if rc['status'] == '0x1' else 'FAILED'}"
          f"{'' if bn <= PIN else '  (after the pinned block!)'}")
    print(f"   sent by (pays the chain's gas): {tx['from']}  {'= my wallet' if tx['from'].lower() == ME else '= relayer' if tx['from'].lower() == RELAYER else ''}")
    print(f"   sent to: {tx['to']}  {contract_info(tx['to'])}")
    print(f"   gas used {int(rc['gasUsed'], 16):,}; fee {int(rc['gasUsed'], 16) * int(rc.get('effectiveGasPrice', tx.get('gasPrice', '0x0')), 16) / 1e18:.9f} USDr (native)")
    ex = api(f"/transactions/{h}", f"explorer-tx-{label[0]}")
    tt = api_all(f"/transactions/{h}/token-transfers", f"explorer-transfers-{label[0]}")
    it = api_all(f"/transactions/{h}/internal-transactions", f"explorer-internal-{label[0]}")
    lg = api_all(f"/transactions/{h}/logs", f"explorer-logs-{label[0]}")

    # decoded call, with field names from the verified ABI
    di = ex.get("decoded_input") if isinstance(ex, dict) else None
    if di:
        print(f"   method: {di.get('method_call')}")
        def show(p, ind):
            v = p.get("value")
            if isinstance(v, list) and p.get("type", "").startswith("tuple"):
                comps = p.get("components") or []
                print(f"{ind}{p.get('name')} ({p.get('type')}):")
                if comps and not p.get("type").endswith("[]"):
                    for c, cv in zip(comps, v):
                        cvs = str(cv); cvs = cvs if len(cvs) <= 80 else cvs[:80] + "…"
                        print(f"{ind}   {c.get('name')} ({c.get('type')}) = {cvs}")
                else:
                    print(f"{ind}   {len(v)} entries")
                    for e in v:
                        es = str(e); print(f"{ind}   - {es[:120]}{'…' if len(es) > 120 else ''}")
            else:
                vs = str(v); print(f"{ind}{p.get('name')} ({p.get('type')}) = {vs[:100]}{'…' if len(vs) > 100 else ''}")
        for p in di.get("parameters", []): show(p, "      ")
    print(f"   input size: {(len(tx['input']) - 2) // 2:,} bytes")

    # events
    print(f"   events emitted: {len(rc['logs'])}")
    names = {}
    for x in lg:
        d = x.get("decoded") or {}
        names[int(x.get("index", -1))] = (d.get("method_call") or "(not decoded)",
                                          [(q.get("name"), q.get("type")) for q in d.get("parameters", [])])
    for L in rc["logs"]:
        i = int(L["logIndex"], 16)
        nm, params = names.get(i, ("(not decoded)", []))
        emitter = L["address"].lower()
        print(f"      log {i}: {contract_info(emitter)} {short(emitter)}  {nm[:90]}")
        if params: print(f"         fields: {', '.join(f'{a} {b}' for a, b in params)[:160]}")

    # token transfers
    print(f"   token transfers (explorer): {len(tt)}")
    for x in tt:
        tok = (x.get("token") or {}).get("symbol"); tot = x.get("total") or {}
        val = int(tot.get("value", "0") or 0) / 10 ** int(tot.get("decimals") or 18)
        print(f"      {val:g} {tok}  {short(x['from']['hash'])} -> {short(x['to']['hash'])}")
    print(f"   internal transactions (explorer): {len(it)}")

    # needle search across every source
    srcs = {
        "transaction sender (from)": tx["from"].lower(),
        "transaction input":         tx["input"].lower(),
        "event logs (topics, data)": json.dumps([[L["address"], L["topics"], L["data"]] for L in rc["logs"]]).lower(),
        "token transfers":           json.dumps(tt).lower(),
        "internal transactions":     json.dumps(it).lower(),
    }
    print("   where each item appears in this transaction's public data:")
    res = {}
    for nk, nv in NEEDLES.items():
        where = [s for s, txt in srcs.items() if nv in txt or (nk.startswith("amount") and DEC_AMOUNT in txt and s == "token transfers")]
        res[nk] = where
        print(f"      {nk:<18} {'; '.join(where) if where else 'NOT FOUND anywhere'}")
    summary[label] = res
    print()

print("== Summary: what a competitor can read")
for label, res in summary.items():
    print(f"   {label}")
    for nk, where in res.items():
        print(f"      {nk:<18} {'visible' if where else 'not found'}")
print()

# ---------- 3. the contracts ----------
print("== The Enygma contracts involved, and what they point to (pinned reads)")
SKIP_VIEW = re.compile(r"^(name|symbol|decimals|totalSupply|DOMAIN_SEPARATOR|eip712Domain|VERSION|version)$")
seen, queue, follow = set(), [RELAY, VAULT_1, VAULT_2, FORWARDER], []
def read_contract(a, depth):
    a = a.lower()
    if a in seen: return
    seen.add(a)
    code = rpc("eth_getCode", [a, PIN_HEX])
    name = contract_info(a)
    ad = api(f"/addresses/{a}")
    creator = ad.get("creator_address_hash") if isinstance(ad, dict) else None
    print(f"   {'   ' * depth}{name} {a}  code {max(0, len(code) - 2) // 2:,} bytes"
          f"{', created by ' + creator if creator else ''}{', verified' if ABIS.get(a) else ', no verified ABI'}")
    abi = ABIS.get(a) or []
    ctrl = sorted({f"{x['name']}({','.join(i['type'] for i in x.get('inputs', []))})" for x in abi
                   if x.get("type") == "function" and x.get("stateMutability") not in ("view", "pure")
                   and re.search(r"owner|admin|pause|upgrade|set|role|auditor|grant|revoke|freeze|withdraw|rescue", x["name"], re.I)})
    if ctrl: print(f"   {'   ' * depth}   control functions in ABI ({len(ctrl)}): {', '.join(ctrl)[:600]}")
    for x in abi:
        if x.get("type") != "function" or x.get("inputs") or x.get("stateMutability") not in ("view", "pure"): continue
        if SKIP_VIEW.match(x["name"]) or len(x.get("outputs", [])) != 1: continue
        ot = x["outputs"][0]["type"]
        r = rpc("eth_call", [{"to": a, "data": "0x" + sel(x["name"] + "()")}, PIN_HEX], quiet=True)
        v = decode_out(ot, r) if r is not None else "(reverted)"
        print(f"   {'   ' * depth}   {x['name']}() = {v}")
        if ot == "address" and isinstance(v, str) and int(v, 16) and depth < 1:
            follow.append((v, depth + 1))
    # Safe-style multisig?
    thr = rpc("eth_call", [{"to": a, "data": "0x" + sel("getThreshold()")}, PIN_HEX], quiet=True)
    own = rpc("eth_call", [{"to": a, "data": "0x" + sel("getOwners()")}, PIN_HEX], quiet=True)
    owners = decode_out('address[]', own) if own and len(own) > 2 else None
    if thr and len(thr) > 2 and isinstance(owners, list) and owners and all(len(o) == 42 for o in owners):
        print(f"   {'   ' * depth}   Safe-style multisig: threshold {decode_out('uint256', thr)} of {len(owners)}: {owners}")

for a in queue:
    try: read_contract(a, 0)
    except Exception as e: print(f"   {a}: read failed ({str(e)[:120]})")
while follow:
    a, d = follow.pop(0)
    if rpc("eth_getCode", [a, PIN_HEX]) in ("0x", None):
        if a.lower() not in seen:
            seen.add(a.lower()); print(f"      {a}  ordinary wallet (no code)")
        continue
    try: read_contract(a, d)
    except Exception as e: print(f"   {a}: read failed ({str(e)[:120]})")
print()

# ---------- 4. activity counts ----------
print("== Activity up to the pinned block (event counts from logs)")
def canon(i):
    t = i["type"]
    if t.startswith("tuple"):
        return "(" + ",".join(canon(c) for c in i.get("components", [])) + ")" + t[5:]
    return t

def count_events(a):
    a = a.lower()
    ad = api(f"/addresses/{a}")
    start = 0
    ctx = ad.get("creation_transaction_hash") or ad.get("creation_tx_hash") if isinstance(ad, dict) else None
    if ctx:
        r = rpc("eth_getTransactionReceipt", [ctx], quiet=True)
        if r: start = int(r["blockNumber"], 16)
    topic_names = {}
    for x in ABIS.get(a) or []:
        if x.get("type") == "event":
            sig = f"{x['name']}({','.join(canon(i) for i in x.get('inputs', []))})"
            topic_names["0x" + keccak(sig.encode()).hex()] = x["name"]
    counts, n, step, b0 = {}, 0, 200_000, start
    while b0 <= PIN:
        b1 = min(b0 + step - 1, PIN)
        r = rpc("eth_getLogs", [{"address": a, "fromBlock": hex(b0), "toBlock": hex(b1)}], quiet=True)
        if r is None:
            if step <= 2_000: print(f"      {a}: log query failed at blocks {b0:,}-{b1:,}"); return
            step //= 4; continue
        for L in r:
            k = topic_names.get(L["topics"][0] if L["topics"] else "", L["topics"][0][:10] if L["topics"] else "anonymous")
            counts[k] = counts.get(k, 0) + 1; n += 1
        b0 = b1 + 1
    save(f"event-counts-{a}", {"from_block": start, "to_block": PIN, "counts": counts})
    print(f"   {NAMES.get(a, '?')} {a}: {n:,} events from block {start:,} to {PIN:,}")
    for k, v in sorted(counts.items(), key=lambda kv: -kv[1]): print(f"      {k}: {v:,}")

targets = [VAULT_1, VAULT_2] + [a for a in seen if re.search(r"regist", NAMES.get(a, "") or "", re.I)]
for a in targets:
    try: count_events(a)
    except Exception as e: print(f"   {a}: event count failed ({str(e)[:120]})")
print()
print("== Explorer counters (current values, not pinned)")
for a in [RELAY, VAULT_1, VAULT_2, FORWARDER]:
    c = api(f"/addresses/{a}/counters", f"counters-{a}")
    if isinstance(c, dict):
        print(f"   {NAMES.get(a.lower(), '?')} {short(a)}: transactions {c.get('transactions_count')}, "
              f"token transfers {c.get('token_transfers_count')}")
print()

save("raw_rpc_calls", RAW)
print("SHA-256 of every saved file")
for p in SAVED:
    print(f"   {hashlib.sha256(open(p, 'rb').read()).hexdigest()}  {p}")
_OUT.close()
