"""
How can institutions use DeFi and stay compliant?
Reads the compliance controls written into institutional token and vault contracts on the
Rayls Public Chain: who can hold, who can pause or freeze, who holds each role, and which
holders are contracts (vaults, pools).

Read-only. Every eth_call is pinned to ONE block, chosen at the start and printed. Explorer API
reads (search, holders, verified source) are current values and are labelled as such.
Every raw response is saved to ./snapshot/ and its SHA-256 printed at the end.

Run:   python verify_compliance_controls.py
       (no "> output.txt" needed: it writes output.txt itself, line by line, so a stopped run keeps its output)
Needs: Python 3, standard library only.
"""
import json, os, re, sys, time, hashlib, urllib.request, urllib.parse, datetime as dt

API = "https://explorer.rayls.com/api/v2"
RPC = sys.argv[1] if len(sys.argv) > 1 else "https://explorer.rayls.com/api/eth-rpc"
MY_WALLET = "0xeb59450fbec01a4579a1f999f2e61e9a294e48bb"   # a wallet with no special access, used as a control
ZERO = "0x" + "0" * 40

# Contracts found in earlier checks; the search below adds any others it finds by name.
KNOWN = {
    "0xa069d3798feab32994ac5d98a9f011da6024f334": "BRL1.p (BRL1 bridged from Polygon)",
    "0x870c2c4cfaf895f55163385813164e5808ae7029": "RwaVaultV3",
    "0x5b9565e27f5d50b14d3f660799f87e829a53fab2": "Vault launch deposits",
    "0x6a466cc6841363873ddd048cb2dbe7b8d9bb7956": "Token One Test 1 (LagoonVault)",
}
LAST = {"0x0000000000000000000000000000000000000400": "USDr (gas token)"}   # read last
NO_LOG_SCAN = set(LAST)                       # too many events to scan; values and roles are read directly
SEARCH = ["NF01", "NF02", "NF03", "TKONE", "TokenOne", "Token One", "Rayls Token One", "BRL1", "RwaVault", "Lagoon"]
KEYWORDS = re.compile(r"whitelist|allowlist|allowed|isallow|blacklist|blocklist|block|freeze|frozen|pause|kyc|"
                      r"complian|registry|identity|restrict|agent|forcetransfer|seize|recover|mint|burn|role|"
                      r"operator|limit|cap|deposit|redeem|withdraw|valuation|nav|price|owner|admin", re.I)

os.makedirs("snapshot", exist_ok=True)
SAVED = []
_OUT = open("output.txt", "w", encoding="utf-8")
_print = print
def print(*a, **k):                      # show on screen and write to output.txt immediately
    _print(*a, **k, flush=True)
    _print(*a, **k, file=_OUT, flush=True)

# ---------- keccak-256 (pure Python, needed for function selectors) ----------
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
sel = lambda sig: "0x" + keccak(sig.encode()).hex()[:8]
topic = lambda sig: "0x" + keccak(sig.encode()).hex()

T_GRANT = topic("RoleGranted(bytes32,address,address)")
T_REVOKE = topic("RoleRevoked(bytes32,address,address)")
T_OWNER = topic("OwnershipTransferred(address,address)")

# ---------- network ----------
def fetch(url, body=None, tries=4):
    last = None
    for i in range(tries):
        try:
            req = urllib.request.Request(url, body, {"Content-Type": "application/json", "User-Agent": "rayls-compliance-check"})
            return json.load(urllib.request.urlopen(req, timeout=45))
        except Exception as e:
            last = e
            time.sleep(1.5 * (i + 1))
    raise RuntimeError(f"{url}: {last}")

def save(name, obj):
    p = f"snapshot/{re.sub(r'[^A-Za-z0-9_.-]', '_', name)}.json"
    json.dump(obj, open(p, "w"), indent=1)
    SAVED.append(p)
    return obj

def api(path, name):
    return save(name, fetch(f"{API}{path}"))

def rpc(method, params):
    out = fetch(RPC, json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).encode())
    if "error" in out:
        raise RuntimeError(out["error"])
    return out["result"]

pad = lambda a: a.lower().replace("0x", "").rjust(64, "0")
def call(to, data):
    return rpc("eth_call", [{"to": to, "data": data}, PIN_HEX])

def decode(t, h):
    b = h[2:]
    if not b: return None
    if t == "address": return "0x" + b[24:64]
    if t == "bool": return int(b[:64], 16) == 1
    if t.startswith("uint"): return int(b[:64], 16)
    if t.startswith("int"):
        v = int(b[:64], 16); return v - (1 << 256) if v >> 255 else v
    if t == "bytes32": return "0x" + b[:64]
    if t == "string":
        off = int(b[:64], 16) * 2; n = int(b[off:off + 64], 16)
        return bytes.fromhex(b[off + 64:off + 64 + 2 * n]).decode("utf-8", "replace")
    return "0x" + b

def logs(address, topics, end, step=500_000):
    out, a, shown = [], 0, 0
    while a <= end:
        b = min(a + step - 1, end)
        try:
            out += rpc("eth_getLogs", [{"address": address, "topics": topics, "fromBlock": hex(a), "toBlock": hex(b)}])
            a = b + 1
            if a - shown >= 3_000_000:
                _print(f"      ...scanned to block {a:,} of {end:,}", flush=True); shown = a
        except Exception:
            if step <= 5_000: raise
            step //= 4
    return out

# ---------- start ----------
PIN = int(rpc("eth_blockNumber", []), 16)
PIN_HEX = hex(PIN)
PIN_TIME = int(rpc("eth_getBlockByNumber", [PIN_HEX, False])["timestamp"], 16)
print("Compliance controls on the Rayls Public Chain")
print(f"run at {dt.datetime.now(dt.timezone.utc):%Y-%m-%d %H:%M} UTC")
print(f"all contract calls pinned to block {PIN:,} ({dt.datetime.fromtimestamp(PIN_TIME, dt.timezone.utc):%Y-%m-%d %H:%M:%S} UTC)")
print("explorer API reads (search, holders, source) are current values at run time\n")

print("1. Finding contracts by name (explorer search)")
targets = dict(KNOWN)
for q in SEARCH:
    try:
        res = api(f"/search?q={urllib.parse.quote(q)}", f"search-{q}")
    except Exception as e:
        print(f"   search '{q}' failed: {str(e)[:80]}"); continue
    for it in res.get("items", []):
        a = (it.get("address_hash") or it.get("address") or "").lower()
        if it.get("type") in ("token", "contract") and a.startswith("0x") and a not in targets:
            targets[a] = f"{it.get('name') or ''} {('(' + it['symbol'] + ')') if it.get('symbol') else ''}".strip()
            print(f"   found via '{q}': {a}  {targets[a]}")
targets.update(LAST)
print(f"   contracts to check: {len(targets)}\n")

REPORT = {"pinned_block": PIN, "pinned_block_time_utc": PIN_TIME, "contracts": {}}
queue = list(targets.items()); seen = set()
while queue:
    addr, label = queue.pop(0)
    if addr in seen: continue
    seen.add(addr)
    tag = addr[:10]
    print(f"== {label}  {addr}")
    rep = {"label": label}
    try:
        info = api(f"/addresses/{addr}", f"{tag}-address")
    except Exception as e:
        print(f"   could not read address info: {str(e)[:80]}\n"); continue
    impls = [i.get("address_hash") or i.get("address") for i in info.get("implementations") or []]
    rep.update(name=info.get("name"), is_contract=info.get("is_contract"), verified=info.get("is_verified"),
               proxy_type=info.get("proxy_type"), implementation=impls[0] if impls else None)
    print(f"   contract name: {info.get('name')}  verified: {info.get('is_verified')}  proxy: {info.get('proxy_type')}  implementation: {rep['implementation']}")

    abi = []
    for src in ([rep["implementation"]] if rep["implementation"] else []) + [addr]:
        try:
            sc = api(f"/smart-contracts/{src}", f"{tag}-source-{src[:10]}")
            if sc.get("abi"):
                abi = sc["abi"]; rep["abi_from"] = src; rep["source_name"] = sc.get("name"); break
        except Exception:
            pass
    fns = [f for f in abi if f.get("type") == "function"]
    sig = lambda f: f"{f['name']}({','.join(i['type'] for i in f.get('inputs', []))})"
    rep["control_functions"] = sorted({sig(f) for f in fns if KEYWORDS.search(f["name"]) and f.get("stateMutability") not in ("view", "pure")})
    rep["view_functions_matching"] = sorted({sig(f) for f in fns if KEYWORDS.search(f["name"]) and f.get("stateMutability") in ("view", "pure")})
    print(f"   verified ABI: {'yes (' + str(len(fns)) + ' functions)' if fns else 'not available'}")
    if rep["control_functions"]:
        print(f"   functions that change controls: {', '.join(rep['control_functions'])}")

    # zero-argument views, read at the pinned block
    values, role_names = {}, {"0x" + "0" * 64: "DEFAULT_ADMIN_ROLE"}
    for f in fns:
        outs = f.get("outputs", [])
        if f.get("stateMutability") in ("view", "pure") and not f.get("inputs") and len(outs) == 1 \
                and re.fullmatch(r"address|bool|u?int\d*|bytes32|string", outs[0]["type"]):
            try:
                v = decode(outs[0]["type"], call(addr, sel(sig(f))))
                values[f["name"]] = v
                if outs[0]["type"] == "bytes32" and f["name"].endswith("ROLE"): role_names[v] = f["name"]
            except Exception as e:
                values[f["name"]] = f"error: {str(e)[:60]}"
    rep["values_at_pinned_block"] = values
    for k in sorted(values):
        if KEYWORDS.search(k) or k in ("name", "symbol", "decimals", "totalSupply", "asset", "paused"):
            print(f"   {k} = {values[k]}")

    # address-gate checks: any view f(address) -> bool, asked for three addresses
    gates = [f for f in fns if f.get("stateMutability") == "view" and [i["type"] for i in f.get("inputs", [])] == ["address"]
             and [o["type"] for o in f.get("outputs", [])] == ["bool"] and KEYWORDS.search(f["name"])]
    if gates:
        rep["gate_checks"] = {}
        probe = {"my wallet (no access granted)": MY_WALLET, "zero address": ZERO}
        try:
            h = fetch(f"{API}/tokens/{addr}/holders").get("items", [])
            if h: probe["largest current holder"] = h[0]["address"]["hash"].lower()
        except Exception:
            pass
        for f in gates:
            for who, a in probe.items():
                try:
                    r = decode("bool", call(addr, sel(sig(f)) + pad(a)))
                except Exception as e:
                    r = f"error: {str(e)[:40]}"
                rep["gate_checks"][f"{f['name']}({who})"] = r
                print(f"   {f['name']}({who}) = {r}")

    # roles: every RoleGranted / RoleRevoked up to the pinned block, then hasRole at the pinned block
    try:
        if addr in NO_LOG_SCAN:
            raise RuntimeError("event scan skipped for the gas token (too many events)")
        lg = logs(addr, [[T_GRANT, T_REVOKE, T_OWNER]], PIN)
        save(f"{tag}-role-and-owner-logs", lg)
        pairs = {(l["topics"][1], "0x" + l["topics"][2][-40:]) for l in lg if l["topics"][0] in (T_GRANT, T_REVOKE)}
        rep["role_events"] = {"granted": sum(l["topics"][0] == T_GRANT for l in lg),
                              "revoked": sum(l["topics"][0] == T_REVOKE for l in lg),
                              "ownership_transfers": sum(l["topics"][0] == T_OWNER for l in lg)}
        holders = []
        for role, acct in sorted(pairs):
            try:
                has = decode("bool", call(addr, sel("hasRole(bytes32,address)") + role[2:] + pad(acct)))
            except Exception:
                has = "error"
            if has is True:
                holders.append({"role": role_names.get(role, role), "account": acct})
        rep["current_role_holders"] = holders
        print(f"   role events: {rep['role_events']}")
        for h_ in holders:
            print(f"   holds {h_['role']}: {h_['account']}")
    except Exception as e:
        print(f"   role logs not read: {str(e)[:80]}")

    # token holders (current), marking which are contracts
    try:
        tok = api(f"/tokens/{addr}", f"{tag}-token")
        allh, params, pages = [], "", 0
        while pages < 20:
            page = fetch(f"{API}/tokens/{addr}/holders{params}")
            allh += page.get("items", []); pages += 1
            nxt = page.get("next_page_params")
            if not nxt: break
            params = "?" + urllib.parse.urlencode(nxt)
        save(f"{tag}-holders", allh)
        dec = int(tok.get("decimals") or 18)
        rep["token"] = {"symbol": tok.get("symbol"), "total_supply": int(tok.get("total_supply") or 0) / 10 ** dec,
                        "holders": tok.get("holders_count") or tok.get("holders")}
        cons = [(h["address"].get("name") or (h["address"].get("implementations") or [{}])[0].get("name") or "unnamed contract",
                 h["address"]["hash"], int(h["value"]) / 10 ** dec) for h in allh if h["address"].get("is_contract")]
        rep["contract_holders"] = [{"name": n, "address": a, "balance": v} for n, a, v in cons]
        print(f"   token: {tok.get('symbol')}  supply (explorer, current) {rep['token']['total_supply']:,.6f}  holders {rep['token']['holders']}")
        for n, a, v in cons:
            print(f"   held by contract {n} {a}: {v:,.6f}")
    except Exception:
        pass

    # follow registry / compliance addresses one level
    for k, v in values.items():
        if isinstance(v, str) and re.fullmatch(r"0x[0-9a-f]{40}", v) and v != ZERO and re.search(r"regist|complian|identity|whitelist|allowlist|kyc|oracle|valuation", k, re.I):
            if v not in seen:
                queue.append((v, f"{k} of {label}"))
    REPORT["contracts"][addr] = rep
    print()

save("report", REPORT)
print("SHA-256 of every saved file")
for p in SAVED:
    print(f"   {hashlib.sha256(open(p, 'rb').read()).hexdigest()}  {p}")
