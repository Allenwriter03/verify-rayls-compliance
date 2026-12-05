"""
How can institutions use DeFi and stay compliant? -- third check: DEX pools and code behind proxies

Answers two questions left open after the first two runs:
  1. Is there an Algebra (Rayls Swap) pool for any of the tokens in the article?
     Reads EVERY event the two AlgebraFactory contracts listed on the Rayls explorer have emitted,
     up to one pinned block, and lists every pool each factory created, with its two tokens.
  2. What code sits behind the proxy contracts (BRLT, the fund's manager, the debenture holders)?
     Reads the EIP-1967 implementation slot at the pinned block, then the explorer's verified
     source for that implementation, and lists any allowlist / compliance / KYC functions in it.

Read-only. Every call is pinned to ONE block, chosen at the start and printed.
Explorer API reads (verified source) are current values and are labelled as such.
Every raw response is saved to ./snapshot_dex/ and its SHA-256 printed at the end.

Run in an EMPTY folder, once:   python verify_compliance_dexcheck.py
It writes output_dexcheck.txt itself, line by line. Python 3, standard library only.
"""

import json, os, re, sys, time, hashlib, urllib.request, datetime as dt

API = "https://explorer.rayls.com/api/v2"
RPC = sys.argv[1] if len(sys.argv) > 1 else "https://explorer.rayls.com/api/eth-rpc"
ZERO = "0x" + "0" * 40

ME       = "0xeb59450fbec01a4579a1f999f2e61e9a294e48bb"  # my wallet, no access granted (control)
HOLDER   = "0x9f939b630510d1d92ad7bdb40ce2348c31860603"  # largest RLSTKONE02 holder on 3 Dec (positive control)
SAFE     = "0x94bd10d7f58d02a4f01b9d45c52f1335df7a7892"  # RLSTKONE02's Safe, holds TKONE02
VAULT    = "0x1811630b90e6966573e809270a5e9316a25de6fe"  # RLSTKONE02 (Lagoon v0.6.0)
FUND     = "0x870c2c4cfaf895f55163385813164e5808ae7029"  # TKONE02 (RwaVaultV3)
TKONE01  = "0x8fff24202c1360324571df9ca8aff5137a963492"
AMC01    = "0x2bdbd4001eaf67077105b388a5cf2df26c65f1b7"
MODULE   = "0x7aa92401df4c0f52e744bb5c9d96caf5ab07d026"  # ComplianceModuleV2 (proxy)
NF01     = "0x36f480c489f4cf6aacf91c7605504a840060e376"
NF02     = "0x424cdecec00bfe64be85f2d53a3e49ee28d05f05"
NF03     = "0x6a05c0a11aae5366f0a2520695b516ff6372f26c"
NF_HOLD1 = "0x9b170c46e8f8b9e7706abca1045828de45619e10"  # holds NF01 and NF02
NF_HOLD3 = "0x8b6878e92fc08c89fbd7e36388492de839feedfd"  # holds NF03
BRL1P    = "0xa069d3798feab32994ac5d98a9f011da6024f334"
BRLT     = "0xe14c117ea3eba1728cc8003590c04eb641f1e268"  # named as BRLT in DefiLlama PR #21786
MANAGER  = "0xc2ffea55357abe49c5ad4d7e8241f033ff4cc342"  # TKONE02 manager
ADMIN    = "0x14f918b1739e325ef588b725f1ee63c6215db335"  # admin/oracle/enforcer/pauser of TKONE02
V_OWNER  = "0x73b17a8d2b77269e95cc3079b4d88bdb17cec282"  # RLSTKONE02 owner
BRL_ADM  = "0x633ac5e2315b973417e8caa6b3ad2162e0461ce1"  # BRL1.p admin/upgrader/pauser

os.makedirs("snapshot_dex", exist_ok=True)
SAVED = []
_OUT = open("output_dexcheck.txt", "w", encoding="utf-8")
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
            req = urllib.request.Request(url, body, {"Content-Type": "application/json", "User-Agent": "rayls-compliance-dexcheck"})
            return json.load(urllib.request.urlopen(req, timeout=45))
        except Exception as e:
            last = e
            time.sleep(1.5 * (i + 1))
    raise RuntimeError(f"{url}: {last}")

def save(name, obj):
    p = f"snapshot_dex/{re.sub(r'[^A-Za-z0-9_.-]', '_', name)}.json"
    json.dump(obj, open(p, "w"), indent=1)
    SAVED.append(p)
    return obj

RAW = {}   # every eth_call request and its raw response, saved at the end
def rpc_raw(method, params):
    body = {"jsonrpc": "2.0", "id": 1, "method": method, "params": params}
    return fetch(RPC, json.dumps(body).encode())

pad = lambda a: a.lower().replace("0x", "").rjust(64, "0")
u = lambda n: hex(n)[2:].rjust(64, "0")

def call(to, sig, args="", frm=None, label=None):
    """eth_call pinned to PIN; returns (ok, hexdata_or_error)."""
    tx = {"to": to, "data": "0x" + sel(sig) + args}
    if frm: tx["from"] = frm
    out = rpc_raw("eth_call", [tx, PIN_HEX])
    RAW[label or f"{to}:{sig}:{frm}"] = {"request": tx, "block": PIN_HEX, "response": out}
    if "error" in out:
        return False, out["error"]
    return True, out["result"]

def decode(t, h):
    b = h[2:]
    if not b: return None
    if t == "address": return "0x" + b[24:64]
    if t == "bool": return int(b[:64], 16) == 1
    if t.startswith("uint"): return int(b[:64], 16)
    if t == "bytes32": return "0x" + b[:64]
    if t == "string":
        off = int(b[:64], 16) * 2; n = int(b[off:off + 64], 16)
        return bytes.fromhex(b[off + 64:off + 64 + 2 * n]).decode("utf-8", "replace")
    if t == "address[]":
        off = int(b[:64], 16) * 2; n = int(b[off:off + 64], 16)
        return ["0x" + b[off + 64 + 64 * i + 24: off + 128 + 64 * i] for i in range(n)]
    return "0x" + b


def rpc(method, params):
    out = rpc_raw(method, params)
    RAW.setdefault("calls", []).append({"method": method, "params": params, "response": out})
    if "error" in out: raise RuntimeError(out["error"])
    return out["result"]

FACTORIES = {"0x3f912b39a89708db8e10205421d3726e2df4984d": "AlgebraFactory A",
             "0x10253594a832f967994b44f33411940533302acb": "AlgebraFactory B"}
WATCH = {BRL1P: "BRL1.p", VAULT: "RLSTKONE02", FUND: "TKONE02", TKONE01: "TKONE01", AMC01: "AMC01",
         NF01: "NF01", NF02: "NF02", NF03: "NF03", BRLT: "BRLT"}
T_POOL = "0x" + keccak(b"Pool(address,address,address)").hex()
T_CUSTOM = "0x" + keccak(b"CustomPool(address,address,address,address)").hex()

blk = rpc("eth_getBlockByNumber", ["latest", False])
PIN = int(blk["number"], 16); PIN_HEX = hex(PIN)
PIN_TIME = dt.datetime.fromtimestamp(int(blk["timestamp"], 16), dt.timezone.utc)
save("pinned_block", blk)
print("Compliance controls on the Rayls Public Chain: third check (DEX pools, proxy code)")
print(f"run at {dt.datetime.now(dt.timezone.utc):%Y-%m-%d %H:%M} UTC")
print(f"all calls and log scans pinned to block {PIN:,} ({PIN_TIME:%Y-%m-%d %H:%M:%S} UTC)")
print("explorer API reads (verified source) are current values at run time")
print()

def name_of(a):
    try:
        info = fetch(f"{API}/addresses/{a}")
        t = info.get("token") or {}
        return t.get("symbol") or info.get("name") or "?"
    except Exception:
        return "?"

print("1. Every pool created by the two AlgebraFactory contracts on the Rayls explorer")
found = []
for fac, label in FACTORIES.items():
    code = rpc("eth_getCode", [fac, PIN_HEX])
    print(f"   {label} {fac}: code size {max(0, len(code) - 2) // 2} bytes")
    logs, a, step = [], 0, 500_000
    while a <= PIN:
        b = min(a + step - 1, PIN)
        try:
            logs += rpc("eth_getLogs", [{"address": fac, "fromBlock": hex(a), "toBlock": hex(b)}]); a = b + 1
        except Exception:
            if step <= 5_000: raise
            step //= 4
    save(f"logs-{label.replace(' ', '_')}", logs)
    pools = []
    for lg in logs:
        t = lg["topics"]
        if t and t[0] == T_POOL and len(t) >= 3:
            pools.append(("base", "0x" + t[1][26:], "0x" + t[2][26:], "0x" + lg["data"][26:66], int(lg["blockNumber"], 16)))
        elif t and t[0] == T_CUSTOM and len(t) >= 4:
            pools.append(("custom", "0x" + t[2][26:], "0x" + t[3][26:], "0x" + lg["data"][26:66], int(lg["blockNumber"], 16)))
    print(f"   {label}: {len(logs)} events, {len(pools)} pools created up to block {PIN:,}")
    for kind, t0, t1, pool, bn in pools:
        n0, n1 = WATCH.get(t0) or name_of(t0), WATCH.get(t1) or name_of(t1)
        hit = t0 in WATCH or t1 in WATCH
        if hit: found.append((label, pool, n0, n1))
        print(f"      {'>>' if hit else '  '} {kind} pool {pool}  {n0} / {n1}  (created at block {bn:,})")
print()
print(f"   pools involving BRL1.p, RLSTKONE02, TKONE02, TKONE01, AMC01, NF01-NF03 or BRLT: {len(found)}")
for f in found: print(f"      {f}")
print()

print("2. Code behind the proxy contracts (EIP-1967 implementation slot at the pinned block)")
SLOT = "0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc"
BEACON = "0xa3f0ad74e5423aebfd80d3ef4346578335a9a72aeaee59ff6cb3582b35133d50"
KEY = re.compile(r"allow|whitelist|blacklist|block|complian|kyc|identity|eligib|freeze|frozen|restrict|"
                 r"canreceive|cantransfer|sanction|pause|mint|burn|role|owner", re.I)
for nm, a in [("BRLT", BRLT), ("TKONE02 manager", MANAGER), ("NF01/NF02 holder", NF_HOLD1), ("NF03 holder", NF_HOLD3)]:
    impl = "0x" + rpc("eth_getStorageAt", [a, SLOT, PIN_HEX])[-40:]
    beacon = "0x" + rpc("eth_getStorageAt", [a, BEACON, PIN_HEX])[-40:]
    code = rpc("eth_getCode", [impl, PIN_HEX]) if int(impl, 16) else "0x"
    print(f"   {nm} {a}")
    print(f"      implementation slot -> {impl}  (code size {max(0, len(code) - 2) // 2} bytes)  beacon slot -> {beacon}")
    target = impl if int(impl, 16) else (beacon if int(beacon, 16) else None)
    if not target:
        print("      no EIP-1967 implementation or beacon set"); continue
    try:
        sc = save(f"source-{nm.replace('/', '_').replace(' ', '_')}", fetch(f"{API}/smart-contracts/{target}"))
        print(f"      explorer (current): verified name = {sc.get('name')}  compiler = {sc.get('compiler_version')}")
        fns = sorted({f"{x.get('name')}({','.join(i.get('type', '') for i in x.get('inputs', []))})"
                      for x in sc.get("abi") or [] if x.get("type") == "function" and KEY.search(x.get("name", ""))})
        print(f"      control-related functions in its ABI ({len(fns)}): {', '.join(fns) if fns else 'none'}")
    except Exception as e:
        print(f"      no verified source on the explorer ({str(e)[:60]})")
print()

save("raw_calls", RAW)
print("SHA-256 of every saved file")
for p in SAVED:
    print(f"   {hashlib.sha256(open(p, 'rb').read()).hexdigest()}  {p}")
_OUT.close()
