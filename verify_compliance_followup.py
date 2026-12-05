"""
How can institutions use DeFi and stay compliant? -- follow-up checks

Closes the gaps left by the first run (verify_compliance_controls.py, block 15,678,959):
  1. Tests the gates instead of only reading them: simulates a deposit request, a redeem request
     and a share transfer with eth_call (nothing is sent, nothing is signed, nothing is spent).
  2. Adds positive controls: the same checks for addresses that hold the assets today.
  3. Reads who can grant the MANAGER role (getRoleAdmin), the real KYC gate (canReceive),
     and whether each asset is "sealed" in the compliance module.
  4. Identifies the contracts that hold the assets (Safe? threshold? owners?).
  5. Reads BRLT, the token behind TKONE01 and AMC01, and whether it has a compliance gate.
  6. Lists who holds BRL1.p, RLSTKONE02 and TKONE02 now, to see whether any DEX pool holds them.

Read-only. Every eth_call is pinned to ONE block, chosen at the start and printed.
Explorer API reads (holders, address info) are current values and are labelled as such.
Every raw response is saved to ./snapshot_followup/ and its SHA-256 printed at the end.

Run in an EMPTY folder, once:   python verify_compliance_followup.py
It writes output_followup.txt itself, line by line. Python 3, standard library only.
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

os.makedirs("snapshot_followup", exist_ok=True)
SAVED = []
_OUT = open("output_followup.txt", "w", encoding="utf-8")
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

# custom errors we expect, so a revert can be named
ERRORS = ["AddressNotAllowed(address)", "ERC4626ExceededMaxDeposit(address,uint256,uint256)",
          "ERC4626ExceededMaxRedeem(address,uint256,uint256)", "CannotTransfer(address,address,uint256,uint256)",
          "CannotReceive(address)", "ERC20InsufficientAllowance(address,uint256,uint256)",
          "ERC20InsufficientBalance(address,uint256,uint256)", "ReportStale(uint64,uint64)", "EnforcedPause()",
          "InvalidController(address)", "OnlyWhitelistManager(address)", "ERC20InvalidReceiver(address)",
          "Error(string)", "Panic(uint256)"]
ERR = {sel(e): e for e in ERRORS}

# ---------- network ----------
def fetch(url, body=None, tries=4):
    last = None
    for i in range(tries):
        try:
            req = urllib.request.Request(url, body, {"Content-Type": "application/json", "User-Agent": "rayls-compliance-followup"})
            return json.load(urllib.request.urlopen(req, timeout=45))
        except Exception as e:
            last = e
            time.sleep(1.5 * (i + 1))
    raise RuntimeError(f"{url}: {last}")

def save(name, obj):
    p = f"snapshot_followup/{re.sub(r'[^A-Za-z0-9_.-]', '_', name)}.json"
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

def read(to, sig, t, args="", label=None):
    ok, r = call(to, sig, args, label=label)
    if not ok: return f"reverted / not available ({str(r.get('message', r))[:60]})"
    try: return decode(t, r)
    except Exception: return f"undecodable ({r[:20]}...)"

def revert_name(err):
    data = err.get("data") if isinstance(err, dict) else None
    if isinstance(data, dict): data = data.get("data")
    if isinstance(data, str) and data.startswith("0x") and len(data) >= 10:
        name = ERR.get(data[2:10], "unknown error 0x" + data[2:10])
        if name == "Error(string)":
            try: return "Error: " + decode("string", "0x" + data[10:])
            except Exception: pass
        return name
    return str(err.get("message", err))[:80] if isinstance(err, dict) else str(err)[:80]

def simulate(title, to, sig, args, frm):
    ok, r = call(to, sig, args, frm=frm, label=title)
    print(f"   {title}")
    print(f"      result: {'would succeed (no revert)' if ok else 'REVERTS with ' + revert_name(r)}")

def short(a): return a[:6] + "…" + a[-4:]

# ---------- pin one block ----------
blk = rpc_raw("eth_getBlockByNumber", ["latest", False])["result"]
PIN = int(blk["number"], 16); PIN_HEX = hex(PIN)
PIN_TIME = dt.datetime.fromtimestamp(int(blk["timestamp"], 16), dt.timezone.utc)
save("pinned_block", blk)
RUN = dt.datetime.now(dt.timezone.utc)
print("Compliance controls on the Rayls Public Chain: follow-up checks")
print(f"run at {RUN:%Y-%m-%d %H:%M} UTC")
print(f"all contract calls pinned to block {PIN:,} ({PIN_TIME:%Y-%m-%d %H:%M:%S} UTC)")
print("explorer API reads (holders, address info) are current values at run time")
print("simulations use eth_call: nothing is sent, signed or spent")
print()

# 1. Investor vault RLSTKONE02: test the gate
print("1. Investor vault RLSTKONE02 (Lagoon v0.6.0): simulated actions")
for who, a in [("my wallet", ME), ("largest holder", HOLDER), ("vault Safe", SAFE)]:
    print(f"   isAllowed({who} {short(a)}) = {read(VAULT, 'isAllowed(address)', 'bool', pad(a))}")
    print(f"   balanceOf({who}) = {read(VAULT, 'balanceOf(address)', 'uint256', pad(a))}")
ONE = 10 ** 18
simulate("A. requestDeposit(1 BRL1.p) from MY WALLET (not allowed)", VAULT,
         "requestDeposit(uint256,address,address)", u(ONE) + pad(ME) + pad(ME), ME)
simulate("B. requestDeposit(1 BRL1.p) from LARGEST HOLDER (allowed, control)", VAULT,
         "requestDeposit(uint256,address,address)", u(ONE) + pad(HOLDER) + pad(HOLDER), HOLDER)
simulate("C. requestRedeem(1 share) from MY WALLET (not allowed)", VAULT,
         "requestRedeem(uint256,address,address)", u(1) + pad(ME) + pad(ME), ME)
simulate("D. transfer(1 wei of a share) from LARGEST HOLDER to MY WALLET", VAULT,
         "transfer(address,uint256)", pad(ME) + u(1), HOLDER)
simulate("E. transfer(1 wei of a share) from LARGEST HOLDER to ANOTHER HOLDER (control)", VAULT,
         "transfer(address,uint256)", pad("0x3d6c273cf204aac022810901e5cddb9c81f3b2b3") + u(1), HOLDER)
print()

# 2. Fund TKONE02 and the compliance module
print("2. Fund TKONE02 (RwaVaultV3) and its compliance module")
for r in ["MANAGER_ROLE", "ORACLE_ROLE", "ENFORCER_ROLE", "PAUSER_ROLE"]:
    adm = read(FUND, "getRoleAdmin(bytes32)", "bytes32", role_id(r)[2:])
    print(f"   getRoleAdmin({r}) = {adm}{'  (= DEFAULT_ADMIN_ROLE)' if adm == '0x' + '0'*64 else ''}")
print(f"   hasRole(MANAGER_ROLE, admin wallet {short(ADMIN)}) = {read(FUND, 'hasRole(bytes32,address)', 'bool', role_id('MANAGER_ROLE')[2:] + pad(ADMIN))}")
for k in ["maxReportAge()", "maxReportDeviationBps()", "reportedAt()", "deployedCapital()", "idleAssets()", "totalSupply()"]:
    print(f"   {k} = {read(FUND, k, 'uint256')}")
for who, a in [("my wallet", ME), ("vault Safe", SAFE), ("largest RLSTKONE02 holder", HOLDER)]:
    print(f"   fund.canReceive({who}) = {read(FUND, 'canReceive(address)', 'bool', pad(a))}   "
          f"maxDeposit = {read(FUND, 'maxDeposit(address)', 'uint256', pad(a))}   "
          f"module.isKycApproved = {read(MODULE, 'isKycApproved(address)', 'bool', pad(a))}")
print(f"   fund.canTransfer(Safe -> my wallet, 1) = {read(FUND, 'canTransfer(address,address,uint256)', 'bool', pad(SAFE) + pad(ME) + u(1))}")
print(f"   fund.canTransfer(Safe -> largest holder, 1) = {read(FUND, 'canTransfer(address,address,uint256)', 'bool', pad(SAFE) + pad(HOLDER) + u(1))}")
simulate("F. deposit(1 BRL1.p) into TKONE02 from MY WALLET", FUND, "deposit(uint256,address)", u(ONE) + pad(ME), ME)
simulate("G. transfer(1 wei) of TKONE02 from the Safe to MY WALLET", FUND, "transfer(address,uint256)", pad(ME) + u(1), SAFE)
for nm, a in [("TKONE02", FUND), ("NF01", NF01), ("NF02", NF02), ("NF03", NF03)]:
    print(f"   module.isAssetSealed({nm}) = {read(MODULE, 'isAssetSealed(address)', 'bool', pad(a))}   "
          f"minLevelOf({nm}) = {read(MODULE, 'minLevelOf(address)', 'uint256', pad(a))}")
print(f"   module.getRoleAdmin(MANAGER_ROLE) = {read(MODULE, 'getRoleAdmin(bytes32)', 'bytes32', role_id('MANAGER_ROLE')[2:])}")
print()

# 3. Debentures NF01-NF03
print("3. Debentures NF01-NF03")
for nm, a, h in [("NF01", NF01, NF_HOLD1), ("NF02", NF02, NF_HOLD1), ("NF03", NF03, NF_HOLD3)]:
    print(f"   {nm}: decimals = {read(a, 'decimals()', 'uint256')}  totalSupply = {read(a, 'totalSupply()', 'uint256')}  "
          f"compliance() = {read(a, 'compliance()', 'address')}")
    print(f"      balanceOf(holder {short(h)}) = {read(a, 'balanceOf(address)', 'uint256', pad(h))}")
    print(f"      canTransfer(holder -> my wallet, 1) = {read(a, 'canTransfer(address,address,uint256)', 'bool', pad(h) + pad(ME) + u(1))}")
    simulate(f"H-{nm}. transfer(1 unit) from the holder contract to MY WALLET", a, "transfer(address,uint256)", pad(ME) + u(1), h)
print()

# 4. Who are the holders and role holders?
print("4. Identity of the contracts and wallets involved")
for nm, a in [("RLSTKONE02 Safe", SAFE), ("TKONE02 manager", MANAGER), ("NF01/NF02 holder", NF_HOLD1),
              ("NF03 holder", NF_HOLD3), ("TKONE02 admin", ADMIN), ("RLSTKONE02 owner", V_OWNER),
              ("BRL1.p admin", BRL_ADM), ("largest RLSTKONE02 holder", HOLDER)]:
    code = rpc_raw("eth_getCode", [a, PIN_HEX]).get("result", "0x")
    line = f"   {nm} {a}: code size {max(0, len(code) - 2) // 2} bytes"
    if len(code) > 2:
        th = read(a, "getThreshold()", "uint256"); ow = read(a, "getOwners()", "address[]"); ver = read(a, "VERSION()", "string")
        line += f"  Safe? threshold={th} owners={ow if isinstance(ow, list) else ow} version={ver}"
    print(line)
    try:
        info = save(f"address-{a[:10]}", fetch(f"{API}/addresses/{a}"))
        print(f"      explorer (current): name={info.get('name')} is_contract={info.get('is_contract')} "
              f"verified={info.get('is_verified')} implementation={[i.get('name') for i in info.get('implementations') or []]}")
    except Exception as e:
        print(f"      explorer read failed: {e}")
print()

# 5. BRLT, the token behind TKONE01 and AMC01
print("5. BRLT (asset of TKONE01 and AMC01)")
for nm, a in [("TKONE01", TKONE01), ("AMC01", AMC01)]:
    print(f"   {nm}.asset() = {read(a, 'asset()', 'address')}   compliance() = {read(a, 'compliance()', 'address')}")
for k, t in [("name()", "string"), ("symbol()", "string"), ("decimals()", "uint256"), ("totalSupply()", "uint256"),
             ("compliance()", "address"), ("paused()", "bool")]:
    print(f"   BRLT {k} = {read(BRLT, k, t)}")
print(f"   BRLT canReceive(my wallet) = {read(BRLT, 'canReceive(address)', 'bool', pad(ME))}")
try:
    info = save("address-brlt", fetch(f"{API}/addresses/{BRLT}"))
    print(f"   explorer (current): name={info.get('name')} verified={info.get('is_verified')}")
except Exception as e:
    print(f"   explorer read failed: {e}")
print()

# 6. Does any DEX pool hold these assets? (explorer holders, current)
print("6. Holders now (explorer, current at run time): does any pool hold these assets?")
for nm, a in [("BRL1.p", BRL1P), ("RLSTKONE02", VAULT), ("TKONE02", FUND), ("BRLT", BRLT)]:
    try:
        h = save(f"holders-{nm}", fetch(f"{API}/tokens/{a}/holders"))
        items = h.get("items", [])
        print(f"   {nm}: {len(items)} holders listed")
        for x in items:
            ad = x["address"]; dec = int((x.get("token") or {}).get("decimals") or 18)
            print(f"      {ad['hash']}  contract={ad.get('is_contract')}  name={ad.get('name')}  value={int(x['value']) / 10**dec:,.6f}")
    except Exception as e:
        print(f"   {nm}: holders read failed: {e}")
print()

save("eth_calls", RAW)
print("SHA-256 of every saved file")
for p in SAVED:
    print(f"   {hashlib.sha256(open(p, 'rb').read()).hexdigest()}  {p}")
_OUT.close()
