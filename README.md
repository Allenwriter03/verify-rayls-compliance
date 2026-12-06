# How can institutions use DeFi and stay compliant?

Data and scripts behind my Medium article of the same name: https://medium.com/@allenwriter03/how-can-institutions-use-defi-and-stay-compliant-24487472d8ba?sharedUserId=allenwriter03
Three read-only Python scripts read the compliance controls written into TokenOne's contracts on the Rayls Public Chain (chain ID 72957). Each run pins every contract call to one block, saves every raw response, and prints the SHA-256 of each saved file at the end of its output.

| Run | Script | Output | Pinned block | Time (UTC) |
|---|---|---|---|---|
| 1. Read the controls | `verify_compliance_controls.py` | `output.txt` | 15,678,959 | 3 Dec 2026, 02:25:18 |
| 2. Test the gates | `verify_compliance_followup.py` | `output_followup.txt` | 15,733,755 | 3 Dec 2026, 21:58:18 |
| 3. DEX pools and proxy code | `verify_compliance_dexcheck.py` | `output_dexcheck.txt` | 15,760,568 | 4 Dec 2026, 07:33:58 |

Explorer reads used in the article outside these runs are listed in `explorer_reads.md`, with the date of each read and a link to every transaction or page. Details rechecked on 5 Dec 2026 before publishing are marked there.

## What each run does

1. **Read the controls.** Finds the contracts by name on the Rayls explorer, reads their settings (compliance module, caps, report limits, deployed capital, roles) at the pinned block, asks each allowlist about my wallet, the zero address and the largest holder, reads every role grant and revoke up to that block, and saves the verified source code.
2. **Test the gates.** Simulates deposit, redemption and transfer calls with `eth_call` (nothing is signed, sent or spent), for my wallet and for approved addresses as controls. Reads `getRoleAdmin`, `canReceive`, `canTransfer`, the debentures' `compliance()`, and whether the holder contracts are Safes.
3. **DEX pools and proxy code.** Reads every event from the two AlgebraFactory contracts listed on the Rayls explorer and lists every pool they created. Reads the EIP-1967 implementation slot of BRLT, the fund's manager and the debenture holders, and the verified source of each implementation where there is one.

## Run them

```
python verify_compliance_controls.py
python verify_compliance_followup.py
python verify_compliance_dexcheck.py
```

Python 3, standard library only. Run each once in an empty folder. Each prints to the screen and writes its output file line by line; raw responses go to `snapshot/`, `snapshot_followup/` and `snapshot_dex/`. A new run reads a new block, so its numbers can differ from mine.

## Files in this repository

The snapshot files from all three runs are uploaded flat, in the root of this repository. Two of them had the same name, so I renamed them here:

- `snapshot_followup/pinned_block.json` → `followup__pinned_block.json`
- `snapshot_dex/pinned_block.json` → `dex__pinned_block.json`

Their SHA-256 hashes still match the lines in `output_followup.txt` and `output_dexcheck.txt`. Every other file keeps its name, so each hash line in the outputs can be checked against the file of the same name here.

## What these runs can't show

- Who is on each allowlist or KYC registry, or how TokenOne checks investors. That happens off-chain.
- What backs the reported deployed capital. The 24-hour and 10% report limits guard the report, not the receivables behind it.
- A real rejected transaction. The gate tests are `eth_call` simulations against real chain state; nothing was sent.
- Whether BRLT's whitelist is switched on. Run 3 read its code, not that setting; I checked it separately on the explorer's read tab on 4 Dec 2026 at about 12:27 UTC, and `whitelistEnabled` returned false (a current value, not pinned to a block).
- Who controls the fund's manager and the debenture holder contracts. They share one unverified implementation.
- Where the BRL1.p bridged out on 23 Nov 2026 went on Polygon. I didn't trace that side.
- Explorer reads (search, holders, verified source, transfer histories) are values at the times given; only the contract calls are pinned to a block.

This is an independent community project. It is not made, run or endorsed by Rayls, TokenOne or Lagoon.
