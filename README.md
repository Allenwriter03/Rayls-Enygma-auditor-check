# Enygma Public on the Rayls testnet: what the public sees, and how the auditor keeps access

Evidence for the article **"How can a company let auditors see its on-chain payments but hide them from competitors?"**
Article: MEDIUM LINK

Read-only checks of two payments I made on Enygma Public, a testnet pilot on the Rayls Public Chain Testnet (chain ID 7295799). Nothing is signed or sent by these scripts.

## The two payments (9 December 2026)

| | Transaction | Time (UTC) |
|---|---|---|
| Shielded payment, 0.5 USDr, gas from shielded RLS | [0x5ad5…f87f](https://testnet-explorer.rayls.com/tx/0x5ad56fcfac973c512e6e0fff7a7699cb6487b6be28fc6739dd9685b8cf2af87f) | 22:13:37 |
| Public payment, 0.5 USDr, gas from public RLS | [0xf86a…70da](https://testnet-explorer.rayls.com/tx/0xf86af57108939dce56a002f891fc5af1aa71d9710153d0d3fa1e287af45e70da) | 22:20:32 |

## The runs

| Script | Run (UTC) | Pinned block | Output | Snapshot files |
|---|---|---|---|---|
| `verify_enygma_visibility.py` | 10 Dec 2026, 06:54 | 27,808,085 | `output_enygma.txt` | `snapshot_enygma/` (51 files) |
| `verify_enygma_followup.py` | 10 Dec 2026, 07:24 | 27,811,455 | `output_enygma2.txt` | `snapshot_enygma2/` (11 files) |

- **Run 1** searches both payments' input, event logs, token transfers and internal transactions for my address, the receiving address and the amount, and reads the Enygma contracts involved.
- **Run 2** reads the UserRegistry (auditor key, escrowed view keys, auditor accounts), the role holders on EnygmaDvp, the Verifier and both vaults, the OwnerMultisig's proposals, and event counts from the explorer's log pages.
- Run 1's event counts came from an RPC log query that returned incomplete results. They are not used; run 2 recounts them.

Each output file ends with the SHA-256 of every snapshot file. To check them:

```
python -c "import hashlib,re,sys;[print('OK' if hashlib.sha256(open(p,'rb').read()).hexdigest()==h else 'MISMATCH',p) for h,p in re.findall(r'([0-9a-f]{64})\s+(\S+)',open(sys.argv[1]).read())]" output_enygma.txt
```

## Re-running

Python 3, standard library only. Run each script in an empty folder:

```
python verify_enygma_visibility.py
python verify_enygma_followup.py
```

A new run pins a newer block, so its numbers can differ from the ones above.

Independent community research; not made or endorsed by Rayls.
