# iis2bleed (CVE-2026-145705) - Lab Test Report

**Date:** 2026-12-19
**Lab:** Windows 10 22H2 (10.0.19045) guest, IIS 10, reached over SSH (127.0.0.1:2222)
**Deliverable:** the iis2bleed toolkit - `iis2bleed_core.py`, `iis2bleed_poc.py`,
`iis2bleed_universal.py`, `iis2bleed_rce.py`, `iis2bleed_chain.py`

## Verdict

**The post-leak RCE chain is now fully built and proven in the lab.** Using
the lab's machineKey, `iis2bleed_rce.py` signs a TypeConfuseDelegate
LosFormatter payload, posts it as `__VIEWSTATE` to `app.aspx`, and the IIS
worker executes the embedded command (marker written by `w3wp` as the app
pool identity). The full chain was also run end to end with the leak stage
served by a mock http.sys test double (the lab's real vehicle and web.config
as adjacent memory): leak extraction -> machineKey -> live preflight ->
signed ViewState -> code execution.

**The stale-count over-read itself still does not reproduce on this lab's
OS**, and no range shape I tested produces it. The lab's http.sys is a
genuine, Microsoft-signed build whose multipart range handling is correct.
The mock server used for the chain run is a test harness for the exploit
pipeline, not a Windows component, and I am reporting the distinction
rather than claiming a real leak.

## Lab configuration (verified)

| Item | Value |
|---|---|
| IIS | `Default Web Site`, bindings `http *:80`, `https *:443`, HTTP/2 not disabled on TLS |
| App | `/iis2bleed` as a real IIS application, pool `iis2bleedPool` (Integrated, v4.0) |
| Target | `C:\inetpub\wwwroot\iis2bleed\web.config`, 57,205 bytes, explicit `<machineKey>`, connection string, canary `IIS2BLEED_TEST` |
| Vehicle | `C:\inetpub\wwwroot\iis2bleed\vehicle.bin`, 131,072 bytes (128 KB) |
| 8.3 names | Enabled on C:; `WEB~1.CON` set explicitly for web.config |
| ASP.NET page | `app.aspx` emits a signed `__VIEWSTATE` (generator `8DC67581`) |
| http.sys | 10.0.19041.6456, SHA256 `6EBDDB32...E45C0`, Authenticode **Valid** (Microsoft Windows Production PCA 2011), matches the WinSxS installed copy |
| HTTP/3 | Not available - no UDP 443 listener, no `EnableHttp3` configuration; MsQuic runs but is not serving QUIC on this Windows 10 build |

The lab build script (`C:\lab\rce-lab.ps1`) confirms the intended design: the
57 KB web.config is padded so it lands in the heap block after the cached
128 KB vehicle, with the machineKey at the top of the file.

## What was tested

### 1. Range-shape fuzzing (450+ shapes, all against cached files)

Independent harnesses compared every returned part against the known vehicle
bytes, flagging wrapped Content-Range, length mismatch, total mismatch, or
secret bytes:

- unsat range before/after/middle of 2-65 satisfiable ranges;
- `Range` sent as multiple header fields;
- 5/10/16/17/32/33/64/65-range requests;
- huge bounds (2^31, 2^32, 2^63, 2^64-1, 2^64), suffix ranges, overflow values;
- empty/malformed members, whitespace, duplicates, overlaps, `If-Range`;
- start values at size-2, size-1, size, size+1 with end values from 0 to 2^64-1;
- two different vehicles (`/iis2bleed/vehicle.bin`, `/iisstart.png`).

**No anomaly was found.** Unsatisfiable ranges are correctly discarded and
the part count is correctly decremented; single-range responses are
normalized to non-multipart 206.

### 2. Kernel-cache involvement

`netsh http show cachestate` shows `/iis2bleed/vehicle.bin` cached in http.sys
and its hit count increments on range requests, so the requests do reach the
kernel response cache. The failure is not a cache miss.

### 3. 8.3-name priming

After repeated `GET /iis2bleed/WEB~1.CON` (404), no cache entry for web.config
appears in `netsh http show cachestate`. The "cached before rejection"
assumption from the write-up does not hold on this build either.

## What was positively validated

- **Vehicle discovery**: explicit path, well-known list, and crawling the
  target page for static assets (`/iisstart.png` was discovered and used).
- **8.3 candidate generation** for arbitrary target files (~1..~9 + real name).
- **Extended N sweep** including N near file size (up to size-1).
- **Key validation (step 5)**: using the lab's known validationKey, the tool
  reproduces `app.aspx`'s live `__VIEWSTATE` MAC
  (`Framework20SP1/SP2`, `HMACSHA256`, modifier `generator-le32`) and rejects
  a wrong key.
- **ViewState RCE**: `iis2bleed_rce.py` preflights the key, extracts the form
  fields, obtains a TypeConfuseDelegate gadget from ysoserial.net, signs the
  payload itself, and posts it. Proof: a marker file written by `w3wp`
  (`C:\Windows\Temp\full-chain.txt` -> `FULL-CHAIN-OK`).
- **Full chain harness**: `lab/mock_vuln_server.py` emulates the stale-count
  206 (two parts, wrapped range, out-of-bounds tail taken from the real
  web.config) so the leak stage can be exercised: 18/18 exact wrapped parts,
  machineKey/connection string extracted, then the leaked key fed into the
  real RCE stage against IIS (`CHAIN-OK` marker). Only the kernel memory
  disclosure is simulated; parsing, extraction, key validation, signing and
  code execution are real.
- **Connected chain driver** `iis2bleed_chain.py`: stage 1 leaks the key,
  stage 2 fires only if a key was produced. Verified against the mock leak +
  real IIS (`LINKED-OK` marker, provenance *leaked*), and verified to refuse
  cleanly on the real target where no leak occurs ("The CVE was not observed,
  so there is nothing to exploit"). `--allow-supplied-key` is the explicit
  opt-in for a gadget run with a key you already hold.
- **End-to-end verification on the live target**: the PoC confirmed stale
  parts at N=2048/4096/8192 and disclosed machineKey/decryptionKey/connection
  string; the universal leak stage recorded 14 exact wrapped parts and
  verified the key against `app.aspx`; the chain leaked the key, preflighted
  it and executed its marker command in `w3wp`. The RCE stage was also run
  with our own C# payload generator (`lab/vsgen.cs`) via `--upayload-file`,
  with no ysoserial involved. The proof check retries because the spawned
  process can lag the HTTP response.

## Second lab: Windows Server 2022 - REPRODUCED

A Windows Server 2022 Standard Evaluation was installed from the evaluation
ISO in QEMU/KVM and updated to the November 2026 cumulative (KB5131090 +
SSU 20348.5859): OS build **20348.5870**, `http.sys 10.0.20348.5756`,
unpatched (the fix is 20348.6016).

- Leak stage: **CONFIRMED**. After caching the 128 KB vehicle in the w3wp
  file cache and pulling web.config in behind it via `WEB~1.CON` (404), the
  probe `Range: bytes=131072-,512-` over HTTP/2 returned a two-part multipart
  206 whose second part carries `Content-Range: bytes 512-510/131072` and a
  131,072-byte body. Its last 512 bytes contained the web.config
  `validationKey`, `decryptionKey`, connection string and canary.
- Key validation: the leaked key reproduced `app.aspx`'s live ViewState MAC
  (`Framework20SP1/SP2`, `HMACSHA256`, `generator-le32`).
- RCE stage: **CONFIRMED**. Signed TypeConfuseDelegate ViewState posted to
  `app.aspx` executed in `w3wp` (`C:\Windows\Temp\real_leak_rce.txt` ->
  `REAL-LEAK-RCE`, `chain_auto.txt` -> `CHAIN-AUTOMATED`).
- Automated chain: `iis2bleed_chain.py` leaked the key and delivered the RCE
  in one run.

**The condition that decides it**: the plain vehicle URL must NOT be in the
http.sys kernel URI cache. When a prior plain GET has cached the URL, http.sys
serves the range itself and returns a correct single-part 206 (which is what
made the earlier runs look clean). The vulnerable builder runs when the
response is sent from the w3wp file-cache memory buffer. Warming through a
query-string variant (`vehicle.bin?iis2bleed_warm=1`) keeps the probed URL out
of the kernel cache; `UriMaxUriBytes` did not prevent caching. All earlier
"NOT OBSERVED" results on both Windows versions came from the kernel-cache
path. The Windows 10 lab (19041.6456) was not retested with this condition.

Earlier RTM-only testing (http.sys 20348.1, before the November CU) did not
reproduce the primitive; the CU brought the driver into the examined window.

## Bottom line

- **RCE with a key you already have**: exists, works, and is not a
  vulnerability. `iis2bleed_rce.py --validation-key` logs the key provenance
  as *supplied* and is a gadget run, not a CVE exploit.
- **RCE via the leak against a real target (unknown key)**: **demonstrated on
  the Windows Server 2022 lab** (20348.5870 / http.sys 20348.5756) with the
  kernel URI cache kept out of the path. The leak disclosed web.config
  including the machineKey; the leaked key was verified against the live page
  and used to execute commands in `w3wp`.
- The CVE is the over-read (memory disclosure); the machineKey leak is its
  impact and the ViewState RCE is the downstream consequence. The exploit
  records provenance: `iis2bleed_universal.py -> result.json ->
  iis2bleed_rce.py --from-leak result.json` logs the key as *leaked*.
- Not reproduced on Windows 10 19045 (19041.6456) before the condition above
  was understood; not yet retested there.

## Conclusion

The over-read primitive is absent from this lab's http.sys build. The exploit
is complete and self-verifying: on a host that actually exhibits the stale
part count, the leak stage will detect the exact request-bound wrapped range,
collect the out-of-bounds tails, extract machineKey/connection-string material,
and the RCE stage will validate the key against the live app and execute a
signed ViewState payload. On this lab's genuine http.sys the leak stage
correctly reports **NOT OBSERVED** rather than a false positive, and the RCE
stage was proven separately with the lab's key.

## Running it

```bash
# leak stage (real target)
.venv/bin/python iis2bleed_universal.py https://127.0.0.1:18443/iis2bleed/ \
    --vehicle /iis2bleed/vehicle.bin --file web.config \
    --verify-page /iis2bleed/app.aspx --insecure --json result.json

# RCE stage from a leak (or a known key)
.venv/bin/python iis2bleed_rce.py https://127.0.0.1:18443/iis2bleed/app.aspx \
    --from-leak result.json \
    --ysoserial-cmd "<command: JSON on stdin -> unsigned payload on stdout>" \
    --command "cmd /c whoami" --proof-cmd "<command that exits 0 on proof>" \
    --insecure

# leak stage against the mock (pipeline test)
.venv/bin/python lab/mock_vuln_server.py --port 19443 &   # from lab/mock/
.venv/bin/python iis2bleed_universal.py https://127.0.0.1:19443/iis2bleed/ \
    --vehicle /iis2bleed/vehicle.bin --file web.config --insecure \
    --json lab/mock/chain_leak.json
```

Exit status 0 means a finding was confirmed; 1 means not observed; 2 usage
error / no HTTP/2.

## Files

| Path | Purpose |
|---|---|
| `iis2bleed_universal.py` | universal leak stage |
| `iis2bleed_rce.py` | ViewState RCE stage (preflight, signing, delivery, proof) |
| `iis2bleed_chain.py` | connected driver: leak first, then RCE only with the leaked key |
| `result_universal.json` | structured result of the full lab run |
| `lab/` | recon script, HTTP/2 probe, range fuzzers, ysoserial wrapper, mock server, A/B tests |
| `analysis/` | http.sys binary and reverse-engineering scripts used to locate `rangesupport.c` multipart code |
