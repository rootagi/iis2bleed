# iis2bleed exploit toolkit (CVE-2026-145705)

Tooling for **CVE-2026-145705** ("iis2bleed"), a stale range count in the
Windows `http.sys` HTTP/2 and HTTP/3 multipart range-response builder. On IIS
the resulting out-of-bounds read can disclose `web.config` and its explicit
ASP.NET `machineKey`; the leaked key then allows ViewState deserialisation
code execution in the worker process.

The toolkit covers the whole chain: detect the exact over-read, extract the
machineKey, verify it against the live application, forge a signed ViewState
and prove execution.

> Everything here was built and tested in isolated, self-owned lab VMs.

## Verified results

| Stage | Result | Target |
|---|---|---|
| Stale-count over-read | **confirmed** | Windows Server 2022, OS build 20348.5870, `http.sys 10.0.20348.5756` |
| web.config / machineKey disclosure | **confirmed** | same |
| Leaked key verified against live page | **confirmed** | `app.aspx` (`Framework20SP1/SP2`, `HMACSHA256`) |
| ViewState RCE (from leaked key) | **confirmed** | command executed in `w3wp` |
| Automated leak -> key -> RCE | **confirmed** | `iis2bleed_chain.py` |

Not reproduced on Windows 10 22H2 (`http.sys 10.0.19041.6456`) before the
kernel-cache condition below was understood; not retested there since.

## How the bug works

A request such as `Range: bytes=<size>-,<N>-` has one unsatisfiable range
(first starts at EOF) and one open-ended range. The driver drops the
unsatisfiable range and lowers the stored count, but the HTTP/2 and HTTP/3
response builder keeps a stale local copy of the count. It then walks a
vacated range slot whose length is `HTTP_BYTE_RANGE_TO_EOF`, producing an
extra part that starts at offset `N` and runs a whole file length past the
buffer. The bogus header is self-describing: `Content-Range: bytes N-(N-2)/size`.

On IIS, small static files are handed to `http.sys` as memory buffers from the
worker's file cache, so the extra part returns whatever IIS cached behind the
file - `web.config` included when it is pulled in through its 8.3 short name.

## The condition that matters

The plain vehicle URL must **not** already be in the `http.sys` kernel URI
cache. When it is, the kernel serves the response through the correct path
and the probe looks clean (single-part 206). The vulnerable builder runs when
the response comes from the worker's file-cache buffer. Warm the cache through
a query-string variant (`vehicle.bin?iis2bleed_warm=1`) so the probed URL
stays out of the kernel cache. The tools do this automatically.

## Tools

| File | Purpose |
|---|---|
| `iis2bleed_core.py` | protocol primitives: HTTP/2 client, HTTP/1.1 fetch, multipart parsing, stale-range validation, secret scanning, ViewState MAC (legacy + Framework45), 8.3 names |
| `iis2bleed_poc.py` | our proof of concept: detects the over-read and prints disclosed secrets (read-only) |
| `iis2bleed_universal.py` | leak stage: vehicle discovery, 8.3 candidates, N sweep, strict stale-part validation, secret extraction, key verification |
| `iis2bleed_rce.py` | RCE stage: preflight key check, form extraction, gadget generation, signing (legacy and Framework45), delivery, proof |
| `iis2bleed_chain.py` | connected driver - leak first, RCE only from a leaked key (`--allow-supplied-key` is the explicit gadget-run opt-in) |
| `lab/vsgen.cs` | minimal C# ViewState payload generator (no ysoserial): prints an unsigned payload for `--upayload` |

Gadget generation: `--ysoserial-cmd`/`--ysoserial` for ysoserial.net, or
`--upayload` with any unsigned payload. `lab/vsgen.cs` compiles with
`csc.exe /r:System.Web.dll vsgen.cs` and takes `<fileName> <arguments>`:
`vsgen.exe cmd "/c whoami > C:\Windows\Temp\who.txt"`.

## Requirements

- Python 3.9+ with `h2`
- A Windows/IIS target you are authorised to test, with HTTP/2 over TLS
- `ysoserial.net` for gadget generation (or a prebuilt unsigned payload)
- An ASP.NET page emitting `__VIEWSTATE` for key verification

## Quick start

```bash
python3 -m venv .venv && . .venv/bin/activate && pip install h2

# leak only
python iis2bleed_universal.py https://target/app/ \
    --vehicle /app/vehicle.bin --file web.config \
    --verify-page /app/page.aspx --insecure --json result.json

# full chain: leak -> key -> RCE
python iis2bleed_chain.py https://target/app/ \
    --rce-url https://target --page /app/page.aspx \
    --vehicle /app/vehicle.bin --file web.config \
    --command "cmd /c whoami" \
    --ysoserial-cmd "ssh lab powershell -File C:/lab/ysoserial-gen.ps1" \
    --proof-cmd "ssh lab type C:/Windows/Temp/proof.txt" --insecure
```

`--ysoserial-cmd` receives JSON on stdin
(`{"gadget","command","generator","validationalg"}`) and must print a base64
unsigned LosFormatter payload. `lab/ysoserial-gen.ps1` is a reference
implementation backed by ysoserial.net.

## Payload generation with vsgen (no ysoserial)

`lab/vsgen.cs` is a small C# generator for the unsigned ViewState payload.
Compile it once on any Windows box with .NET Framework:

```cmd
csc.exe /r:System.Web.dll vsgen.cs
```

Generate a payload for a command:

```cmd
vsgen.exe cmd "/c whoami > C:\Windows\Temp\who.txt" > up.txt
```

Use it with the RCE stage - no ysoserial involved:

```bash
iis2bleed_rce.py https://host/app/page.aspx --from-leak result.json \
    --upayload-file up.txt --insecure
```

## Lab setup

A Windows Server 2022/2025 or Windows 10/11 host with:

- IIS 10+ and an HTTPS binding (HTTP/2 is the default over TLS)
- an ASP.NET 4.x application with an explicit `<machineKey>`, ViewState MAC
  enabled, encryption disabled (`viewStateEncryptionMode="Never"`)
- a static file between 4 KB and 256 KB as the vehicle
- NTFS 8.3 names enabled (`fsutil 8dot3name query C:`), `WEB~1.CON` for web.config
- `runAllManagedModulesForAllRequests` not `true`

`lab/recon.ps1` inventories an IIS host; `lab/mock_vuln_server.py` is a test
double that emits the vulnerable response (two parts, wrapped range,
out-of-bounds tail) if you want to exercise the client pipeline without a
vulnerable host.

VM images, the Microsoft driver binaries and generated leak output are not
part of this repository (see `.gitignore`).

## Detection

- IIS log: `404` on 8.3 names such as `WEB~1.CON` (the real alias logs
  `sc-win32-status 0`, guesses log `2`) followed by `206` replies from the same
  client.
- Wire, at a TLS-terminating proxy: a multipart `206` with a part whose
  `Content-Range` end is lower than its start (`bytes N-(N-2)/size`).
- Repeated `0x3B` bugchecks in `http.sys` can be failed small-part attempts.

## Mitigation

1. Install the December 2026 security update (the fix for this CVE).
2. If you cannot patch: disable HTTP/2 and HTTP/3 in `http.sys`
   (`EnableHttp2Tls`, `EnableHttp2Cleartext`, `EnableHttp3` = 0, then reboot).
3. Rotate the machineKey and any secrets in web.config if exposure is
   possible - patching stops new leaks but does not invalidate a leaked key.
4. Optional hardening: deny `~` in URLs and strip 8.3 short names.

## Legal

For authorised security testing only: systems you own or have written
permission to test. The RCE stage executes commands on the target.

## Layout

```
iis2bleed_core.py       protocol primitives (original implementation)
iis2bleed_poc.py        proof of concept
iis2bleed_universal.py   leak stage
iis2bleed_rce.py         ViewState RCE stage
iis2bleed_chain.py       connected driver
LAB_REPORT.md            lab notes and results
lab/                     recon, fuzzers, mock server, ysoserial wrapper
analysis/                http.sys RE scripts (binaries excluded)
```

## Credits

CVE-2026-145705 was discovered by Pietro Foroni (HWG Sababa) and weaponized in
partnership with Daniele Farronato (HWG Sababa) and Alessio Dalla Piazza
(Equixly). Public references:

- [Microsoft Update Guide: CVE-2026-145705](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-145705)
- [Equixly: iis2bleed technical write-up](https://equixly.com/blog/2026/12/08/iis2bleed-cve-2026-145705-how-an-http-sys-crash-became-rce-on-iis/)
- [iis2bleed.com](https://iis2bleed.com/)
- [RFC 9110 section 14 (range requests)](https://www.rfc-editor.org/rfc/rfc9110.html#section-14)
