# macOS Security Audit Toolkit

A set of bash scripts that audit macOS applications for security vulnerabilities. Built for indie developers who want to test their own apps the same way professional penetration testers do — using free tools already on your Mac.

No Xcode required. No paid tools required. Just Terminal.

## What's Included

| Script | What It Does |
|--------|-------------|
| `01-source-audit.sh` | Scans Swift source code for 12 categories of vulnerabilities (shell injection, insecure storage, network issues, crypto problems, etc.) |
| `02-binary-audit.sh` | Analyzes a compiled `.app` bundle — code signing, entitlements, embedded secrets, library dependencies, binary protections, notarization |
| `03-network-audit.sh` | Tests a running app's network connections — active connections, SSL/TLS, MITM surface, data exposure, firewall status |
| `00-run-all.sh` | Runs all three audits in sequence |
| `SECURITY_TESTING_GUIDE.md` | Comprehensive guide with 50+ real-world tools and testing checklists |

## Quick Start

```bash
# Clone the repo
git clone https://github.com/davidtkeane/macos-security-audit.git
cd macos-security-audit

# Run source code audit on a Swift file
bash 01-source-audit.sh /path/to/YourApp.swift

# Run binary audit on a .app bundle
bash 02-binary-audit.sh /path/to/YourApp.app

# Run network audit on a running app
bash 03-network-audit.sh YourAppName

# Or run everything at once
bash 00-run-all.sh /path/to/YourApp.swift
```

## Reports

All results are saved to the `reports/` folder with timestamps:

```
reports/
  source-audit_2026-02-19_14-30-00.txt
  binary-audit_2026-02-19_14-30-15.txt
  network-audit_2026-02-19_14-30-30.txt
```

Severity levels:
- **CRITICAL** — Must fix before shipping
- **HIGH** — Serious vulnerability, fix soon
- **MEDIUM** — Should fix, reduces attack surface
- **LOW** — Minor issue, good practice to fix
- **INFO** — Informational, no action needed
- **PASS** — Test passed

## What Each Audit Checks

### Source Code Audit (01)
1. Shell command injection (`Process`, `NSTask`, `system()`)
2. Insecure data storage (UserDefaults for secrets vs Keychain)
3. Network security (HTTP vs HTTPS, certificate pinning)
4. Auto-update security (supply chain attacks via `git pull`)
5. Input validation (string formatting, file paths)
6. File system security (symlinks, path traversal)
7. Memory and privilege issues (IOKit, unsafe pointers)
8. Cryptography usage (weak algorithms, hardcoded keys)
9. Information disclosure (NSLog, print in production)
10. Third-party dependencies (CocoaPods, SPM audit)
11. Lock screen bypass vectors (event tap injection)
12. App Translocation handling

### Binary Audit (02)
1. Code signing (unsigned, ad-hoc, Developer ID)
2. Entitlements (dangerous permissions)
3. Strings analysis (embedded URLs, emails, API keys, passwords)
4. Library dependencies (otool analysis)
5. Binary protections (PIE/ASLR)
6. Info.plist analysis (ATS, privacy permissions)
7. File permissions (world-writable binaries)
8. UserDefaults data exposure
9. Resource file scanning (scripts in bundle)
10. Notarization status

### Network Audit (03)
1. Active connections (lsof per-process)
2. HTTP vs HTTPS detection
3. DNS resolution testing
4. SSL/TLS certificate verification and expiry
5. TLS version check (1.2 vs 1.3)
6. MITM attack surface (proxy settings, custom CAs)
7. Data exposure (caches, cookies)
8. macOS firewall status

## Requirements

- macOS (tested on Ventura, Sonoma, Sequoia)
- Built-in tools only: `codesign`, `otool`, `strings`, `lsof`, `openssl`, `plutil`, `spctl`
- No `brew install` needed for the core scripts

## For Deeper Testing

The scripts tell you what they found. For the next level, see `SECURITY_TESTING_GUIDE.md` which covers:

- **Free tools**: Ghidra (NSA disassembler), mitmproxy, OWASP ZAP, Lulu firewall, Wireshark
- **Paid tools**: Hopper ($99), Burp Suite Pro, Little Snitch ($49), Charles Proxy ($50)
- **macOS-specific**: Objective-See tools (BlockBlock, KnockKnock, TaskExplorer)
- **Online**: VirusTotal, SSL Labs, Mozilla Observatory
- **Checklists**: 5-minute quick check, monthly audit, pre-release full audit

## Who This Is For

- Indie macOS developers who ship apps without an IT/security team
- Students learning application security
- Anyone who wants to know what pentesters actually look for
- Developers preparing for App Store or notarization review

## License

MIT License. Use it, share it, improve it.

## Contributing

PRs welcome. If you add a new audit script, follow the naming convention (`04-something-audit.sh`) and include:
- Header with description and usage
- `finding()` function for consistent output
- Timestamped report output to `reports/`
- Both terminal output and file report

---

Built by [David Keane](https://github.com/davidtkeane) with Claude Code.
