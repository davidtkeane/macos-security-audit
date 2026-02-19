# Security Testing Guide for Indie Mac Developers

> How to test your macOS app for security vulnerabilities — without an IT department, without enterprise tools, and without spending thousands.

---

## Why This Exists

Most security guides assume you have a dedicated security team, expensive enterprise tools, and a budget. You don't. You're an indie dev building apps on your Mac. This guide is for you.

**What this covers:**
- Free and cheap tools that real pentesters use
- Step-by-step testing procedures
- What to look for and why
- Where to learn more
- Platforms that can help

---

## The Scripts in This Folder

| Script | What It Does |
|--------|-------------|
| `00-run-all.sh` | Runs all tests in sequence |
| `01-source-audit.sh` | Scans Swift source code for vulnerabilities |
| `02-binary-audit.sh` | Tests the compiled .app bundle |
| `03-network-audit.sh` | Checks network connections and SSL |

Run them:
```bash
bash security-tests/00-run-all.sh          # Run everything
bash security-tests/01-source-audit.sh     # Source code only
bash security-tests/02-binary-audit.sh     # Binary only
bash security-tests/03-network-audit.sh    # Network only
```

Reports are saved as `report-*.txt` in this folder.

---

## Tools That Real People Use (by Category)

### 1. Static Analysis (Scan Source Code)

These tools read your code and find bugs/vulnerabilities WITHOUT running the app.

| Tool | Cost | What It Does | Best For |
|------|------|-------------|----------|
| **SonarQube** | Free (Community) | Scans code for bugs, vulnerabilities, code smells | Multi-language projects |
| **Semgrep** | Free (CLI) | Pattern-based code scanning, like grep but smart | Custom rules, Swift/Python/JS |
| **CodeQL** (GitHub) | Free (open source) | Deep semantic code analysis | GitHub repos (auto-runs in Actions) |
| **SwiftLint** | Free | Swift style + safety rules | Swift projects |
| **Snyk Code** | Free tier | AI-powered code scanning | npm/pip/Swift packages |
| **Bandit** | Free | Python security linter | Python backend code |

**How to use Semgrep (recommended for indie devs):**
```bash
# Install
brew install semgrep

# Scan your project
semgrep --config=auto .

# Scan for specific vulnerability types
semgrep --config=p/owasp-top-ten .
semgrep --config=p/swift .
```

**How to use CodeQL on GitHub (free, automatic):**
1. Go to your repo on GitHub
2. Settings → Code security and analysis
3. Enable "Code scanning" → Set up CodeQL
4. It runs automatically on every push

### 2. Binary Analysis (Reverse Engineer the .app)

These tools examine the compiled binary — what attackers would do.

| Tool | Cost | What It Does | Best For |
|------|------|-------------|----------|
| **otool** | Free (macOS built-in) | Shows linked libraries, load commands | Quick checks |
| **strings** | Free (macOS built-in) | Extracts readable strings from binary | Finding hardcoded secrets |
| **nm** | Free (macOS built-in) | Lists symbols (function names) | Understanding what's exposed |
| **codesign** | Free (macOS built-in) | Verifies code signatures | Checking signing status |
| **Ghidra** | Free (by NSA) | Full disassembler + decompiler | Deep reverse engineering |
| **Hopper** | $99 | macOS-native disassembler | Swift/Obj-C binaries |
| **class-dump** | Free | Extracts Obj-C headers from binary | Understanding app structure |
| **MobSF** | Free | Automated mobile/desktop security scan | One-click analysis |

**Quick binary checks you can do RIGHT NOW:**
```bash
# What libraries does the app use?
otool -L YourApp.app/Contents/MacOS/YourApp

# Find all readable strings (passwords, URLs, keys)
strings YourApp.app/Contents/MacOS/YourApp | less

# Find all strings that look like URLs
strings YourApp.app/Contents/MacOS/YourApp | grep -iE 'https?://'

# Check code signing
codesign -dvvv YourApp.app

# Check if hardened runtime is enabled
codesign -dvvv YourApp.app 2>&1 | grep -i runtime

# Check notarization
spctl --assess --type execute -vvv YourApp.app

# List all symbols (function names visible to attackers)
nm YourApp.app/Contents/MacOS/YourApp | head -50
```

**Using Ghidra (free, powerful):**
```bash
# Download from https://ghidra-sre.org/
# Import your binary → Auto-analyze → Browse functions
# Look for: hardcoded strings, crypto operations, network calls
```

### 3. Network Testing (What Your App Sends Over the Wire)

| Tool | Cost | What It Does | Best For |
|------|------|-------------|----------|
| **tcpdump** | Free (macOS built-in) | Raw packet capture | Low-level network analysis |
| **nettop** | Free (macOS built-in) | Live per-process network stats | Quick monitoring |
| **lsof** | Free (macOS built-in) | Shows open files/network connections | Checking what's connected |
| **mitmproxy** | Free | MITM proxy to intercept HTTPS | Seeing actual API calls |
| **Burp Suite** | Free (Community) | Industry-standard web proxy | API testing, request modification |
| **Charles Proxy** | $50 | macOS-native HTTP debugger | Beginner-friendly MITM |
| **Wireshark** | Free | Deep packet inspection | Protocol analysis |
| **Little Snitch** | $49 | Per-app firewall + connection monitor | Monitoring phone-home behavior |
| **Lulu** | Free | Open-source firewall (by Objective-See) | Free alternative to Little Snitch |

**Quick network checks:**
```bash
# Watch all connections from your app (replace AppName)
lsof -i -n -P -p $(pgrep AppName)

# Live network monitor
nettop -p $(pgrep AppName)

# Capture traffic to a specific host
sudo tcpdump -i en0 -A host api.github.com

# Test SSL certificate
echo | openssl s_client -connect api.github.com:443 2>/dev/null | openssl x509 -noout -dates
```

**Setting up mitmproxy (recommended):**
```bash
# Install
brew install mitmproxy

# Start proxy
mitmproxy --listen-port 8080

# Set system proxy
networksetup -setwebproxy Wi-Fi 127.0.0.1 8080
networksetup -setsecurewebproxy Wi-Fi 127.0.0.1 8080

# Run your app — all traffic appears in mitmproxy
# When done, disable proxy:
networksetup -setwebproxystate Wi-Fi off
networksetup -setsecurewebproxystate Wi-Fi off
```

### 4. macOS-Specific Security Tools

| Tool | Cost | What It Does |
|------|------|-------------|
| **Objective-See tools** | Free | Suite of macOS security tools by Patrick Wardle |
| **BlockBlock** | Free | Alerts on persistence mechanisms (LaunchAgents, etc.) |
| **KnockKnock** | Free | Shows what's set to run at login/startup |
| **TaskExplorer** | Free | Shows all running tasks with VirusTotal integration |
| **WhatsYourSign** | Free | Right-click any app → see signing info |
| **ReiKey** | Free | Detects keyloggers |
| **OverSight** | Free | Alerts on camera/microphone access |

**Install Objective-See tools:**
```bash
# Visit: https://objective-see.org/tools.html
# Or use brew:
brew install --cask lulu
brew install --cask knockknock
brew install --cask blockblock
```

### 5. Online Scanning Platforms

Upload your binary or URL for automated scanning — no install needed.

| Platform | Cost | What It Does | URL |
|----------|------|-------------|-----|
| **VirusTotal** | Free | Scans binary with 70+ antivirus engines | virustotal.com |
| **Hybrid Analysis** | Free | Sandbox execution + behavior analysis | hybrid-analysis.com |
| **MobSF** | Free (self-hosted) | Mobile/desktop app security scanner | github.com/MobSF/Mobile-Security-Framework-MobSF |
| **Snyk** | Free tier | Dependency vulnerability scanning | snyk.io |
| **GitHub Security** | Free | Dependabot + CodeQL + secret scanning | Built into GitHub repos |
| **Mozilla Observatory** | Free | Tests your website/API security headers | observatory.mozilla.org |
| **SSL Labs** | Free | Deep SSL/TLS configuration test | ssllabs.com/ssltest |
| **Security Headers** | Free | Checks HTTP security headers | securityheaders.com |

**VirusTotal check (do this for every release):**
```bash
# Upload via web: https://www.virustotal.com
# Or use the API:
# curl --request POST \
#   --url 'https://www.virustotal.com/api/v3/files' \
#   --header 'x-apikey: YOUR_API_KEY' \
#   --form file=@YourApp.app/Contents/MacOS/YourApp
```

---

## Testing Checklist for Every Release

Before you ship a new version, run through this:

### Quick Checks (5 minutes)
- [ ] `bash security-tests/00-run-all.sh` — run all automated tests
- [ ] `strings` — no passwords/keys in binary
- [ ] `codesign -dvvv` — properly signed
- [ ] Upload to VirusTotal — clean scan

### Monthly Deep Checks (30 minutes)
- [ ] Run Semgrep on source code
- [ ] Check GitHub Security tab for alerts
- [ ] Review all `print()` statements — no sensitive data logged
- [ ] Test with mitmproxy — all traffic encrypted
- [ ] Review UserDefaults plist — no unexpected data
- [ ] Check for new CVEs in linked frameworks

### Before Major Releases (2 hours)
- [ ] Full source code review with fresh eyes
- [ ] Binary analysis with Ghidra or Hopper
- [ ] Network traffic analysis with Burp Suite
- [ ] Test lock screen bypass methods
- [ ] Test auto-update with modified server response
- [ ] Check Objective-See tools for unexpected behavior
- [ ] Run MobSF automated scan
- [ ] Notarize the app with Apple

---

## Common Vulnerabilities in macOS Apps

### 1. Supply Chain Attacks
**Risk:** Your dependencies or update mechanism gets compromised.
**Fix:** Pin versions, verify checksums, sign releases, use GitHub Releases instead of raw git pull.

### 2. Insecure Data Storage
**Risk:** UserDefaults stores sensitive data in plaintext plist files.
**Fix:** Use macOS Keychain for passwords, tokens, and license keys.
```swift
// Instead of: UserDefaults.standard.set(password, forKey: "password")
// Use Keychain:
let query: [String: Any] = [
    kSecClass as String: kSecClassGenericPassword,
    kSecAttrAccount as String: "lockPassword",
    kSecValueData as String: password.data(using: .utf8)!
]
SecItemAdd(query as CFDictionary, nil)
```

### 3. Code Injection via DYLD
**Risk:** Attacker injects a malicious library at runtime.
**Fix:** Enable Hardened Runtime when signing:
```bash
codesign --force --options runtime --sign "Developer ID" YourApp.app
```

### 4. Man-in-the-Middle on Updates
**Risk:** Attacker intercepts update check, serves malicious update.
**Fix:** Verify checksums/signatures of downloaded updates, use HTTPS, pin certificates for critical endpoints.

### 5. Lock Screen Bypass
**Risk:** Software lock screens can be bypassed via Force Quit, Mission Control, etc.
**Fix:** Document as convenience feature. For real security, tell users to use macOS's built-in screen lock (Cmd+Ctrl+Q).

---

## Learning Resources

### Free Courses
- **OWASP Top 10** — owasp.org/www-project-top-ten/
- **TryHackMe** — tryhackme.com (rooms on web app security, OWASP)
- **HackTheBox** — hackthebox.com (practical pentesting)
- **PortSwigger Web Security Academy** — portswigger.net/web-security (free, excellent)

### macOS Security Specifically
- **Objective-See Blog** — objective-see.org/blog.html (Patrick Wardle's macOS security research)
- **"The Art of Mac Malware"** — taomm.org (free book by Patrick Wardle)
- **Apple Platform Security Guide** — support.apple.com/guide/security/
- **Jonathan Levin's books** — newosxbook.com (deep macOS/iOS internals)

### For Indie Devs
- **OWASP Mobile Security Testing Guide** — owasp.org/www-project-mobile-security-testing-guide/
- **Apple's Secure Coding Guide** — developer.apple.com/library/archive/documentation/Security/Conceptual/SecureCodingGuide/
- **CWE Top 25** — cwe.mitre.org/top25/ (most dangerous software weaknesses)

---

## The Bottom Line

You don't need a $100K security audit. You need:

1. **Run the scripts** in this folder after every major change
2. **Upload to VirusTotal** before every release
3. **Use Semgrep** for source code scanning
4. **Use mitmproxy** to see what your app sends over the network
5. **Install Lulu** to monitor all network connections
6. **Enable CodeQL** on your GitHub repo (free, automatic)
7. **Read the OWASP Top 10** once — it covers 90% of what goes wrong

That puts you ahead of 90% of indie developers who do zero security testing.

---

*Created for the HollywoodSaver project by Ranger (AIRanger)*
*Reusable for any macOS application*
*Rangers lead the way!*
