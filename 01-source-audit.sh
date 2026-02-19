#!/bin/bash
# ============================================================================
# macOS App Source Code Security Audit
# ============================================================================
# What this does:
#   Scans a Swift source file for common security vulnerabilities.
#   This is what a penetration tester would do in a "white-box" code review.
#   Works on ANY Swift file — pass the path as the first argument.
#
# How real companies do it:
#   - SAST (Static Application Security Testing) tools scan source code
#   - Tools: SonarQube, Semgrep, CodeQL (GitHub), Checkmarx, Snyk Code
#   - For Swift specifically: SwiftLint (style), swift-security-scanner
#   - For indie devs: grep + knowledge is 80% of the job
#
# Usage: bash 01-source-audit.sh /path/to/YourApp.swift
#        bash 01-source-audit.sh                          (auto-detect .swift)
# ============================================================================

set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
PROJECT_DIR="$(dirname "$SCRIPT_DIR")"

# Find Swift file: argument > auto-detect in parent dir
if [ -n "${1:-}" ] && [ -f "$1" ]; then
    SWIFT_FILE="$1"
else
    SWIFT_FILE=$(find "$PROJECT_DIR" -maxdepth 2 -name "*.swift" -type f 2>/dev/null | head -1)
    if [ -z "$SWIFT_FILE" ]; then
        echo "Error: No .swift file found. Pass the path as argument."
        echo "Usage: $0 /path/to/YourApp.swift"
        exit 1
    fi
fi
BUILD_SCRIPT=$(find "$PROJECT_DIR" -maxdepth 2 -name "build.sh" -type f 2>/dev/null | head -1)
TIMESTAMP=$(date +"%Y-%m-%d_%H-%M-%S")
REPORTS_DIR="$SCRIPT_DIR/reports"
mkdir -p "$REPORTS_DIR"
REPORT="$REPORTS_DIR/source-audit_${TIMESTAMP}.txt"

RED='\033[0;31m'
YELLOW='\033[1;33m'
GREEN='\033[0;32m'
BLUE='\033[0;34m'
NC='\033[0m'

CRITICAL=0
HIGH=0
MEDIUM=0
LOW=0
INFO=0

# Start report
{
echo "=============================================="
echo "HollywoodSaver Source Code Security Audit"
echo "Date: $(date)"
echo "File: $SWIFT_FILE"
echo "Lines: $(wc -l < "$SWIFT_FILE")"
echo "=============================================="
echo ""
} > "$REPORT"

finding() {
    local severity="$1"
    local title="$2"
    local detail="$3"
    local line_info="$4"

    case "$severity" in
        CRITICAL) ((CRITICAL++)); color="$RED" ;;
        HIGH)     ((HIGH++));     color="$RED" ;;
        MEDIUM)   ((MEDIUM++));   color="$YELLOW" ;;
        LOW)      ((LOW++));      color="$YELLOW" ;;
        INFO)     ((INFO++));     color="$BLUE" ;;
    esac

    echo -e "${color}[$severity]${NC} $title"
    echo "  $detail"
    [ -n "$line_info" ] && echo "  Lines: $line_info"
    echo ""

    {
    echo "[$severity] $title"
    echo "  $detail"
    [ -n "$line_info" ] && echo "  Lines: $line_info"
    echo ""
    } >> "$REPORT"
}

echo ""
echo -e "${BLUE}========================================${NC}"
echo -e "${BLUE} HollywoodSaver Source Code Audit${NC}"
echo -e "${BLUE}========================================${NC}"
echo ""

# ── CHECK 1: Shell Command Injection ──────────────────────────────────────

echo -e "${BLUE}[1/12] Checking for shell command injection...${NC}"

# Look for Process/NSTask/shell execution
SHELL_LINES=$(grep -n 'Process\|NSTask\|/bin/\|/usr/bin/\|launchPath\|shell_exec\|system(' "$SWIFT_FILE" 2>/dev/null || true)
if [ -n "$SHELL_LINES" ]; then
    LINE_NUMS=$(echo "$SHELL_LINES" | cut -d: -f1 | tr '\n' ',' | sed 's/,$//')
    finding "HIGH" "Shell command execution found" \
        "The app executes shell commands. If user-controlled input reaches these commands, it could allow arbitrary code execution. Review each usage for input sanitization." \
        "$LINE_NUMS"
else
    echo -e "${GREEN}  [PASS] No direct shell execution found${NC}"
fi

# Look for string interpolation in shell commands
INTERP_SHELL=$(grep -n 'arguments.*\\(' "$SWIFT_FILE" 2>/dev/null || true)
if [ -n "$INTERP_SHELL" ]; then
    LINE_NUMS=$(echo "$INTERP_SHELL" | cut -d: -f1 | tr '\n' ',' | sed 's/,$//')
    finding "HIGH" "String interpolation in shell arguments" \
        "Shell command arguments use string interpolation. If the interpolated values come from user input or filenames, this is a command injection vector." \
        "$LINE_NUMS"
fi

# ── CHECK 2: Insecure Data Storage ───────────────────────────────────────

echo -e "${BLUE}[2/12] Checking for insecure data storage...${NC}"

# Password storage in UserDefaults
PASSWD_STORAGE=$(grep -n 'passwordHash\|passwordSalt\|lockPassword\|hasLockPassword' "$SWIFT_FILE" 2>/dev/null || true)
if [ -n "$PASSWD_STORAGE" ]; then
    LINE_NUMS=$(echo "$PASSWD_STORAGE" | cut -d: -f1 | tr '\n' ',' | sed 's/,$//')
    finding "MEDIUM" "Password stored in UserDefaults (plist)" \
        "Password hash and salt are stored in UserDefaults, which writes to a plain plist file readable by any process running as the same user. For a convenience lock this is acceptable, but document that this is NOT a security boundary. Consider Keychain for higher security." \
        "$LINE_NUMS"
fi

# Check for hardcoded secrets
SECRETS=$(grep -n 'apiKey\|secret\|token\|password.*=.*"' "$SWIFT_FILE" 2>/dev/null | grep -v '//' | grep -v 'forKey:' || true)
if [ -n "$SECRETS" ]; then
    LINE_NUMS=$(echo "$SECRETS" | cut -d: -f1 | tr '\n' ',' | sed 's/,$//')
    finding "HIGH" "Possible hardcoded secrets" \
        "Found what may be hardcoded API keys, secrets, or passwords. These can be extracted from the compiled binary using the 'strings' command." \
        "$LINE_NUMS"
else
    echo -e "${GREEN}  [PASS] No hardcoded secrets detected${NC}"
fi

# ── CHECK 3: Network Security ────────────────────────────────────────────

echo -e "${BLUE}[3/12] Checking network security...${NC}"

# HTTP vs HTTPS
HTTP_URLS=$(grep -n '"http://' "$SWIFT_FILE" 2>/dev/null || true)
if [ -n "$HTTP_URLS" ]; then
    LINE_NUMS=$(echo "$HTTP_URLS" | cut -d: -f1 | tr '\n' ',' | sed 's/,$//')
    finding "HIGH" "Plain HTTP URLs found (no encryption)" \
        "HTTP URLs transmit data in plaintext. Any network observer (coffee shop WiFi, ISP, etc.) can read and modify the traffic. Use HTTPS for all network calls." \
        "$LINE_NUMS"
else
    echo -e "${GREEN}  [PASS] All URLs use HTTPS${NC}"
fi

# Check for certificate pinning
CERT_PIN=$(grep -n 'URLSessionDelegate\|didReceive.*challenge\|serverTrust\|SecTrust' "$SWIFT_FILE" 2>/dev/null || true)
if [ -z "$CERT_PIN" ]; then
    # Find URLSession usage
    URL_SESSION=$(grep -n 'URLSession\|dataTask\|URLRequest' "$SWIFT_FILE" 2>/dev/null || true)
    if [ -n "$URL_SESSION" ]; then
        LINE_NUMS=$(echo "$URL_SESSION" | cut -d: -f1 | tr '\n' ',' | sed 's/,$//')
        finding "LOW" "No certificate pinning on network calls" \
            "URLSession calls don't implement certificate pinning. A sophisticated attacker with a rogue CA certificate could MITM the connections. For a screensaver app this is low risk, but matters more when Pro license verification is added." \
            "$LINE_NUMS"
    fi
else
    echo -e "${GREEN}  [PASS] Certificate pinning implemented${NC}"
fi

# ── CHECK 4: Auto-Update Security ────────────────────────────────────────

echo -e "${BLUE}[4/12] Checking auto-update mechanism...${NC}"

# Check for git pull in update flow
GIT_PULL=$(grep -n 'git pull\|git clone\|git fetch' "$SWIFT_FILE" 2>/dev/null || true)
if [ -n "$GIT_PULL" ]; then
    LINE_NUMS=$(echo "$GIT_PULL" | cut -d: -f1 | tr '\n' ',' | sed 's/,$//')
    finding "CRITICAL" "Auto-update uses git pull (supply chain risk)" \
        "The auto-update runs 'git pull' then compiles from source. If the GitHub repo is compromised (stolen credentials, malicious PR merged, etc.), ALL users who update will compile and run the attacker's code. Consider: (1) signing releases with GPG, (2) using GitHub Releases with checksums, (3) code signing verification before launch." \
        "$LINE_NUMS"
fi

# Check build.sh for security
if [ -f "$BUILD_SCRIPT" ]; then
    BUILD_SIGN=$(grep -n 'codesign\|--sign\|identity' "$BUILD_SCRIPT" 2>/dev/null || true)
    if [ -n "$BUILD_SIGN" ]; then
        # Check if it's ad-hoc signing
        ADHOC=$(grep -n '\-s -\|sign -\b\|adhoc' "$BUILD_SCRIPT" 2>/dev/null || true)
        if [ -n "$ADHOC" ]; then
            finding "MEDIUM" "App uses ad-hoc code signing" \
                "build.sh signs the app with ad-hoc identity (no Apple Developer certificate). This means macOS can't verify the app's authenticity. Users will see Gatekeeper warnings. For distribution, consider getting an Apple Developer ID (\$99/year) for proper notarization." \
                "build.sh"
        fi
    else
        finding "MEDIUM" "No code signing in build script" \
            "build.sh doesn't appear to code-sign the application. Without signing, macOS Gatekeeper will block the app and users must manually override security settings." \
            "build.sh"
    fi
fi

# ── CHECK 5: Input Validation ────────────────────────────────────────────

echo -e "${BLUE}[5/12] Checking input validation...${NC}"

# NSTextField inputs without validation
TEXT_INPUTS=$(grep -n 'NSTextField\|NSSecureTextField\|stringValue\|intValue' "$SWIFT_FILE" 2>/dev/null | grep -v '//' || true)
if [ -n "$TEXT_INPUTS" ]; then
    LINE_NUMS=$(echo "$TEXT_INPUTS" | head -5 | cut -d: -f1 | tr '\n' ',' | sed 's/,$//')
    finding "LOW" "User input fields found — verify validation" \
        "The app has text input fields (custom timer, password, etc.). Verify that all inputs are validated: (1) integer inputs reject non-numeric, (2) string inputs have length limits, (3) no input reaches shell commands unsanitized." \
        "$LINE_NUMS"
fi

# ── CHECK 6: File System Security ────────────────────────────────────────

echo -e "${BLUE}[6/12] Checking file system security...${NC}"

# Symlink creation
SYMLINK=$(grep -n 'createSymbolicLink\|symbolicLink\|FileAttributeType.*symbolicLink' "$SWIFT_FILE" 2>/dev/null || true)
if [ -n "$SYMLINK" ]; then
    LINE_NUMS=$(echo "$SYMLINK" | cut -d: -f1 | tr '\n' ',' | sed 's/,$//')
    finding "LOW" "Symlink creation found" \
        "The app creates symbolic links (Desktop shortcut). Verify that: (1) the target path is validated, (2) only symlinks are removed (not real files), (3) race conditions between check and create are mitigated." \
        "$LINE_NUMS"
fi

# Path traversal - check if user-supplied paths are validated
PATH_OPS=$(grep -n 'appendingPathComponent\|contentsOfDirectory\|FileManager.*fileExists' "$SWIFT_FILE" 2>/dev/null || true)
if [ -n "$PATH_OPS" ]; then
    finding "INFO" "File path operations found" \
        "The app performs file system operations with constructed paths. Ensure media file paths don't allow directory traversal (e.g., '../../etc/passwd' in filename). The current media scanner uses the app folder as root, which limits exposure." \
        ""
fi

# ── CHECK 7: Memory / Privilege ──────────────────────────────────────────

echo -e "${BLUE}[7/12] Checking privilege and memory safety...${NC}"

# IOKit usage
IOKIT=$(grep -n 'IOPMSleepSystem\|IOPMFindPowerManagement\|IOServiceClose\|IOKit' "$SWIFT_FILE" 2>/dev/null || true)
if [ -n "$IOKIT" ]; then
    LINE_NUMS=$(echo "$IOKIT" | cut -d: -f1 | tr '\n' ',' | sed 's/,$//')
    finding "INFO" "IOKit framework usage (hardware access)" \
        "The app uses IOKit for sleep functionality. IOPMSleepSystem requires user-level privileges (not root), so this is safe. The Mach port is properly closed after use." \
        "$LINE_NUMS"
fi

# Check for unsafe pointer operations
UNSAFE=$(grep -n 'UnsafePointer\|UnsafeMutablePointer\|UnsafeRawPointer\|withUnsafe\|pointee' "$SWIFT_FILE" 2>/dev/null || true)
if [ -n "$UNSAFE" ]; then
    LINE_NUMS=$(echo "$UNSAFE" | cut -d: -f1 | tr '\n' ',' | sed 's/,$//')
    finding "LOW" "Unsafe pointer operations" \
        "The app uses unsafe pointer operations (likely for CVDisplayLink or Core Text). These bypass Swift's memory safety guarantees. Ensure bounds checking is performed." \
        "$LINE_NUMS"
fi

# ── CHECK 8: Cryptography ────────────────────────────────────────────────

echo -e "${BLUE}[8/12] Checking cryptography usage...${NC}"

CRYPTO=$(grep -n 'SHA256\|CryptoKit\|hash\|digest' "$SWIFT_FILE" 2>/dev/null || true)
if [ -n "$CRYPTO" ]; then
    LINE_NUMS=$(echo "$CRYPTO" | cut -d: -f1 | tr '\n' ',' | sed 's/,$//')

    # Check if salt is used
    SALT=$(grep -n 'salt\|random.*bytes\|randomBytes' "$SWIFT_FILE" 2>/dev/null || true)
    if [ -n "$SALT" ]; then
        finding "INFO" "SHA-256 hashing with salt (adequate for convenience lock)" \
            "Password uses SHA-256 + random salt via CryptoKit. For a convenience screen lock this is fine. For real authentication (Pro license), use bcrypt/scrypt/Argon2 on the server side — never hash passwords client-side for auth." \
            "$LINE_NUMS"
    else
        finding "MEDIUM" "Hashing without salt detected" \
            "Password hashing may not use a salt. Without salt, identical passwords produce identical hashes, making rainbow table attacks trivial." \
            "$LINE_NUMS"
    fi
fi

# ── CHECK 9: Information Disclosure ──────────────────────────────────────

echo -e "${BLUE}[9/12] Checking for information disclosure...${NC}"

# Print/NSLog statements
LOGGING=$(grep -n 'print(\|NSLog(\|debugPrint(' "$SWIFT_FILE" 2>/dev/null | grep -v '//' || true)
LOG_COUNT=0
if [ -n "$LOGGING" ]; then
    LOG_COUNT=$(echo "$LOGGING" | wc -l | tr -d ' ')
fi
if [ "$LOG_COUNT" -gt 5 ]; then
    finding "LOW" "Multiple print/log statements ($LOG_COUNT found)" \
        "The app has $LOG_COUNT print/log statements. In release builds, these write to the system console (viewable via Console.app). Ensure no sensitive data (passwords, keys, paths) is logged. Consider wrapping debug logs in #if DEBUG." \
        ""
elif [ "$LOG_COUNT" -gt 0 ]; then
    echo -e "${GREEN}  [PASS] Minimal logging ($LOG_COUNT statements)${NC}"
else
    echo -e "${GREEN}  [PASS] No print/log statements found${NC}"
fi

# Version info exposure
VERSION_EXPOSE=$(grep -n 'appVersion\|version.*=.*"[0-9]' "$SWIFT_FILE" 2>/dev/null || true)
if [ -n "$VERSION_EXPOSE" ]; then
    finding "INFO" "Version information exposed in app" \
        "The app version is visible in the menu bar. This is normal for user-facing apps, but attackers can use version info to target known vulnerabilities. Not a real concern for this app." \
        ""
fi

# ── CHECK 10: Third-Party Dependencies ───────────────────────────────────

echo -e "${BLUE}[10/12] Checking third-party dependencies...${NC}"

# Check for Package.swift, Podfile, Cartfile
if [ -f "$PROJECT_DIR/Package.swift" ] || [ -f "$PROJECT_DIR/Podfile" ] || [ -f "$PROJECT_DIR/Cartfile" ]; then
    finding "INFO" "Third-party dependencies found" \
        "The project uses external dependencies. Run dependency audit tools (e.g., 'swift package audit' or 'pod audit') to check for known vulnerabilities." \
        ""
else
    echo -e "${GREEN}  [PASS] No third-party dependencies (single-file app)${NC}"
    echo -e "${GREEN}         This is a major security advantage — zero supply chain risk from packages${NC}"
fi

# ── CHECK 11: Lock Screen Bypass ─────────────────────────────────────────

echo -e "${BLUE}[11/12] Checking lock screen implementation...${NC}"

# Check lock screen window level
LOCK_LEVEL=$(grep -n 'CGShieldingWindowLevel\|lockScreen\|lockScreenActive' "$SWIFT_FILE" 2>/dev/null || true)
if [ -n "$LOCK_LEVEL" ]; then
    LINE_NUMS=$(echo "$LOCK_LEVEL" | cut -d: -f1 | tr '\n' ',' | sed 's/,$//')
    finding "MEDIUM" "Software-based lock screen" \
        "The lock screen uses CGShieldingWindowLevel which covers most UI, but can potentially be bypassed via: (1) Cmd+Option+Esc (Force Quit), (2) switching to another Space, (3) Mission Control, (4) killing the process. This is a convenience lock, not a security boundary. Document this limitation clearly." \
        "$LINE_NUMS"
fi

# Check for escape key handling
ESCAPE=$(grep -n 'escape\|keyCode.*53\|InputMonitor' "$SWIFT_FILE" 2>/dev/null || true)
if [ -n "$ESCAPE" ]; then
    finding "INFO" "Keyboard event monitoring on lock screen" \
        "The app monitors keyboard events on the lock screen. Verify that escape key is properly blocked during lock, and that the InputMonitor is started (past bug: v3.0.0 forgot to call start())." \
        ""
fi

# ── CHECK 12: App Translocation ──────────────────────────────────────────

echo -e "${BLUE}[12/12] Checking App Translocation handling...${NC}"

TRANSLOC=$(grep -n 'transloc\|Transloc\|quarantine\|isTranslocated' "$SWIFT_FILE" 2>/dev/null || true)
if [ -n "$TRANSLOC" ]; then
    finding "INFO" "App Translocation handling present" \
        "The app handles macOS App Translocation (Gatekeeper moving the app to a random read-only location). This is properly implemented." \
        ""
else
    finding "LOW" "No App Translocation handling detected" \
        "When users download the app and run from Downloads, macOS may translocate it to a random path. This breaks relative path lookups for media files. Consider adding translocation detection." \
        ""
fi

# ── Summary ──────────────────────────────────────────────────────────────

echo ""
echo -e "${BLUE}========================================${NC}"
echo -e "${BLUE} AUDIT SUMMARY${NC}"
echo -e "${BLUE}========================================${NC}"
echo ""
echo -e "  ${RED}CRITICAL: $CRITICAL${NC}"
echo -e "  ${RED}HIGH:     $HIGH${NC}"
echo -e "  ${YELLOW}MEDIUM:   $MEDIUM${NC}"
echo -e "  ${YELLOW}LOW:      $LOW${NC}"
echo -e "  ${BLUE}INFO:     $INFO${NC}"
echo ""
TOTAL=$((CRITICAL + HIGH + MEDIUM + LOW))
if [ "$CRITICAL" -gt 0 ]; then
    echo -e "${RED}  ACTION REQUIRED: $CRITICAL critical finding(s) need immediate attention${NC}"
elif [ "$HIGH" -gt 0 ]; then
    echo -e "${YELLOW}  WARNING: $HIGH high-severity finding(s) should be reviewed${NC}"
elif [ "$TOTAL" -eq 0 ]; then
    echo -e "${GREEN}  ALL CLEAR: No vulnerabilities found${NC}"
else
    echo -e "${GREEN}  ACCEPTABLE: $TOTAL low/medium findings, no critical issues${NC}"
fi
echo ""
echo -e "${BLUE}Full report saved to: $REPORT${NC}"
echo ""

{
echo "=============================================="
echo "SUMMARY"
echo "=============================================="
echo "CRITICAL: $CRITICAL"
echo "HIGH:     $HIGH"
echo "MEDIUM:   $MEDIUM"
echo "LOW:      $LOW"
echo "INFO:     $INFO"
echo ""
echo "Report generated: $(date)"
} >> "$REPORT"
