#!/bin/bash
# ============================================================================
# macOS App Binary Security Audit
# ============================================================================
# What this does:
#   Tests a compiled .app bundle for security issues that a penetration
#   tester would check. Works on ANY macOS .app — not just HollywoodSaver.
#
# How real pentesters do this:
#   - Hopper Disassembler ($99) or Ghidra (free, from NSA) for reverse engineering
#   - class-dump to extract Objective-C headers
#   - otool / nm for binary analysis (built into macOS!)
#   - strings to find hardcoded secrets
#   - codesign -dvvv for signature analysis
#   - MobSF (Mobile Security Framework) — works on macOS apps too
#
# Usage: bash 02-binary-audit.sh [path-to.app]
#        bash 02-binary-audit.sh                     # auto-detect in parent dir
# ============================================================================

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
PROJECT_DIR="$(dirname "$SCRIPT_DIR")"
TIMESTAMP=$(date +"%Y-%m-%d_%H-%M-%S")
REPORTS_DIR="$SCRIPT_DIR/reports"
mkdir -p "$REPORTS_DIR"
REPORT="$REPORTS_DIR/binary-audit_${TIMESTAMP}.txt"

RED='\033[0;31m'
YELLOW='\033[1;33m'
GREEN='\033[0;32m'
BLUE='\033[0;34m'
NC='\033[0m'

# Find the .app
if [ -n "${1:-}" ] && [ -d "$1" ]; then
    APP_PATH="$1"
else
    # Auto-detect: look for .app in project directory
    APP_PATH=$(find "$PROJECT_DIR" -maxdepth 2 -name "*.app" -type d 2>/dev/null | head -1)
    if [ -z "$APP_PATH" ]; then
        echo -e "${RED}Error: No .app bundle found. Build first or specify path.${NC}"
        echo "Usage: $0 [path-to.app]"
        exit 1
    fi
fi

APP_NAME=$(basename "$APP_PATH" .app)
echo ""
echo -e "${BLUE}========================================${NC}"
echo -e "${BLUE} Binary Security Audit: $APP_NAME${NC}"
echo -e "${BLUE}========================================${NC}"
echo ""

# Find the actual binary
BINARY=$(find "$APP_PATH/Contents/MacOS" -type f 2>/dev/null | head -1)
if [ -z "$BINARY" ]; then
    echo -e "${RED}Error: No binary found in $APP_PATH/Contents/MacOS/${NC}"
    exit 1
fi

echo -e "${BLUE}App:    $APP_PATH${NC}"
echo -e "${BLUE}Binary: $BINARY${NC}"
echo ""

{
echo "=============================================="
echo "macOS App Binary Security Audit"
echo "Date: $(date)"
echo "App:  $APP_PATH"
echo "Binary: $BINARY"
echo "=============================================="
echo ""
} > "$REPORT"

finding() {
    local severity="$1"
    local title="$2"
    local detail="$3"

    case "$severity" in
        CRITICAL) color="$RED" ;;
        HIGH)     color="$RED" ;;
        MEDIUM)   color="$YELLOW" ;;
        LOW)      color="$YELLOW" ;;
        INFO)     color="$BLUE" ;;
        PASS)     color="$GREEN" ;;
    esac

    echo -e "${color}[$severity]${NC} $title"
    [ -n "$detail" ] && echo "  $detail"
    echo ""

    {
    echo "[$severity] $title"
    [ -n "$detail" ] && echo "  $detail"
    echo ""
    } >> "$REPORT"
}

# ── TEST 1: Code Signing ─────────────────────────────────────────────────

echo -e "${BLUE}[1/10] Code signing analysis...${NC}"

CODESIGN_OUTPUT=$(codesign -dvvv "$APP_PATH" 2>&1 || true)
echo "$CODESIGN_OUTPUT" >> "$REPORT"

if echo "$CODESIGN_OUTPUT" | grep -q "not signed"; then
    finding "HIGH" "App is NOT code signed" \
        "The app has no code signature. macOS Gatekeeper will block it. Users must right-click > Open to bypass. Any modification to the binary goes undetected."
elif echo "$CODESIGN_OUTPUT" | grep -q "Authority=.*Apple Developer"; then
    finding "PASS" "App is signed with Apple Developer ID" \
        "Properly signed — Gatekeeper will allow it. Notarization status should be checked separately."
elif echo "$CODESIGN_OUTPUT" | grep -q "Signature=adhoc"; then
    finding "MEDIUM" "App uses ad-hoc code signing" \
        "Ad-hoc signing means the binary hasn't been tampered with since build, but macOS can't verify WHO built it. Gatekeeper will warn users. For public distribution, get an Apple Developer ID (\$99/year)."
else
    AUTHORITY=$(echo "$CODESIGN_OUTPUT" | grep "Authority=" | head -1 || echo "Unknown")
    finding "INFO" "Code signing: $AUTHORITY" ""
fi

# Check for hardened runtime
if echo "$CODESIGN_OUTPUT" | grep -q "runtime"; then
    finding "PASS" "Hardened Runtime enabled" \
        "App uses Hardened Runtime, which prevents code injection, DYLD hijacking, and unauthorized entitlements."
else
    finding "MEDIUM" "Hardened Runtime NOT enabled" \
        "Without Hardened Runtime, the app is vulnerable to DYLD_INSERT_LIBRARIES injection (an attacker could inject a malicious dylib). Enable with 'codesign --options runtime'."
fi

# ── TEST 2: Entitlements ─────────────────────────────────────────────────

echo -e "${BLUE}[2/10] Checking entitlements...${NC}"

ENTITLEMENTS=$(codesign -d --entitlements - "$APP_PATH" 2>&1 || true)
if echo "$ENTITLEMENTS" | grep -q "com.apple"; then
    echo "$ENTITLEMENTS" >> "$REPORT"

    # Check for dangerous entitlements
    if echo "$ENTITLEMENTS" | grep -q "com.apple.security.cs.disable-library-validation"; then
        finding "HIGH" "Library validation disabled" \
            "The app can load unsigned/third-party dylibs. This opens the door for dylib injection attacks."
    fi
    if echo "$ENTITLEMENTS" | grep -q "com.apple.security.cs.allow-unsigned-executable-memory"; then
        finding "MEDIUM" "Allows unsigned executable memory" \
            "The app can create writable+executable memory pages. This could be exploited for code injection."
    fi
    if echo "$ENTITLEMENTS" | grep -q "com.apple.security.cs.allow-jit"; then
        finding "INFO" "JIT compilation allowed" \
            "The app can use JIT compilation. Normal for apps that need dynamic code generation."
    fi
else
    finding "INFO" "No special entitlements" \
        "The app doesn't request any special entitlements. This is good — minimal privilege."
fi

# ── TEST 3: Strings Analysis ─────────────────────────────────────────────

echo -e "${BLUE}[3/10] Extracting strings for secrets...${NC}"

STRINGS_FILE="$SCRIPT_DIR/.strings_output.tmp"
strings "$BINARY" > "$STRINGS_FILE" 2>/dev/null

# Check for URLs
URLS=$(grep -iE 'https?://' "$STRINGS_FILE" 2>/dev/null | sort -u || true)
URL_COUNT=$(echo "$URLS" | grep -c '.' 2>/dev/null || echo "0")
if [ "$URL_COUNT" -gt 0 ]; then
    finding "INFO" "Found $URL_COUNT embedded URLs in binary" \
        "URLs found in binary (review for sensitive endpoints):"
    echo "$URLS" | head -10 | while read -r url; do
        echo "    $url"
        echo "    $url" >> "$REPORT"
    done
    echo ""
fi

# Check for email addresses
EMAILS=$(grep -ioE '[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}' "$STRINGS_FILE" 2>/dev/null | sort -u || true)
if [ -n "$EMAILS" ]; then
    finding "LOW" "Email addresses found in binary" \
        "$(echo "$EMAILS" | head -5)"
fi

# Check for API keys / tokens patterns
API_KEYS=$(grep -iE '(api[_-]?key|secret[_-]?key|access[_-]?token|bearer|sk-|pk_)' "$STRINGS_FILE" 2>/dev/null || true)
if [ -n "$API_KEYS" ]; then
    finding "HIGH" "Possible API keys/tokens in binary" \
        "Found strings that look like API keys. These can be extracted by anyone with the binary."
fi

# Check for password-related strings
PASSWD_STR=$(grep -i 'password\|passwd\|credential' "$STRINGS_FILE" 2>/dev/null | head -5 || true)
if [ -n "$PASSWD_STR" ]; then
    finding "INFO" "Password-related strings in binary" \
        "Found references to passwords (expected for lock screen feature). Verify no plaintext passwords are embedded."
fi

rm -f "$STRINGS_FILE"

# ── TEST 4: Library Dependencies ─────────────────────────────────────────

echo -e "${BLUE}[4/10] Checking linked libraries...${NC}"

LIBS=$(otool -L "$BINARY" 2>/dev/null || true)
echo "$LIBS" >> "$REPORT"

# Check for suspicious or outdated libraries
if echo "$LIBS" | grep -q "libssl\|libcrypto"; then
    finding "INFO" "Links against OpenSSL" \
        "The app uses OpenSSL. Verify the version is current (check with 'openssl version'). Outdated OpenSSL has critical CVEs."
fi

if echo "$LIBS" | grep -q "rpath"; then
    finding "LOW" "Binary uses @rpath for library loading" \
        "@rpath libraries could be hijacked if an attacker can place a malicious dylib in the search path. Hardened Runtime mitigates this."
fi

# Count total libraries
LIB_COUNT=$(echo "$LIBS" | grep -c 'dylib\|framework' 2>/dev/null || echo "0")
finding "INFO" "Linked to $LIB_COUNT libraries/frameworks" ""

# ── TEST 5: Binary Protections ───────────────────────────────────────────

echo -e "${BLUE}[5/10] Checking binary protections...${NC}"

# Check for PIE (Position Independent Executable)
FILE_OUTPUT=$(file "$BINARY" 2>/dev/null || true)
if echo "$FILE_OUTPUT" | grep -q "PIE\|pie"; then
    finding "PASS" "PIE (ASLR) enabled" \
        "The binary is position-independent, meaning ASLR (Address Space Layout Randomization) works. This makes memory exploitation harder."
fi

# Check architecture
if echo "$FILE_OUTPUT" | grep -q "arm64"; then
    finding "INFO" "Architecture: arm64 (Apple Silicon native)" ""
elif echo "$FILE_OUTPUT" | grep -q "x86_64"; then
    finding "INFO" "Architecture: x86_64 (Intel)" ""
elif echo "$FILE_OUTPUT" | grep -q "universal"; then
    finding "INFO" "Architecture: Universal (Intel + Apple Silicon)" ""
fi

# ── TEST 6: Info.plist Analysis ──────────────────────────────────────────

echo -e "${BLUE}[6/10] Checking Info.plist...${NC}"

PLIST="$APP_PATH/Contents/Info.plist"
if [ -f "$PLIST" ]; then
    # Check for App Transport Security exceptions
    ATS=$(plutil -extract NSAppTransportSecurity xml1 -o - "$PLIST" 2>/dev/null || true)
    if echo "$ATS" | grep -q "NSAllowsArbitraryLoads.*true"; then
        finding "MEDIUM" "App Transport Security disabled" \
            "NSAllowsArbitraryLoads is true in Info.plist. This allows HTTP connections to any server. Should be restricted to specific domains if needed."
    else
        finding "PASS" "App Transport Security active" \
            "ATS enforces HTTPS for network connections (default behavior)."
    fi

    # Check LSUIElement (menu bar app)
    LSUIELEMENT=$(plutil -extract LSUIElement xml1 -o - "$PLIST" 2>/dev/null || true)
    if echo "$LSUIELEMENT" | grep -q "true"; then
        finding "INFO" "App runs as menu bar agent (LSUIElement)" \
            "The app doesn't appear in the Dock by default. Users might not realize it's running."
    fi

    # Check for camera/microphone/location permissions
    for key in NSCameraUsageDescription NSMicrophoneUsageDescription NSLocationUsageDescription; do
        VAL=$(plutil -extract "$key" raw -o - "$PLIST" 2>/dev/null || true)
        if [ -n "$VAL" ] && [ "$VAL" != "" ]; then
            finding "INFO" "Requests permission: $key" "$VAL"
        fi
    done
else
    finding "LOW" "No Info.plist found" \
        "The app bundle is missing Info.plist. This is unusual and may indicate an incomplete build."
fi

# ── TEST 7: File Permissions ─────────────────────────────────────────────

echo -e "${BLUE}[7/10] Checking file permissions...${NC}"

# Check binary permissions
BINARY_PERMS=$(stat -f "%Sp" "$BINARY" 2>/dev/null || stat -c "%A" "$BINARY" 2>/dev/null || true)
if echo "$BINARY_PERMS" | grep -q "w.*w\|776\|777"; then
    finding "MEDIUM" "Binary is world-writable ($BINARY_PERMS)" \
        "The binary has excessive write permissions. An attacker could replace it with a malicious version. Fix: chmod 755"
else
    finding "PASS" "Binary permissions: $BINARY_PERMS" ""
fi

# Check for writable directories inside .app
WRITABLE_DIRS=$(find "$APP_PATH" -type d -perm -o+w 2>/dev/null || true)
if [ -n "$WRITABLE_DIRS" ]; then
    finding "MEDIUM" "World-writable directories inside .app bundle" \
        "$(echo "$WRITABLE_DIRS" | head -5)"
fi

# ── TEST 8: UserDefaults / Plist Data ────────────────────────────────────

echo -e "${BLUE}[8/10] Checking UserDefaults storage...${NC}"

# Find the app's plist
BUNDLE_ID=$(plutil -extract CFBundleIdentifier raw -o - "$PLIST" 2>/dev/null || echo "")
if [ -n "$BUNDLE_ID" ]; then
    DEFAULTS_FILE="$HOME/Library/Preferences/${BUNDLE_ID}.plist"
    if [ -f "$DEFAULTS_FILE" ]; then
        finding "INFO" "UserDefaults plist found: $DEFAULTS_FILE" \
            "This file is readable by any process running as your user. Contents:"

        # Check for sensitive keys
        SENSITIVE=$(plutil -p "$DEFAULTS_FILE" 2>/dev/null | grep -iE 'password|hash|salt|key|token|secret|license' || true)
        if [ -n "$SENSITIVE" ]; then
            finding "MEDIUM" "Sensitive data in UserDefaults" \
                "Found password hashes, keys, or tokens in the plaintext plist file. Any app or script running as this user can read them. For sensitive data, use the macOS Keychain instead."
            echo "  Keys found:" >> "$REPORT"
            echo "$SENSITIVE" >> "$REPORT"
        fi
    else
        finding "INFO" "UserDefaults plist not found (app may not have been run yet)" ""
    fi
else
    finding "LOW" "Could not determine bundle identifier" ""
fi

# ── TEST 9: Resource Files ───────────────────────────────────────────────

echo -e "${BLUE}[9/10] Scanning resource files...${NC}"

# Count resources
RESOURCE_COUNT=$(find "$APP_PATH/Contents/Resources" -type f 2>/dev/null | wc -l || echo "0")
finding "INFO" "Resource files: $RESOURCE_COUNT" ""

# Check for suspicious file types in resources
SUSPICIOUS=$(find "$APP_PATH/Contents/Resources" -type f \( -name "*.sh" -o -name "*.py" -o -name "*.rb" -o -name "*.js" -o -name "*.php" \) 2>/dev/null || true)
if [ -n "$SUSPICIOUS" ]; then
    finding "MEDIUM" "Script files found in app resources" \
        "$(echo "$SUSPICIOUS")"
fi

# ── TEST 10: Notarization Status ─────────────────────────────────────────

echo -e "${BLUE}[10/10] Checking notarization...${NC}"

NOTARIZE=$(spctl --assess --type execute -vvv "$APP_PATH" 2>&1 || true)
echo "$NOTARIZE" >> "$REPORT"

if echo "$NOTARIZE" | grep -q "accepted"; then
    finding "PASS" "App is notarized by Apple" \
        "The app passed Apple's automated security checks and is trusted by Gatekeeper."
elif echo "$NOTARIZE" | grep -q "rejected"; then
    finding "MEDIUM" "App is NOT notarized" \
        "macOS Gatekeeper will show a warning when users try to open this app. For public distribution, notarize the app with: xcrun notarytool submit"
else
    finding "INFO" "Notarization check: $NOTARIZE" ""
fi

# ── Summary ──────────────────────────────────────────────────────────────

echo ""
echo -e "${BLUE}========================================${NC}"
echo -e "${BLUE} Binary Audit Complete${NC}"
echo -e "${BLUE}========================================${NC}"
echo ""
echo -e "${BLUE}Full report saved to: $REPORT${NC}"
echo ""
echo -e "${BLUE}NEXT STEPS for deeper analysis:${NC}"
echo "  1. Run 'strings $BINARY | less' to manually review all embedded strings"
echo "  2. Use Hopper (\$99) or Ghidra (free) for disassembly"
echo "  3. Use 'otool -tv $BINARY' for assembly listing"
echo "  4. Check with VirusTotal: upload the binary to virustotal.com"
echo ""
