#!/bin/bash
# ============================================================================
# macOS App Network Security Audit
# ============================================================================
# What this does:
#   Tests the network connections made by a running macOS app.
#   Works on ANY macOS app — not just HollywoodSaver.
#
# How real pentesters do this:
#   - Burp Suite (free community edition) — intercept & modify HTTP traffic
#   - mitmproxy (free, open source) — Python-based MITM proxy
#   - Wireshark (free) — packet-level network analysis
#   - Charles Proxy ($50) — macOS-friendly HTTP debugging proxy
#   - nmap — port scanning and service detection
#   - tcpdump — low-level packet capture (built into macOS!)
#   - OWASP ZAP (free) — automated web app scanner (for APIs)
#   - Little Snitch ($49) — firewall that shows ALL network connections
#
# Usage: bash 03-network-audit.sh [app-name]
#        bash 03-network-audit.sh MyApp
# ============================================================================

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
TIMESTAMP=$(date +"%Y-%m-%d_%H-%M-%S")
REPORTS_DIR="$SCRIPT_DIR/reports"
mkdir -p "$REPORTS_DIR"
REPORT="$REPORTS_DIR/network-audit_${TIMESTAMP}.txt"

RED='\033[0;31m'
YELLOW='\033[1;33m'
GREEN='\033[0;32m'
BLUE='\033[0;34m'
NC='\033[0m'

APP_NAME="${1:-}"
if [ -z "$APP_NAME" ]; then
    echo -e "${YELLOW}Usage: bash 03-network-audit.sh <app-name>${NC}"
    echo -e "${YELLOW}Example: bash 03-network-audit.sh Safari${NC}"
    exit 1
fi

echo ""
echo -e "${BLUE}========================================${NC}"
echo -e "${BLUE} Network Security Audit: $APP_NAME${NC}"
echo -e "${BLUE}========================================${NC}"
echo ""

{
echo "=============================================="
echo "Network Security Audit: $APP_NAME"
echo "Date: $(date)"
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

# ── TEST 1: Check if app is running ──────────────────────────────────────

echo -e "${BLUE}[1/8] Checking if $APP_NAME is running...${NC}"

APP_PID=$(pgrep -f "$APP_NAME" 2>/dev/null | head -1 || true)
if [ -n "$APP_PID" ]; then
    finding "INFO" "$APP_NAME is running (PID: $APP_PID)" ""
else
    echo -e "${YELLOW}  $APP_NAME is not running. Some tests require the app to be active.${NC}"
    echo -e "${YELLOW}  Start the app and re-run this script for complete results.${NC}"
    echo ""
fi

# ── TEST 2: Active Network Connections ───────────────────────────────────

echo -e "${BLUE}[2/8] Checking active network connections...${NC}"

if [ -n "$APP_PID" ]; then
    CONNECTIONS=$(lsof -i -n -P -p "$APP_PID" 2>/dev/null || true)
    if [ -n "$CONNECTIONS" ]; then
        finding "INFO" "Active network connections:" "$CONNECTIONS"

        # Check for non-HTTPS connections
        HTTP_CONN=$(echo "$CONNECTIONS" | grep ":80 \|:80$" || true)
        if [ -n "$HTTP_CONN" ]; then
            finding "HIGH" "Plain HTTP connection detected (port 80)" \
                "The app is making unencrypted HTTP connections. Data is visible to anyone on the network."
        fi

        # Check for HTTPS connections
        HTTPS_CONN=$(echo "$CONNECTIONS" | grep ":443 \|:443$" || true)
        if [ -n "$HTTPS_CONN" ]; then
            finding "PASS" "HTTPS connections detected (port 443)" \
                "Encrypted connections found — this is expected for GitHub API calls."
        fi

        # Check for unexpected ports
        OTHER_PORTS=$(echo "$CONNECTIONS" | grep -vE ":443 |:80 |:53 " | grep "ESTABLISHED\|LISTEN" || true)
        if [ -n "$OTHER_PORTS" ]; then
            finding "MEDIUM" "Connections on non-standard ports" \
                "Review these connections to ensure they're expected:\n$OTHER_PORTS"
        fi
    else
        finding "PASS" "No active network connections" \
            "The app isn't currently connecting to any server."
    fi
else
    finding "INFO" "Skipped (app not running)" ""
fi

# ── TEST 3: DNS Resolution ──────────────────────────────────────────────

echo -e "${BLUE}[3/8] Testing DNS for known endpoints...${NC}"

# Test the GitHub API endpoint (used for version checking)
GITHUB_DNS=$(dig +short api.github.com 2>/dev/null || nslookup api.github.com 2>/dev/null | grep "Address" | tail -1 || true)
if [ -n "$GITHUB_DNS" ]; then
    finding "INFO" "api.github.com resolves to: $GITHUB_DNS" \
        "This is the endpoint used for version checking. DNS is resolving correctly."
else
    finding "LOW" "Could not resolve api.github.com" \
        "DNS resolution failed. The app won't be able to check for updates."
fi

# ── TEST 4: SSL/TLS Certificate Verification ─────────────────────────────

echo -e "${BLUE}[4/8] Testing SSL/TLS on known endpoints...${NC}"

# Test GitHub API SSL
SSL_OUTPUT=$(echo | openssl s_client -connect api.github.com:443 -servername api.github.com 2>/dev/null | openssl x509 -noout -dates -issuer -subject 2>/dev/null || true)
if [ -n "$SSL_OUTPUT" ]; then
    finding "INFO" "GitHub API SSL certificate:" "$SSL_OUTPUT"

    # Check expiry
    EXPIRY=$(echo "$SSL_OUTPUT" | grep "notAfter" | sed 's/notAfter=//' || true)
    if [ -n "$EXPIRY" ]; then
        EXPIRY_EPOCH=$(date -jf "%b %d %H:%M:%S %Y %Z" "$EXPIRY" +%s 2>/dev/null || date -d "$EXPIRY" +%s 2>/dev/null || echo "0")
        NOW_EPOCH=$(date +%s)
        if [ "$EXPIRY_EPOCH" -lt "$NOW_EPOCH" ] 2>/dev/null; then
            finding "CRITICAL" "SSL certificate has EXPIRED" \
                "The GitHub API certificate is expired. Connections may fail or be insecure."
        else
            DAYS_LEFT=$(( (EXPIRY_EPOCH - NOW_EPOCH) / 86400 ))
            finding "PASS" "SSL certificate valid ($DAYS_LEFT days remaining)" ""
        fi
    fi
else
    finding "MEDIUM" "Could not verify SSL certificate for api.github.com" \
        "SSL verification failed. This could indicate a network issue or MITM attack."
fi

# Test TLS version
TLS_VERSION=$(echo | openssl s_client -connect api.github.com:443 2>/dev/null | grep "Protocol" || true)
if echo "$TLS_VERSION" | grep -q "TLSv1.3"; then
    finding "PASS" "TLS 1.3 supported" "Modern, secure protocol."
elif echo "$TLS_VERSION" | grep -q "TLSv1.2"; then
    finding "PASS" "TLS 1.2 in use" "Acceptable, but TLS 1.3 is preferred."
elif echo "$TLS_VERSION" | grep -q "TLSv1.0\|TLSv1.1\|SSLv3"; then
    finding "HIGH" "Outdated TLS version in use" \
        "TLS 1.0/1.1 and SSLv3 have known vulnerabilities. The server should support TLS 1.2+."
fi

# ── TEST 5: Test for MITM Vulnerability ──────────────────────────────────

echo -e "${BLUE}[5/8] Checking MITM attack surface...${NC}"

# Check if the system has any suspicious proxy settings
PROXY_HTTP=$(networksetup -getwebproxy Wi-Fi 2>/dev/null | grep "Enabled: Yes" || true)
PROXY_HTTPS=$(networksetup -getsecurewebproxy Wi-Fi 2>/dev/null | grep "Enabled: Yes" || true)

if [ -n "$PROXY_HTTP" ] || [ -n "$PROXY_HTTPS" ]; then
    finding "MEDIUM" "System proxy is configured" \
        "A proxy is active on this system. All app traffic may be intercepted. This is normal during pentesting (Burp/mitmproxy) but unexpected in production."
else
    finding "PASS" "No system proxy configured" ""
fi

# Check for custom CA certificates (could indicate MITM setup)
CUSTOM_CA=$(security find-certificate -a -p /Library/Keychains/System.keychain 2>/dev/null | grep -c "BEGIN CERTIFICATE" || echo "0")
finding "INFO" "System keychain has $CUSTOM_CA certificates" \
    "Custom CA certificates could allow MITM attacks if an attacker installed one. Normal corporate environments add their own CAs."

# ── TEST 6: Data Exposure Check ──────────────────────────────────────────

echo -e "${BLUE}[6/8] Checking for data exposure...${NC}"

# Check if the app stores network cache
CACHE_DIR="$HOME/Library/Caches"
APP_CACHE=$(find "$CACHE_DIR" -maxdepth 2 -name "*$APP_NAME*" -o -name "*hollywoodsaver*" 2>/dev/null || true)
if [ -n "$APP_CACHE" ]; then
    finding "LOW" "Network cache files found" \
        "Cache files may contain API responses including version info. Location:\n$APP_CACHE"
else
    finding "PASS" "No cached network data found" ""
fi

# Check for cookies
COOKIE_FILE="$HOME/Library/Cookies"
APP_COOKIES=$(find "$COOKIE_FILE" -name "*$APP_NAME*" -o -name "*github*" 2>/dev/null || true)
if [ -n "$APP_COOKIES" ]; then
    finding "LOW" "Cookie files found" "$APP_COOKIES"
fi

# ── TEST 7: Firewall Status ─────────────────────────────────────────────

echo -e "${BLUE}[7/8] Checking macOS firewall...${NC}"

# Check ALF (Application Layer Firewall)
FIREWALL=$(defaults read /Library/Preferences/com.apple.alf globalstate 2>/dev/null || echo "unknown")
case "$FIREWALL" in
    0) finding "LOW" "macOS firewall is OFF" \
        "The built-in firewall is disabled. This doesn't affect the app directly but reduces overall system security. Enable it in System Settings > Network > Firewall." ;;
    1) finding "PASS" "macOS firewall is ON (allow signed)" \
        "Firewall allows connections from signed apps." ;;
    2) finding "PASS" "macOS firewall is ON (strict mode)" \
        "Firewall blocks all incoming connections except essential services." ;;
    *) finding "INFO" "Firewall status: $FIREWALL" "" ;;
esac

# ── TEST 8: Network Monitoring Suggestions ───────────────────────────────

echo -e "${BLUE}[8/8] Network monitoring recommendations...${NC}"

echo ""
echo -e "${BLUE}========================================${NC}"
echo -e "${BLUE} HOW TO DO DEEPER NETWORK TESTING${NC}"
echo -e "${BLUE}========================================${NC}"
echo ""
echo -e "${BLUE}Real-time monitoring (free tools):${NC}"
echo ""
echo "  1. tcpdump (built into macOS — no install needed):"
echo "     sudo tcpdump -i en0 -A host api.github.com"
echo "     → Captures raw packets to/from GitHub API"
echo ""
echo "  2. nettop (built into macOS):"
echo "     nettop -p \$(pgrep $APP_NAME)"
echo "     → Live network activity for the app"
echo ""
echo "  3. lsof (built into macOS):"
echo "     lsof -i -n -P -p \$(pgrep $APP_NAME)"
echo "     → All open network connections"
echo ""
echo -e "${BLUE}MITM proxy testing (install these):${NC}"
echo ""
echo "  4. mitmproxy (free, open source):"
echo "     brew install mitmproxy"
echo "     mitmproxy --listen-port 8080"
echo "     → Then set system proxy to localhost:8080"
echo "     → See ALL HTTP/HTTPS traffic in real-time"
echo ""
echo "  5. Burp Suite Community (free):"
echo "     Download from portswigger.net"
echo "     → Industry standard for web app pentesting"
echo "     → Intercept, modify, and replay requests"
echo ""
echo "  6. Charles Proxy (\$50, free trial):"
echo "     brew install --cask charles"
echo "     → macOS-native, easy to use, great for beginners"
echo ""
echo -e "${BLUE}Firewall monitoring:${NC}"
echo ""
echo "  7. Little Snitch (\$49):"
echo "     → Shows EVERY network connection from EVERY app"
echo "     → Block/allow per connection, per app"
echo "     → Best tool for knowing what your apps phone home to"
echo ""
echo "  8. Lulu (free, open source):"
echo "     brew install --cask lulu"
echo "     → Free alternative to Little Snitch"
echo "     → Created by Objective-See (Patrick Wardle)"
echo ""

{
echo "=========================================="
echo "Network audit complete"
echo "Date: $(date)"
echo "=========================================="
} >> "$REPORT"

echo -e "${BLUE}Full report saved to: $REPORT${NC}"
echo ""
