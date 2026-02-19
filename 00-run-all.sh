#!/bin/bash
# ============================================================================
# Run All Security Tests
# ============================================================================
# Master script to run all security audit scripts in order.
# Reports are saved with timestamps to reports/ folder.
#
# Usage: bash 00-run-all.sh
#        bash 00-run-all.sh /path/to/YourApp.swift   (source audit on specific file)
# ============================================================================

set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
REPORTS_DIR="$SCRIPT_DIR/reports"
mkdir -p "$REPORTS_DIR"

RED='\033[0;31m'
GREEN='\033[0;32m'
BLUE='\033[0;34m'
NC='\033[0m'

TIMESTAMP=$(date +"%Y-%m-%d_%H-%M-%S")

echo ""
echo -e "${BLUE}╔══════════════════════════════════════════╗${NC}"
echo -e "${BLUE}║   SECURITY AUDIT SUITE                   ║${NC}"
echo -e "${BLUE}║   For macOS Applications                 ║${NC}"
echo -e "${BLUE}╚══════════════════════════════════════════╝${NC}"
echo ""
echo -e "${BLUE}Date:    $(date)${NC}"
echo -e "${BLUE}Reports: $REPORTS_DIR${NC}"
echo ""

TESTS=(
    "01-source-audit.sh:Source Code Audit"
    "02-binary-audit.sh:Binary Security Audit"
    "03-network-audit.sh:Network Security Audit"
)

PASSED=0
FAILED=0

for test_entry in "${TESTS[@]}"; do
    script="${test_entry%%:*}"
    name="${test_entry##*:}"

    echo -e "${BLUE}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${NC}"
    echo -e "${BLUE}Running: $name${NC}"
    echo -e "${BLUE}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${NC}"
    echo ""

    if [ -f "$SCRIPT_DIR/$script" ]; then
        if bash "$SCRIPT_DIR/$script" "$@"; then
            PASSED=$((PASSED + 1))
        else
            echo -e "${RED}  Script exited with error${NC}"
            FAILED=$((FAILED + 1))
        fi
    else
        echo -e "${RED}  Script not found: $script${NC}"
        FAILED=$((FAILED + 1))
    fi

    echo ""
done

echo -e "${BLUE}╔══════════════════════════════════════════╗${NC}"
echo -e "${BLUE}║   ALL TESTS COMPLETE                     ║${NC}"
echo -e "${BLUE}╚══════════════════════════════════════════╝${NC}"
echo ""
echo -e "  ${GREEN}Passed: $PASSED${NC}"
[ "$FAILED" -gt 0 ] && echo -e "  ${RED}Failed: $FAILED${NC}"
echo ""
echo -e "${BLUE}Reports saved in: $REPORTS_DIR/${NC}"
echo ""
# List the reports just generated
echo -e "${BLUE}Latest reports:${NC}"
ls -lt "$REPORTS_DIR"/*"$TIMESTAMP"* 2>/dev/null | head -5 || ls -lt "$REPORTS_DIR"/*.txt 2>/dev/null | head -5
echo ""
echo -e "${BLUE}To view a report: cat $REPORTS_DIR/<report-file>${NC}"
echo ""
echo -e "${BLUE}For the complete testing guide, see:${NC}"
echo -e "${BLUE}  $SCRIPT_DIR/SECURITY_TESTING_GUIDE.md${NC}"
echo ""
