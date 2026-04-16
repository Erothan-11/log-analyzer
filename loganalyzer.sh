#!/usr/bin/env bash
# Copyright (c) 2025-2026 Fran Rudes (@Erothan-11)
# SPDX-License-Identifier: GPL-3.0-or-later

# =============================================================================
# loganalyzer.sh — Security Log Analyzer for Linux
# Analyzes auth, syslog, and web server logs for security-relevant events.
# =============================================================================

set -euo pipefail

# ---------------------------------------------------------------------------
# Color and label helpers
# ---------------------------------------------------------------------------
RED='\033[1;31m'
YELLOW='\033[1;33m'
GREEN='\033[1;32m'
CYAN='\033[1;36m'
BLUE='\033[1;34m'
MAGENTA='\033[1;35m'
BOLD='\033[1m'
RESET='\033[0m'

alert()  { printf "${RED}[ALERT]${RESET} %s\n" "$*"; }
warn()   { printf "${YELLOW}[WARN]${RESET}  %s\n" "$*"; }
info()   { printf "${GREEN}[INFO]${RESET}  %s\n" "$*"; }
header() { printf "\n${CYAN}═══════════════════════════════════════════════════════════════${RESET}\n"; printf "${BOLD}${CYAN}  %s${RESET}\n" "$*"; printf "${CYAN}═══════════════════════════════════════════════════════════════${RESET}\n"; }
sub()    { printf "\n${BLUE}--- %s ---${RESET}\n" "$*"; }

# ---------------------------------------------------------------------------
# Global counters
# ---------------------------------------------------------------------------
TOTAL_ALERTS=0
TOTAL_WARNINGS=0
TOTAL_INFOS=0

count_alert()  { (( TOTAL_ALERTS++  )) || true; alert  "$@"; }
count_warn()   { (( TOTAL_WARNINGS++ )) || true; warn   "$@"; }
count_info()   { (( TOTAL_INFOS++   )) || true; info   "$@"; }

# ---------------------------------------------------------------------------
# Defaults
# ---------------------------------------------------------------------------
DO_AUTH=0
DO_SYSLOG=0
DO_WEB=0
TOP_N=10
OUTPUT_FILE=""

# ---------------------------------------------------------------------------
# Usage
# ---------------------------------------------------------------------------
usage() {
    cat <<'USAGE'
Usage: sudo ./loganalyzer.sh [OPTIONS]

Options:
  --auth          Analyze authentication logs
  --syslog        Analyze syslog / messages
  --web           Analyze web-server access logs
  --all           Analyze all of the above
  --top N         Number of top entries to display (default: 10)
  --output FILE   Write report to FILE (in addition to stdout)
  -h, --help      Show this help message

Examples:
  sudo ./loganalyzer.sh --all
  sudo ./loganalyzer.sh --auth --top 20
  sudo ./loganalyzer.sh --web --output /tmp/report.txt
USAGE
    exit 0
}

# ---------------------------------------------------------------------------
# Argument parsing
# ---------------------------------------------------------------------------
if [[ $# -eq 0 ]]; then
    usage
fi

while [[ $# -gt 0 ]]; do
    case "$1" in
        --auth)    DO_AUTH=1;   shift ;;
        --syslog)  DO_SYSLOG=1; shift ;;
        --web)     DO_WEB=1;    shift ;;
        --all)     DO_AUTH=1; DO_SYSLOG=1; DO_WEB=1; shift ;;
        --top)
            if [[ -z "${2:-}" ]] || ! [[ "$2" =~ ^[0-9]+$ ]]; then
                echo "Error: --top requires a positive integer." >&2
                exit 1
            fi
            TOP_N="$2"; shift 2 ;;
        --output)
            if [[ -z "${2:-}" ]]; then
                echo "Error: --output requires a file path." >&2
                exit 1
            fi
            OUTPUT_FILE="$2"; shift 2 ;;
        -h|--help) usage ;;
        *)
            echo "Unknown option: $1" >&2
            usage ;;
    esac
done

# ---------------------------------------------------------------------------
# Root check
# ---------------------------------------------------------------------------
if [[ "$(id -u)" -ne 0 ]]; then
    echo "Error: this script must be run as root (sudo)." >&2
    exit 1
fi

# ---------------------------------------------------------------------------
# Output redirection (tee to file when --output is set)
# ---------------------------------------------------------------------------
if [[ -n "$OUTPUT_FILE" ]]; then
    exec > >(tee -- "$OUTPUT_FILE") 2>&1
fi

# ---------------------------------------------------------------------------
# Locate log files
# ---------------------------------------------------------------------------
find_log() {
    # Return the first existing path from the arguments
    for f in "$@"; do
        if [[ -r "$f" ]]; then
            echo "$f"
            return 0
        fi
    done
    return 1
}

# ---------------------------------------------------------------------------
# Banner
# ---------------------------------------------------------------------------
printf "\n${MAGENTA}${BOLD}"
cat <<'BANNER'
  _                                    _
 | |    ___   __ _    __ _ _ __   __ _| |_   _ _______ _ __
 | |   / _ \ / _` |  / _` | '_ \ / _` | | | | |_  / _ \ '__|
 | |__| (_) | (_| | | (_| | | | | (_| | | |_| |/ /  __/ |
 |_____\___/ \__, |  \__,_|_| |_|\__,_|_|\__, /___\___|_|
             |___/                        |___/
BANNER
printf "${RESET}"
info "Security Log Analyzer — $(date '+%Y-%m-%d %H:%M:%S')"
info "Showing top ${TOP_N} entries per category"

# ===========================================================================
# AUTH LOG ANALYSIS
# ===========================================================================
analyze_auth() {
    local logfile
    logfile=$(find_log /var/log/auth.log /var/log/secure) || {
        count_warn "No auth log found (tried /var/log/auth.log, /var/log/secure)"
        return
    }
    header "Authentication Log Analysis  [$logfile]"

    local content
    content=$(<"$logfile")

    # --- Failed SSH logins ---------------------------------------------------
    sub "Failed SSH Logins"
    local failed_lines failed_count
    failed_lines=$(echo "$content" | grep -i "failed password" 2>/dev/null || true)
    failed_count=$(echo "$failed_lines" | grep -c . 2>/dev/null || echo 0)
    [[ -z "$failed_lines" ]] && failed_count=0

    if (( failed_count > 0 )); then
        count_warn "Total failed SSH login attempts: ${failed_count}"
        # Extract IPs
        local ip_list
        ip_list=$(echo "$failed_lines" | grep -oE '([0-9]{1,3}\.){3}[0-9]{1,3}' | sort | uniq -c | sort -rn | head -n "$TOP_N")
        if [[ -n "$ip_list" ]]; then
            info "Top source IPs:"
            echo "$ip_list" | while read -r cnt ip; do
                printf "       %6s  %s\n" "$cnt" "$ip"
            done
        fi
    else
        count_info "No failed SSH login attempts detected"
    fi

    # --- Brute-force detection (>10 failures from same IP) -------------------
    sub "Brute-Force Detection (>10 failures from same IP)"
    if [[ -n "$failed_lines" ]]; then
        local brute
        brute=$(echo "$failed_lines" | grep -oE '([0-9]{1,3}\.){3}[0-9]{1,3}' | sort | uniq -c | sort -rn | awk '$1 > 10' || true)
        if [[ -n "$brute" ]]; then
            echo "$brute" | while read -r cnt ip; do
                count_alert "Possible brute force from ${ip} — ${cnt} failed attempts"
            done
        else
            count_info "No brute-force activity detected"
        fi
    else
        count_info "No brute-force activity detected"
    fi

    # --- Successful logins ---------------------------------------------------
    sub "Successful Logins"
    local success_lines success_count
    success_lines=$(echo "$content" | grep -i "accepted \(password\|publickey\)" 2>/dev/null || true)
    success_count=$(echo "$success_lines" | grep -c . 2>/dev/null || echo 0)
    [[ -z "$success_lines" ]] && success_count=0

    if (( success_count > 0 )); then
        count_info "Total successful logins: ${success_count}"
        echo "$success_lines" | grep -oE 'for \S+ from [0-9.]+' | sort | uniq -c | sort -rn | head -n "$TOP_N" | while read -r cnt detail; do
            printf "       %6s  %s\n" "$cnt" "$detail"
        done
    else
        count_info "No successful login records found"
    fi

    # --- Sudo usage ----------------------------------------------------------
    sub "Sudo Usage"
    local sudo_lines sudo_count
    sudo_lines=$(echo "$content" | grep -i "sudo:" 2>/dev/null | grep -iv "pam_unix" || true)
    sudo_count=$(echo "$sudo_lines" | grep -c . 2>/dev/null || echo 0)
    [[ -z "$sudo_lines" ]] && sudo_count=0

    if (( sudo_count > 0 )); then
        count_info "Total sudo events: ${sudo_count}"
        # Show users
        echo "$sudo_lines" | grep -oE 'sudo:\s+\S+' | sed 's/sudo:\s*//' | sort | uniq -c | sort -rn | head -n "$TOP_N" | while read -r cnt user; do
            printf "       %6s  %s\n" "$cnt" "$user"
        done
        # Failed sudo
        local sudo_fail
        sudo_fail=$(echo "$sudo_lines" | grep -ic "authentication failure" 2>/dev/null || echo 0)
        if (( sudo_fail > 0 )); then
            count_warn "Failed sudo attempts: ${sudo_fail}"
        fi
    else
        count_info "No sudo events recorded"
    fi

    # --- User creation / modification ----------------------------------------
    sub "User Creation & Modification"
    local user_mod
    user_mod=$(echo "$content" | grep -iE "(useradd|usermod|adduser|new user|new group|password changed)" 2>/dev/null || true)
    local user_mod_count
    user_mod_count=$(echo "$user_mod" | grep -c . 2>/dev/null || echo 0)
    [[ -z "$user_mod" ]] && user_mod_count=0

    if (( user_mod_count > 0 )); then
        count_warn "User account changes detected: ${user_mod_count}"
        echo "$user_mod" | head -n "$TOP_N" | while IFS= read -r line; do
            printf "       %s\n" "$line"
        done
    else
        count_info "No user account changes detected"
    fi
}

# ===========================================================================
# SYSLOG ANALYSIS
# ===========================================================================
analyze_syslog() {
    local logfile
    logfile=$(find_log /var/log/syslog /var/log/messages) || {
        count_warn "No syslog found (tried /var/log/syslog, /var/log/messages)"
        return
    }
    header "Syslog Analysis  [$logfile]"

    local content
    content=$(<"$logfile")

    # --- Error / Critical messages -------------------------------------------
    sub "Error & Critical Messages"
    local err_lines err_count
    err_lines=$(echo "$content" | grep -iE "(error|critical|emergency|fatal)" 2>/dev/null || true)
    err_count=$(echo "$err_lines" | grep -c . 2>/dev/null || echo 0)
    [[ -z "$err_lines" ]] && err_count=0

    if (( err_count > 0 )); then
        count_warn "Error/critical messages found: ${err_count}"
        # Group by service
        echo "$err_lines" | grep -oE '\S+\[[0-9]+\]' | sed 's/\[[0-9]*\]//' | sort | uniq -c | sort -rn | head -n "$TOP_N" | while read -r cnt svc; do
            printf "       %6s  %s\n" "$cnt" "$svc"
        done
    else
        count_info "No error/critical messages found"
    fi

    # --- Service restarts ----------------------------------------------------
    sub "Service Restarts"
    local restart_lines restart_count
    restart_lines=$(echo "$content" | grep -iE "(started|stopped|restarting|reloaded)" 2>/dev/null | grep -iv "session" || true)
    restart_count=$(echo "$restart_lines" | grep -c . 2>/dev/null || echo 0)
    [[ -z "$restart_lines" ]] && restart_count=0

    if (( restart_count > 0 )); then
        count_info "Service start/stop/restart events: ${restart_count}"
        echo "$restart_lines" | grep -oE '(Started|Stopped|Restarting|Reloaded) .*' | sort | uniq -c | sort -rn | head -n "$TOP_N" | while read -r cnt desc; do
            printf "       %6s  %s\n" "$cnt" "$desc"
        done
    else
        count_info "No service restart events found"
    fi

    # --- Kernel errors -------------------------------------------------------
    sub "Kernel Errors"
    local kern_lines kern_count
    kern_lines=$(echo "$content" | grep -iE "kernel:.*error|kernel:.*fail|kernel:.*bug|kernel:.*panic" 2>/dev/null || true)
    kern_count=$(echo "$kern_lines" | grep -c . 2>/dev/null || echo 0)
    [[ -z "$kern_lines" ]] && kern_count=0

    if (( kern_count > 0 )); then
        count_alert "Kernel errors found: ${kern_count}"
        echo "$kern_lines" | tail -n "$TOP_N" | while IFS= read -r line; do
            printf "       %s\n" "$line"
        done
    else
        count_info "No kernel errors found"
    fi

    # --- OOM kills -----------------------------------------------------------
    sub "Out-of-Memory (OOM) Kills"
    local oom_lines oom_count
    oom_lines=$(echo "$content" | grep -iE "(out of memory|oom-killer|oom_kill|invoked oom)" 2>/dev/null || true)
    oom_count=$(echo "$oom_lines" | grep -c . 2>/dev/null || echo 0)
    [[ -z "$oom_lines" ]] && oom_count=0

    if (( oom_count > 0 )); then
        count_alert "OOM kill events detected: ${oom_count}"
        echo "$oom_lines" | tail -n "$TOP_N" | while IFS= read -r line; do
            printf "       %s\n" "$line"
        done
    else
        count_info "No OOM kill events detected"
    fi
}

# ===========================================================================
# WEB LOG ANALYSIS
# ===========================================================================
analyze_web() {
    local logfile
    logfile=$(find_log /var/log/nginx/access.log /var/log/apache2/access.log /var/log/httpd/access_log) || {
        count_warn "No web access log found (tried nginx, apache2, httpd)"
        return
    }
    header "Web Access Log Analysis  [$logfile]"

    local content
    content=$(<"$logfile")
    local total_requests
    total_requests=$(echo "$content" | wc -l)
    info "Total requests in log: ${total_requests}"

    # --- Top IPs -------------------------------------------------------------
    sub "Top ${TOP_N} Source IPs"
    local top_ips
    top_ips=$(echo "$content" | grep -oE '^[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}' | sort | uniq -c | sort -rn | head -n "$TOP_N")
    if [[ -n "$top_ips" ]]; then
        count_info "Top requesting IPs:"
        echo "$top_ips" | while read -r cnt ip; do
            printf "       %6s  %s\n" "$cnt" "$ip"
        done
    fi

    # --- SQL Injection patterns ----------------------------------------------
    sub "SQL Injection Attempts"
    local sqli_lines sqli_count
    sqli_lines=$(echo "$content" | grep -iE "(union\s+(all\s+)?select|select\s+.+\s+from|insert\s+into|drop\s+table|or\s+1\s*=\s*1|'\s*or\s*'|information_schema|benchmark\s*\(|sleep\s*\(|load_file\s*\(|concat\s*\()" 2>/dev/null || true)
    sqli_count=$(echo "$sqli_lines" | grep -c . 2>/dev/null || echo 0)
    [[ -z "$sqli_lines" ]] && sqli_count=0

    if (( sqli_count > 0 )); then
        count_alert "SQL injection patterns detected: ${sqli_count}"
        echo "$sqli_lines" | grep -oE '^[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}' | sort | uniq -c | sort -rn | head -n "$TOP_N" | while read -r cnt ip; do
            printf "       %6s  from %s\n" "$cnt" "$ip"
        done
    else
        count_info "No SQL injection patterns detected"
    fi

    # --- XSS patterns --------------------------------------------------------
    sub "Cross-Site Scripting (XSS) Attempts"
    local xss_lines xss_count
    xss_lines=$(echo "$content" | grep -iE "(<script|%3Cscript|javascript:|onerror\s*=|onload\s*=|onclick\s*=|eval\s*\(|alert\s*\()" 2>/dev/null || true)
    xss_count=$(echo "$xss_lines" | grep -c . 2>/dev/null || echo 0)
    [[ -z "$xss_lines" ]] && xss_count=0

    if (( xss_count > 0 )); then
        count_alert "XSS patterns detected: ${xss_count}"
        echo "$xss_lines" | grep -oE '^[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}' | sort | uniq -c | sort -rn | head -n "$TOP_N" | while read -r cnt ip; do
            printf "       %6s  from %s\n" "$cnt" "$ip"
        done
    else
        count_info "No XSS patterns detected"
    fi

    # --- Path traversal ------------------------------------------------------
    sub "Path Traversal Attempts"
    local trav_lines trav_count
    trav_lines=$(echo "$content" | grep -E '(\.\./|\.\.\\|%2e%2e|%252e%252e)' 2>/dev/null || true)
    trav_count=$(echo "$trav_lines" | grep -c . 2>/dev/null || echo 0)
    [[ -z "$trav_lines" ]] && trav_count=0

    if (( trav_count > 0 )); then
        count_alert "Path traversal attempts detected: ${trav_count}"
        echo "$trav_lines" | grep -oE '^[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}' | sort | uniq -c | sort -rn | head -n "$TOP_N" | while read -r cnt ip; do
            printf "       %6s  from %s\n" "$cnt" "$ip"
        done
    else
        count_info "No path traversal attempts detected"
    fi

    # --- HTTP 4xx / 5xx errors -----------------------------------------------
    sub "HTTP Error Responses (4xx / 5xx)"
    local err4xx err5xx
    err4xx=$(echo "$content" | grep -oE '" [4][0-9]{2} ' | wc -l || echo 0)
    err5xx=$(echo "$content" | grep -oE '" [5][0-9]{2} ' | wc -l || echo 0)

    if (( err4xx > 0 )); then
        count_warn "4xx client errors: ${err4xx}"
        echo "$content" | grep -oE '" [4][0-9]{2} ' | sort | uniq -c | sort -rn | head -n "$TOP_N" | while read -r cnt code; do
            printf "       %6s  %s\n" "$cnt" "$code"
        done
    else
        count_info "No 4xx errors"
    fi

    if (( err5xx > 0 )); then
        count_alert "5xx server errors: ${err5xx}"
        echo "$content" | grep -oE '" [5][0-9]{2} ' | sort | uniq -c | sort -rn | head -n "$TOP_N" | while read -r cnt code; do
            printf "       %6s  %s\n" "$cnt" "$code"
        done
    else
        count_info "No 5xx errors"
    fi

    # --- Unusual user agents -------------------------------------------------
    sub "Unusual User Agents"
    local ua_lines ua_count
    ua_lines=$(echo "$content" | grep -iE '(nikto|sqlmap|nmap|masscan|dirbuster|gobuster|wfuzz|hydra|metasploit|burpsuite|nessus|openvas|whatweb|wpscan|jbrofuzz|zgrab|nuclei|curl|wget|python-requests)' 2>/dev/null || true)
    ua_count=$(echo "$ua_lines" | grep -c . 2>/dev/null || echo 0)
    [[ -z "$ua_lines" ]] && ua_count=0

    if (( ua_count > 0 )); then
        count_warn "Requests with suspicious user agents: ${ua_count}"
        echo "$ua_lines" | grep -ioE '(nikto|sqlmap|nmap|masscan|dirbuster|gobuster|wfuzz|hydra|metasploit|burpsuite|nessus|openvas|whatweb|wpscan|jbrofuzz|zgrab|nuclei|curl|wget|python-requests)' | sort -f | uniq -ic | sort -rn | head -n "$TOP_N" | while read -r cnt agent; do
            printf "       %6s  %s\n" "$cnt" "$agent"
        done
    else
        count_info "No suspicious user agents detected"
    fi
}

# ===========================================================================
# Run selected analyses
# ===========================================================================
(( DO_AUTH   )) && analyze_auth
(( DO_SYSLOG )) && analyze_syslog
(( DO_WEB    )) && analyze_web

# ===========================================================================
# Summary dashboard
# ===========================================================================
header "Summary Dashboard"
printf "\n"
printf "  ${RED}${BOLD}ALERTS:${RESET}    %d\n" "$TOTAL_ALERTS"
printf "  ${YELLOW}${BOLD}WARNINGS:${RESET}  %d\n" "$TOTAL_WARNINGS"
printf "  ${GREEN}${BOLD}INFO:${RESET}      %d\n" "$TOTAL_INFOS"
printf "\n"

if (( TOTAL_ALERTS > 0 )); then
    alert "Review the ${TOTAL_ALERTS} alert(s) above — immediate attention recommended."
fi
if (( TOTAL_WARNINGS > 0 )); then
    warn "Review the ${TOTAL_WARNINGS} warning(s) above."
fi

info "Analysis complete at $(date '+%Y-%m-%d %H:%M:%S')"

if [[ -n "$OUTPUT_FILE" ]]; then
    info "Report saved to: ${OUTPUT_FILE}"
fi

printf "\n"
