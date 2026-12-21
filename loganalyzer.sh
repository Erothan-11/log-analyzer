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

count_alert()  { TOTAL_ALERTS=$((TOTAL_ALERTS + 1));     alert "$@"; }
count_warn()   { TOTAL_WARNINGS=$((TOTAL_WARNINGS + 1)); warn  "$@"; }
count_info()   { TOTAL_INFOS=$((TOTAL_INFOS + 1));       info  "$@"; }

# ---------------------------------------------------------------------------
# Defaults
# ---------------------------------------------------------------------------
DO_AUTH=0
DO_SYSLOG=0
DO_WEB=0
TOP_N=10
OUTPUT_FILE=""
ROTATED=0
LOG_DIR="/var/log"
CUSTOM_LOG_DIR=0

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
  --rotated       Also read rotated logs (*.1, *.N.gz, *-YYYYMMDD[.gz])
  --log-dir DIR   Read logs from DIR instead of /var/log (e.g. logs copied
                  from another host); root is not required in this mode
  --output FILE   Write report to FILE (in addition to stdout, no colors)
  -h, --help      Show this help message

Examples:
  sudo ./loganalyzer.sh --all
  sudo ./loganalyzer.sh --auth --top 20 --rotated
  sudo ./loganalyzer.sh --web --output /tmp/report.txt
  ./loganalyzer.sh --all --log-dir ./collected-logs
USAGE
    exit "${1:-0}"
}

# ---------------------------------------------------------------------------
# Argument parsing
# ---------------------------------------------------------------------------
if [[ $# -eq 0 ]]; then
    usage 0
fi

while [[ $# -gt 0 ]]; do
    case "$1" in
        --auth)    DO_AUTH=1;   shift ;;
        --syslog)  DO_SYSLOG=1; shift ;;
        --web)     DO_WEB=1;    shift ;;
        --all)     DO_AUTH=1; DO_SYSLOG=1; DO_WEB=1; shift ;;
        --rotated) ROTATED=1;   shift ;;
        --top)
            if [[ -z "${2:-}" ]] || ! [[ "$2" =~ ^[1-9][0-9]*$ ]]; then
                echo "Error: --top requires a positive integer." >&2
                exit 2
            fi
            TOP_N="$2"; shift 2 ;;
        --output)
            if [[ -z "${2:-}" || "$2" == -* ]]; then
                echo "Error: --output requires a file path." >&2
                exit 2
            fi
            OUTPUT_FILE="$2"; shift 2 ;;
        --log-dir)
            if [[ -z "${2:-}" || ! -d "$2" ]]; then
                echo "Error: --log-dir requires an existing directory." >&2
                exit 2
            fi
            LOG_DIR="${2%/}"; CUSTOM_LOG_DIR=1; shift 2 ;;
        -h|--help) usage 0 ;;
        *)
            echo "Unknown option: $1" >&2
            usage 2 >&2 ;;
    esac
done

if (( DO_AUTH + DO_SYSLOG + DO_WEB == 0 )); then
    echo "Error: choose at least one of --auth, --syslog, --web or --all." >&2
    exit 2
fi

# ---------------------------------------------------------------------------
# Root check (system logs are usually readable by root only)
# ---------------------------------------------------------------------------
if (( ! CUSTOM_LOG_DIR )) && [[ "$(id -u)" -ne 0 ]]; then
    echo "Error: this script must be run as root (sudo)." >&2
    exit 1
fi

# ---------------------------------------------------------------------------
# Output redirection (copy to file without ANSI color codes)
# ---------------------------------------------------------------------------
if [[ -n "$OUTPUT_FILE" ]]; then
    : > "$OUTPUT_FILE"
    exec > >(tee >(sed -u 's/\x1b\[[0-9;]*m//g' > "$OUTPUT_FILE")) 2>&1
fi

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
find_log() {
    # Return the first existing, readable path from the arguments
    local f
    for f in "$@"; do
        if [[ -r "$f" ]]; then
            echo "$f"
            return 0
        fi
    done
    return 1
}

# Print a log file. With --rotated, older rotations are printed first
# (oldest to newest): name-YYYYMMDD[.gz], name.N.gz ... name.2.gz, name.1, name
read_log() {
    local f="$1" r
    if (( ROTATED )); then
        while IFS= read -r r; do
            [[ -r "$r" ]] && zcat -f -- "$r" 2>/dev/null || true
        done < <(
            compgen -G "${f}-[0-9]*" | sort || true
            compgen -G "${f}.[0-9]*.gz" | sort -V -r || true
            [[ -e "${f}.1" ]] && echo "${f}.1" || true
        )
    fi
    cat -- "$f"
}

# Number of non-empty lines in a string
count_lines() {
    if [[ -z "$1" ]]; then
        echo 0
    else
        grep -c . <<< "$1" || true
    fi
}

# sort | uniq -c | sort -rn, limited to TOP_N rows (awk reads all input,
# so no SIGPIPE under pipefail as with head)
top_n() {
    sort | uniq -c | sort -rn | awk -v n="$TOP_N" 'NR <= n'
}

# Print "count  value" rows with an optional prefix
print_counts() {
    local prefix="${1:-}" cnt val
    while read -r cnt val; do
        [[ -z "$cnt" ]] && continue
        printf "       %6s  %s%s\n" "$cnt" "$prefix" "$val"
    done
}

IPV4_RE='([0-9]{1,3}\.){3}[0-9]{1,3}'
IPV6_RE='[0-9a-fA-F]{0,4}:[0-9a-fA-F:.]*[0-9a-fA-F]'

# Source IPs from sshd-style lines ("... from <ip> port ...")
ips_from_lines() {
    grep -oE "from (${IPV4_RE}|${IPV6_RE})" | awk '{print $2}' || true
}

# Client IPs from web access-log lines (first field)
ips_web() {
    grep -oE "^(${IPV4_RE}|${IPV6_RE})" || true
}

# ===========================================================================
# AUTH LOG ANALYSIS
# ===========================================================================
analyze_auth() {
    local logfile content source
    if logfile=$(find_log "$LOG_DIR/auth.log" "$LOG_DIR/secure"); then
        source="$logfile"
        content=$(read_log "$logfile")
    elif (( ! CUSTOM_LOG_DIR )) && command -v journalctl &>/dev/null; then
        # No auth.log/secure (journald-only system): auth + authpriv facilities
        source="journald (auth/authpriv)"
        content=$(journalctl -q --no-pager -o short SYSLOG_FACILITY=4 SYSLOG_FACILITY=10 2>/dev/null || true)
    else
        count_warn "No auth log found (tried $LOG_DIR/auth.log, $LOG_DIR/secure, journald)"
        return 0
    fi
    header "Authentication Log Analysis  [$source]"

    # --- Failed SSH logins ---------------------------------------------------
    sub "Failed SSH Logins"
    local failed_lines failed_count
    failed_lines=$(grep -i "failed password" <<< "$content" || true)
    failed_count=$(count_lines "$failed_lines")

    if (( failed_count > 0 )); then
        count_warn "Total failed SSH login attempts: ${failed_count}"
        local ip_list
        ip_list=$(ips_from_lines <<< "$failed_lines" | top_n || true)
        if [[ -n "$ip_list" ]]; then
            info "Top source IPs:"
            print_counts "" <<< "$ip_list"
        fi
    else
        count_info "No failed SSH login attempts detected"
    fi

    # --- Brute-force detection (>10 failures from same IP) -------------------
    sub "Brute-Force Detection (>10 failures from same IP)"
    local brute=""
    if [[ -n "$failed_lines" ]]; then
        brute=$(ips_from_lines <<< "$failed_lines" | sort | uniq -c | sort -rn | awk '$1 > 10' || true)
    fi
    if [[ -n "$brute" ]]; then
        local cnt ip
        # Process substitution (not a pipe) so the counters survive the loop
        while read -r cnt ip; do
            count_alert "Possible brute force from ${ip} — ${cnt} failed attempts"
        done <<< "$brute"
    else
        count_info "No brute-force activity detected"
    fi

    # --- Successful logins ---------------------------------------------------
    sub "Successful Logins"
    local success_lines success_count
    success_lines=$(grep -iE "accepted (password|publickey|keyboard-interactive)" <<< "$content" || true)
    success_count=$(count_lines "$success_lines")

    if (( success_count > 0 )); then
        count_info "Total successful logins: ${success_count}"
        { grep -oE "for [^[:space:]]+ from (${IPV4_RE}|${IPV6_RE})" <<< "$success_lines" || true; } \
            | top_n | print_counts ""
    else
        count_info "No successful login records found"
    fi

    # --- Sudo usage ----------------------------------------------------------
    sub "Sudo Usage"
    local sudo_all sudo_lines sudo_count
    sudo_all=$(grep -E 'sudo(\[[0-9]+\])?:' <<< "$content" || true)
    # pam_unix session open/close lines are noise for the event count
    sudo_lines=$(grep -v "pam_unix" <<< "$sudo_all" || true)
    sudo_count=$(count_lines "$sudo_lines")

    if (( sudo_count > 0 )); then
        count_info "Total sudo events: ${sudo_count}"
        { grep -oE 'sudo(\[[0-9]+\])?:[[:space:]]+[^[:space:]]+[[:space:]]+:' <<< "$sudo_lines" || true; } \
            | awk '{print $2}' | top_n | print_counts ""
    else
        count_info "No sudo events recorded"
    fi

    # Failed sudo: PAM "authentication failure" lines (pam_unix(sudo:auth))
    # and sudo's own "N incorrect password attempts" summary lines.
    local sudo_pam_fail sudo_incorrect
    sudo_pam_fail=$(grep -cE 'sudo.*authentication failure' <<< "$sudo_all" || true)
    sudo_incorrect=$(grep -cE 'sudo(\[[0-9]+\])?:.*incorrect password attempts?' <<< "$sudo_all" || true)
    sudo_pam_fail=${sudo_pam_fail:-0}
    sudo_incorrect=${sudo_incorrect:-0}
    if (( sudo_pam_fail > 0 || sudo_incorrect > 0 )); then
        count_warn "Failed sudo attempts: ${sudo_pam_fail} authentication failure(s), ${sudo_incorrect} 'incorrect password attempts' event(s)"
        { grep -E 'sudo(\[[0-9]+\])?:.*incorrect password attempts?' <<< "$sudo_all" || true; } \
            | { grep -oE 'sudo(\[[0-9]+\])?:[[:space:]]+[^[:space:]]+' || true; } \
            | awk '{print $2}' | top_n | print_counts "user "
    fi

    # --- User creation / modification ----------------------------------------
    sub "User Creation & Modification"
    local user_mod user_mod_count
    user_mod=$(grep -iE "(useradd|usermod|adduser|userdel|new user|new group|password changed)" <<< "$content" || true)
    user_mod_count=$(count_lines "$user_mod")

    if (( user_mod_count > 0 )); then
        count_warn "User account changes detected: ${user_mod_count}"
        local line
        while IFS= read -r line; do
            printf "       %s\n" "$line"
        done < <(awk -v n="$TOP_N" 'NR <= n' <<< "$user_mod")
    else
        count_info "No user account changes detected"
    fi
    return 0
}

# ===========================================================================
# SYSLOG ANALYSIS
# ===========================================================================
analyze_syslog() {
    local logfile content source
    if logfile=$(find_log "$LOG_DIR/syslog" "$LOG_DIR/messages"); then
        source="$logfile"
        content=$(read_log "$logfile")
    elif (( ! CUSTOM_LOG_DIR )) && command -v journalctl &>/dev/null; then
        source="journald"
        content=$(journalctl -q --no-pager -o short 2>/dev/null || true)
    else
        count_warn "No syslog found (tried $LOG_DIR/syslog, $LOG_DIR/messages, journald)"
        return 0
    fi
    header "Syslog Analysis  [$source]"

    # --- Error / Critical messages -------------------------------------------
    sub "Error & Critical Messages"
    local err_lines err_count
    err_lines=$(grep -iE "(error|critical|emergency|fatal)" <<< "$content" || true)
    err_count=$(count_lines "$err_lines")

    if (( err_count > 0 )); then
        count_warn "Error/critical messages found: ${err_count}"
        # Group by service
        { grep -oE '[^[:space:]]+\[[0-9]+\]' <<< "$err_lines" || true; } \
            | sed 's/\[[0-9]*\]//' | top_n | print_counts ""
    else
        count_info "No error/critical messages found"
    fi

    # --- Service restarts ----------------------------------------------------
    sub "Service Restarts"
    local restart_lines restart_count
    restart_lines=$(grep -iE "(started|stopped|restarting|reloaded)" <<< "$content" | grep -iv "session" || true)
    restart_count=$(count_lines "$restart_lines")

    if (( restart_count > 0 )); then
        count_info "Service start/stop/restart events: ${restart_count}"
        # Same case-insensitive match as the filter above
        { grep -oiE '(started|stopped|restarting|reloaded) .*' <<< "$restart_lines" || true; } \
            | top_n | print_counts ""
    else
        count_info "No service restart events found"
    fi

    # --- Kernel errors -------------------------------------------------------
    sub "Kernel Errors"
    local kern_lines kern_count
    kern_lines=$(grep -iE "kernel:.*(error|fail|bug|panic)" <<< "$content" || true)
    kern_count=$(count_lines "$kern_lines")

    if (( kern_count > 0 )); then
        count_alert "Kernel errors found: ${kern_count}"
        local line
        while IFS= read -r line; do
            printf "       %s\n" "$line"
        done < <(tail -n "$TOP_N" <<< "$kern_lines")
    else
        count_info "No kernel errors found"
    fi

    # --- OOM kills -----------------------------------------------------------
    sub "Out-of-Memory (OOM) Kills"
    local oom_lines oom_count
    oom_lines=$(grep -iE "(out of memory|oom-killer|oom_kill|invoked oom)" <<< "$content" || true)
    oom_count=$(count_lines "$oom_lines")

    if (( oom_count > 0 )); then
        count_alert "OOM kill events detected: ${oom_count}"
        local line
        while IFS= read -r line; do
            printf "       %s\n" "$line"
        done < <(tail -n "$TOP_N" <<< "$oom_lines")
    else
        count_info "No OOM kill events detected"
    fi
    return 0
}

# ===========================================================================
# WEB LOG ANALYSIS
# ===========================================================================
analyze_web() {
    local logfile
    logfile=$(find_log "$LOG_DIR/nginx/access.log" "$LOG_DIR/apache2/access.log" \
                       "$LOG_DIR/httpd/access_log" "$LOG_DIR/httpd/access.log") || {
        count_warn "No web access log found (tried nginx, apache2, httpd under $LOG_DIR)"
        return 0
    }
    header "Web Access Log Analysis  [$logfile]"

    local content
    content=$(read_log "$logfile")
    local total_requests
    total_requests=$(count_lines "$content")
    info "Total requests in log: ${total_requests}"

    # --- Top IPs -------------------------------------------------------------
    sub "Top ${TOP_N} Source IPs"
    local top_ips
    top_ips=$(ips_web <<< "$content" | top_n || true)
    if [[ -n "$top_ips" ]]; then
        count_info "Top requesting IPs:"
        print_counts "" <<< "$top_ips"
    fi

    # --- SQL Injection patterns ----------------------------------------------
    sub "SQL Injection Attempts"
    local sqli_lines sqli_count
    sqli_lines=$(grep -iE "(union([[:space:]]|%20|\+)+(all([[:space:]]|%20|\+)+)?select|select[[:space:]]+.+[[:space:]]+from|insert[[:space:]]+into|drop[[:space:]]+table|or[[:space:]]+1[[:space:]]*=[[:space:]]*1|'[[:space:]]*or[[:space:]]*'|information_schema|benchmark[[:space:]]*\(|sleep[[:space:]]*\(|load_file[[:space:]]*\(|concat[[:space:]]*\()" <<< "$content" || true)
    sqli_count=$(count_lines "$sqli_lines")

    if (( sqli_count > 0 )); then
        count_alert "SQL injection patterns detected: ${sqli_count}"
        ips_web <<< "$sqli_lines" | top_n | print_counts "from "
    else
        count_info "No SQL injection patterns detected"
    fi

    # --- XSS patterns --------------------------------------------------------
    sub "Cross-Site Scripting (XSS) Attempts"
    local xss_lines xss_count
    xss_lines=$(grep -iE "(<script|%3Cscript|javascript:|onerror[[:space:]]*=|onload[[:space:]]*=|onclick[[:space:]]*=|eval[[:space:]]*\(|alert[[:space:]]*\()" <<< "$content" || true)
    xss_count=$(count_lines "$xss_lines")

    if (( xss_count > 0 )); then
        count_alert "XSS patterns detected: ${xss_count}"
        ips_web <<< "$xss_lines" | top_n | print_counts "from "
    else
        count_info "No XSS patterns detected"
    fi

    # --- Path traversal ------------------------------------------------------
    sub "Path Traversal Attempts"
    local trav_lines trav_count
    trav_lines=$(grep -iE '(\.\./|\.\.\\|%2e%2e|%252e%252e)' <<< "$content" || true)
    trav_count=$(count_lines "$trav_lines")

    if (( trav_count > 0 )); then
        count_alert "Path traversal attempts detected: ${trav_count}"
        ips_web <<< "$trav_lines" | top_n | print_counts "from "
    else
        count_info "No path traversal attempts detected"
    fi

    # --- HTTP 4xx / 5xx errors -----------------------------------------------
    sub "HTTP Error Responses (4xx / 5xx)"
    # Status code follows the quoted request line: "GET / HTTP/1.1" 404 123
    local codes err4xx err5xx
    codes=$(grep -oE '" [1-5][0-9]{2} ' <<< "$content" | tr -d '" ' || true)
    err4xx=$(grep -c '^4' <<< "$codes" || true)
    err5xx=$(grep -c '^5' <<< "$codes" || true)
    err4xx=${err4xx:-0}
    err5xx=${err5xx:-0}

    if (( err4xx > 0 )); then
        count_warn "4xx client errors: ${err4xx}"
        grep '^4' <<< "$codes" | top_n | print_counts ""
    else
        count_info "No 4xx errors"
    fi

    if (( err5xx > 0 )); then
        count_alert "5xx server errors: ${err5xx}"
        grep '^5' <<< "$codes" | top_n | print_counts ""
    else
        count_info "No 5xx errors"
    fi

    # --- Unusual user agents -------------------------------------------------
    sub "Unusual User Agents"
    # User agent = 6th '"'-separated field in the combined log format;
    # lines in other formats are matched as a whole.
    local agents
    agents=$(awk -F'"' '{ if (NF >= 6) print $6; else print }' <<< "$content")

    local scanner_re='(nikto|sqlmap|nmap|masscan|dirbuster|gobuster|feroxbuster|ffuf|wfuzz|hydra|metasploit|burpsuite|nessus|openvas|whatweb|wpscan|jbrofuzz|zgrab|nuclei|acunetix|netsparker)'
    local script_re='(curl|wget|python-requests|python-urllib|go-http-client|libwww-perl)'

    local ua_lines ua_count
    ua_lines=$(grep -iE "$scanner_re" <<< "$agents" || true)
    ua_count=$(count_lines "$ua_lines")

    if (( ua_count > 0 )); then
        count_warn "Requests with suspicious (scanner) user agents: ${ua_count}"
        { grep -ioE "$scanner_re" <<< "$ua_lines" || true; } \
            | tr '[:upper:]' '[:lower:]' | top_n | print_counts ""
    else
        count_info "No suspicious user agents detected"
    fi

    # Scripted clients are common and often legitimate (monitoring, APIs)
    local script_lines script_count
    script_lines=$(grep -iE "$script_re" <<< "$agents" || true)
    script_count=$(count_lines "$script_lines")
    if (( script_count > 0 )); then
        count_info "Requests from scripted clients (curl, wget, python...): ${script_count}"
        { grep -ioE "$script_re" <<< "$script_lines" || true; } \
            | tr '[:upper:]' '[:lower:]' | top_n | print_counts ""
    fi
    return 0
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
(( ROTATED )) && info "Including rotated logs"
(( CUSTOM_LOG_DIR )) && info "Log directory: ${LOG_DIR}"

# ===========================================================================
# Run selected analyses
# ===========================================================================
if (( DO_AUTH   )); then analyze_auth;   fi
if (( DO_SYSLOG )); then analyze_syslog; fi
if (( DO_WEB    )); then analyze_web;    fi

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
