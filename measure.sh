#!/usr/bin/env bash

if [[ $# -ne 1 || ( "$1" != laptop && "$1" != onyx && "$1" != codespace ) ]]; then
    echo "Usage: $0 laptop|onyx|codespace" >&2
    exit 1
fi

vantage=$1
output="measurements-${vantage}.txt"
exec > >(tee "$output") 2>&1

if ! make -B; then
    echo "Build failed; refusing to run measurements."
    exit 1
fi

set -o pipefail
SECONDS=0

labels=(boise-state cdn utah california new-york germany japan)
hosts=(www.boisestate.edu example.com mirrors.xmission.com mirrors.ocf.berkeley.edu mirrors.rit.edu ftp.fau.de ftp.jaist.ac.jp)
bad_labels=(expired wrong-host self-signed untrusted-root revoked)
bad_hosts=(expired.badssl.com wrong.host.badssl.com self-signed.badssl.com untrusted-root.badssl.com revoked.badssl.com)
declare -A seen_as
handshake_failures=0
download_failures=0

command -v python3 >/dev/null 2>&1 || echo "WARNING: python3 missing; AS overview lookups will be skipped." >&2
echo "=== x2 measure.sh  vantage=${vantage} ==="
printf 'date      '
date -u '+%Y-%m-%dT%H:%M:%SZ'
printf 'hostname  %s\n' "$(hostname)"
printf 'uname     %s\n' "$(uname -a)"
commit=$(git rev-parse --short HEAD 2>/dev/null) || {
    echo "Cannot record the required commit: run this from a committed Git repository."
    exit 1
}
code_files=(tlscheck.c Makefile measure.sh test_tlscheck.py test_tlscheck_names.c)
if [[ -n "$(git status --porcelain -- "${code_files[@]}" 2>/dev/null)" ]]; then
    commit="${commit}-dirty"
fi
printf 'commit    %s\n' "$commit"
printf 'openssl   '
openssl version 2>&1
echo "curl:"
curl --version 2>&1
echo "IPv4 addresses and prefixes:"
ip -4 addr 2>&1 || true
echo "Default route:"
ip route 2>&1 || true
echo "Neighbor table:"
ip neigh 2>&1 || true

if [[ "$vantage" == laptop ]]; then
    echo "Laptop link details:"
    if command -v powershell.exe >/dev/null 2>&1; then
        echo "NOTE: Windows netsh/PowerShell expose neither the negotiated channel width nor the noise floor; see report.md Q9 for the manual router/AP source."
        powershell.exe -NoProfile -Command '
netsh wlan show interfaces
Get-NetAdapter | Format-Table -Auto Name, InterfaceDescription, Status, LinkSpeed, MediaType, PhysicalMediaType
Write-Output "--- adapter channel-width settings (driver config, not negotiated) ---"
Get-NetAdapter -Physical | Where-Object { $_.PhysicalMediaType -like "*802.11*" -or $_.InterfaceDescription -like "*Wi-Fi*" } | ForEach-Object { Get-NetAdapterAdvancedProperty -Name $_.Name | Where-Object { $_.DisplayName -like "*Width*" -or $_.DisplayName -like "*Bandwidth*" } | Format-Table -Auto DisplayName, DisplayValue }
' 2>&1 | tr -d '\r' || true
    elif command -v iw >/dev/null 2>&1; then
        iw dev 2>&1 || true
        iw dev "$(iw dev | awk '$1 == "Interface" {print $2; exit}')" link 2>&1 || true
    elif command -v ethtool >/dev/null 2>&1; then
        for interface in $(ip -o link show | awk -F': ' '$2 != "lo" {print $2}'); do
            echo "--- $interface ---"
            ethtool "$interface" 2>&1 || true
        done
    else
        echo "No supported Wi-Fi/Ethernet link-information command was found."
    fi
fi

echo
echo "=== public address  $(date -u '+%H:%M:%S') ==="
public_address=$(curl -4 -fsS https://checkip.amazonaws.com/ 2>&1)
public_status=$?
printf '%s\n' "$public_address"
if [[ $public_status -ne 0 ]]; then
    echo "Unable to fetch public address (curl status $public_status)."
fi

fetch_network_info() {
    local address=$1
    local response
    local status
    echo
    echo "=== who owns ${address}  $(date -u '+%H:%M:%S') ==="
    response=$(curl -fsS --get --data-urlencode "resource=${address}" \
        'https://stat.ripe.net/data/network-info/data.json' 2>&1)
    status=$?
    printf '%s\n' "$response"
    if [[ $status -ne 0 ]]; then
        echo "RIPEstat network-info request failed (curl status $status)."
        return
    fi
    while IFS= read -r asn; do
        [[ -z "$asn" ]] && continue
        if [[ -z "${seen_as[$asn]+present}" ]]; then
            seen_as[$asn]=1
            echo
            echo "=== AS${asn}  $(date -u '+%H:%M:%S') ==="
            curl -fsS --get --data-urlencode "resource=AS${asn}" \
                'https://stat.ripe.net/data/as-overview/data.json' 2>&1 || true
            echo
        fi
    done < <(printf '%s' "$response" | python3 -c '
import json, sys
try:
    data = json.load(sys.stdin).get("data", {})
    for asn in data.get("asns", []):
        print(asn)
except (ValueError, TypeError):
    pass
' 2>/dev/null)
}

if [[ $public_status -eq 0 ]]; then
    public_address=${public_address//$'\r'/}
    public_address=${public_address//$'\n'/}
    fetch_network_info "$public_address"
fi

echo
echo "=== resolve target addresses  $(date -u '+%H:%M:%S') ==="
all_hosts=("${hosts[@]}" "${bad_hosts[@]}")
for host in "${all_hosts[@]}"; do
    echo "--- $host ---"
    result=$(./tlscheck -4 "$host" 2>&1)
    status=$?
    printf '%s\n' "$result"
    echo "exit status $status"
    address=$(printf '%s\n' "$result" | sed -nE 's/^[[:space:]]*dns[[:space:]]+[0-9.]+ ms[[:space:]]+.* -> ([0-9.]+):[0-9]+ \(IPv4\)$/\1/p' | head -n 1)
    if [[ -n "$address" ]]; then
        fetch_network_info "$address"
    else
        echo "Could not obtain an IPv4 address from tlscheck output for $host."
    fi
done

for index in "${!hosts[@]}"; do
    echo
    echo "=== handshake ${labels[$index]}  $(date -u '+%H:%M:%S') ==="
    ./tlscheck -4 -n 5 "${hosts[$index]}"
    status=$?
    echo "exit status $status"
    if [[ $status -ne 0 ]]; then
        ((handshake_failures += 1))
    fi
done

for index in "${!bad_hosts[@]}"; do
    echo
    echo "=== bad certificate ${bad_labels[$index]}  $(date -u '+%H:%M:%S') ==="
    ./tlscheck -4 "${bad_hosts[$index]}"
    status=$?
    echo "exit status $status"
    if [[ $status -eq 1 ]]; then
        echo "Retrying once after status 1."
        ./tlscheck -4 "${bad_hosts[$index]}"
        echo "retry exit status $?"
    fi
done

download() {
    local label=$1
    local url=$2
    local failed=0
    local trial
    for trial in 1 2; do
        echo
        echo "=== download ${label} trial ${trial}  $(date -u '+%H:%M:%S') ==="
        curl -4 -f -sS -o /dev/null \
            -w 'dns=%{time_namelookup}s connect=%{time_connect}s appconnect=%{time_appconnect}s starttransfer=%{time_starttransfer}s total=%{time_total}s tuple=%{local_ip}:%{local_port} -> %{remote_ip}:%{remote_port} http=%{http_code} bytes=%{size_download} speed=%{speed_download}B/s\n' \
            "$url"
        status=$?
        echo "curl exit status $status"
        if [[ $status -ne 0 ]]; then
            failed=1
        fi
    done
    if [[ $failed -ne 0 ]]; then
        ((download_failures += 1))
    fi
}

download utah 'https://mirrors.xmission.com/debian/dists/trixie/main/binary-amd64/Packages.gz'
download japan 'https://ftp.jaist.ac.jp/debian/dists/trixie/main/binary-amd64/Packages.gz'

for destination in mirrors.xmission.com ftp.jaist.ac.jp; do
    echo
    echo "=== route ${destination}  $(date -u '+%H:%M:%S') ==="
    if command -v mtr >/dev/null 2>&1; then
        mtr -n -z -T -P 443 -r -c 3 "$destination" 2>&1
        status=$?
        if [[ $status -ne 0 ]]; then
            echo "mtr returned status $status; no sudo was attempted."
        fi
    else
        echo "mtr is not installed or available; route measurement skipped (no sudo or installs attempted)."
    fi
done

echo
echo "=== neighbors  $(date -u '+%H:%M:%S') ==="
ip neigh 2>&1 || true
echo "=== done in ${SECONDS} s, $((handshake_failures + download_failures)) failed (handshakes=${handshake_failures}, downloads=${download_failures}) ==="
sleep 1
