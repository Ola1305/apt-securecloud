#!/usr/bin/env bash
# APT SecureCloud v1.1.1 — Disposable Linux VM Firewall Validation Script
# Runs strictly inside isolated Linux network namespaces (apt_fw_sender <-> apt_fw_target).
# NEVER modifies the host machine's firewall or the VM's primary network interface.
set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
RULES_DIR="${SCRIPT_DIR}/rules"
OUT_DIR="${SCRIPT_DIR}/results_$(date -u +%Y%m%dT%H%M%SZ)"
mkdir -p "${OUT_DIR}"

START_UTC="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
GIT_COMMIT="1e76ca03f44a00243f4e0d8d0ccf8339c29f9c30"

NS_SEND="apt_fw_sender"
NS_TARG="apt_fw_target"
VETH_SEND="veth_apt_s"
VETH_TARG="veth_apt_t"
LISTENER_PID=""

cleanup() {
    if [[ -n "${LISTENER_PID}" ]]; then
        kill "${LISTENER_PID}" 2>/dev/null || true
    fi
    sudo ip netns del "${NS_SEND}" 2>/dev/null || true
    sudo ip netns del "${NS_TARG}" 2>/dev/null || true
    sudo ip link del "${VETH_SEND}" 2>/dev/null || true
}
trap cleanup EXIT

# 0. Record environment metadata
{
    echo "start_utc=${START_UTC}"
    echo "apt_version=v1.1.1"
    echo "apt_git_commit=${GIT_COMMIT}"
    echo "kernel=$(uname -a)"
    echo "os_release=$(grep '^PRETTY_NAME=' /etc/os-release | cut -d= -f2- | tr -d '\"')"
    echo "iptables_version=$(sudo iptables --version)"
    echo "iptables_restore_version=$(sudo iptables-restore --version)"
    echo "python3_version=$(python3 --version)"
} | tee "${OUT_DIR}/environment_metadata.txt"

# 1. Track 1A — Syntax Validation (iptables-restore --test) on ALL 31 valid scenarios
SYNTAX_CSV="${OUT_DIR}/syntax_validation_results.csv"
SYNTAX_LOG="${OUT_DIR}/syntax_validation_raw.log"
echo "Scenario ID,Exit Code,Syntax Valid,Stderr" > "${SYNTAX_CSV}"

syntax_pass=0
syntax_total=0
for rfile in $(ls "${RULES_DIR}"/*.rules | sort); do
    sid="$(basename "${rfile}" .rules)"
    syntax_total=$((syntax_total + 1))
    err_out="$(sudo iptables-restore --test < "${rfile}" 2>&1)"
    rc=$?
    if [[ ${rc} -eq 0 ]]; then
        syntax_pass=$((syntax_pass + 1))
        status="Yes"
    else
        status="No"
    fi
    clean_err="$(printf '%s' "${err_out}" | tr '\n' ' ' | sed 's/"/""/g')"
    echo "${sid},${rc},${status},\"${clean_err}\"" >> "${SYNTAX_CSV}"
    echo "[SYNTAX] ${sid}: rc=${rc} valid=${status} ${clean_err}" | tee -a "${SYNTAX_LOG}"
done
echo "Syntax Summary: ${syntax_pass}/${syntax_total} passed iptables-restore --test" | tee -a "${SYNTAX_LOG}"

# 2. Track 1B — Live Packet Probes inside Isolated Network Namespaces
PACKET_CSV="${OUT_DIR}/packet_probe_results.csv"
PACKET_LOG="${OUT_DIR}/packet_probe_raw.log"
echo "Scenario ID,Probe ID,Source IP,Dest IP,Port,Expected,Observed,Details,Match" > "${PACKET_CSV}"

setup_namespaces() {
    cleanup
    sudo ip netns add "${NS_SEND}"
    sudo ip netns add "${NS_TARG}"
    sudo ip link add "${VETH_SEND}" type veth peer name "${VETH_TARG}"
    sudo ip link set "${VETH_SEND}" netns "${NS_SEND}"
    sudo ip link set "${VETH_TARG}" netns "${NS_TARG}"

    sudo ip netns exec "${NS_SEND}" ip link set lo up
    sudo ip netns exec "${NS_TARG}" ip link set lo up
    sudo ip netns exec "${NS_SEND}" ip link set "${VETH_SEND}" up
    sudo ip netns exec "${NS_TARG}" ip link set "${VETH_TARG}" up

    # Transit + sender source IPs
    sudo ip netns exec "${NS_SEND}" ip addr add 172.31.250.1/30 dev "${VETH_SEND}"
    sudo ip netns exec "${NS_SEND}" ip addr add 10.0.0.5/32 dev "${VETH_SEND}"
    sudo ip netns exec "${NS_SEND}" ip addr add 203.0.113.5/32 dev "${VETH_SEND}"
    sudo ip netns exec "${NS_SEND}" ip addr add 198.51.100.5/32 dev "${VETH_SEND}"
    sudo ip netns exec "${NS_SEND}" ip addr add 192.168.50.5/32 dev "${VETH_SEND}"

    # Transit + target destination IPs matching APT Resource Registry
    sudo ip netns exec "${NS_TARG}" ip addr add 172.31.250.2/30 dev "${VETH_TARG}"
    sudo ip netns exec "${NS_TARG}" ip addr add 10.0.1.10/32 dev "${VETH_TARG}"
    sudo ip netns exec "${NS_TARG}" ip addr add 10.0.2.10/32 dev "${VETH_TARG}"
    sudo ip netns exec "${NS_TARG}" ip addr add 10.0.3.10/32 dev "${VETH_TARG}"
    sudo ip netns exec "${NS_TARG}" ip addr add 10.0.4.10/32 dev "${VETH_TARG}"
    sudo ip netns exec "${NS_TARG}" ip addr add 10.0.5.10/32 dev "${VETH_TARG}"

    # Static routes between the two isolated namespaces
    sudo ip netns exec "${NS_SEND}" ip route add 10.0.0.0/16 via 172.31.250.2 dev "${VETH_SEND}"
    sudo ip netns exec "${NS_TARG}" ip route add 10.0.0.5/32 via 172.31.250.1 dev "${VETH_TARG}"
    sudo ip netns exec "${NS_TARG}" ip route add 203.0.113.5/32 via 172.31.250.1 dev "${VETH_TARG}"
    sudo ip netns exec "${NS_TARG}" ip route add 198.51.100.5/32 via 172.31.250.1 dev "${VETH_TARG}"
    sudo ip netns exec "${NS_TARG}" ip route add 192.168.50.5/32 via 172.31.250.1 dev "${VETH_TARG}"
}

start_listeners() {
    local dst_ip="$1"
    shift
    local ports_csv="$*"
    sudo ip netns exec "${NS_TARG}" python3 -c "
import socket, threading, sys
ip = sys.argv[1]
ports = [int(p) for p in sys.argv[2:]]
socks = []
def serve(s):
    while True:
        try:
            conn, _ = s.accept()
            conn.sendall(b'OK')
            conn.close()
        except Exception:
            break
for p in ports:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((ip, p))
    s.listen(5)
    socks.append(s)
    threading.Thread(target=serve, args=(s,), daemon=True).start()
import time
time.sleep(60)
" "${dst_ip}" ${ports_csv} &
    LISTENER_PID=$!
    sleep 0.6
}

stop_listeners() {
    if [[ -n "${LISTENER_PID}" ]]; then
        sudo kill "${LISTENER_PID}" 2>/dev/null || true
        wait "${LISTENER_PID}" 2>/dev/null || true
        LISTENER_PID=""
    fi
}

run_probe() {
    local sid="$1" pid="$2" src="$3" dst="$4" port="$5" expected="$6"
    local res
    res="$(sudo ip netns exec "${NS_SEND}" python3 -c "
import socket, sys
src, dst, port = sys.argv[1], sys.argv[2], int(sys.argv[3])
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.settimeout(2.0)
s.bind((src, 0))
try:
    s.connect((dst, port))
    data = s.recv(16)
    print('ACCEPT|connected:' + data.decode('ascii', 'ignore'))
except socket.timeout:
    print('DROP|timeout')
except Exception as e:
    print('ERROR|' + type(e).__name__ + ':' + str(e))
finally:
    s.close()
" "${src}" "${dst}" "${port}")"
    local obs="${res%%|*}"
    local det="${res#*|}"
    local match="No"
    if [[ "${obs}" == "${expected}" ]]; then match="Yes"; fi
    echo "${sid},${pid},${src},${dst},${port},${expected},${obs},\"${det}\",${match}" >> "${PACKET_CSV}"
    echo "[PROBE] ${sid} ${pid}: ${src} -> ${dst}:${port} | Expected=${expected} | Observed=${obs} (${det}) | Match=${match}" | tee -a "${PACKET_LOG}"
}

run_scenario_probes() {
    local sid="$1" dst_ip="$2" ports="$3"
    shift 3
    echo "=== Loading ${sid}.rules into isolated namespace ${NS_TARG} ===" | tee -a "${PACKET_LOG}"
    sudo ip netns exec "${NS_TARG}" iptables-restore < "${RULES_DIR}/${sid}.rules"
    start_listeners "${dst_ip}" ${ports}
    while [[ $# -gt 0 ]]; do
        IFS='|' read -r pid src dst port exp <<< "$1"
        run_probe "${sid}" "${pid}" "${src}" "${dst}" "${port}" "${exp}"
        shift
    done
    stop_listeners
    {
        echo "--- iptables -L INPUT -v -n --line-numbers (${sid}) ---"
        sudo ip netns exec "${NS_TARG}" iptables -L INPUT -v -n --line-numbers
    } | tee -a "${OUT_DIR}/iptables_counters_${sid}.txt" >> "${PACKET_LOG}"
}

setup_namespaces

# Scenario NET-01: allow 203.0.113.0/24 & 198.51.100.0/24 -> 10.0.3.0/24:443
run_scenario_probes "NET-01" "10.0.3.10" "443 8080" \
    "NET01-A1|203.0.113.5|10.0.3.10|443|ACCEPT" \
    "NET01-A2|198.51.100.5|10.0.3.10|443|ACCEPT" \
    "NET01-B1|192.168.50.5|10.0.3.10|443|DROP" \
    "NET01-B2|203.0.113.5|10.0.3.10|8080|DROP"

# Scenario IAM-01: allow 10.0.0.0/8 -> 10.0.1.0/24:3306
run_scenario_probes "IAM-01" "10.0.1.10" "3306 8080" \
    "IAM01-A1|10.0.0.5|10.0.1.10|3306|ACCEPT" \
    "IAM01-B1|203.0.113.5|10.0.1.10|3306|DROP" \
    "IAM01-B2|10.0.0.5|10.0.1.10|8080|DROP"

# Scenario DAT-01: allow any -> 10.0.4.0/24:443 (ACCEPT before DROP), drop other ports
run_scenario_probes "DAT-01" "10.0.4.10" "443 8443" \
    "DAT01-A1|10.0.0.5|10.0.4.10|443|ACCEPT" \
    "DAT01-B1|10.0.0.5|10.0.4.10|8443|DROP"

# Scenario DAT-02: deny any -> 10.0.5.0/24:443 (explicit DROP)
run_scenario_probes "DAT-02" "10.0.5.10" "443" \
    "DAT02-B1|10.0.0.5|10.0.5.10|443|DROP"

cleanup
END_UTC="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
echo "end_utc=${END_UTC}" >> "${OUT_DIR}/environment_metadata.txt"
echo "remaining_namespaces=$(sudo ip netns list | wc -l)" >> "${OUT_DIR}/environment_metadata.txt"
echo "DONE — Results saved in ${OUT_DIR}"
