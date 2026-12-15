#!/bin/bash
# check_services.sh — verifie les services du SOC de laboratoire avant la demo
# A copier et lancer SEPAREMENT sur chaque VM concernee (sonde, wazuh manager, splunk/grafana).
# Usage : bash check_services.sh

GREEN="\033[1;32m"; RED="\033[1;31m"; YELLOW="\033[1;33m"; NC="\033[0m"
ok=0; fail=0

check_service() {
    local name="$1"
    if systemctl is-active --quiet "$name" 2>/dev/null; then
        echo -e "  [${GREEN}OK${NC}]   $name actif"
        ok=$((ok+1))
    else
        echo -e "  [${RED}FAIL${NC}] $name INACTIF"
        fail=$((fail+1))
    fi
}

check_port() {
    local port="$1" desc="$2"
    if ss -ltn 2>/dev/null | grep -q ":$port "; then
        echo -e "  [${GREEN}OK${NC}]   port $port ($desc) en ecoute"
        ok=$((ok+1))
    else
        echo -e "  [${RED}FAIL${NC}] port $port ($desc) ferme"
        fail=$((fail+1))
    fi
}

echo "=============================================="
echo " Verification des services - $(hostname) - $(date '+%H:%M:%S')"
echo "=============================================="

echo
echo "--- Horloge (chrony) ---"
check_service chrony
if command -v chronyc >/dev/null 2>&1; then
    chronyc tracking 2>/dev/null | grep -E "Leap status|System time" | sed 's/^/  /'
fi

echo
echo "--- NIDS (sonde : Suricata, Zeek, forwarder) ---"
if systemctl list-unit-files 2>/dev/null | grep -q suricata; then
    check_service suricata
    [ -f /var/log/suricata/eve.json ] && echo -e "  [${GREEN}OK${NC}]   eve.json present ($(wc -l < /var/log/suricata/eve.json 2>/dev/null) lignes)"
fi
if command -v zeekctl >/dev/null 2>&1; then
    st=$(sudo zeekctl status 2>/dev/null | grep -c running)
    if [ "$st" -gt 0 ]; then echo -e "  [${GREEN}OK${NC}]   zeek : $st processus 'running'"; ok=$((ok+1))
    else echo -e "  [${RED}FAIL${NC}] zeek : aucun processus actif"; fail=$((fail+1)); fi
fi
check_service SplunkForwarder

echo
echo "--- HIDS (Wazuh Manager) ---"
if systemctl list-unit-files 2>/dev/null | grep -q wazuh-manager; then
    check_service wazuh-manager
    if [ -x /var/ossec/bin/agent_control ]; then
        echo "  Agents enroles :"
        sudo /var/ossec/bin/agent_control -l 2>/dev/null | sed 's/^/    /'
    fi
fi
if systemctl list-unit-files 2>/dev/null | grep -q wazuh-agent; then
    check_service wazuh-agent
fi

echo
echo "--- SIEM (Splunk) ---"
if [ -x /opt/splunk/bin/splunk ]; then
    sudo /opt/splunk/bin/splunk status 2>/dev/null | sed 's/^/  /'
    check_port 8000 "Splunk Web"
    check_port 9997 "Splunk receiving"
    check_port 8089 "Splunk REST API"
fi

echo
echo "--- Grafana ---"
check_service grafana-server
check_port 3000 "Grafana Web"

echo
echo "=============================================="
if [ "$fail" -eq 0 ]; then
    echo -e "${GREEN}Tout est pret : $ok verifications OK, 0 echec.${NC}"
else
    echo -e "${YELLOW}$ok OK, ${RED}$fail echec(s)${NC}${YELLOW}. Corrige avant de commencer la demo.${NC}"
fi
echo "=============================================="
