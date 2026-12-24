#!/bin/bash
# Install rules/soc_lab_rules.xml on the Wazuh server:   sudo bash scripts/install_rules.sh
# Checks the whole rule set first. When the check fails, the previous state comes back and nothing is restarted.
set -e
SOURCE=$(dirname "$0")/../rules/soc_lab_rules.xml
RULES=/var/ossec/etc/rules
if grep -qE 'rule id="(100101|100200)"' $RULES/local_rules.xml; then
    echo "local_rules.xml still holds the first version (100101, 100200): remove those two rules first" >&2; exit 1
fi
OLD=$(mktemp); HAD=no
[ -f $RULES/soc_lab_rules.xml ] && cp -p $RULES/soc_lab_rules.xml "$OLD" && HAD=yes
install -o wazuh -g wazuh -m 660 "$SOURCE" $RULES/soc_lab_rules.xml
# Wazuh only warns about a broken rule, skips it and reports success, so read the warnings too
if ! CHECK=$(/var/ossec/bin/wazuh-analysisd -t 2>&1) || grep -qE "ERROR|CRITICAL|Invalid|ignored" <<< "$CHECK"; then
    echo "$CHECK" >&2
    if [ $HAD = yes ]; then cp -p "$OLD" $RULES/soc_lab_rules.xml; else rm $RULES/soc_lab_rules.xml; fi
    rm -f "$OLD"; echo "check failed: previous rules restored" >&2; exit 1
fi
rm -f "$OLD"
systemctl restart wazuh-manager
for _ in $(seq 30); do [ -S /var/ossec/queue/sockets/logtest ] && break; sleep 2; done
echo "installed; manager $(systemctl is-active wazuh-manager)"
