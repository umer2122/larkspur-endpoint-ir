#!/bin/bash
read INPUT_JSON
USER=$(echo "$INPUT_JSON" | python3 -c "
import sys, json
try:
    data = json.load(sys.stdin)
    args = data.get('parameters', {}).get('extra_args', [])
    print(args[0] if args else '')
except Exception:
    print('')
")

if [ -z "$USER" ]; then
    echo "$(date) unlock-linux-account.sh: no user specified" >> /var/ossec/logs/active-responses.log
    exit 1
fi

if id "$USER" &>/dev/null; then
    usermod -U "$USER"
    echo "$(date) unlock-linux-account.sh: unlocked account $USER" >> /var/ossec/logs/active-responses.log
else
    echo "$(date) unlock-linux-account.sh: user $USER does not exist" >> /var/ossec/logs/active-responses.log
fi
