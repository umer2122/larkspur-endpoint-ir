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

if id "$USER" &>/dev/null; then
    usermod -L "$USER"
    if [ $? -eq 0 ]; then
        echo "$(date) lock-linux-account.sh: locked account $USER" >> /var/ossec/logs/active-responses.log
    else
        echo "$(date) lock-linux-account.sh: FAILED to lock $USER" >> /var/ossec/logs/active-responses.log
    fi
else
    echo "$(date) lock-linux-account.sh: user $USER does not exist" >> /var/ossec/logs/active-responses.log
fi
