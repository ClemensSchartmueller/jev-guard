#!/bin/sh
# Hook for .agents/hooks.json: saves each payload to $CAPTURE_DIR and, for
# PreToolUse ("pre"), answers with the decision in $CAPTURE_DIR/decision.
d=${CAPTURE_DIR:?set CAPTURE_DIR}
n=$(date +%s%N)
cat > "$d/$n.$1.json"
dec=$(cat "$d/decision" 2>/dev/null || echo allow)
if [ "$1" = pre ]; then printf '{"decision":"%s","reason":"capture"}' "$dec"; fi
exit 0
