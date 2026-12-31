#!/bin/sh
# Linux. Enforce a wall clock deadline on the entire process group, including
# Node startup, blocked stdin, stuck filesystem calls and the reviewer CLI.
unset NODE_OPTIONS NODE_PATH
for node in "$HOME/.local/bin/node" /usr/local/bin/node /usr/bin/node; do
  [ -x "$node" ] || continue
  deadline=105s
  if [ "${AUTOAGY_REVIEW_DEPTH+x}" = x ]; then deadline=4s; fi
  if output=$(/usr/bin/timeout --signal=KILL "$deadline" "$node" ./bin/hook.mjs "$1" 2>/dev/null) && [ -n "$output" ]; then
    printf '%s\n' "$output"
    exit 0
  fi
  break
done
if [ "$1" = invocation ]; then
  printf '%s\n' '{"terminationBehavior":"terminate","injectSteps":[{"errorMessage":{"userMessage":"Automatic review state unavailable."}}]}'
  exit 0
fi
printf '%s\n' '{"decision":"deny","reason":"Automatic review unavailable or past its deadline. Do not bypass the check. Choose a safer alternative or ask for guidance."}'
exit 0
