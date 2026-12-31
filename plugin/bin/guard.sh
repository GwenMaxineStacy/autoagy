#!/bin/sh
# Linux and macOS. Enforce a wall clock deadline on the entire process group,
# including Node startup, blocked stdin, stuck filesystem calls and the reviewer CLI.
unset NODE_OPTIONS NODE_PATH
for node in "$HOME/.local/bin/node" /opt/homebrew/bin/node /usr/local/bin/node /usr/bin/node; do
  [ -x "$node" ] || continue
  deadline=105s
  if [ "${AUTOAGY_REVIEW_DEPTH+x}" = x ]; then deadline=4s; fi
  timeout_bin=
  for bin in /usr/bin/timeout /opt/homebrew/bin/gtimeout /usr/local/bin/gtimeout; do
    if [ -x "$bin" ]; then
      timeout_bin=$bin
      break
    fi
  done
  if [ -n "$timeout_bin" ]; then
    if output=$("$timeout_bin" -s KILL "$deadline" "$node" ./bin/hook.mjs "$1" 2>/dev/null) && [ -n "$output" ]; then
      printf '%s\n' "$output"
      exit 0
    fi
  elif [ -x /usr/bin/perl ]; then
    if output=$(/usr/bin/perl -e '
      my $sec = shift; $sec =~ s/s$//;
      my $pid = fork(); die unless defined $pid;
      if ($pid == 0) { setpgrp(0, 0); exec @ARGV or exit 127; }
      $SIG{ALRM} = sub { kill "KILL", -$pid, $pid; waitpid($pid, 0); exit 137; };
      alarm($sec);
      waitpid($pid, 0);
      alarm(0);
      exit(($? & 127) ? 128 + ($? & 127) : ($? >> 8));
    ' "$deadline" "$node" ./bin/hook.mjs "$1" 2>/dev/null) && [ -n "$output" ]; then
      printf '%s\n' "$output"
      exit 0
    fi
  fi
  break
done
if [ "$1" = invocation ]; then
  printf '%s\n' '{"terminationBehavior":"terminate","injectSteps":[{"errorMessage":{"userMessage":"Automatic review state unavailable."}}]}'
  exit 0
fi
printf '%s\n' '{"decision":"deny","reason":"Automatic review unavailable or past its deadline. Do not bypass the check. Choose a safer alternative or ask for guidance."}'
exit 0
