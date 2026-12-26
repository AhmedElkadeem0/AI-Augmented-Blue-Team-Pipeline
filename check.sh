#!/bin/sh
# Runs every test, the evaluation and the demo in parallel. Fails if any of them fails.
cd "$(dirname "$0")" || exit 1
export OMP_NUM_THREADS=1
mkdir -p out/logs; pids=""
go() { name=$1; shift; "$@" > "out/logs/$name.log" 2>&1 & pids="$pids $!:$name"; }
go unit python3 -m unittest tests.test_normalize tests.test_soar
go api python3 -m unittest tests.test_api
go pipeline python3 -m unittest tests.test_pipeline
go evaluate python3 -m blue.evaluate
go evaluate_slow python3 -m blue.evaluate_slow
go evaluate_recorded python3 -m blue.evaluate_recorded
go recorded python3 -m unittest tests.test_recorded
go slow python3 -m unittest tests.test_slow
go store python3 -m unittest tests.test_store
go patch python3 -m unittest tests.test_patch
go hosts python3 -m unittest tests.test_hosts
go narrate python3 -m unittest tests.test_narrate
go responder python3 -m unittest tests.test_responder
go timeline python3 -m unittest tests.test_timeline
go quality python3 -m unittest tests.test_quality
go history python3 -m unittest tests.test_history
go analysts python3 -m unittest tests.test_analysts
go syslog python3 -m unittest tests.test_syslog
go demo python3 -m blue.demo
bad=0
for p in $pids; do if wait "${p%%:*}"; then echo "PASS ${p#*:}"; else echo "FAIL ${p#*:} (out/logs/${p#*:}.log)"; bad=1; fi; done
git diff --quiet -- data/evaluation.json data/evaluation_slow.json data/evaluation_recorded.json 2>/dev/null || echo "NOTE: the measured figures in data/ changed. Review and commit them; the screen shows them."
exit $bad
