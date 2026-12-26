#!/bin/sh
# Phase 9b offline regression (no Supabase writes). Live suites excluded: test_supabase, test_api_live,
# test_risk_integration (always runs a live section), --live modes of agent/timeline persistence.
cd "$(dirname "$0")/.."
for f in test_phase9b_api_sql test_feedback_learning test_api_auth test_api_authorization test_api_endpoints \
         test_api_contracts test_risk_scoring test_risk_temporal test_ueba test_behavioral_memory test_semantic_memory \
         test_agents test_agent_consensus test_agent_orchestration test_agent_persistence test_llm_router \
         test_llm_security test_event_store test_timeline_builder test_sequence_patterns test_attack_mapping \
         test_nist_recommendations test_framework_narrative test_timeline_persistence test_input_validation \
         test_tabular_models; do
  start=$(date +%s)
  out=$(venv/Scripts/python.exe scripts/$f.py 2>&1)
  rc=$?
  summary=$(printf '%s\n' "$out" | grep -E "pass /|passed|PASS.*FAIL|Results:|[0-9]+/[0-9]+ (passed|tests)" | tail -2 | tr '\n' ' ')
  echo "$f rc=$rc $(( $(date +%s) - start ))s :: $summary"
  printf '%s\n' "$out" | grep -E "\[FAIL\]|FAILED|Traceback" | head -5
done
