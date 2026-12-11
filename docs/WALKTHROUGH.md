# WICKET 60-Second End-to-End Walkthrough

This walkthrough exercises every security and execution boundary in sequence
using an isolated temporary audit log (`/tmp/wicket_walkthrough_audit.jsonl`)
so `logs/audit.jsonl` stays untouched.

## Prerequisites

    ./scripts/build.sh
    source .venv/bin/activate
    A=/tmp/wicket_walkthrough_audit.jsonl
    rm -f "$A" "$B"

Notes:
- Step 3 executes `dnsx`, which must be installed in `~/go/bin` (check with `python3 -m app.cli doctor`).
- Step 3 also persists the execution into `logs/wicket.db` (gitignored; the second, refused `execute` attempt stores nothing).

## 1. Propose an in-scope passive DNS check (Door 1)

    python3 -m app.cli propose \
        --adapter dnsx \
        --target lab01.example.local \
        --args '{"type":"A"}' \
        --justification "enumerate A records as first passive step" \
        --audit "$A"

Expected: `QUEUED for human approval (risk=low)` with a 64-character SHA-256 task hash.

## 2. Inspect the queue & approve the exact task hash

    python3 -m app.cli tickets --audit "$A"
    python3 -m app.cli approve <first-16-hex-chars> --audit "$A"

## 3. Execute through the sandboxed adapter & verify the single-use seal (Door 2)

    python3 -m app.cli execute <first-16-hex-chars> --audit "$A"

Re-running the exact same approved hash must fail immediately before spawning any process:

    python3 -m app.cli execute <first-16-hex-chars> --audit "$A"

Expected: `error: ticket <hash>... is executed, not approved`.

## 4. Verify fail-closed refusals (scope, policy, disabled tools)

    # Out-of-scope IP -> refused at Rust scope stage
    python3 -m app.cli propose --adapter nmap --target 8.8.8.8 \
        --args '{"ports":"80"}' --justification "scope check" --audit "$A"

    # Denied NSE script argument -> refused at policy stage
    python3 -m app.cli propose --adapter nmap --target 192.168.56.14 \
        --args '{"ports":"80","script":"vuln"}' --justification "policy check" --audit "$A"

    # Unregistered/disabled tool -> refused at policy stage
    python3 -m app.cli propose --adapter sqlmap --target lab01.example.local \
        --args '{}' --justification "disabled tool check" --audit "$A"

## 5. Verify hash-chained audit tamper detection

    python3 -m app.cli audit-verify --audit "$A"

Edit any character inside `"event"` on line 1 of `$A`, then re-run:

    python3 -m app.cli audit-verify --audit "$A"

Expected: `AUDIT CHAIN TAMPERED at seq 1` (and `ApprovalGateway` refuses to start).

## 6. Closed-loop agent resume (`run --continue`)

```bash
B=/tmp/wicket_walkthrough.db
python3 -m app.cli run --goal "resolve lab01.example.local" --engagement walkthrough --audit "$A" --db "$B"
# Approve and execute one queued ticket printed above, then resume:
python3 -m app.cli approve <hash-prefix> --audit "$A"
python3 -m app.cli execute <hash-prefix> --audit "$A" --db "$B"
python3 -m app.cli run --continue --engagement walkthrough --audit "$A" --db "$B"
```

## Cleanup

    rm -f "$A"
