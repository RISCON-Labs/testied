#!/usr/bin/env bash
# Provision Cloudflare D1 database, migrations, Email Routing, and runtime secrets for the Testied Closed Loop (Rev 2).
# Run ONLY after Rev 2 hostile re-audit passes and 대표님 explicitly authorizes deployment.
set -euo pipefail
umask 077

SITE_DIR="$(cd "$(dirname "$0")/.." && pwd)"
cd "$SITE_DIR"

store_keychain_secret() {
  local service="$1"
  local account="$2"
  local secret_value="$3"
  # Pass secret via stdin to `security -i` so it NEVER appears on command-line argv (`ps`).
  printf 'add-generic-password -U -s "%s" -a "%s" -w "%s"\n' "$service" "$account" "$secret_value" | security -i >/dev/null
}

echo "1) Creating Cloudflare D1 database 'testied-closed-loop' (if not created)..."
npx wrangler d1 create testied-closed-loop || true

echo "2) Ensure wrangler.json d1_databases[0].database_id is set to the created UUID, then press Enter (or abort with Ctrl-C)."
read -r _

echo "3) Applying D1 migration 0001_closed_loop.sql remotely..."
npx wrangler d1 execute testied-closed-loop --remote --file=migrations/0001_closed_loop.sql

echo "4) Generating 32-byte CSPRNG TESTIED_LOOP_SECRET into macOS Keychain (via stdin, zero argv leak) and Cloudflare Worker secret..."
LOOP_SECRET="$(openssl rand -hex 32)"
store_keychain_secret "testied-closed-loop" "TESTIED_LOOP_SECRET" "$LOOP_SECRET"
printf "%s" "$LOOP_SECRET" | npx wrangler secret put TESTIED_LOOP_SECRET
unset LOOP_SECRET

echo "5) Optional: configure Cloudflare Email Routing custom addresses -> Worker 'testied':"
echo "   - testied-verify@risconlabs.com  -> Worker 'testied'"
echo "   - testied-endorse@risconlabs.com -> Worker 'testied'"
echo "   (Required for DKIM/DMARC bh= institutional email verification.)"

echo "6) Optional: when enabling external grant webhook dispatch, set BOTH URL and >=32-char HMAC secret:"
echo "   WEBHOOK_SECRET=\"\$(openssl rand -hex 32)\""
echo "   printf 'add-generic-password -U -s testied-closed-loop -a COMPUTE_GRANT_WEBHOOK_SECRET -w \"%s\"\\n' \"\$WEBHOOK_SECRET\" | security -i"
echo "   printf \"%s\" \"\$WEBHOOK_SECRET\" | npx wrangler secret put COMPUTE_GRANT_WEBHOOK_SECRET"
echo "   unset WEBHOOK_SECRET"

echo "7) Optional: install daily 09:05 KST LaunchAgent for zero-intervention Sillok sealing & grant packets:"
echo "   mkdir -p ~/.local/share/testied-closed-loop/state ~/Library/Logs/testied-closed-loop"
echo "   install -m 700 tools/run_closed_loop_tick.sh ~/.local/share/testied-closed-loop/run-tick.sh"
echo "   install -m 700 tools/closed_loop_orchestrator.py ~/.local/share/testied-closed-loop/closed_loop_orchestrator.py"
echo "   cp tools/com.risconlabs.testied-loop.plist ~/Library/LaunchAgents/com.risconlabs.testied-closed-loop.plist"
echo "   launchctl bootout gui/\$(id -u) ~/Library/LaunchAgents/com.risconlabs.testied-closed-loop.plist 2>/dev/null || true"
echo "   launchctl bootstrap gui/\$(id -u) ~/Library/LaunchAgents/com.risconlabs.testied-closed-loop.plist"

echo "8) Run pre-deploy verification before 'npx wrangler deploy':"
echo "   node tools/check_site.mjs && node --test tests/ && python3 -m unittest tests/test_closed_loop_orchestrator.py"
