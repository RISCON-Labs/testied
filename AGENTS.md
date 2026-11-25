# Testied site: agent instructions

- Answer the owner in Korean and call them "대표님".
- This is a one-person orchestration project. Never conclude that something is limited because there are no people; finish the work yourself, and escalate only fatal errors, principle changes, large spending and irreversible external actions.
- **Read `handoff/HANDOFF.md` first.** It holds the current goal, verified facts, what has been deployed and the remaining plan.
- Deploy only when 대표님 explicitly says to (배포/Deploy). Before deploying, run `node tools/check_site.mjs` and `node --test tests/`, and pass the cross-review gate (`cross-review --root .`). After deploying, compare the live URLs with the local files.
- Do not edit `/Volumes/Dionyas/RE/worldlabs_bci_rea/prod_engine/` (another project owns it). Do not open secret files (.env, private keys); scripts read keys at run time.
- Use clinical and hospital vocabulary for all copy. The clients are hospitals, not patients or the public.
- `handoff/` and this file sit outside `public/`, so they are never deployed.
