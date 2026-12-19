# Testied Partner Rulepack Authoring & Conformance Guide (`testied-jurisdiction-rulepack/v1`)

Under Testied's Peer-to-Peer Dry-Lab Co-Protocol, RISCON Labs supplies **open schemas, structural skeletons, and conformance tests** — never legal advice or authoritative statutory rulebooks.

Each partner hospital authors, reviews with local counsel/HIM, signs, and owns its jurisdiction rulepack:
1. Required fields: `schema`, `rulepack_id`, `authority_status`, `jurisdiction`, `statute_ref`, `verified_date_utc`, `ownership_boundary` (`PARTNER_OWNED_JURISDICTION_ADAPTER`), `relationship` (`PEER_TO_PEER_CO_PROTOCOL_NOT_VENDOR_CLIENT`), `record_types`, `modes`.
2. Allowed `authority_status` values:
   - `NON_AUTHORITATIVE_REFERENCE` (dry-lab reference templates)
   - `NON_AUTHORITATIVE_SKELETON_PARTNER_MUST_AUTHOR` (empty regional skeleton awaiting hospital policy authoring)
   - `PARTNER_HOSPITAL_SIGNED_POLICY` (institutionally approved & signed rulepack inside partner enclave)
3. Multi-jurisdiction conflict resolution (`INV-12`): when federal, state/provincial, and hospital policy limits coexist, the strictest numeric ceiling (`min(...)`) governs.
4. Run conformance check: `python3 tools/rulepack_conformance.py`.
