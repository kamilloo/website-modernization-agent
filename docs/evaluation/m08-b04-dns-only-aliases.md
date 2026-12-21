# M08-B-04 guided DNS-only aliases

The project owner accepted the [first-pilot investigation](m08-b04-pilot-investigation.md) within its verified scope. The first attempt stopped on a one-hop DNS alias outside its exact approval. This change lets the operator propose DNS-only aliases for an individual case during the existing scope review. The case-local continuation proposal remains separate. A lane stop still closes the guided batch.

## What the approval covers

The offline `--dns-aliases` option reads an owner-only file for a fresh proposal. It accepts at most eight distinct canonical names per selected case, excludes planned query names and the disabled registry endpoint, and records the names in the reference plan and exact `A`, `AAAA` and `CNAME` name/type pairs in the WMA plan. The display identifies these names separately from the web hosts. The batch approval binds both plan digests. Scope checking verifies that the two plans have the same native web and DNS scope and agree on the DNS-only additions. It rejects attempts to move an alias into the reference inventory question list.

The reference instrument recognizes the aliases in replies to its existing approved questions. WMA uses the existing restricted collection scope and native resolver checks. Native T02 still generates the same inventory questions. Neither lane sends a new query as a result of discovering an alias, and both reject an unapproved hop. The HTTP origin and redirect allowlists, HTTP Host and TLS SNI and certificate identity remain bound to the original approved hostname. Fresh consistent address proof, public-address validation, peer verification, budgets, pacing, single-use approvals and durable stops still apply. The packaged runtime and its accepted implementation and policy pins are unchanged. The guided source and procedure digests bind the change in each new proposal. [Guided procedure](m08-guided-procedure.md#dns-only-aliases)

## Private preparation

The owner-only proposal was derived from the saved DNS reply cited in the investigation. Offline checks verified the approval-to-scope, scope-to-plan, claim and raw journal bindings. Only the affected case received an alias. Both plans and the displayed digest were verified, with the original web origins and native DNS questions preserved. Every file digest in the original batch matched before and after preparation. The new proposal has empty execution ledgers and no approvals or claims. Private alias values, prospect identities and raw artifacts remain outside Git.

## Verification

Socket-guarded synthetic regressions exercise approved aliases in both lanes, an unapproved alias, prohibited terminal addresses, plan tampering and rejected redirects to an approved DNS alias. The WMA cases run through native T02 and the ordinary collection adapter with fake DNS exchanges and target sockets. The reference cases use synthetic wire replies and sockets and check that the original HTTP Host is retained. Collection preserved all 1,038 baseline scenario IDs and added nine regressions.

Locked sync, Ruff, mypy, guarded CLI smoke checks and the isolated hash-checked wheel smoke checks passed. The built wheel matched the accepted activation wheel byte for byte and passed the installed runtime acceptance gate. The D06 dry run reported zero transactions.

All M08 validation blockers, CR-M06-008, CR-M05-011, disabled NASK and registry calls, private-data and retention controls, separate D06 approval, and V0.1 release restrictions remain in force. No live requests or batch approvals were part of the change.
