# M08-B-04 first guided pilot investigation

The reference lane correctly enforced the case's exact DNS scope. The saved reply contained a public-address hosting pattern that the current proposal did not authorize. The same reply would stop WMA T02 under the approved ordinary collection adapter. The batch ended before the reference seal or any WMA authorization.

## What stopped the attempt

The tenth DNS observation for M08-R002 was a matching, untruncated `NOERROR` answer to an approved `IN A` question for the initial `www` hostname. These are the two answer RRsets with the names and address redacted.

```text
<approved www hostname>.  CNAME  <external canonical hostname>.
<external canonical hostname>.  A  <public IPv4 address>
```

The CNAME owner was the exact question name. Its one-hop target belonged to a different registrable domain under the bundled PSL and was absent from both lanes' approved `A` name/type pairs and web host lists. The terminal address was in the answer section and classified as permitted in the offline check. The stop occurred on the alias name/type check, before the reference instrument evaluated that address for use. The packet establishes only the DNS relationship at capture time. Third-party operating rights, a fresh dual-family address proof, TLS identity and peer identity require separate evidence.

The private record locator is M08-R002 reference observation `0010.json` and its matching `0010.raw`. The reference wrote this observation during the DNS inventory pass, before any HTTP/TLS operation for the case. The recorded lane exit is 3 with `address alias is outside scope`. M08-R001 completed the reference worker with exit 0 and a summary. M08-R003 has no reference claim or exit record. No case has a WMA approval or WMA intake files. The batch has a durable attempt claim and stop record, with no reference seal or scoring handoff. M08-R001's retained observations therefore do not constitute a completed guided evaluation.

## Policy and WMA consistency

- **Reference.** The broad public DNS policy is implemented here through an exact approved resolver, question list and alias scope. `Session._dns` journals the checked response, then requires each address-answer CNAME target to be covered for that query type. The exact plan lacked that entry, so the stop is correct even with a permitted terminal IPv4 address in the same reply. [Reference instrument](../../evaluations/guided/reference.py) · [Collection scope and limits](m08-b03-policy-traceability.md)
- **WMA T02.** Offline parsing of the saved packet with the T02 resolver's answer parser produced one chained CNAME and one terminal `A` record. The original owner/type is part of native T02's question plan. In the ordinary M08 adapter, the active session passes the parsed alias to `Session.alias`. Applying that actual hook against the saved WMA plan raised `alias_outside_scope`. This is a counterfactual for the equivalent answer because no WMA worker ran. The unrestricted parser can represent the relationship, and the ordinary collection session applies the additional exact-plan constraint. For this `A` answer the reference and WMA decisions agree. WMA also checks aliases appearing in other parsed question types, including dedicated `CNAME` inventory. [T02 resolver](../../src/website_modernization/network/resolver.py) · [Exact-plan hooks](../../src/website_modernization/pilot.py)

## Smallest justified improvement

Make the existing **reviewed DNS-only alias entries** usable in guided preparation. The ordinary collector already admits explicit additional `A`, `AAAA` and `CNAME` name/type pairs for reviewed aliases. For a future batch, allow a case-specific alias supported by eligible prior evidence to be displayed and bound in both lane plans during the existing scope review. Include only the exact names and query types required by the two lanes. Continue to stop on an unlisted hop. No automatic enrollment, discovery of additional targets, broader DNS suffix permission or retry is needed. The saved response can inform a future scope review subject to retention and eligibility.

Keep the alias out of the web host and redirect allowlists. A complete, consistent response chain can supply address evidence for the original approved hostname. Every web connection still requires fresh `A` and `AAAA` proof under the approved resolver, rejects prohibited or ambiguous addresses, and dials a verified numeric address under the existing budgets. Keep actual peer checks, the original HTTP Host and TLS SNI and certificate identity, root-only scope, and the existing stop rules. A DNS-only entry grants no right to send HTTP to the canonical target. [Ordinary collection scope validator](../../src/website_modernization/evaluation_collection.py) · [Destination proof and dial](../../src/website_modernization/network/destination.py)

## Case stops and batch handling

The accepted guided procedure makes a policy stop in any reference worker batch-wide. The runner requires the complete reference pass and a frozen reference seal before WMA starts. The halt of M08-R003 and the absence of WMA execution were therefore correct under this approval. The consumed attempt stays closed. [Guided procedure](m08-guided-procedure.md) · [Batch orchestration](../../evaluations/guided/workflow.py)

An unlisted alias is a case-local coverage exclusion. It need not make independently approved cases ineligible in a future procedure with an explicitly reviewed continuation rule. Any such change should distinguish a verified local scope exclusion from generic exit code 3, quarantine the stopped case and exclude it from WMA, freeze the dispositions of all cases before running WMA for any eligible case, and keep the exclusion visible in coverage denominators. Operator cancellation, expiry, custody or seal failure, peer or public-address failures, and ambiguous stops should still close the batch. Keep continuation out of the alias-entry improvement. The first attempt establishes the need to represent a reviewed DNS alias, while it provides only one observation of the cost of the batch-wide rule.

## Evidence and limits

The offline review matched the installed runtime to the saved scope pins and verified the approval-to-scope, scope-to-plan, reference-claim and DNS journal byte bindings. It used the existing artifacts read-only under the socket guard. The original batch, consumed approval and custody records remain in place. No acquisition, policy or code change, replay scoring, or new approval was performed.

All M08 validation blockers, CR-M06-008, CR-M05-011, disabled NASK and registry calls, private-data and retention controls, separate D06 approval, and V0.1 release restrictions remain in force.
