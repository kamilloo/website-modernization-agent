# M08-B-04 second guided pilot investigation

The project owner accepted this investigation within its verified offline scope and authorized the continuation implementation for independent review.

The second pilot passed the first pilot’s DNS-only alias check in the reference lane. It later timed out while opening the direct HTTPS connection for the alternate approved hostname in the same case. The saved evidence narrows the failure to TCP connection setup or the TLS handshake. It does not identify which call raised `TimeoutError` or establish the underlying cause.

## What ran

| Case | Reference | WMA |
| --- | --- | --- |
| M08-R001 | Worker exited 0 and wrote its summary. The batch stopped before operator adjudication and sealing. | No approval or execution |
| M08-R002 | Worker exited 1 after the timeout. The earlier DNS, TLS and HTTP observations remain in custody. | No approval or execution |
| M08-R003 | No worker start or reference claim. The previous case stopped the batch. | No approval or execution |

The batch has a consumed attempt and a durable stop. It has no reference seal, scoring handoff or scored cases. The three selected cases remain the coverage denominator.

## Where the timeout occurred

M08-R002 completed the DNS inventory pass. Observations 0015–0022 show that HTTP on the initial approved hostname redirected to HTTPS on that hostname, which presented a verified certificate and returned HTTP 200 with a retained HTML capture. Observations 0025–0036 show that HTTP on the alternate approved hostname redirected through the initial hostname and reached the same approved HTTPS origin, again with a verified certificate and HTTP 200. Neither HTTPS response exercised the alternate hostname’s own HTTPS service.

The required direct HTTPS root observation for the alternate hostname followed. The last two records, 0037 and 0038, contain an A answer and AAAA NODATA for that hostname. The saved pair passes the reference address-proof logic offline and selects a permitted IPv4 address. The lane logged `TimeoutError` about five seconds after the last DNS record, consistent with the instrument’s five-second per-operation cap. The worker exited after about 17 seconds, inside its 300-second budget and the approved window.

The direct HTTPS path next calls `tcp.connect((address, 443))` and then performs a TLS handshake through `wrap_socket`. It journals verified TLS before sending the HTTP GET. There is no subsequent TLS or HTTP entry and the CLI logged only the exception class. That places the observed failure before the HTTP GET and excludes an HTTP header or body read from the supported explanations. The five-second interval fits either TCP connect or TLS handshake, so the exact call cannot be recovered from these artifacts. [Reference exchange and journal order](../../evaluations/guided/reference.py#L230) · [CLI exception handling](../../evaluations/guided_evaluation.py#L108)

## Alias correction and cause

Observation 0010 contains the same one-hop CNAME target that stopped the first pilot. The second pilot’s approved reference plan lists it as DNS-only and its approved WMA plan carries the corresponding A, AAAA and CNAME permissions. The second reference worker passed the inventory check and used the alias in subsequent dual-family address proof for the initial hostname. Its two verified HTTPS responses were bound to that original hostname. The final DNS pair for the alternate hostname contains no CNAME. This confirms the correction in the live reference lane for this observation. WMA never ran. [First-pilot investigation](m08-b04-pilot-investigation.md) · [Accepted DNS-only alias scope](m08-b04-dns-only-aliases.md)

The observed symptom is a pre-HTTP transport timeout on one approved HTTPS origin. Ordinary unavailability of that specific service is plausible. A transient failure along the route, at ingress, or in shared collection infrastructure remains possible. The working initial HTTPS origin, successful alternate HTTP redirect and earlier completed case weigh against a site-wide or batch-wide outage. They cannot establish where the timeout originated. There is no affirmative evidence that alias handling, proof calculation or another implementation defect caused the timeout. The confirmed implementation gap is diagnostic: the worker discarded the operation and timeout context.

## Diagnostic adequacy and custody

The lane start, claim, journal, exit and log associate the symptom with M08-R002 and establish the last completed stage. They cannot establish that the failure was safe to isolate. The first pilot’s policy stop exited 3 and the second pilot’s `TimeoutError` exited 1, but both produced the same batch reason, `reference lane stopped`. The supervisor maps nonzero exits, cancellation and deadline paths to a generic stop outcome. An exit code or a missing exit record cannot tell the orchestrator whether it may continue safely. [Supervisor outcomes](../../evaluations/guided/supervisor.py#L104) · [Workflow stop handling](../../evaluations/guided/workflow.py#L125)

The offline review under the socket guard checked both approvals against their scopes, both sets of plan digests, the reference claims and journal byte bindings, and both retention inventories. Both batches and their consumed approvals remain in their original custody. The report omits private hostnames, addresses, prospect data and raw evidence. The [continuation proposal](m08-b04-case-local-continuation.md) is prospective. All M08 blockers, disabled NASK and registry calls, separate D06 approval, private evidence controls and V0.1 release restrictions remain in force.
