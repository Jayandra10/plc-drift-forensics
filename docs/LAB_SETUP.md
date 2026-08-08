# Isolated lab setup

## Safety prerequisites

> Never point ICSpector or this wrapper at equipment you do not own and control. Never connect the
> lab control network to a production control network. The allowlist is a final guardrail, not a
> substitute for authorization, isolation, and a reviewed change plan.

Use a dedicated host-only switch or VLAN with no routed path to production, the Internet, building
automation, or campus operations. Disable wireless bridging and Internet Connection Sharing.
Document the test subnet, controller address, operator, maintenance window, and physical owner.
Take a backup through the vendor IDE before the exercise, and have a physical stop procedure.

## CODESYS-oriented testbed

1. Obtain the CODESYS Development System from the vendor's official distribution channel and
   verify its publisher/signature. Record the installed version.
2. Install an authorized CODESYS Control runtime on a dedicated Windows host or supported Raspberry
   Pi. Follow the vendor's licensing and hardening guidance. Do not expose it beyond the isolated
   segment.
3. Assign static lab addresses. Put the exact controller address in `ips.csv` and use the smallest
   practical CIDR in the capture allowlist.
4. In the IDE, create a small tank-level and pump-speed project. A useful baseline has a cyclic
   `MainControl` program calling level scaling, pump control, alarm, safety-interlock, and diagnostic
   function blocks. Record authors, versions, task intervals, priority, watchdog, and download time.
5. Download the baseline manually from the vendor IDE. This toolkit does not and must not perform
   the download or any modification.

The same discipline applies to Siemens or Rockwell lab controllers: use the vendor engineering
environment, retain the approved baseline, and keep all protocol interaction inside ICSpector.

## Capture workflow

1. Install Microsoft ICSpector separately and validate its command line on the isolated testbed.
2. Copy the relevant adapter mapping YAML and reconcile it with retained ICSpector output. Preserve
   raw evidence; do not edit the original capture directory.
3. Create the case and a capture YAML as shown in the README.
4. Run `drift capture --config capture.yaml --case <case-id>`. Confirm the exact logged command,
   target, exit status, raw-bundle hash, adapter warnings, and normalized integrity result.
5. During an approved maintenance window, make one benign, clearly labeled edit by hand in the
   vendor IDE. Record the ticket, operator, before/after source, and download event.
6. Capture again, compare the two snapshot IDs, render the report, and reconcile findings with the
   maintenance record.

Failed and timed-out attempts remain in `<case>/failed/`; they are part of the investigation log.

