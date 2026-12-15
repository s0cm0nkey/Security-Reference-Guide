---
description: Evaluating log source quality and visibility coverage
---

# Log Source Evaluation

Not all log sources are equal. Evaluation should answer whether a source is present, parsed, complete, timely, attributable, and useful for detections and investigations.

## What to Evaluate

* **Coverage** - Which systems, users, services, and environments produce the log?
* **Completeness** - Does the log contain the fields needed for the use case?
* **Fidelity** - Does the source report accurately enough to trust?
* **Timeliness** - How quickly does the event arrive?
* **Attribution** - Can the event be tied to a user, host, process, asset, or service?
* **Normalization** - Are fields mapped into the expected schema?
* **Retention** - Is the data stored long enough for investigations?
* **Cost** - Does the value justify ingestion, storage, and analyst time?

Trace a known event from its source record to the collected payload and the exact fields the rule evaluates. The [Validate Detection Telemetry](validate-detection-telemetry.md) exercise shows the evidence to check at each stage when an expected match is missing.

## Standards and Schemas

* Splunk Common Information Model (CIM)
* Elastic Common Schema (ECS)
* [Open Cybersecurity Schema Framework (OCSF) Schema Browser](https://schema.ocsf.io/) - Inspect event classes and attributes when mapping a log source into a common schema.
* OSSEM Data Model

## DeTTECT

[DeTTECT](https://github.com/rabobank-cdc/DeTTECT) helps teams score and compare data-source quality, visibility coverage, detection coverage, and threat actor behaviors against ATT&CK.

DeTTECT resources:

* [Getting Started](https://github.com/rabobank-cdc/DeTTECT/wiki/Getting-started)
* [DeTTECT presentation](https://www.youtube.com/watch?v=_kWpekkhomU)
* [DeTTECT video guide](https://www.youtube.com/watch?v=EXnutTLKS5o)
* [Mapping your Blue Team to MITRE ATT&CK](https://www.mbsecure.nl/blog/2019/5/dettact-mapping-your-blue-team-to-mitre-attack)
* [dettectinator](https://github.com/siriussecurity/dettectinator) - Python library for DeTTECT YAML files.
  * [NVISO: Automate Your Detection Coverage with dettectinator](https://blog.nviso.eu/2023/01/04/dettct-automate-your-detection-coverage-with-dettectinator/)

## ATT&CK Data Mapping

Start with a [Detection Strategy](https://attack.mitre.org/detectionstrategies/) and pick an [Analytic](https://attack.mitre.org/analytics/) that applies to your platform. Use its [Data Components](https://attack.mitre.org/datacomponents/) to identify the events and fields to validate. Record which assets send those events, whether the parser preserves the needed fields, and what happens when you test the analytic.

MITRE [deprecated the Data Sources catalog in ATT&CK v18](https://attack.mitre.org/datasources/). The following references provide context for older mappings and event models.

* [ATTACKdatamap](https://github.com/olafhartong/ATTACKdatamap) - Olaf Hartong's event-level data-source assessment project for ATT&CK coverage.
* [Assess your data potential with ATT&CK Datamap](https://medium.com/@olafhartong/assess-your-data-potential-with-att-ck-datamap-f44884cfed11)
* [OSSEM-DM](https://github.com/OTRF/OSSEM-DM)

Windows Event ID to ATT&CK mappings and Malware Archaeology cheat sheets are maintained with terminology and mapping references.

{% content-ref url="../blue-defense/terminology-and-mapping.md" %}
[terminology-and-mapping.md](../blue-defense/terminology-and-mapping.md)
{% endcontent-ref %}

## Related Pages

For detection engineering and event analysis:

{% content-ref url="../blue-defense/event-detection/" %}
[event-detection](../blue-defense/event-detection/)
{% endcontent-ref %}

{% content-ref url="../blue-defense/event-and-log-analysis.md" %}
[event-and-log-analysis.md](../blue-defense/event-and-log-analysis.md)
{% endcontent-ref %}

For selecting collection priorities:

{% content-ref url="how-to-log.md" %}
[how-to-log.md](how-to-log.md)
{% endcontent-ref %}

## Legacy References

The older September 2018 Windows ATT&CK logging cheat sheet is a historical reference. Prefer maintained ATT&CK mappings and Malware Archaeology resources for current work.

{% embed url="https://static1.squarespace.com/static/552092d5e4b0661088167e5c/t/5b8f091c0ebbe8644d3a886c/1536100639356/Windows+ATT%26CK_Logging+Cheat+Sheet_ver_Sept_2018.pdf" %}

## Reference

* [OpenTelemetry semantic conventions for logs](https://opentelemetry.io/docs/specs/semconv/general/logs/) - Defines standard attributes for representing logs consistently across OpenTelemetry sources.
