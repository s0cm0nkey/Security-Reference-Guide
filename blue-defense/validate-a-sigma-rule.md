---
description: Replay synthetic events against a Sigma rule and assert the exact expected match with RSigma.
---

# Validate a Sigma Rule

Use this check when you want to confirm a Sigma rule’s matching logic before you translate or tune it. The fixture uses four synthetic Windows process events and runs locally. Install [RSigma](https://rsigma.io/getting-started/installation/) and [jq](https://jqlang.org/download/), then work in an empty directory. This example was tested with RSigma 0.31.0.

## Create the rule and event fixture

Save this as `rule.yml`. The rule requires a process creation event, a specific executable suffix, and a marker in the command line.

```yaml
title: Matches the Synthetic Process Fixture
id: 4dba13a1-70a2-4576-8447-93ef46bd5eaa
status: test
description: Exercises Sigma field, suffix, and substring matching on synthetic events.
author: Security Reference Guide
logsource:
  category: process_creation
  product: windows
detection:
  selection:
    EventID: 1
    Image|endswith: '\rsigma-fixture.exe'
    CommandLine|contains: REVIEW_FIXTURE
  condition: selection
level: low
```

Save the next block as `events.ndjson`, with one JSON object per line. `FixtureID` identifies each test case in the output. The rule evaluates the other three fields.

```jsonl
{"FixtureID":"match","EventID":1,"Image":"C:\\Fixture\\rsigma-fixture.exe","CommandLine":"rsigma-fixture.exe REVIEW_FIXTURE"}
{"FixtureID":"wrong-event-type","EventID":2,"Image":"C:\\Fixture\\rsigma-fixture.exe","CommandLine":"rsigma-fixture.exe REVIEW_FIXTURE"}
{"FixtureID":"wrong-image","EventID":1,"Image":"C:\\Fixture\\other.exe","CommandLine":"other.exe REVIEW_FIXTURE"}
{"FixtureID":"missing-marker","EventID":1,"Image":"C:\\Fixture\\rsigma-fixture.exe","CommandLine":"rsigma-fixture.exe ordinary-argument"}
```

## Validate and replay

```sh
rsigma rule validate rule.yml &&
  rsigma engine eval --rules rule.yml --event @events.ndjson --include-event \
    --output-format ndjson > matches.ndjson &&
  jq -es 'map([.rule_id, .event.FixtureID]) == [["4dba13a1-70a2-4576-8447-93ef46bd5eaa", "match"]]' matches.ndjson
```

RSigma should report `Processed 4 events, 1 matches.` The assertion prints `true` only when the expected rule fires exactly once on the `match` event. A missing match, a match on a negative case, or an extra result fails the assertion. Use `rule validate` before replay because `engine eval` can continue after warning about an invalid rule.

## Apply the check to your data

When you move to your own logs, inspect the event schema and confirm that your field mappings match what the rule expects. Add negative examples from normal activity and verify the translated rule in your target SIEM before deployment. The fixture establishes matching behavior for the four supplied events. [RSigma evaluation guide](https://rsigma.io/guide/evaluating-rules/) · [Processing pipelines](https://rsigma.io/guide/processing-pipelines/)
