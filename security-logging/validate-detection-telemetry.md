---
description: Trace one event through collection, parsing, and rule evaluation to distinguish a missing log, a dropped field, and a detection rule miss.
---

# Validate Detection Telemetry

When a known test event fails to match a detection, first find the last stage where you can verify what happened to that event. Use the same record at the source, in the collected raw payload, in the parsed dataset the rule reads, and in the rule result.

## Trace the sample through collection and parsing

Save `rule.yml` and `events.ndjson` from [Validate a Sigma Rule](../blue-defense/validate-a-sigma-rule.md) in an empty working directory. Use the same local tools, `jq` and RSigma. This exercise was tested with jq 1.8.1 and RSigma 0.31.0.

The reference rule expects a Windows process creation event with the fixture image suffix and `REVIEW_FIXTURE` in `CommandLine`. The following commands give four copies of the positive sample distinct `FixtureID` values and keep one benign control. The raw collection omits one record, and parsing removes `CommandLine` from a different record. These files simulate the stages of a pipeline.

```sh
jq -c '
  if .FixtureID == "match" then
    ["healthy", "missing-log", "dropped-field", "rule-miss"][] as $id
    | .FixtureID = $id
    | if $id == "rule-miss" then . else .CommandLine += " LAB_PROFILE" end
  elif .FixtureID == "missing-marker" then .FixtureID = "benign-control"
  else empty end
' events.ndjson > source.ndjson &&
  jq -c 'select(.FixtureID != "missing-log")' source.ndjson > collected.ndjson &&
  jq -c 'if .FixtureID == "dropped-field" then del(.CommandLine) else . end' \
    collected.ndjson > parsed.ndjson
```

Check each stage for the record ID and the field value.

```sh
for stage in source collected parsed; do
  printf '\n%s\n' "$stage"
  jq -r '[.FixtureID, (.CommandLine // "<missing>")] | @tsv' "$stage.ndjson"
done
```

## Compare the reference and candidate rules

The candidate rule requires both `REVIEW_FIXTURE` and `LAB_PROFILE` in the command line. `LAB_PROFILE` is optional for the intended detection. Both rules receive the same four parsed events so you can isolate the effect of the added requirement.

```sh
sed 's/CommandLine|contains: REVIEW_FIXTURE/CommandLine|contains|all: [REVIEW_FIXTURE, LAB_PROFILE]/' \
    rule.yml > candidate.yml &&
  rsigma rule validate rule.yml &&
  rsigma rule validate candidate.yml &&
  rsigma engine eval --rules rule.yml --event @parsed.ndjson --include-event \
    --output-format ndjson > reference-matches.ndjson &&
  rsigma engine eval --rules candidate.yml --event @parsed.ndjson --include-event \
    --output-format ndjson > candidate-matches.ndjson &&
  jq -es 'map(.event.FixtureID) | sort == ["healthy", "rule-miss"]' reference-matches.ndjson &&
  jq -es 'map(.event.FixtureID) == ["healthy"]' candidate-matches.ndjson
```

Both assertions should print `true`. The reference rule should match two events and the candidate should match one. Use the intermediate evidence to explain the other outcomes.

| Fixture | Source and raw collection | Parsed rule input | Conclusion |
| --- | --- | --- | --- |
| `healthy` | Record with `CommandLine` at both stages | Required fields present, both markers present | Both rules match. The positive control exercised the full path. |
| `missing-log` | Record at the source, absent from raw collection | No record | Collection gap between the two observation points. The rule had no event to evaluate. |
| `dropped-field` | Record and `CommandLine` at both stages | Record present, `CommandLine` absent | Parsing or normalization dropped a needed field. Neither rule matches. |
| `rule-miss` | Record and `CommandLine` at both stages | All fields for the intended detection present, with `REVIEW_FIXTURE` | The reference matches and the candidate misses. Its extra `LAB_PROFILE` requirement explains the miss. |
| `benign-control` | Record with `CommandLine` at both stages | Ordinary command line with neither marker | Neither rule matches, as expected. |

## Apply the check to a real pipeline

1. **Verify the source event and search scope.** Capture a known test action, source record ID, host, source channel or dataset, and UTC event time. Check the raw collector or landing dataset using the same identity and scope. Compare event and ingestion times and allow for expected delivery delay. If raw records are unavailable, record that visibility gap before assigning a collection failure. [OpenTelemetry log timestamps](https://opentelemetry.io/docs/specs/otel/logs/data-model/#field-observedtimestamp)
2. **Compare the raw and parsed record.** Check the field path, type, and value the rule actually reads. If it was present in raw data, inspect parsing, schema mapping, and filtering rules in order. If the producer omitted it, check the source policy and expected schema.
3. **Test the exact deployed rule or translated query.** Replay or query the same parsed record with the rule version, data scope, and lookback used at runtime. If the query matches, check rule execution, suppression, and alert delivery separately. Record the original event ID, rule version, and the first stage where the evidence diverges.

For example, a record from `12:00:30Z` that arrives at `12:04:00Z` is already outside a two-minute event-time lookback when it becomes searchable. Finding that record later confirms it arrived. Compare its arrival time with the rule’s actual run windows before attributing the missed alert to rule logic.

The sample exercises record loss, field loss, and matching logic locally. Testing collection, scheduling, and alert delivery in a real environment requires observations from those systems. [Log Source Evaluation](log-source-evaluation.md) · [RSigma evaluation guide](https://rsigma.io/guide/evaluating-rules/) · [Sigma modifiers](https://sigmahq.io/docs/basics/modifiers.html)
