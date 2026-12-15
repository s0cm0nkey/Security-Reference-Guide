---
description: Match a lockfile to a specific advisory, use deployment evidence to prioritize it, and verify the patched version against the same advisory.
---

# Prioritize a Vulnerable Dependency

Use this workflow to turn a dependency finding into a decision about a specific deployment. The sample uses a synthetic npm lockfile and one real advisory. It was tested with [OSV-Scanner 2.7.1](https://github.com/google/osv-scanner/releases/tag/v2.7.1) and `jq`. Scan only the supplied lockfiles. OSV’s online matcher receives package identifiers and versions. The example requires no package installation or execution. [OSV-Scanner usage](https://google.github.io/osv-scanner/usage/)

## Match the package to an advisory

In an empty working directory, create the two lockfiles. The GitHub advisory lists npm `lodash` versions below `4.17.21` as affected by `GHSA-35jh-r3h4-6jhm` (`CVE-2021-23337`). The second lockfile uses the first patched version for that advisory as a control. [Reviewed GitHub advisory](https://github.com/advisories/GHSA-35jh-r3h4-6jhm)

```bash
mkdir -p before after &&
  jq -n --arg version '4.17.20' '{
    name: "dependency-fixture",
    version: "1.0.0",
    lockfileVersion: 3,
    packages: {
      "": {name: "dependency-fixture", version: "1.0.0", dependencies: {lodash: $version}},
      "node_modules/lodash": {version: $version}
    }
  }' > before/package-lock.json &&
  jq '.packages[""].dependencies.lodash = "4.17.21" |
      .packages["node_modules/lodash"].version = "4.17.21"' \
    before/package-lock.json > after/package-lock.json
```

Scan both lockfiles and verify the inventory and advisory match. OSV-Scanner can return `1` for findings, so inspect the JSON for the specific advisory in both reports.

```bash
(
  set -eu
  for stage in before after; do
    status=0
    osv-scanner scan source --lockfile "$stage/package-lock.json" --no-resolve \
      --all-packages --format json > "$stage.json" || status=$?
    case "$status" in
      0|1) ;;
      *) printf 'Scan failed for %s with exit %s\n' "$stage" "$status" >&2; exit "$status" ;;
    esac
  done

  jq -es --arg advisory 'GHSA-35jh-r3h4-6jhm' '
    def lodash:
      [.results[]?.packages[]?
       | select(.package.ecosystem == "npm" and .package.name == "lodash")
       | {version: .package.version,
          matched: any(.vulnerabilities[]?; .id == $advisory or any(.aliases[]?; . == $advisory))}];
    map(lodash) == [
      [{version: "4.17.20", matched: true}],
      [{version: "4.17.21", matched: false}]
    ]
  ' before.json after.json
)
```

Expect `true`. Both reports must contain the expected npm package and version. The advisory should match only the first. The control tests this specific advisory. Read the full reports before choosing a currently supported upgrade version.

## Prioritize with deployment evidence

In a real case, tie the lockfile finding to the artifact that was deployed. Record where the service runs, whether the affected feature can be reached, the impact of compromise, and the evidence for each. Check [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) for known exploitation and [FIRST EPSS](https://www.first.org/epss/using-epss) for an exploitation likelihood estimate. Use those signals with your organization’s remediation policy and the asset’s context.

| Sample deployment evidence | Decision |
| --- | --- |
| Production artifact contains `4.17.20` and a code review shows that the exposed service reaches the affected feature. | Prioritize remediation for the exposed service. Record the deployed artifact, owner, and change target. |
| `4.17.20` is in the repository lockfile and the deployed artifact inventory is unavailable. | Verify deployed presence and reachability before determining the remediation scope. |
| The rebuilt and deployed artifact is independently verified at `4.17.21`, and its scan clears this advisory. | Close this specific finding after verifying the rollout. Review other advisory matches separately. |

The deployment records above are fictional. In production, record the artifact digest or release ID, advisory, decision rationale, owner, and due date. After remediation, rescan the rebuilt artifact or its software inventory and confirm the expected version is deployed. [Asset and Vulnerability Management](vulnerability-management.md#risk-scoring-and-prioritization)
