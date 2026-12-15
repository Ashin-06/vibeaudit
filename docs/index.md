# vibeaudit

A static security scanner for AI-built web apps, LLM apps, agents and MCP servers. It runs locally, never executes
the code it scans and sends no telemetry.

```
pip install vibeaudit
vibeaudit scan .
```

- [Usage guide](USAGE.md): commands, flags, configuration, CI, editors and the MCP server
- [Rule catalogue](RULES.md) and [coverage](COVERAGE.md): what each rule checks, and rules per language and framework
- [What vibeaudit does not check](LIMITATIONS.md) and the [threat model](THREAT_MODEL.md)
- [Benchmark](BENCHMARK.md): precision and recall on a labelled corpus of real repositories
- [Privacy](PRIVACY.md)
- [Compatibility](COMPATIBILITY.md), [requirements and their evidence](SRS.md) and [release readiness](READINESS.md)
- [Sample report](https://ashin-06.github.io/vibeaudit/sample/) on a deliberately vulnerable Next.js + Supabase app

Source, issues and releases: [github.com/Ashin-06/vibeaudit](https://github.com/Ashin-06/vibeaudit).
