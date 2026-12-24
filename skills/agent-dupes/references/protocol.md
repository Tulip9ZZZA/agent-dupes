# Agent proposal protocol

This is the exact contract for the JSON you write when proposing tiers for
unknown items. The gate parses it and validates it like any untrusted input.

## File shape

A JSON array of proposal objects:

```json
[
  {
    "id": "agent-<short-name>",
    "paths": ["/absolute/path/from/scan/only"],
    "item_ids": [],
    "category": "old-photos-library",
    "tier": "caution",
    "reason": "one sentence, plain language, no jargon",
    "evidence": [
      "12 MB, last opened 14 months ago",
      "same photo library folder pattern as the app's own cache"
    ],
    "what_breaks": "the app rebuilds its library on next launch",
    "how_to_restore": "from quarantine, or the app rebuilds it",
    "source": "agent"
  }
]
```

## Rules the gate enforces

1. Every path must be a path the scanner saw in this session. A path that was
   never scanned is rejected outright. There is no exception, even if you are
   sure.
2. Protected paths are rejected outright: credentials, vaults, browser
   profiles, OS and program directories, AgentDupes' own data.
3. In use or changed during the scan: the proposal is skipped.
4. Tiers are `safe`, `caution`, `inspect`. If your tier is below the policy
   floor for any covered item, the gate raises it. You may raise freely; you
   may never lower.
5. An agent proposal without evidence, or without `what_breaks` and
   `how_to_restore`, is forced to `inspect`.
6. Maximum 12 evidence strings, each a short fact. No file contents in
   evidence, ever: metadata only.

## What good evidence looks like

- sizes and dates: "84 MB, not modified in 11 months"
- ownership: "inside the cache folder the app itself manages"
- rebuildability: "the app documentation says this folder is a cache"
- duplicates: "byte-identical to <other path>, which the user keeps"
- downloadability: "a fresh installer is available from the vendor site"

What evidence must never contain: file contents, key material, tokens,
personal data quoted from inside the file.

## Choosing a tier

- `safe`: the file regenerates by itself, and a rule can verify that. You
  almost never propose safe; the rules layer does.
- `caution`: probably unwanted, but only the user knows. You need evidence
  that it is rebuildable or redundant, not proof.
- `inspect`: personal, unknown, or hard to get back. When in doubt, inspect.
  Unknown means risky.

## When to stop

- The user's token budget is reached.
- The remaining unknowns are all smaller than about 10 MB each.
- You have nothing new to say that the rules have not already said.

Then report, in one short block, what was not examined and why. Honesty about
gaps is part of the job, not an apology.
