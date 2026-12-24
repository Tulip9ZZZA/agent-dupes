# Recommended harness deny rules

An agent with an unrestricted shell can bypass every protection in this skill.
That is not a guess, it is how shells work. Skill instructions are advice;
harness permission rules are enforcement. Keep both.

Ship these deny rules in the user's harness so that even a confused or
injected agent cannot do permanent damage:

## Delete commands

```
deny: rm
deny: rm -rf
deny: rmdir
deny: shred
deny: unlink
deny: find * -delete
deny: find * -exec rm
deny: mv * /dev/null
deny: truncate *
deny: dd *
deny: > *
deny: cp /dev/null *
```

## Elevation and system mutation

```
deny: sudo *
deny: doas *
deny: pkexec *
deny: launchctl *
deny: systemctl *
deny: reg *
deny: regedit *
```

## AgentDupes specific

```
allow: agentdupes scan
allow: agentdupes propose
allow: agentdupes gate
allow: agentdupes serve
allow: agentdupes quarantine
allow: agentdupes restore
allow: agentdupes verify
allow: agentdupes report
allow: agentdupes smoke
deny:  agentdupes purge
```

`purge` is the only AgentDupes command that destroys data. The CLI itself
refuses to run it without an interactive terminal, and the deny rule makes the
belt and the braces agree.

## Keep approval prompts on

The harness should keep asking before any command that writes outside the
session workspace. If your harness has a "yolo" or "auto-approve everything"
mode, do not use it together with cleanup tasks. The swipe app exists so the
human decides; the harness prompt is the second human checkpoint.
