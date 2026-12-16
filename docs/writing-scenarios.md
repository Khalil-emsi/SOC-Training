# Writing scenarios

A scenario is one YAML file in `scenarios/`. It is validated on load; run
`uv run sim validate` after editing. No code changes are needed to add one. This page is
the format reference; `scenarios/ssh-bruteforce-01.yaml` is a full worked example.

## Top level

| Field | Required | Notes |
|---|---|---|
| `id` | yes | lowercase, `a-z0-9-`, unique across files |
| `name` | yes | shown only in the debrief (it would give the answer away) |
| `category` | yes | `true_positive` or `false_positive` |
| `mitre` | no | ATT&CK IDs, e.g. `T1110.001` |
| `severity` | yes | `P1`-`P4` |
| `start_window`, `weight` | no | when the scheduler may start it (M6) |
| `assets` | no | variables for the scenario, see below |
| `variants` | no | other values for them, so that it isn't the same every time, see below |
| `initial_state` | yes | must be a key of `states` |
| `states` | yes | attacker stages |
| `terminal_states` | yes | `{name: {outcome: success/breach/benign, damage: 0-100}}` |
| `hints` | no | where to look next, shown one at a time when a player asks |
| `answer` | yes | how it should be closed and why, see below |
| `playbook` | no | the steps of a good response, see below |

## Assets and variables

`assets` values are available in templates as `{name}`. The engine adds `{attacker_ip}`:
the current entry of `attacker_ips`, which advances each time the attacker rotates.

Naming conventions the engine relies on:

- keys ending in `_host`/`_hosts` must be inventory hosts; `_user`/`_users` inventory users
  (checked on load);
- `target_host`, `compromised_user`, `attacker_ips`, `malicious_domain`, `leaked_key`,
  `message_id` are the **default targets** when a rule omits `target` (see below).

## Variants

A player gets the same scenario more than once. `variants` makes it about another machine or
account the next time, so that they have to investigate again instead of remembering the answer:

```yaml
assets:
  target_host: srv-web-02
  compromised_user: deploy
  service: "the public website"
  attacker_ips: ["185.220.101.14", "45.155.205.99"]

variants:
  - target_host: srv-web-01            # the rest stays as in `assets`
  - target_host: srv-sftp-01
    compromised_user: svc_transfer
    service: "the file exchange with partners"
```

Each incident uses `assets` or one of the variants, whichever the player has had least. A
variant can only change variables that `assets` has. All of them are checked by `sim validate`.

Anything that depends on the machine must be a variable too: what it is for, who complains when
it is down, what was stolen. Read the whole text once with each variant in mind.

In a game, `attacker_ips` are replaced by random addresses, as many as the scenario lists, so
never write an address out in a hint: use `{attacker_ip}`. The `sim` command always uses `assets`
exactly as written.

## Hints

Players are often beginners. Write a few `hints`, from the first step to the last, that each say
where to look and why, in plain words. Don't give the answer: that is for the `playbook`. They
can use `{variables}`, and a log query between backticks becomes a link that runs it. They don't
depend on the current state, so they must be true whenever they are read.

## Answer and playbook

When a player closes the incident, the console says whether that was right and why. Write these
for a beginner: plain words, and reasons they could have found themselves.

```yaml
answer:
  classification: benign_true_positive   # or true_positive, false_positive
  also_accept: [false_positive]          # optional: less exact, but not a mistake
  why: "The alert was right, but it was the nightly backup."

playbook:
  - do: "Search for a successful login from the same address."
    why: "One that works means the attacker is inside."
  - do: "Collect forensics on {target_host}."
    why: "It shows what the attacker left behind."
    action: collect_forensics            # optional: ticked if the player did it
    if_reached: persistence              # optional: left out if the attack never got this far
```

`action` can be a compound action, and takes a `target` like an action rule does. If there is
another way that is as good, name it in `or_action`: either one ticks the step. Every
response action is reviewed too, with the `feedback` of the rule that matched it. If no rule did,
the engine works out a reason: wrong target, only half of a compound action, too late...

## States

```yaml
states:
  persistence:
    description: "What the attacker does here (ground truth, shown in the debrief)"
    emits:                       # log events produced while in this state (M2)
      - template: cron_modified
        rate: 2/min              # omit for a single event on entry
        vars: { host: "{target_host}" }
      - template: cron_job_run
        after: 2m                # a single event can come later, or `before` the state
        vars: { host: "{target_host}", user: root, command_line: "/tmp/.x" }
    alert:                       # or null: no alert, hunt for it
      rule: "Crontab of a service account modified"
      severity: P2
      target: "{target_host}"    # at least one of source, target and user
      user: "{compromised_user}"
    sets: { hidden_persistence: true }               # hidden variables set on entry
    damage: 40                   # how far the attacker has got (0-100)
    escalate_after: 15m          # with `next`: where the attacker goes if not stopped
    next: lateral_movement
    actions: { ... }             # how this stage reacts to analyst actions
```

An alert must name what it is about, as that is where the analyst starts: `source` and `target`
(an inventory host or an IP address) and `user`. Only give what a real detection rule would
know. If finding the host is the exercise, use `alert: null` on that state instead.

A name may appear in both `states` and `terminal_states`: the state's events and alert
fire, then the incident ends (e.g. `exfiltration`).

## Action rules

Keys are action names (see the actions list in the spec, §4) or compound actions joined
with `+`. A value is a rule, or a list of rules where the **first matching rule wins**.

```yaml
actions:
  block_ip:                      # single rule
    effect: attacker_rotates_ip
    score: +1
    feedback: "Shown once the incident is closed."

  disable_account+kill_sessions: # compound: fires when the set is complete
    effect: contained
    score: +5

  reimage_host:                  # list: first rule whose `when` holds and target matches
    - when: { persistence_found: true }
      effect: contained
    - effect: evidence_lost
      delayed: { after: 2h, trigger_scenario_state: initial_access,
                 unless: { credentials_revoked: true } }
```

| Field | Notes |
|---|---|
| `when` | hidden variables that must all have these values for the rule to apply |
| `target` | expected target, may use `{vars}`. Omitted: the default target for the action's target type (`target_host` for host actions, `compromised_user` for user actions, current `attacker_ip` for `block_ip`...). Incident-level actions (`close_*`, `escalate_l2`) have no target |
| `effect` | default `no_effect`, see below |
| `score` | added to the incident score |
| `business_impact` | 0-100, added to business impact |
| `message` | what a colleague (`sender`, `text`) writes to the analyst because of it |
| `feedback` | why it helped or didn't, shown once the incident is closed |
| `sets` | hidden variables to set |
| `reveals` | artifacts shown to the analyst (needed for `effect: reveals`, allowed with any effect) |
| `delayed` | schedules a return to `trigger_scenario_state` after `after`, unless the `unless` conditions hold then. Only fires if the incident was stopped (halted or contained) |

**Compound actions** fire when the action that completes the set is taken while the
attacker is in that state, with every part aimed at its default target. Parts taken in an
earlier state don't count. Compound rules cannot set `target`.

**Unlisted actions** fall back to `no_effect`, plus a business impact if the action is
disruptive (`isolate_host`, `reimage_host`, `disable_account`, `block_domain`) and aimed at
a critical host or a VIP user.

**Closing actions** are `close_true_positive` (a real attack), `close_benign_true_positive`
(the alert was right, but the activity was legitimate) and `close_false_positive` (the alert
was wrong). Where a state has no rule for `close_benign_true_positive`, its
`close_false_positive` rule applies: both say it was not an attack.

## Effects

| Effect | What happens |
|---|---|
| `contained` | incident ends in the `contained` terminal state (needs one) |
| `partially_contained` | attacker progression halts; hidden leftovers stay |
| `no_effect` | nothing |
| `attacker_rotates_ip` | attacker moves to the next `attacker_ips`; once all are blocked, contained |
| `attacker_goes_quiet` | sets hidden `attacker_quiet` (lower log volume); attack continues |
| `evidence_lost` | sets hidden `evidence_lost`, progression halts (host wiped) |
| `reveals` | the `reveals` items become visible to the analyst |
| `escalates_immediately` | attacker jumps to `next` now |
| `business_outage` | business impact only; attacker unaffected |

The engine maintains hidden flags `evidence_lost`, `attacker_quiet` and
`partially_contained`, which rules may test in `when`.

## Log templates

`emits` entries name a template from `backend/app/logs/templates/`. Every emit is
trial-rendered when the scenario loads, so an unknown template or a missing variable fails
`sim validate`. Variables marked `?` are optional.

| Template | Source | Variables |
|---|---|---|
| `ssh_auth_failed` | sshd | `host`, `src_host` or `src_ip`, `user?` (random spray username if omitted) |
| `ssh_auth_success` | sshd | `host`, `src_host` or `src_ip`, `user`, `method?` (`password`/`publickey`) |
| `cron_modified` | syslog | `host`, `user` |
| `cron_job_run` | syslog | `host`, `user`, `command_line` |
| `process_start` | auditd | `host`, `user`, `command_line`, `parent?` |
| `file_created` | file integrity | `host`, `path`, `user?` |
| `network_flow` | firewall | `src_host` or `src_ip`, `dst_host` or `dst_ip`, `dst_port?`, `bytes?`, `bytes_in?`, `dst_domain?`, `action?`, `rule?` |
| `dns_query` | DNS resolver | `host` (client), `query`, `answer?` (omitted = NXDOMAIN), `qtype?` |
| `http_access` | nginx | `host`, `src_ip`, `url?`, `method?`, `status?`, `bytes?`, `user_agent?` |
| `win_logon_success` | Windows 4624 | `host`, `user`, `logon_type?`, `src_ip?` |
| `win_logon_failed` | Windows 4625 | `host`, `user`, `logon_type?`, `reason?`, `src_ip?` |
| `win_process_created` | Windows 4688 | `host`, `user`, `command_line`, `parent?` |
| `email_delivered` | mail gateway | `sender` or `from_user` (a colleague), `recipients` (users, separated by commas), `subject`, `message_id`, `url?` |
| `email_reported` | mail gateway | `user`, `message_id`, `subject` |
| `cloud_signin` | cloud accounts | `user`, `src_ip`, `country?` (France), `app?` (Webmail), `outcome?` (`success`/`failure`) |
| `mailbox_read` | cloud accounts | `user`, `src_ip`, `country?`, `app?`, `count?` |
| `mailbox_rule_created` | cloud accounts | `user`, `src_ip`, `name`, `rule`, `country?` |
| `app_connected` | cloud accounts | `user`, `src_ip`, `app`, `allowed?`, `country?` |

How emits turn into events:

- `rate` emits produce a Poisson-distributed number of events, spread over the time the
  attacker is active in the state; 5x fewer once the attacker has gone quiet;
- one-shot emits (no `rate`) fire once, within 5 seconds of entering the state, or that much
  `before` or `after` it. One with `after` never happens if the attacker is stopped first;
- activity stops when the incident is halted or contained; a terminal state that is also
  a state (e.g. `exfiltration`) keeps emitting for 15 minutes after the breach;
- after an IP rotation, `{attacker_ip}` in new events is the new IP.

Background noise (logons, typos, DNS, browsing, website visitors, SSH scanners, admin
sessions, CI deploys, cron, daily transfers, email, cloud sign-ins) is generated independently, using the same
templates, so attack events don't stand out by their format.

## Timing

- Actions take simulated time: `collect_forensics` 5m, `reimage_host` 10m, `isolate_host`
  1m, others instant. The attacker keeps moving meanwhile, and the action is matched
  against the state the attacker is in **when it completes**.
- If a timer and an action complete at the same instant, the timer goes first.
- Closing a real attack as false positive or benign does not stop it: it keeps
  progressing silently.
