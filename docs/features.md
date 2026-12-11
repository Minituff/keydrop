# Features

Everything keydrop does. For the short version, see the [overview](index.md).

## The web page

Paste a value with a description of what it's for. Later you can:

- view it (press **Show value**; every view is logged),
- replace it, restore one of its last five values, or delete it.

The secret page lists the older values, newest first: when each was
replaced, who saved it (you or an agent) and its kind, never the value.
**Restore** makes one current again, and the current value moves into the
list, so restoring loses nothing. To look at an old value, restore it and
press **Show value**. Agents can't see the list or restore from it. When
an agent saves a value, the list keeps only that agent's newest older
value (and each other agent's), so an agent that replaces a key over and
over takes one place in the list and your values stay. Several agents
with write permission working together can still push your oldest values
out, one place each, so keep backups of `data/`.

Lists show names and descriptions only, never values. The page is built for
phones and uses no JavaScript. **Settings → Appearance** picks System, Light
or Dark for each browser, and Settings also shows which build the server is
running.

## Signing in

You sign in with a password, plus an authenticator code (TOTP) if you turn it
on. It's recommended, and offered at setup with a QR code. Failed logins are
rate-limited.

## Namespaces and tokens

Secrets live in namespaces, like `homelab/…` or `media/…`. Each agent gets its
own token, granted one or more namespaces, and can't see any other namespace
at all, not even the secret names.

Each token has a permission:

| Permission | What the agent can do |
|---|---|
| **read** (the default) | Use keys. |
| **add** | Also create new keys, and replace the values of keys this same token created, until you save a value there yourself. It can't store variables. |
| **write** | Create and replace anything in its namespaces. |

- **Allowed addresses.** A token can be limited to the addresses it's used
  from. From anywhere else it's refused.
- **No typo namespaces.** You pick namespaces from a list. A new one is only
  made by choosing **+ New namespace…**.
- **Changing an agent.** Its namespaces, permission and settings can be
  changed later on the **Agents** page.
- **Revoking.** Revoking a token clears what it left pending. Its open flags
  stay, marked *token since revoked*.
- **Limiting one key to some agents.** On a secret's page, **Agents that may
  use it** chooses between *any agent with the namespace* (the default) and
  *only* the agents you tick. The others still see the key's name and
  details, and can still flag it or report it leaked, expired or revoked,
  but can't read, replace or acknowledge its value, or mark it replaced by
  another key: `keydrop run` and `get` are refused
  with a message naming the agent, `keydrop secrets` marks it *limited to
  other agents*, and every refused read is in the audit log. So one
  sensitive key (a registrar key, a root cloud credential) can share a
  namespace with keys every agent uses. Ticking none means no agent may use
  it. An agent that's revoked, paired again in its place, or loses the
  namespace comes off the list, and isn't put back on its own. Only secrets
  can be limited, not variables. The Secrets page marks limited keys. Once
  you limit a key, going back to an older release needs `keydrop
  downgrade-data` first ([Upgrading](upgrading.md#rolling-back-after-limiting-a-key)).

## Pairing

`keydrop pair` on the agent's machine prints a link. You open it, check the
code, choose what the agent may see, and approve. The agent collects its token
directly, so you never copy a token around.

## The agent CLI

- **`keydrop run -e NAME`** puts a secret into one command's environment under
  its own name, and masks it in the command's output. Names are env-var style
  (`CLOUDFLARE_API_TOKEN`), so nothing needs translating.
- **`keydrop run --stdin NAME`** pipes one value to the command's stdin
  instead, exactly as stored with no newline added, for tools that read a
  credential there (`docker login --password-stdin`, `gh auth login
  --with-token`). It's masked and logged the same way, and combines with `-e`.
- **`secrets`, `info` and `history`** show descriptions, never values.
- **`keydrop guard`** is a Claude Code hook that blocks a shell command
  that would print a value (`keydrop get --raw`, `--no-mask`, `keydrop run
  -- env`) before it runs, and tells the agent what to do instead. It needs
  no network or token. A guard-rail for mistakes, not a security boundary:
  see [Claude Code hooks](agent-setup.md#claude-code-hooks).
- **`keydrop mcp`** is an optional [MCP](https://modelcontextprotocol.io)
  server, so an agent can list keys, read their details and history, and
  request new ones through tools instead of the shell. It has no tool that
  returns a secret's value: those would land in the transcript. The agent
  still uses a key with `keydrop run`. See
  [MCP](agent-setup.md#mcp).
- **`keydrop doctor`** checks a machine's setup when something isn't
  working: the config, whether the server answers, the certificate pin,
  whether the token is accepted (or expired, renewable, refused from this
  address), what it can reach, the CLI's version and the clock. One line
  per check, with what to do about each problem. It changes nothing and
  reads no secret.
- **It stays current.** The server hands out its own CLI build. When an
  agent's CLI is a different build, keydrop tells it what to do, at most once a
  day. With **Allow self-upgrade** on for that agent (it's off by default),
  that's `keydrop upgrade`, which replaces the binary with the server's build.
  With it off, the agent is told to leave that to you.

## Variables

A URL, an account ID or a zone name can be stored as a *variable* next to the
secrets. Unlike secrets, variables:

- are shown in full, in the web page and to agents (`keydrop vars`,
  `keydrop get NAME`),
- aren't masked, and reading one isn't logged.

They go into `run -e` exactly like secrets, so one command can take both. Only
write tokens can store one, and other agents see it labelled as untrusted text
until you save the value yourself.

## Groups

You can put keys in named, coloured groups, on the **Groups** page or a key's
page. Keys not in a group are grouped by the part of the name before the first
`_` when at least two share it: `CLOUDFLARE_TOKEN` and `CLOUDFLARE_ZONE` go
under `CLOUDFLARE`. You can turn that off in Settings. Agents see the groups
but can't make them or move keys between them.

## What agents learn, and what they can ask

- **What changed.** `keydrop history [NAME]` lists what happened to the keys
  the token can see, newest first, with who and when. It's made to run from a
  session-start hook. `keydrop secrets --new` lists the values this token
  hasn't read since they changed.
- **Asking for a key.** `keydrop request` creates an empty placeholder and
  returns a link for you to fill in, and `keydrop wait` blocks until you do.
  Saving the value also approves the description the agent sent with it
  (untick the box to leave it waiting). **Reject** on the card drops the
  whole request; the agent sees "request rejected" in `keydrop history`.
- **Asking for several.** `keydrop request A B C --group NAME` asks for up to
  10 keys at once. You fill them on one card, or paste the file you downloaded
  (`key=value` lines) and keydrop splits it by name. The group name is only a
  suggestion: nothing is grouped unless you tick the box.

## Agents report problems; you decide what others read

- **Status.** `keydrop status NAME leaked` (or `ok`, `expired`, `revoked`,
  `replaced-by OTHER`) marks a key for everyone who can see it, with who set it
  and when. `keydrop run` and `get` warn on stderr when they hand out a key
  that isn't ok, but still run. You can set or clear it on the key's page, and
  agents can't change a status you set.
- **Flags.** `keydrop flag NAME "reason" [--link URL]` puts the key in your
  **Inbox**. The reason and link are shown to you only, and go into the audit
  log. Agents see "flagged by X on DATE".
- **Notes.** `keydrop note NAME "text"` proposes a note and prints the link to
  approve it. Until you approve it, as written or edited, other agents only see
  "1 note awaiting approval". Descriptions an agent writes with `put` or
  `request` wait for your approval the same way (the Inbox has Approve and
  Reject buttons for them), and stay marked as the agent's until you change
  the text.
- **Agent text is marked.** The web page marks it *agent-written*, and the CLI
  quotes it as untrusted text from another agent, so it reads as a claim and
  not an instruction.

## Limits on agents

So one agent can't flood you or the server:

| What | Limit |
|---|---|
| A flag's reason or link | 500 bytes, links http(s) only |
| A note | 2,000 bytes |
| A variable an agent stores | 2,000 bytes, on one line |
| Open flags | One per token per key, and 20 per token |
| Open requests | 20 per token |
| Flags, statuses and notes | 60 per token an hour |
| Puts and requests | 200 per token an hour |
| Reveals (including `run` and `get`) and acks | 1,200 per token an hour, so a token can't flood the audit log |
| Stored values | 500 keys and 8 MiB per token, not counting keys you've saved yourself |

Agent text can't contain control or invisible formatting characters. The
history keeps 500 events per namespace, and a token flooding one evicts its own
events first.

## Expiry and token rotation

- **Expiry dates.** `keydrop expiring --check` exits non-zero when keys are
  about to expire, for health checks.
- **Expiry alerts.** In Settings, "Warn me before a key expires" (Off, 7, 14
  or 30 days; off by default) has the alert webhook tell you ahead of time:
  one message when keys come within that many days of their date, and one
  more when they pass it, for example ``keydrop: 2 keys expire within 14
  days: `lab/CF_TOKEN` (in 3 days), `lab/GH_PAT` (in 9 days). Renew them:
  https://secrets.example.com/``. keydrop looks about once an hour and puts
  every key that's newly due in one message, naming at most 8. It covers
  secrets and variables with a value; not requests still waiting for one,
  and not canaries. It names keys and dates only, never a value or a
  description, and needs a webhook (Settings or `KEYDROP_ALERT_WEBHOOK`).
  If the webhook doesn't take the message, the next check sends it again.
  Changing a key's date warns again for the new one. keydrop keeps what it
  has announced in memory, so after a restart it announces the keys already
  in the window once more. An agent that can write a key can also set or
  clear its date, so it can stop the warning for that key, or make it come
  again; the write is in the history.
- **Rotation schedule.** Each token is replaced on a schedule you pick when you
  approve or make it ("New token every"): 30, 90 (the default), 180 or 365
  days, or never.
- **Renewing itself.** Near the date, the agent asks for its new token by
  itself. You approve it with one tap in the **Inbox**, and the agent swaps it
  in, so nothing else changes. You can also decline, or press **Rotate now** on
  the agent's page.
- **Warnings.** From 30 days before the date, every command warns on stderr,
  and `keydrop whoami` shows the date. The **Agents** page shows when each
  token is due, and points out tokens unused for 30 days or more.
- **After the date.** A token past its date gets the same 401 as an unknown
  one. `keydrop renew` can still ask for 30 days after.
- **Collecting the new token.** Once you approve, the old token can only
  collect the new one, only from the address that asked, within 7 days. The
  agent's next command does that by itself (or `keydrop renew --wait`) and
  saves the new token over the old one. A renewal not collected in 7 days
  revokes the token, and you pair the agent again. Nothing renews without you.

## Canaries

A canary is a decoy key no agent should need. Pick **Canary** as the kind when
you add one, or press **Make it a canary** on a secret's page.

- **It looks real.** Leave the value empty and keydrop fills in a random one
  shaped like an API key. To agents it's an ordinary secret, and they see its
  description and usage, so write those as if it were real. Variables can't be
  canaries.
- **Any call counts,** even a refused one: reading it, writing it, flagging it,
  adding a note or setting a status.
- **You find out.** The log marks it *canary*, and the **Inbox** shows one
  entry per canary and token until you dismiss it.
- **Alerts.** With an alert webhook set, keydrop posts an alert, rate-limited
  so a burst can't flood the channel. Add a Discord, Slack or ntfy webhook
  URL in **Settings** (it's stored encrypted and never shown again), or set
  `KEYDROP_ALERT_WEBHOOK`. One added in Settings wins, and removing it falls
  back to the variable. **Send test alert** says whether the webhook accepted
  it.
    - Discord and Slack (`https://hooks.slack.com/services/…`) URLs work as
      they are.
    - ntfy: use the topic's URL (`https://ntfy.example.com/keydrop`) and set
      `KEYDROP_ALERT_FORMAT=text`, which sends the alert as plain text.
- **Revoking on touch.** Settings can also revoke a token that reads a canary.
  It's off by default, because the revocation tells whoever holds the token
  which secret was the canary.

## Inbox alerts

An agent that asks for something waits for you, but nothing tells you it's
asking. Turn on **Inbox alerts** in Settings and the alert webhook also
gets a short notice when a machine asks to pair, an agent asks for a key
(`keydrop request`) or a new token, or an agent flags a key. For example: ``keydrop:
`deploy-bot` is asking for `lab/CLOUDFLARE_TOKEN`. Fill it in:
https://secrets.example.com/inbox``.

- **Off by default,** and it needs an alert webhook (Settings or
  `KEYDROP_ALERT_WEBHOOK`). Settings has On, Off and Default; Default
  follows `KEYDROP_ALERT_INBOX` in keydrop's container, so you can also
  turn it on there. Once you choose On or Off in Settings, that wins.
- **Quiet:** one notice of each kind (request, renewal, flag) per agent
  every 10 minutes, and one per address (per /64 for IPv6) for pairing; the Inbox shows the rest. Notices have their own small rate limit,
  separate from canary alerts, and wait behind them, so a flood of pairing
  requests can't use up or queue ahead of a canary alert; one is sent as
  soon as the message being posted when it arrives is done (a few seconds,
  longer if the webhook asks keydrop to slow down). Pairing notices, which anyone on your network can cause,
  have a smaller one of their own again, so they can't crowd out your
  agents' requests and flags either. What's over a limit comes later as
  one line saying how many more things are waiting.
- **Names only:** the agent's name, the key's name, the address. Never a
  value, a token, or anything an agent wrote (a description, a flag's
  reason). A pairing notice doesn't carry the code: check it on the page
  against the agent's terminal. The link is there only when
  `KEYDROP_PUBLIC_URL` is set, and it opens a page that needs you to log in.

## Duplicate values

When you save a value in the web page, keydrop compares it with every other
stored value and warns: "NAME has the same value as OTHER_NS/OTHER_NAME. If
that was a paste mistake, replace it." The save still happens, and values are
never shown.

## Audit log

Every login, change and secret read is logged: which agent, which secret,
which command, and whether `run --no-mask` was used. A secret read that can't
be written to the log doesn't happen. The **Log** page shows it all, newest
first.

| File | Holds | Rotation |
|---|---|---|
| `data/audit.jsonl` | Everything that needs a login or a token | At 10 MiB, five old copies (`.1` to `.5`, about 60 MiB in all) |
| `data/audit-unauth.jsonl` | Events anyone on the network can cause: a bad token, a pairing request, a locked login | At 10 MiB, one old copy |

The second file keeps a flood of those events from pushing the record of who
read what off the disk. They're logged at most once a minute per address and
60 a minute overall, with a count of what was left out. Text fields are cut at
200 bytes.
