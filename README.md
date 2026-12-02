# Scope Highlighter (Burp Montoya extension)

> **Note:** This extension was written entirely by Claude. I only specified and
> tested it. Read it before trusting it on an engagement.

Highlights Proxy HTTP history rows by scope, configured live in the extension's own tab:

- **In scope** (`[scope]`) — left uncolored (normal rows)
- **Out of scope** — greyed out, so they recede but stay visible
- **Always hidden** (`[hide]`) — never appear in Proxy history. The extension adds
  them to Burp's TLS pass-through (Proxy settings), so HTTPS to them isn't intercepted,
  and drops plain-HTTP requests to them. `[scope]` always wins: a hidden entry that
  overlaps an in-scope host is skipped. The shipped `[hide]` list covers browser/OS
  noise (Mozilla, Google, Edge, OCSP, analytics). Review it per engagement.

Subdomains match automatically (`example.com` also matches `api.example.com`);
IPs match exactly.

## Download

Grab `scope-highlighter.jar` from the latest
[GitHub release](../../releases/latest), or build it yourself.

## Build

Needs a JDK 17+ (`sudo apt install openjdk-17-jdk`) and network access to
Maven Central for the first build.

```bash
./build.sh
```

Produces `scope-highlighter.jar`.

## Install

Burp → **Extensions** → **Add** → Extension type **Java** → select
`scope-highlighter.jar`.

## Use

- Open the **Scope Highlighter** tab and edit the text box. Paste hosts/IPs
  newline-separated under `[scope]` or `[hide]` (`#`/`;` comments and blank lines
  ignored; URLs, ports and `*.` are stripped). It comes pre-filled with an example
  scope and the noise list.
- Changes apply automatically about a second after you stop typing, and are saved
  in Burp's preferences, so they survive restarts. **Reset to example** restores
  the default text.
- Pass-through rules you added by hand are left alone; the extension only replaces
  its own, and removes them when it is unloaded.
- New proxied requests are colored as they arrive. (Rows already in history keep
  their previous color.)

## Tweaks

- The pre-filled example is `DEFAULT_CONFIG` at the bottom of `ScopeHighlighter.java`.
- Colors are set by `IN` and `OUT` in `ScopeHighlighter.java`. Available values:
  `NONE, RED, ORANGE, YELLOW, GREEN, CYAN, BLUE, PINK, MAGENTA, GRAY`.
  Rebuild after changing.
